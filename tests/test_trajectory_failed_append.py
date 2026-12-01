"""S2.5-1 — a trajectory append failing part-way leaves only a torn tail (PLAN §H.1, §H.5).

The logger's descriptor is UNBUFFERED and writes loop on short writes: a write failing
part-way (ENOSPC / EFBIG / EIO) leaves at most a torn prefix ON DISK — never bytes in a
Python buffer that the next append would replay after its repair (a malformed middle line)
or that ``close()`` would flush (completing a record the caller was told failed). Reproduced
for real with ``RLIMIT_FSIZE`` (EFBIG) in a child process with ``SIGXFSZ`` ignored.

Also: a write failing before any byte (ENOSPC) raises and changes nothing — the next append
writes exactly its own line, nothing replayed; a write making NO progress (0 / None) raises
``EIO`` instead of spinning while the lock is held, and the lock is released.

Hermetic: the child only writes a file under ``tmp_path`` (no network, no model); the parent
has the socket blocker; benign placeholder records (``*.invalid`` URL, no payload).
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import signal
import socket
import subprocess
import sys
from pathlib import Path

import pytest

import bughunter
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger
from bughunter.memory import durable


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a trajectory logger test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _step(log: TrajectoryLogger) -> bytes:
    rec = log.log_step(agent="hunter", action=Action("http_get", {"url": "https://t.invalid/"}),
                       observation_summary="200 OK", observation_raw_ref="", result="",
                       tokens=TokenUsage(4, 1), latency_ms=1, outcome="observed",
                       ts="2026-01-01T00:00:00Z")
    return (rec.to_json_line() + "\n").encode("utf-8")


def _all_json_objects(data: bytes) -> bool:
    return all(isinstance(json.loads(x), dict) for x in data.splitlines())


_EFBIG_CHILD = r"""
import json, resource, signal, sys
from pathlib import Path
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger

signal.signal(signal.SIGXFSZ, signal.SIG_IGN)     # EFBIG as an OSError, not a kill
path, mode = Path(sys.argv[1]), sys.argv[2]

def step(log, n):
    log.log_step(agent="hunter", action=Action("http_get", {"url": "https://t.invalid/"}),
                 observation_summary="s" * 200, observation_raw_ref="", result="",
                 tokens=TokenUsage(n, 1), latency_ms=1, outcome="observed",
                 ts="2026-01-01T00:00:00Z")

soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
log = TrajectoryLogger(path, run_id="r1", model_id="card-a").open()
step(log, 1)
resource.setrlimit(resource.RLIMIT_FSIZE, (path.stat().st_size + 100, hard))
try:
    step(log, 2)
    errno_2 = None
except OSError as exc:
    errno_2 = exc.errno
resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
if mode == "continue":
    step(log, 3)
log.close()
print(json.dumps({"errno": errno_2}))
"""

_NEEDS_FSIZE = pytest.mark.skipif(
    sys.platform == "win32" or not hasattr(signal, "SIGXFSZ"),
    reason="RLIMIT_FSIZE / SIGXFSZ are POSIX-only")


@_NEEDS_FSIZE
@pytest.mark.parametrize("mode", ["continue", "close"])
def test_a_write_failing_part_way_never_replays_buffered_bytes(
    tmp_path: Path, mode: str
) -> None:
    """Child process (its own RLIMIT_FSIZE, SIGXFSZ ignored): append 2 hits EFBIG after a
    partial write. Continue-mode: append 3 repairs, only records 1 and 3 remain, all valid.
    Close-mode: ``close()`` completes nothing — a torn tail, repaired by the next append."""
    path = tmp_path / "trajectories.jsonl"
    src = Path(bughunter.__file__).resolve().parent.parent
    env = {"PYTHONPATH": str(src), "PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"}
    proc = subprocess.run([sys.executable, "-B", "-c", _EFBIG_CHILD, str(path), mode],
                          env=env, capture_output=True, text=True, timeout=60, check=False)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.splitlines()[-1]) == {"errno": errno.EFBIG}
    data = path.read_bytes()
    if mode == "continue":
        assert _all_json_objects(data)                 # nothing replayed after the repair
        assert [r["tokens"]["prompt"] for r in durable.read_jsonl(path)] == [1, 3]
        return
    assert durable.torn_tail(data)                     # record 2 was NOT completed by close()
    assert [r["tokens"]["prompt"] for r in durable.read_jsonl(path)] == [1]
    complete = data[: data.rfind(b"\n") + 1]
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        new = _step(log)                               # the next append repairs it
    assert path.read_bytes() == complete + new
    assert _all_json_objects(path.read_bytes())


class _ShortWrites:
    """The logger's raw descriptor, but every ``write`` accepts at most 7 bytes (a legal
    short write: the caller must retry the rest)."""

    def __init__(self, fh: object) -> None:
        self._fh = fh

    def write(self, data: memoryview) -> int:
        written: int = self._fh.write(data[:7])  # type: ignore[attr-defined]
        return written

    def fileno(self) -> int:
        fd: int = self._fh.fileno()  # type: ignore[attr-defined]
        return fd

    def close(self) -> None:
        self._fh.close()  # type: ignore[attr-defined]


def test_short_writes_are_retried_until_the_whole_line_is_written(tmp_path: Path) -> None:
    path = tmp_path / "trajectories.jsonl"
    log = TrajectoryLogger(path, run_id="r1", model_id="card-a").open()
    log._fh = _ShortWrites(log._fh)               # noqa: SLF001 - the seam under test
    try:
        lines = [_step(log), _step(log)]
    finally:
        log.close()
    data = path.read_bytes()
    assert data == b"".join(lines) and _all_json_objects(data)
    assert len(durable.read_jsonl(path)) == 2


class _FailFirstWrite:
    """The logger's raw descriptor whose FIRST ``write`` raises ENOSPC before any byte."""

    def __init__(self, fh: object) -> None:
        self._fh = fh
        self.calls = 0

    def write(self, data: memoryview) -> int:
        self.calls += 1
        if self.calls == 1:
            raise OSError(errno.ENOSPC, "No space left on device")
        written: int = self._fh.write(data)  # type: ignore[attr-defined]
        return written

    def fileno(self) -> int:
        fd: int = self._fh.fileno()  # type: ignore[attr-defined]
        return fd

    def close(self) -> None:
        self._fh.close()  # type: ignore[attr-defined]


def test_a_write_failing_before_any_byte_raises_and_nothing_is_replayed(
    tmp_path: Path
) -> None:
    path = tmp_path / "trajectories.jsonl"
    log = TrajectoryLogger(path, run_id="r1", model_id="card-a").open()
    try:
        earlier = _step(log) + _step(log)
        before = path.read_bytes()
        assert before == earlier
        log._fh = _FailFirstWrite(log._fh)         # noqa: SLF001 - the seam under test
        with pytest.raises(OSError) as raised:
            _step(log)
        assert raised.value.errno == errno.ENOSPC
        assert path.read_bytes() == before         # nothing written, nothing repaired
        new = _step(log)
    finally:
        log.close()
    assert path.read_bytes() == earlier + new      # exactly: no replay of the failed record
    assert _all_json_objects(path.read_bytes())
    assert len(durable.read_jsonl(path)) == 3


_SPIN_LIMIT = 1_000


class _NoProgress:
    """A raw descriptor whose ``write`` makes no progress (returns ``result``). Bounded: past
    ``_SPIN_LIMIT`` calls it raises, so a loop without the guard FAILS instead of hanging."""

    def __init__(self, fh: object, result: int | None) -> None:
        self._fh = fh
        self._result = result
        self.calls = 0

    def write(self, _data: memoryview) -> int | None:
        self.calls += 1
        if self.calls > _SPIN_LIMIT:
            raise RuntimeError("the write loop spun without progress")
        return self._result

    def fileno(self) -> int:
        fd: int = self._fh.fileno()  # type: ignore[attr-defined]
        return fd

    def close(self) -> None:
        self._fh.close()  # type: ignore[attr-defined]


def _lock_is_free(path: Path) -> bool:
    fd = os.open(path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


@pytest.mark.parametrize("result", [0, None], ids=["zero", "none"])
def test_a_write_making_no_progress_raises_eio_instead_of_spinning(
    tmp_path: Path, result: int | None
) -> None:
    path = tmp_path / "trajectories.jsonl"
    log = TrajectoryLogger(path, run_id="r1", model_id="card-a").open()
    try:
        earlier = _step(log)
        stub = _NoProgress(log._fh, result)        # noqa: SLF001 - the seam under test
        log._fh = stub                             # noqa: SLF001
        with pytest.raises(OSError) as raised:
            _step(log)
        assert raised.value.errno == errno.EIO
        assert stub.calls == 1                     # gave up at once, never spun
        assert _lock_is_free(path)                 # the lock was released
        assert path.read_bytes() == earlier
    finally:
        log.close()
