"""S2.5-1 — the trajectory logger repairs a torn tail before EVERY append (PLAN §H.1; I51, I52).

I51: before each append, under ``flock(LOCK_EX)`` on the trajectory file ITSELF (the logger's
own append descriptor — no extra lock file), ``durable.repair_tail`` truncates a torn last line
or terminates a complete one with ONE ``\\n``; a partial record is never completed nor
replayed; a corrupt MIDDLE line is never touched; each line is ``to_json_line() + "\\n"``
(bytes unchanged); ``os.fsync`` per append, ``fsync_dir`` once per session; without ``fcntl``
no lock and so no repair. The ``O_APPEND`` descriptor opened before a truncation writes at the
NEW end (no hole). A path no longer naming the open file (unlinked or replaced) is never
repaired (a write failing part-way: ``tests/test_trajectory_failed_append.py``). I52: the
lock is held during the append only, a leaf lock independent of ``.ledger.lock``; two
loggers on one file interleave without deadlock.

Hermetic: real ``TrajectoryLogger`` on ``tmp_path``, socket blocker, benign placeholder
records (``*.invalid`` URL, no payload).
"""

from __future__ import annotations

import errno
import fcntl
import json
import logging
import os
import socket
import stat
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bughunter.eval import logger as logger_mod
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger, TrajectoryStep
from bughunter.memory import durable

_TS = "2026-01-01T00:00:00Z"
_KEYS = ["run_id", "step", "ts", "agent", "model_id", "state_slice_ref", "action",
         "observation_summary", "observation_raw_ref", "result", "tokens", "latency_ms",
         "outcome"]
# torn tails: a cut record, invalid UTF-8, too deeply nested to decode
_FRAGMENTS = [
    pytest.param(b'{"run_id":"r1","step":9,"ts":"2026', id="cut-record"),
    pytest.param(b'{"run_id":"r1","observation_summary":"\xff\xfe', id="not-utf8"),
    pytest.param(b"[" * 100_000, id="too-deep"),
]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a trajectory logger test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# --- helpers ---------------------------------------------------------------------------------

def _step(log: TrajectoryLogger, *, prompt: int = 10, summary: str = "200 OK") -> bytes:
    """Log ONE benign step; return the exact line the logger must have written."""
    rec = log.log_step(agent="hunter", action=Action("http_get", {"url": "https://t.invalid/"}),
                       observation_summary=summary, observation_raw_ref="", result="",
                       tokens=TokenUsage(prompt, 1), latency_ms=1, outcome="observed", ts=_TS)
    return (rec.to_json_line() + "\n").encode("utf-8")


def _k_records(path: Path, k: int, run_id: str = "r1") -> bytes:
    with TrajectoryLogger(path, run_id=run_id, model_id="card-a") as log:
        for _ in range(k):
            _step(log)
    return path.read_bytes()


def _append_raw(path: Path, data: bytes) -> None:
    """Another writer (killed mid-append): raw bytes, no lock, no newline."""
    with path.open("ab") as fh:
        fh.write(data)


def _all_json_objects(data: bytes) -> bool:
    return all(isinstance(json.loads(x), dict) for x in data.splitlines())


@pytest.fixture
def repairs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Spy on ``durable.repair_tail`` (the logger calls it through the module)."""
    calls: list[str] = []
    real = durable.repair_tail

    def spy(path: Path) -> durable.RepairResult:
        result = real(path)
        calls.append(result)
        return result

    monkeypatch.setattr(durable, "repair_tail", spy)
    return calls


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Order of flock / repair_tail / file fsync / directory fsync during appends."""
    log: list[str] = []
    real_flock, real_fsync, real_repair = fcntl.flock, os.fsync, durable.repair_tail

    def flock(fd: int, op: int) -> None:
        log.append(f"{'EX' if op & fcntl.LOCK_EX else 'UN'}:{os.fstat(fd).st_ino}")
        real_flock(fd, op)

    def fsync(fd: int) -> None:
        log.append("fsync:dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else
                   f"fsync:{os.fstat(fd).st_ino}")
        real_fsync(fd)

    def repair(path: Path) -> durable.RepairResult:
        log.append("repair")
        return real_repair(path)

    monkeypatch.setattr(fcntl, "flock", flock)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(durable, "repair_tail", repair)
    return log


# --- I51 (a) a torn tail is truncated, the new line follows the k complete ones -----------

@pytest.mark.parametrize("fragment", _FRAGMENTS)
def test_torn_tail_is_truncated_before_a_new_logger_appends(
    tmp_path: Path, fragment: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "trajectories.jsonl"
    clean = _k_records(path, 3)
    _append_raw(path, fragment)
    caplog.set_level(logging.WARNING, logger="bughunter.eval")
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        new = _step(log, prompt=7)
    assert path.read_bytes() == clean + new           # k lines unchanged + the new one
    records = durable.read_jsonl(path)                 # strict read: no error
    assert [r["run_id"] for r in records] == ["r1", "r1", "r1", "r2"]
    (warning,) = [r for r in caplog.records if r.name == "bughunter.eval"]
    assert warning.levelno == logging.WARNING
    assert "trajectories.jsonl" in warning.getMessage()
    assert "truncated" in warning.getMessage()
    assert fragment[:20].decode("utf-8", "replace") not in warning.getMessage()  # no content


def test_a_clean_tail_logs_no_warning(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "trajectories.jsonl"
    caplog.set_level(logging.WARNING, logger="bughunter.eval")
    _k_records(path, 2)
    assert [r for r in caplog.records if r.name == "bughunter.eval"] == []


# --- I51 (b) a complete last record without "\n" is terminated, never glued ---------------

def test_complete_last_record_without_newline_is_terminated_not_glued(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "trajectories.jsonl"
    clean = _k_records(path, 2)
    last = clean.splitlines(keepends=True)[-1]
    path.write_bytes(clean[: -len(last)] + last.rstrip(b"\n"))   # lost only its newline
    caplog.set_level(logging.WARNING, logger="bughunter.eval")
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        new = _step(log)
    assert path.read_bytes() == clean + new            # ONE "\n" added, then the new line
    assert len(durable.read_jsonl(path)) == 3
    assert any("terminated" in r.getMessage() for r in caplog.records)


def test_a_blank_tail_gets_one_newline(tmp_path: Path) -> None:
    path = tmp_path / "trajectories.jsonl"
    clean = _k_records(path, 1)
    _append_raw(path, b"   ")
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        new = _step(log)
    assert path.read_bytes() == clean + b"   \n" + new


# --- I51 (c) a corrupt MIDDLE line is never read nor touched ------------------------------

@pytest.mark.parametrize("torn_too", [False, True], ids=["clean-tail", "torn-tail"])
def test_corrupt_middle_line_is_left_untouched(tmp_path: Path, torn_too: bool) -> None:
    path = tmp_path / "trajectories.jsonl"
    first = _k_records(path, 1)
    corrupt = b'{"run_id":"r1","step":1,"ts":"20\n'      # glued / cut: NOT the last line
    _append_raw(path, corrupt)
    second = _k_records(path, 1, run_id="r3")[len(first) + len(corrupt):]
    kept = path.read_bytes()
    assert kept == first + corrupt + second
    if torn_too:
        _append_raw(path, b'{"run_id":"r3","st')
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        new = _step(log)
    assert path.read_bytes() == kept + new             # every byte before the append preserved
    with pytest.raises(ValueError):
        durable.read_jsonl(path)                       # readers keep their own rules


# --- I51 (d) repair_tail before EVERY append, including the long session -------------------

def test_repair_tail_runs_once_per_append_in_one_session_and_across_sessions(
    tmp_path: Path, repairs: list[str]
) -> None:
    path = tmp_path / "trajectories.jsonl"
    log = TrajectoryLogger(path, run_id="r1", model_id="card-a")
    for _ in range(4):                                 # lazy open on the first write
        _step(log)
    assert len(repairs) == 4
    log.close()
    with log:                                          # a new session
        _step(log)
        _step(log)
    assert repairs == ["clean"] * 6


def test_long_session_repairs_a_tail_torn_by_another_writer(tmp_path: Path) -> None:
    path = tmp_path / "trajectories.jsonl"
    with TrajectoryLogger(path, run_id="rA", model_id="card-a") as a:
        one = _step(a, prompt=1)
        _append_raw(path, b'{"run_id":"rX","step":0,"tok')      # another writer, killed
        two = _step(a, prompt=2)                       # SAME session: repaired again
    data = path.read_bytes()
    assert data == one + two
    assert _all_json_objects(data)                     # no malformed line
    assert [r["tokens"]["prompt"] for r in durable.read_jsonl(path)] == [1, 2]


@pytest.mark.parametrize("open_after_tear", [True, False],
                         ids=["opened-on-torn-file", "torn-mid-session"])
def test_append_after_truncation_lands_at_the_new_end(
    tmp_path: Path, open_after_tear: bool
) -> None:
    """The logger's "ab" descriptor was opened BEFORE the truncation (its offset may sit at
    the OLD end, past the fragment); O_APPEND puts the write at the new (shorter) end — no
    hole of NUL bytes at the old offset."""
    path = tmp_path / "trajectories.jsonl"
    pad = b'{"run_id":"rX","pad":"' + b"x" * 20_000      # far longer than a line
    one = _k_records(path, 1)
    if open_after_tear:
        _append_raw(path, pad)
    log = TrajectoryLogger(path, run_id="rA", model_id="card-a").open()
    try:
        if not open_after_tear:
            one += _step(log)
            _append_raw(path, pad)
        assert path.stat().st_size > len(one) + 20_000
        two = _step(log)
    finally:
        log.close()
    data = path.read_bytes()
    assert data == one + two
    assert path.stat().st_size == len(one) + len(two)
    assert b"\x00" not in data


def test_a_refused_write_repairs_nothing_and_writes_nothing(
    tmp_path: Path, repairs: list[str]
) -> None:
    path = tmp_path / "trajectories.jsonl"
    clean = _k_records(path, 1)
    _append_raw(path, b'{"torn')
    before = path.read_bytes()
    repairs.clear()
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        with pytest.raises(ValueError):
            log.log_step(agent="hunter", action=Action("http_get", {}),
                         observation_summary="", observation_raw_ref="", result="",
                         tokens=TokenUsage(-1, 0), latency_ms=1, outcome="observed")
        with pytest.raises(TypeError):
            log.log_step(agent="hunter", action=Action("http_get", {}),
                         observation_summary=None,  # type: ignore[arg-type]
                         observation_raw_ref="", result="", tokens=TokenUsage(0, 0),
                         latency_ms=1, outcome="observed")
        with pytest.raises(ValueError):
            log.log_step(agent="hunter", action=Action("", {}), observation_summary="",
                         observation_raw_ref="", result="", tokens=TokenUsage(0, 0),
                         latency_ms=1, outcome="observed")
        with pytest.raises(TypeError):
            log.write("not a record")  # type: ignore[arg-type]
        unserializable = TrajectoryStep(
            run_id="r2", step=0, ts=_TS, agent="hunter", model_id="card-b",
            state_slice_ref="", action=Action("http_get", {"x": object()}),
            observation_summary="", observation_raw_ref="", result="",
            tokens=TokenUsage(0, 0), latency_ms=0, outcome="observed")
        with pytest.raises(TypeError):
            log.write(unserializable)                  # never validated: fails before the lock
        assert repairs == [] and path.read_bytes() == before
        new = _step(log)
    assert repairs == ["truncated"]
    assert path.read_bytes() == clean + new


# --- I51 (e) the repair runs with the lock held; without fcntl, never ----------------------

def test_repair_write_and_fsync_run_under_the_lock_on_the_trajectory_file_itself(
    tmp_path: Path, events: list[str]
) -> None:
    path = tmp_path / "trajectories.jsonl"
    with TrajectoryLogger(path, run_id="r1", model_id="card-a") as log:
        _step(log)
        _step(log)
    ino = path.stat().st_ino
    assert events == [f"EX:{ino}", "repair", f"fsync:{ino}", "fsync:dir", f"UN:{ino}",
                      f"EX:{ino}", "repair", f"fsync:{ino}", f"UN:{ino}"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["trajectories.jsonl"]  # no lock file


def test_without_fcntl_no_lock_and_no_repair_but_still_fsynced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, events: list[str]
) -> None:
    path = tmp_path / "trajectories.jsonl"
    clean = _k_records(path, 1)
    fragment = b'{"run_id":"r1","st'
    _append_raw(path, fragment)
    events.clear()
    monkeypatch.setattr(logger_mod, "_HAVE_FCNTL", False)
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        new = _step(log)
        _step(log)
    ino = path.stat().st_ino
    assert events == [f"fsync:{ino}", "fsync:dir", f"fsync:{ino}"]   # no flock, no repair
    assert path.read_bytes().startswith(clean + fragment + new)      # never truncated


def test_a_failing_flock_raises_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repairs: list[str]
) -> None:
    """I52(b): ``flock`` failing (ENOLCK) is NOT "no fcntl": the append raises, nothing is
    repaired nor written (never an unlocked append)."""
    path = tmp_path / "trajectories.jsonl"
    _k_records(path, 2)
    _append_raw(path, b'{"run_id":"r1","st')          # a torn tail stays torn: no repair
    before = path.read_bytes()
    repairs.clear()

    def no_locks(_fd: int, _op: int) -> None:
        raise OSError(errno.ENOLCK, "No locks available")

    assert vars(logger_mod)["fcntl"] is fcntl          # the module the logger calls through
    monkeypatch.setattr(fcntl, "flock", no_locks)
    with TrajectoryLogger(path, run_id="r2", model_id="card-b") as log:
        with pytest.raises(OSError) as raised:
            _step(log)
        assert raised.value.errno == errno.ENOLCK
        assert log.next_step == 0                      # the step was not taken
    assert path.read_bytes() == before
    assert repairs == []


# --- the path must still name the open file before a repair (repair_tail reopens by path) ---

def test_unlinked_path_is_not_repaired_nor_recreated(
    tmp_path: Path, repairs: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "trajectories.jsonl"
    caplog.set_level(logging.WARNING, logger="bughunter.eval")
    with TrajectoryLogger(path, run_id="r1", model_id="card-a") as log:
        _step(log)
        path.unlink()
        _step(log)                                     # appends to the open (unlinked) inode
    assert not path.exists()
    assert repairs == ["clean"]                        # only the first append repaired
    (warning,) = [r for r in caplog.records if r.name == "bughunter.eval"]
    assert "trajectories.jsonl" in warning.getMessage()
    assert "not repaired" in warning.getMessage()


def test_replaced_path_is_not_repaired(
    tmp_path: Path, repairs: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "trajectories.jsonl"
    other = tmp_path / "other.jsonl"
    other.write_bytes(b'{"run_id":"rX"}\n{"run_id":"rX","st')   # someone else's torn tail
    replacement = other.read_bytes()
    caplog.set_level(logging.WARNING, logger="bughunter.eval")
    log = TrajectoryLogger(path, run_id="r1", model_id="card-a").open()
    try:
        _step(log)
        held = path.stat().st_ino
        os.replace(other, path)                         # path now names ANOTHER file
        _step(log)
    finally:
        log.close()
    assert path.read_bytes() == replacement             # never truncated nor appended to
    assert path.stat().st_ino != held
    assert repairs == ["clean"]
    (warning,) = [r for r in caplog.records if r.name == "bughunter.eval"]
    assert "trajectories.jsonl" in warning.getMessage()
    assert "not repaired" in warning.getMessage()
    assert "rX" not in warning.getMessage()             # never content


# --- I51 (f) the bytes of each line are to_json_line() + "\n" -----------------------------

def test_each_line_is_exactly_to_json_line_plus_newline(tmp_path: Path) -> None:
    path = tmp_path / "trajectories.jsonl"
    with TrajectoryLogger(path, run_id="r1", model_id="card-a") as log:
        lines = [_step(log, summary="réponse ✓ 200"), _step(log, summary="plain")]
    data = path.read_bytes()
    assert data == b"".join(lines)
    assert "réponse ✓".encode() in data                # ensure_ascii=False
    for raw in data.splitlines():
        assert list(json.loads(raw)) == _KEYS           # §10 field order, never sorted
        assert b", " not in raw and b'": ' not in raw  # compact separators


# --- I51 (g) os.fsync once per append, fsync_dir once per session --------------------------

def test_fsync_once_per_append_and_directory_once_per_session(
    tmp_path: Path, events: list[str]
) -> None:
    path = tmp_path / "sub" / "trajectories.jsonl"
    log = TrajectoryLogger(path, run_id="r1", model_id="card-a")
    with log:
        for _ in range(3):
            _step(log)
    with log:                                          # second session
        for _ in range(2):
            _step(log)
    ino = path.stat().st_ino
    assert events.count(f"fsync:{ino}") == 5
    assert events.count("fsync:dir") == 2
    # an open() then close() without any append syncs nothing
    events.clear()
    with log:
        pass
    assert events == []


# --- I52 the lock: on the file itself, held only during an append --------------------------

def _try_lock(path: Path) -> bool:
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


def test_lock_is_not_held_between_two_appends(tmp_path: Path) -> None:
    path = tmp_path / "trajectories.jsonl"
    with TrajectoryLogger(path, run_id="r1", model_id="card-a") as log:
        _step(log)
        assert _try_lock(path)                         # a second descriptor gets it at once
        _step(log)
        assert _try_lock(path)


@pytest.fixture
def external_lock(tmp_path: Path) -> Iterator[Callable[[], None]]:
    """Another descriptor holding LOCK_EX on the trajectory file until ``release()``."""
    path = tmp_path / "trajectories.jsonl"
    path.touch()
    fd = os.open(path, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    released = False

    def release() -> None:
        nonlocal released
        if not released:
            fcntl.flock(fd, fcntl.LOCK_UN)
            released = True

    try:
        yield release
    finally:
        release()
        os.close(fd)


def test_lock_is_held_during_the_append_and_the_repair_sees_the_tail_after_release(
    tmp_path: Path, external_lock: Callable[[], None]
) -> None:
    path = tmp_path / "trajectories.jsonl"
    log = TrajectoryLogger(path, run_id="r1", model_id="card-a").open()
    out: list[bytes] = []
    errors: list[BaseException] = []

    def append() -> None:
        try:
            out.append(_step(log))
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    worker = threading.Thread(target=append)
    try:
        worker.start()
        worker.join(0.3)
        assert worker.is_alive()                       # blocked on the lock
        assert path.read_bytes() == b""                # nothing written before the release
        _append_raw(path, b'{"run_id":"rX","st')        # torn by the holder, after the start
        external_lock()
        worker.join(5.0)
        assert not worker.is_alive()
    finally:
        log.close()
    assert errors == []
    assert path.read_bytes() == out[0]                 # the repair saw the post-release tail


def test_trajectory_lock_is_independent_of_the_ledger_lock(tmp_path: Path) -> None:
    path = tmp_path / "trajectories.jsonl"
    out: list[bytes] = []

    def append() -> None:
        with TrajectoryLogger(path, run_id="r1", model_id="card-a") as log:
            out.append(_step(log))

    with durable.ledger_lock(tmp_path) as held:        # a Memory append in progress
        assert held is True
        worker = threading.Thread(target=append)
        worker.start()
        worker.join(5.0)
        finished = not worker.is_alive()               # bounded: a nested lock fails, not hangs
    worker.join(5.0)
    assert finished                                    # never waited for .ledger.lock
    assert path.read_bytes() == out[0]
    assert sorted(p.name for p in tmp_path.iterdir()) == [durable.LEDGER_LOCK_NAME,
                                                          "trajectories.jsonl"]


def test_two_card_loggers_interleaved_on_one_file(
    tmp_path: Path, events: list[str]
) -> None:
    path = tmp_path / "trajectories.jsonl"
    a = TrajectoryLogger(path, run_id="rA", model_id="card-a").open()
    b = TrajectoryLogger(path, run_id="rB", model_id="card-b").open()
    out: list[bytes] = []
    errors: list[BaseException] = []

    def interleave() -> None:
        try:
            for i in range(3):
                out.append(_step(a, prompt=i))
                if i == 1:
                    _append_raw(path, b'{"run_id":"rZ"')   # a third writer killed in between
                out.append(_step(b, prompt=i))
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    worker = threading.Thread(target=interleave, daemon=True)
    worker.start()
    worker.join(10.0)
    finished = not worker.is_alive()   # bounded: a lock never released fails, never hangs
    a.close()                          # closing releases any lock still held on a's fd
    b.close()
    worker.join(5.0)
    assert finished, "interleaved appends deadlocked"
    assert errors == []
    data = path.read_bytes()
    assert data == b"".join(out) and _all_json_objects(data)
    ino = path.stat().st_ino
    # every append: lock, repair, file fsync, unlock — never nested
    per_append = [e for e in events if e != "fsync:dir"]
    assert per_append == [f"EX:{ino}", "repair", f"fsync:{ino}", f"UN:{ino}"] * 6
    assert {r["run_id"] for r in durable.read_jsonl(path)} == {"rA", "rB"}


def test_two_threads_two_loggers_produce_only_valid_lines(tmp_path: Path) -> None:
    path = tmp_path / "trajectories.jsonl"
    n = 25
    errors: list[BaseException] = []

    def writer(run_id: str) -> None:
        try:
            with TrajectoryLogger(path, run_id=run_id, model_id=f"card-{run_id}") as log:
                for _ in range(n):
                    _step(log)
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(r,)) for r in ("rA", "rB")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30.0)
    assert errors == []
    records: list[dict[str, Any]] = durable.read_jsonl(path)
    assert sorted((r["run_id"], r["step"]) for r in records) == sorted(
        (r, s) for r in ("rA", "rB") for s in range(n))
