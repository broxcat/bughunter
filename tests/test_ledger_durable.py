"""S1.5-1 — ``memory/durable.py`` (PLAN §S1.5.1, I20–I23 primitives, I22 fsync ordering).

The single implementation of the torn-tail rules (``torn_tail`` / ``read_jsonl`` /
``repair_tail``), the durable append, the atomic whole-file rewrite, the directory fsync and
the ledger lock. Hermetic: tmp files only, no socket (autouse blocker), benign placeholder
records (IDOR-style ids and paths), no payload content.
"""

from __future__ import annotations

import errno
import json
import os
import socket
import stat
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import bughunter.memory.durable as durable
from bughunter.memory.durable import (
    LEDGER_LOCK_NAME,
    append_jsonl,
    atomic_write_text,
    fsync_dir,
    ledger_lock,
    read_jsonl,
    repair_tail,
    torn_tail,
)

REC_A = {"id": "ep_1", "path": "/rest/basket/{id}", "method": "GET"}
REC_B = {"id": "ep_2", "path": "/api/orders/{id}", "method": "GET"}
LINE_A = json.dumps(REC_A, sort_keys=True).encode() + b"\n"
LINE_B = json.dumps(REC_B, sort_keys=True).encode() + b"\n"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a ledger test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _is_dir(fd: int) -> bool:
    return stat.S_ISDIR(os.fstat(fd).st_mode)


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Spy: ``fsync:file`` / ``fsync:dir`` / ``replace`` in call order (calls go through)."""
    log: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        log.append("fsync:dir" if _is_dir(fd) else "fsync:file")
        real_fsync(fd)

    def replace(src: Any, dst: Any) -> None:
        log.append("replace")
        real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    return log


# --- torn_tail ---------------------------------------------------------------------------

@pytest.mark.parametrize(("data", "torn"), [
    (b"", False),                                        # empty
    (LINE_A, False),                                     # ends with a newline
    (LINE_A + LINE_B, False),
    (LINE_A + LINE_B[:12], True),                        # cut in the middle of a record
    (LINE_B[:12], True),                                 # a single, torn line
    (LINE_A + LINE_B[:-1], False),                       # complete record, newline lost
    (LINE_B[:-1], False),
    (LINE_A + b"   \t", False),                          # blank tail
    (LINE_A + b"[1, 2]", True),                          # JSON but not ONE object
    (LINE_A + b'"ep_3"', True),
    (LINE_A + b'{"id": "ep_\xc3', True),                 # UTF-8 cut mid-character
    (LINE_A + b'{"id": "ep_\xc3\xa9"}', False),          # complete UTF-8 record
    (LINE_A + b'{"id": "ep_3"} {"id"', True),            # trailing garbage after an object
    (b"{bad}\n" + LINE_B, False),                        # only the tail is judged
])
def test_torn_tail_table(data: bytes, torn: bool) -> None:
    assert torn_tail(data) is torn


# --- read_jsonl --------------------------------------------------------------------------

def test_read_missing_file_is_empty(tmp_path: Path) -> None:
    assert read_jsonl(tmp_path / "absent.jsonl") == []
    assert not (tmp_path / "absent.jsonl").exists()


@pytest.mark.parametrize(("data", "expected"), [
    (LINE_A + LINE_B, [REC_A, REC_B]),
    (LINE_A + LINE_B[:12], [REC_A]),                     # torn last line skipped
    (LINE_A + LINE_B[:-1], [REC_A, REC_B]),              # complete tail without "\n" READ
    (LINE_A + b"\n\n  \n" + LINE_B, [REC_A, REC_B]),     # blank lines ignored
    (LINE_A + b'{"id": "ep_\xc3', [REC_A]),              # UTF-8 cut in the torn tail
    (LINE_B[:5], []),
])
def test_read_tolerates_only_a_torn_last_line(
    tmp_path: Path, data: bytes, expected: list[dict[str, Any]]
) -> None:
    path = tmp_path / "endpoints.jsonl"
    path.write_bytes(data)
    assert read_jsonl(path) == expected


@pytest.mark.parametrize("middle", [
    b'{"id": "ep_',                                      # truncated record in the middle
    b"[1, 2]",                                           # JSON but not an object
    b'{"id": "ep_\xc3"}',                                # undecodable UTF-8
    b"not json",
])
def test_read_corrupt_middle_line_fails_loud(tmp_path: Path, middle: bytes) -> None:
    path = tmp_path / "findings.jsonl"
    path.write_bytes(LINE_A + middle + b"\n" + LINE_B)
    with pytest.raises(ValueError):
        read_jsonl(path)


def test_read_is_one_read_of_the_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "hypotheses.jsonl"
    path.write_bytes(LINE_A + LINE_B[:9])
    real, calls = Path.read_bytes, [0]

    def counting(self: Path) -> bytes:
        calls[0] += 1
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", counting)
    assert read_jsonl(path) == [REC_A]
    assert calls == [1]


# --- repair_tail -------------------------------------------------------------------------

def test_repair_missing_and_empty_files_are_clean(tmp_path: Path) -> None:
    missing = tmp_path / "absent.jsonl"
    assert repair_tail(missing) == "clean"
    assert not missing.exists()                            # never created
    empty = tmp_path / "empty.jsonl"
    empty.write_bytes(b"")
    assert repair_tail(empty) == "clean" and empty.read_bytes() == b""


def test_repair_clean_file_is_untouched(tmp_path: Path) -> None:
    path = tmp_path / "endpoints.jsonl"
    path.write_bytes(LINE_A + LINE_B)
    before = os.stat(path).st_mtime_ns
    assert repair_tail(path) == "clean"
    assert path.read_bytes() == LINE_A + LINE_B
    assert os.stat(path).st_mtime_ns == before


@pytest.mark.parametrize("prefix", [b"", LINE_A, LINE_A + LINE_B])
@pytest.mark.parametrize("fragment", [LINE_B[:1], LINE_B[:12], LINE_B[:-2],
                                      b'{"id": "ep_\xc3', b"[1, 2]"])
def test_repair_truncates_a_torn_tail_exactly(
    tmp_path: Path, prefix: bytes, fragment: bytes
) -> None:
    path = tmp_path / "findings.jsonl"
    path.write_bytes(prefix + fragment)
    assert repair_tail(path) == "truncated"
    assert path.read_bytes() == prefix                     # earlier records byte for byte


@pytest.mark.parametrize("prefix", [b"", LINE_A])
def test_repair_terminates_a_complete_tail_with_one_newline(tmp_path: Path, prefix: bytes) -> None:
    path = tmp_path / "hypotheses.jsonl"
    path.write_bytes(prefix + LINE_B[:-1])
    assert repair_tail(path) == "terminated"
    assert path.read_bytes() == prefix + LINE_B            # exactly ONE "\n" added
    assert repair_tail(path) == "clean"                    # idempotent


def test_repair_blank_tail_is_terminated_never_truncated(tmp_path: Path) -> None:
    path = tmp_path / "endpoints.jsonl"
    path.write_bytes(LINE_A + b"  ")
    assert repair_tail(path) == "terminated"
    assert path.read_bytes() == LINE_A + b"  \n"


def _big_record(chars: int) -> bytes:
    """A complete record longer than several tail blocks, with multi-byte characters
    placed so that block boundaries fall inside them."""
    return json.dumps({"id": "ep_big", "notes": "é" * chars}, ensure_ascii=False,
                      sort_keys=True).encode()


def test_repair_walks_back_over_several_blocks(tmp_path: Path) -> None:
    big = _big_record(3 * durable._TAIL_BLOCK)
    path = tmp_path / "endpoints.jsonl"
    path.write_bytes(LINE_A + big)                         # complete, newline lost
    assert repair_tail(path) == "terminated"
    assert path.read_bytes() == LINE_A + big + b"\n"
    path.write_bytes(LINE_A + big[:-1])                    # torn, spans several blocks
    assert repair_tail(path) == "truncated"
    assert path.read_bytes() == LINE_A
    path.write_bytes(big[:-1])                             # no newline anywhere
    assert repair_tail(path) == "truncated"
    assert path.read_bytes() == b""


class _CountingFile:
    """Proxy over a binary file object that counts the bytes ``read`` returns."""

    def __init__(self, fh: Any, counter: list[int]) -> None:
        self._fh, self._counter = fh, counter

    def read(self, n: int = -1) -> bytes:
        data: bytes = self._fh.read(n)
        self._counter[0] += len(data)
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fh, name)

    def __enter__(self) -> _CountingFile:
        return self

    def __exit__(self, *exc: object) -> None:
        self._fh.close()


@pytest.mark.parametrize(("tail", "result"), [(LINE_B[:12], "truncated"),
                                              (LINE_B[:-1], "terminated"),
                                              (b"", "clean")])
def test_repair_reads_only_the_tail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tail: bytes, result: str
) -> None:
    path = tmp_path / "endpoints.jsonl"
    body = LINE_A * 5000                                   # ~200 KB of complete records
    path.write_bytes(body + tail)
    counter = [0]
    real_open = Path.open

    def opener(self: Path, *args: Any, **kwargs: Any) -> Any:
        return _CountingFile(real_open(self, *args, **kwargs), counter)

    monkeypatch.setattr(Path, "open", opener)
    assert repair_tail(path) == result
    assert counter[0] <= len(tail) + durable._TAIL_BLOCK + 1
    assert counter[0] < len(body) // 10


# --- append_jsonl ------------------------------------------------------------------------

def test_append_creates_file_then_fsyncs_file_before_dir(
    tmp_path: Path, events: list[str]
) -> None:
    path = tmp_path / "endpoints.jsonl"
    rec = {"id": "ep_1", "notes": "café", "path": "/rest/basket/{id}"}
    assert append_jsonl(path, rec, repair=True) == "clean"
    assert path.read_bytes() == (json.dumps(rec, ensure_ascii=False, sort_keys=True)
                                 + "\n").encode("utf-8")
    assert "é".encode() in path.read_bytes()              # ensure_ascii=False
    assert events == ["fsync:file", "fsync:dir"]           # creation => dir fsync, once


def test_append_to_existing_file_fsyncs_the_file_once(tmp_path: Path, events: list[str]) -> None:
    path = tmp_path / "endpoints.jsonl"
    path.write_bytes(LINE_A)
    for rec in (REC_B, REC_A):
        events.clear()
        assert append_jsonl(path, rec, repair=True) == "clean"
        assert events == ["fsync:file"]
    assert path.read_bytes() == LINE_A + LINE_B + LINE_A


def test_append_with_repair_truncates_then_appends(tmp_path: Path, events: list[str]) -> None:
    path = tmp_path / "findings.jsonl"
    path.write_bytes(LINE_A + LINE_B[:12])
    assert append_jsonl(path, REC_B, repair=True) == "truncated"
    assert path.read_bytes() == LINE_A + LINE_B
    assert events == ["fsync:file"]                        # covers the truncation too
    path.write_bytes(LINE_A + LINE_B[:-1])
    assert append_jsonl(path, REC_A, repair=True) == "terminated"
    assert path.read_bytes() == LINE_A + LINE_B + LINE_A


def test_append_without_repair_never_reads_nor_truncates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "findings.jsonl"
    path.write_bytes(LINE_A + LINE_B[:12])

    def boom(_path: Path) -> str:
        raise AssertionError("repair_tail called with repair=False")

    monkeypatch.setattr(durable, "repair_tail", boom)
    assert append_jsonl(path, REC_A, repair=False) == "clean"
    assert path.read_bytes() == LINE_A + LINE_B[:12] + LINE_A


# --- atomic_write_text -------------------------------------------------------------------

def test_atomic_write_order_file_fsync_replace_dir_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, events: list[str]
) -> None:
    path = tmp_path / "campaign.json"
    path.write_text("old\n", encoding="utf-8")
    seen: list[tuple[Path, Path]] = []
    spy_replace = os.replace

    def replace(src: Any, dst: Any) -> None:
        seen.append((Path(src), Path(dst)))
        spy_replace(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    atomic_write_text(path, '{"a": "é"}\n')
    assert path.read_bytes() == '{"a": "é"}\n'.encode()
    assert events == ["fsync:file", "replace", "fsync:dir"]
    (src, dst), = seen
    assert dst == path and src.parent == path.parent and src.name == ".campaign.json.tmp"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["campaign.json"]


def _fail(*_a: object, **_k: object) -> None:
    raise OSError(errno.EIO, "simulated crash")


@pytest.mark.parametrize("step", ["fsync", "replace"])
def test_atomic_write_failure_removes_tmp_and_keeps_live_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    path = tmp_path / "surface.json"
    path.write_bytes(b"[]\n")
    monkeypatch.setattr(os, step, _fail)
    with pytest.raises(OSError):
        atomic_write_text(path, "[1]\n")
    assert path.read_bytes() == b"[]\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["surface.json"]


# --- fsync_dir ---------------------------------------------------------------------------

def test_fsync_dir_fsyncs_a_directory_and_closes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    synced: list[bool] = []
    closed: list[int] = []
    real_close = os.close
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(_is_dir(fd)))

    def close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "close", close)
    fsync_dir(tmp_path)
    assert synced == [True] and len(closed) == 1


@pytest.mark.parametrize("code", [errno.EINVAL, errno.ENOTSUP])
def test_fsync_dir_ignores_unsupported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    def unsupported(_fd: int) -> None:
        raise OSError(code, "no directory fsync here")

    monkeypatch.setattr(os, "fsync", unsupported)
    fsync_dir(tmp_path)                                    # best effort: no error


@pytest.mark.parametrize("code", [errno.EIO, errno.EBADF, errno.ENOSPC])
def test_fsync_dir_propagates_other_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    closed: list[int] = []
    real_close = os.close

    def failing(_fd: int) -> None:
        raise OSError(code, "disk error")

    def close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "fsync", failing)
    monkeypatch.setattr(os, "close", close)
    with pytest.raises(OSError) as info:
        fsync_dir(tmp_path)
    assert info.value.errno == code and len(closed) == 1  # fd closed even on error


def test_fsync_dir_missing_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        fsync_dir(tmp_path / "absent")


# --- ledger_lock -------------------------------------------------------------------------

def test_ledger_lock_is_blocking_exclusive_and_released(tmp_path: Path) -> None:
    acquired = threading.Event()

    def contender() -> None:
        with ledger_lock(tmp_path) as held:
            assert held is True
            acquired.set()

    with ledger_lock(tmp_path) as held:
        assert held is True
        assert (tmp_path / LEDGER_LOCK_NAME).is_file()
        worker = threading.Thread(target=contender)
        worker.start()
        assert not acquired.wait(0.3)                       # blocked while we hold it
    assert acquired.wait(5.0)                               # released => the thread gets it
    worker.join(5.0)
    assert not worker.is_alive()


def test_ledger_lock_flock_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    calls: list[int] = []
    real: Callable[[int, int], None] = fcntl.flock

    def spy(fd: int, op: int) -> None:
        calls.append(op)
        real(fd, op)

    monkeypatch.setattr(fcntl, "flock", spy)
    with ledger_lock(tmp_path):
        assert calls == [fcntl.LOCK_EX]                     # blocking: no LOCK_NB
    assert calls == [fcntl.LOCK_EX, fcntl.LOCK_UN]


def test_ledger_lock_without_fcntl_yields_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(durable, "_HAVE_FCNTL", False)
    with ledger_lock(tmp_path) as held:
        assert held is False
    assert not (tmp_path / LEDGER_LOCK_NAME).exists()
