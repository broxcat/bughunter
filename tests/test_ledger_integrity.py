"""S1.5-1 — ``Memory`` ledgers after a crash (PLAN §S1.5.1; I20, I21, I22, I23).

For each of ``endpoints`` / ``hypotheses`` / ``findings``: a torn last line is ignored on read
and repaired (truncated, or terminated when complete) by the next append under the dedicated
``.ledger.lock``; a corrupt middle line fails loud; repair never writes a record (no
resurrection; ``NoEvidence`` still guards findings); appends and compaction are fsync-ed and
the compaction never renames the live file. Benign IDOR-style placeholders, no payload; the
autouse fixture refuses any socket.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import stat
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import bughunter.memory.durable as durable
import bughunter.memory.rotation as rotation
from bughunter.memory import (
    Endpoint,
    Evidence,
    Finding,
    Hypothesis,
    Memory,
    NoEvidence,
    compact_ledger,
)

LEDGERS = ("endpoints", "hypotheses", "findings")
PREFIX = {"endpoints": "ep", "hypotheses": "hy", "findings": "fd"}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a ledger test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _endpoint(n: int, tested: tuple[str, ...] = ()) -> Endpoint:
    return Endpoint(id=f"ep_{n}", ts="", method="GET", url=f"https://shop.example/rest/b/{n}",
                    host="shop.example", path="/rest/b/{id}", tested_for=list(tested))


def _hypothesis(n: int) -> Hypothesis:
    return Hypothesis(id=f"hy_{n}", ts="", endpoint_id="ep_1", family="idor",
                      rationale="object id in path")


def _finding(n: int, *, captured: bool = True) -> Finding:
    return Finding(
        id=f"fd_{n}", ts="", hypothesis_id="hy_1", title="IDOR on basket", severity="HIGH",
        cwe=["CWE-639"], wstg=["WSTG-ATHZ-04"], repro_steps=["Fetch another user's basket."],
        evidence=Evidence(request_ref="raw/req-1.txt", response_ref="raw/res-1.txt",
                          diff="status 200 vs 403", captured=captured),
        validator=None, status="draft",
    )


def _add(mem: Memory, ledger: str, n: int) -> str:
    """Append record ``n`` to ``ledger``; returns its id."""
    if ledger == "endpoints":
        return mem.add_endpoint(_endpoint(n)).id
    if ledger == "hypotheses":
        return mem.add_hypothesis(_hypothesis(n)).id
    return mem.add_finding(_finding(n)).id


def _ids(mem: Memory, ledger: str) -> list[str]:
    if ledger == "endpoints":
        return [e.id for e in mem.endpoints()]
    if ledger == "hypotheses":
        return [h.id for h in mem.hypotheses()]
    return [f.id for f in mem.findings()]


def _path(mem: Memory, ledger: str) -> Path:
    return {"endpoints": mem.endpoints_path, "hypotheses": mem.hypotheses_path,
            "findings": mem.findings_path}[ledger]


def _torn_copy(mem: Memory, ledger: str, n: int) -> bytes:
    """The serialized line record ``n`` WOULD have, cut in the middle (kill -9)."""
    scratch = Memory(mem.endpoints_path.parent / f"scratch-{ledger}-{n}")
    _add(scratch, ledger, n)
    line = _path(scratch, ledger).read_bytes()
    return line[: len(line) // 2]


def _clock() -> Callable[[], float]:
    now = [1_700_000_000.0]

    def tick() -> float:
        now[0] += 1.0
        return now[0]

    return tick


# --- I20: torn tail tolerated on read, repaired on the next append -------------------------

@pytest.mark.parametrize("ledger", LEDGERS)
def test_torn_last_line_is_ignored_then_truncated(tmp_path: Path, ledger: str) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    _add(mem, ledger, 1)
    _add(mem, ledger, 2)
    path = _path(mem, ledger)
    complete = path.read_bytes()
    fragment = _torn_copy(mem, ledger, 3)
    with path.open("ab") as fh:
        fh.write(fragment)

    assert _ids(mem, ledger) == [f"{PREFIX[ledger]}_{i}" for i in (1, 2)]   # no raise
    _add(mem, ledger, 4)
    data = path.read_bytes()
    assert data.startswith(complete)                       # complete records byte for byte
    assert fragment not in data and data.endswith(b"\n")
    lines = data.splitlines()
    assert len(lines) == 3 and all(isinstance(json.loads(x), dict) for x in lines)
    assert _ids(mem, ledger) == [f"{PREFIX[ledger]}_{i}" for i in (1, 2, 4)]


@pytest.mark.parametrize("ledger", LEDGERS)
def test_complete_last_record_without_newline_is_kept(tmp_path: Path, ledger: str) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    _add(mem, ledger, 1)
    _add(mem, ledger, 2)
    path = _path(mem, ledger)
    whole = path.read_bytes()
    path.write_bytes(whole[:-1])                           # only the newline was lost
    assert _ids(mem, ledger) == [f"{PREFIX[ledger]}_{i}" for i in (1, 2)]
    _add(mem, ledger, 3)
    data = path.read_bytes()
    assert data.startswith(whole)                          # kept, ONE "\n" added
    assert _ids(mem, ledger) == [f"{PREFIX[ledger]}_{i}" for i in (1, 2, 3)]


@pytest.mark.parametrize("ledger", LEDGERS)
def test_corrupt_middle_line_fails_loud_and_is_never_repaired(
    tmp_path: Path, ledger: str
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    _add(mem, ledger, 1)
    _add(mem, ledger, 2)
    path = _path(mem, ledger)
    first, second = path.read_bytes().splitlines(keepends=True)
    corrupt = first + _torn_copy(mem, ledger, 9) + b"\n" + second
    path.write_bytes(corrupt)
    with pytest.raises(ValueError):
        _ids(mem, ledger)
    _add(mem, ledger, 3)                                   # appends only touch the tail
    assert path.read_bytes().startswith(corrupt)
    with pytest.raises(ValueError):
        _ids(mem, ledger)


@pytest.mark.parametrize("ledger", LEDGERS)
def test_repair_is_logged_by_name_without_content(
    tmp_path: Path, ledger: str, caplog: pytest.LogCaptureFixture
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    _add(mem, ledger, 1)
    with _path(mem, ledger).open("ab") as fh:
        fh.write(b'{"id": "zz_torn_marker", "pa')
    with caplog.at_level(logging.WARNING, logger="bughunter.memory"):
        _add(mem, ledger, 2)
    (rec,) = [r for r in caplog.records if r.name == "bughunter.memory"]
    assert f"{ledger}.jsonl" in rec.getMessage() and "truncated" in rec.getMessage()
    assert "zz_torn_marker" not in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="bughunter.memory"):
        _add(mem, ledger, 3)                               # clean append: silent
    assert caplog.records == []


# --- I21: repair without resurrection ------------------------------------------------------

def test_torn_draft_does_not_exist_and_is_never_revived(tmp_path: Path) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    mem.add_finding(_finding(1))
    path = mem.findings_path
    before = path.read_bytes()
    torn = _torn_copy(mem, "findings", 2)
    with path.open("ab") as fh:
        fh.write(torn)
    assert [f.id for f in mem.findings()] == ["fd_1"]      # a torn draft does not exist
    mem.add_finding(_finding(3))
    assert [f.id for f in mem.findings()] == ["fd_1", "fd_3"]
    assert b"fd_2" not in path.read_bytes()                 # repair wrote no record
    assert path.read_bytes().startswith(before)            # earlier draft byte for byte


def test_no_evidence_still_refused_and_writes_nothing(tmp_path: Path) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    mem.add_finding(_finding(1))
    with mem.findings_path.open("ab") as fh:
        fh.write(_torn_copy(mem, "findings", 2))
    before = mem.findings_path.read_bytes()
    for bad in (_finding(5, captured=False),):
        with pytest.raises(NoEvidence):
            mem.add_finding(bad)
    assert mem.findings_path.read_bytes() == before        # refused before any repair/write
    assert [f.id for f in mem.findings()] == ["fd_1"]


# --- I22: fsync per append, dir fsync on creation, compaction durability --------------------

@pytest.fixture
def fsyncs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    log: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        log.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
        real_fsync(fd)

    def replace(src: Any, dst: Any) -> None:
        log.append("replace")
        real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    return log


@pytest.mark.parametrize("ledger", LEDGERS)
def test_each_append_is_fsynced_and_creation_fsyncs_the_dir(
    tmp_path: Path, ledger: str, fsyncs: list[str]
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    _add(mem, ledger, 1)
    assert fsyncs == ["file", "dir"]                       # created: file, then its dir
    fsyncs.clear()
    _add(mem, ledger, 2)
    _add(mem, ledger, 3)
    assert fsyncs == ["file", "file"]                      # one per append


def test_compaction_backs_up_by_link_and_rewrites_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fsyncs: list[str]
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    mem.add_endpoint(_endpoint(1))
    mem.add_endpoint(_endpoint(1, ("idor",)))
    path = mem.endpoints_path
    old = path.read_bytes()
    links: list[tuple[Path, Path]] = []
    real_link = os.link

    def link(src: Any, dst: Any) -> None:
        links.append((Path(src), Path(dst)))
        real_link(src, dst)

    def no_rename(*_a: object, **_k: object) -> None:
        raise AssertionError("the live ledger must never be renamed")

    monkeypatch.setattr(os, "link", link)
    monkeypatch.setattr(Path, "rename", no_rename)
    fsyncs.clear()
    res = compact_ledger(path, backups=2)
    assert res.compacted and res.records_after == 1
    bak = path.with_name("endpoints.jsonl.bak.1")
    assert links == [(path, bak)] and bak.read_bytes() == old
    assert fsyncs == ["file", "replace", "dir"]
    assert [e.tested_for for e in mem.endpoints()] == [["idor"]]


def test_compaction_failing_replace_leaves_the_old_live_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    mem.add_endpoint(_endpoint(1))
    mem.add_endpoint(_endpoint(1, ("idor",)))
    path = mem.endpoints_path
    old = path.read_bytes()

    def crash(*_a: object, **_k: object) -> None:
        raise OSError("simulated crash before replace")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(OSError):
        compact_ledger(path, backups=1)
    assert path.read_bytes() == old                        # live file never left missing
    assert not any(p.name.endswith(".tmp") for p in path.parent.iterdir())


def test_compaction_falls_back_to_an_fsynced_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fsyncs: list[str]
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    mem.add_endpoint(_endpoint(1))
    mem.add_endpoint(_endpoint(1, ("idor",)))
    path = mem.endpoints_path
    old = path.read_bytes()

    def no_link(*_a: object, **_k: object) -> None:
        raise OSError("hard links unsupported")

    monkeypatch.setattr(os, "link", no_link)
    fsyncs.clear()
    assert compact_ledger(path, backups=1).compacted
    assert path.with_name("endpoints.jsonl.bak.1").read_bytes() == old
    assert fsyncs == ["file", "file", "replace", "dir"]    # backup copy, tmp, replace, dir


def test_compaction_never_copies_a_torn_tail(tmp_path: Path) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    mem.add_endpoint(_endpoint(1))
    mem.add_endpoint(_endpoint(1, ("idor",)))
    with mem.endpoints_path.open("ab") as fh:
        fh.write(b'{"id": "ep_2", "pa')
    res = compact_ledger(mem.endpoints_path, backups=0)
    assert res.compacted and (res.records_before, res.records_after) == (2, 1)
    data = mem.endpoints_path.read_bytes()
    assert b"ep_2" not in data and len(data.splitlines()) == 1


# --- I23: ledger lock around appends and compaction ---------------------------------------

@pytest.fixture
def lock_log(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    import fcntl

    log: list[str] = []
    real_flock, real_fsync = fcntl.flock, os.fsync

    def flock(fd: int, op: int) -> None:
        target = os.readlink(f"/proc/self/fd/{fd}") if os.path.exists("/proc/self/fd") else ""
        name = Path(target).name if target else durable.LEDGER_LOCK_NAME
        log.append(f"{'EX' if op & fcntl.LOCK_EX else 'UN'}:{name}")
        real_flock(fd, op)

    def fsync(fd: int) -> None:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            log.append("write+fsync")
        real_fsync(fd)

    monkeypatch.setattr(fcntl, "flock", flock)
    monkeypatch.setattr(os, "fsync", fsync)
    return log


@pytest.mark.parametrize("ledger", LEDGERS)
def test_append_holds_the_ledger_lock(
    tmp_path: Path, ledger: str, lock_log: list[str]
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    _add(mem, ledger, 1)
    _add(mem, ledger, 2)
    lock = durable.LEDGER_LOCK_NAME
    assert lock_log == [f"EX:{lock}", "write+fsync", f"UN:{lock}"] * 2
    assert (tmp_path / "t" / lock).is_file()


def test_size_triggered_compaction_runs_under_the_same_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lock_log: list[str]
) -> None:
    real = rotation.compact_ledger

    def spy(path: Path, *, backups: int = 3) -> Any:
        lock_log.append("compact")
        return real(path, backups=backups)

    monkeypatch.setattr(rotation, "compact_ledger", spy)
    mem = Memory(tmp_path / "t", clock=_clock(), rotate_max_bytes=1, rotate_backups=1)
    mem.add_endpoint(_endpoint(1))
    lock = durable.LEDGER_LOCK_NAME
    assert lock_log == [f"EX:{lock}", "write+fsync", "compact", f"UN:{lock}"]


def test_manual_compact_takes_the_lock_per_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lock_log: list[str]
) -> None:
    mem = Memory(tmp_path / "t", clock=_clock())
    real = rotation.compact_ledger

    def spy(path: Path, *, backups: int = 3) -> Any:
        lock_log.append(f"compact:{path.name}")
        return real(path, backups=backups)

    monkeypatch.setattr(rotation, "compact_ledger", spy)
    lock_log.clear()
    mem.compact()
    lock = durable.LEDGER_LOCK_NAME
    assert lock_log == [x for name in ("endpoints", "hypotheses", "findings")
                        for x in (f"EX:{lock}", f"compact:{name}.jsonl", f"UN:{lock}")]


class _SlowWriter:
    """Binary append handle that writes each line in two halves with a pause between them,
    widening the window in which an unlocked concurrent writer would see a torn tail."""

    def __init__(self, fh: Any) -> None:
        self._fh = fh

    def write(self, data: bytes) -> int:
        half = len(data) // 2
        self._fh.write(data[:half])
        self._fh.flush()
        time.sleep(0.002)
        self._fh.write(data[half:])
        return len(data)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fh, name)

    def __enter__(self) -> _SlowWriter:
        return self

    def __exit__(self, *exc: object) -> None:
        self._fh.close()


def test_two_threads_appending_produce_only_valid_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_open = Path.open

    def opener(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        fh = real_open(self, mode, *args, **kwargs)
        return _SlowWriter(fh) if mode in ("ab", "xb") and self.suffix == ".jsonl" else fh

    monkeypatch.setattr(Path, "open", opener)
    target, n = tmp_path / "t", 25
    errors: list[BaseException] = []

    def writer(tag: str) -> None:
        try:
            mem = Memory(target)
            for i in range(n):
                mem.add_endpoint(replace(_endpoint(i), id=f"ep_{tag}{i}"))
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(tag,)) for tag in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30.0)
    assert errors == []
    lines = (target / "endpoints.jsonl").read_bytes().splitlines()
    assert len(lines) == 2 * n
    assert {json.loads(x)["id"] for x in lines} == {f"ep_{t}{i}" for t in "ab" for i in range(n)}


def test_without_fcntl_no_lock_and_no_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(durable, "_HAVE_FCNTL", False)
    mem = Memory(tmp_path / "t", clock=_clock())
    mem.add_endpoint(_endpoint(1))
    fragment = b'{"id": "ep_2", "pa'
    with mem.endpoints_path.open("ab") as fh:
        fh.write(fragment)
    assert [e.id for e in mem.endpoints()] == ["ep_1"]   # reads stay tolerant
    mem.add_endpoint(_endpoint(3))
    assert fragment in mem.endpoints_path.read_bytes()   # never truncated without the lock
    assert not (tmp_path / "t" / durable.LEDGER_LOCK_NAME).exists()
