"""Durable JSONL ledgers and whole-file rewrites (PLAN §S1.5.1, FIGÉ v1.13).

The ONE implementation of the torn-tail rules shared by the memory ledgers
(``memory/ledger.py``, ``memory/rotation.py``) and the campaign store
(``campaign/store.py``), plus the durable write primitives used for every whole-file
rewrite (``campaign.json``, ``surface.json``, campaign reports, ledger compaction).

Torn tail: a process killed during an append can leave the bytes after the last ``\\n``
incomplete. Only those bytes can be torn (every earlier line was fully written and
acknowledged). Readers ignore a torn last line; the next writer — under the writers' lock
— truncates it (never acknowledged to its writer: as if the append never happened) or, when
it is a complete JSON object that merely lost its newline, terminates it with ONE ``\\n``.
A corrupt line anywhere else fails loud (``ValueError``) and is never "repaired".

Durability: every append is flushed and ``os.fsync``-ed (the parent directory too when the
append created the file); whole-file rewrites go through a same-directory tmp file,
``os.fsync``, ``os.replace`` and an ``fsync`` of the parent directory.
"""

from __future__ import annotations

import errno
import json
import os
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager, suppress
from pathlib import Path
from typing import Any, Literal

try:  # flock is POSIX-only; without it there is no ledger lock (and so no repair).
    import fcntl

    _HAVE_FCNTL = True
except ImportError:  # pragma: no cover - non-POSIX
    _HAVE_FCNTL = False

__all__ = [
    "LEDGER_LOCK_NAME",
    "RepairResult",
    "append_jsonl",
    "atomic_write_text",
    "fsync_dir",
    "ledger_lock",
    "read_jsonl",
    "repair_tail",
    "torn_tail",
]

RepairResult = Literal["clean", "truncated", "terminated"]

LEDGER_LOCK_NAME = ".ledger.lock"
_TAIL_BLOCK = 4096  # repair_tail walks back from the end by blocks of this size


def _complete_record(fragment: bytes) -> bool:
    """``fragment`` decodes to ONE JSON object (a line whose only loss is its newline).

    Too deeply nested to decode (``RecursionError``) is undecodable, like a ``ValueError``."""
    try:
        return isinstance(json.loads(fragment.decode("utf-8")), dict)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False


def torn_tail(data: bytes) -> bool:
    """True iff ``data`` ends with an INCOMPLETE record (kill -9 during an append).

    Only the bytes after the last newline can be torn: they are torn iff they are not blank
    AND do not decode (UTF-8 + JSON) to ONE JSON object. A tail that still decodes to a whole
    object merely lost its newline. Callers decide on the SAME bytes they parse.
    """
    if not data or data.endswith(b"\n"):
        return False
    tail = data[data.rfind(b"\n") + 1:]
    return bool(tail.strip()) and not _complete_record(tail)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Strict JSONL read, except an incomplete LAST line (torn append) which is skipped.

    ONE read of the bytes (the records and the torn flag come from the same bytes, so a
    writer finishing its append meanwhile cannot make a torn line parse as complete). A
    missing file is empty; a complete last record without ``\\n`` is read; blank lines are
    ignored; any other undecodable / non-JSON / non-object line raises ``ValueError`` — a
    line too deeply nested to decode included (never a raw ``RecursionError``).
    """
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return []
    lines = data.split(b"\n")
    torn = torn_tail(data)
    records: list[dict[str, Any]] = []
    for index, raw_line in enumerate(lines):
        if torn and index == len(lines) - 1:
            break  # never acknowledged to its writer: as if the append never happened
        raw = raw_line.decode("utf-8").strip()
        if raw:
            try:
                record = json.loads(raw)
            except RecursionError as exc:
                raise ValueError(
                    f"{path.name}: line {index + 1}: JSON nested too deeply to decode"
                ) from exc
            if not isinstance(record, dict):
                raise ValueError(f"{path.name}: line {index + 1}: a record must be a JSON object")
            records.append(record)
    return records


def repair_tail(path: Path) -> RepairResult:
    """Truncate a torn last line, or terminate a complete one, before an append.

    MUST be called under the writers' lock of ``path``. Reads only the tail (the last byte;
    if it is not ``\\n``, walks back by blocks to the previous ``\\n`` — never the whole file):

    * ``"clean"`` — missing, empty, or ends with ``\\n``: nothing written;
    * ``"truncated"`` — torn tail: truncated right after the last ``\\n``;
    * ``"terminated"`` — the tail is a complete record without ``\\n`` (or blank): ONE
      ``\\n`` appended.

    Never writes any other byte; never rewrites nor replays a record. Not fsync-ed here: the
    append that follows fsyncs the file (which covers the truncation / newline).
    """
    try:
        fh = path.open("r+b")
    except FileNotFoundError:
        return "clean"
    with fh:
        size = fh.seek(0, os.SEEK_END)
        if size == 0:
            return "clean"
        fh.seek(size - 1)
        if fh.read(1) == b"\n":
            return "clean"
        tail = b""
        keep = 0
        pos = size
        while pos > 0:
            start = max(0, pos - _TAIL_BLOCK)
            fh.seek(start)
            chunk = fh.read(pos - start)
            newline = chunk.rfind(b"\n")
            if newline != -1:
                keep = start + newline + 1
                tail = chunk[newline + 1:] + tail
                break
            tail = chunk + tail
            pos = start
        if torn_tail(tail):
            fh.truncate(keep)
            return "truncated"
        fh.seek(0, os.SEEK_END)
        fh.write(b"\n")
        return "terminated"


def append_jsonl(path: Path, record: Mapping[str, Any], *, repair: bool) -> RepairResult:
    """Append ONE record durably; returns the tail repair result.

    Under the caller's lock: :func:`repair_tail` when ``repair`` (otherwise ``"clean"``
    without reading anything), then ``json.dumps(record, ensure_ascii=False,
    sort_keys=True) + "\\n"`` in ONE write, flush, ``os.fsync`` of the file; when this append
    CREATED the file, :func:`fsync_dir` of its parent once.
    """
    result: RepairResult = repair_tail(path) if repair else "clean"
    line = (json.dumps(dict(record), ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    try:
        fh = path.open("xb")  # exclusive create: tells, race-free, whether WE created it
        created = True
    except FileExistsError:
        fh = path.open("ab")
        created = False
    with fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    if created:
        fsync_dir(path.parent)
    return result


def atomic_write_text(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` (UTF-8) atomically and durably.

    tmp ``.<name>.tmp`` in the SAME directory, write, flush, ``os.fsync(tmp)``,
    ``os.replace(tmp, path)``, :func:`fsync_dir` of the parent. If any step fails the tmp
    file is removed and the live file is still the old one.
    """
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        with tmp.open("wb") as fh:
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        fsync_dir(path.parent)
    finally:
        with suppress(FileNotFoundError):
            tmp.unlink()


_DIR_FSYNC_UNSUPPORTED = frozenset({errno.EINVAL, errno.ENOTSUP})


def fsync_dir(path: Path) -> None:
    """``fsync`` a directory so a create / rename inside it is durable.

    Best effort, documented: an ``OSError`` EINVAL / ENOTSUP from ``os.fsync`` (a filesystem
    without directory fsync) is ignored, and nothing else; any other ``OSError`` propagates.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _DIR_FSYNC_UNSUPPORTED:
            raise
    finally:
        os.close(fd)


def ledger_lock(target_dir: Path) -> AbstractContextManager[bool]:
    """Hold ``flock(LOCK_EX)`` (BLOCKING) on ``<target_dir>/.ledger.lock``; yields ``True``.

    Held for ONE append (+ the compaction it triggers). Platform without ``fcntl``: yields
    ``False`` and locks nothing (callers then never repair a tail). NOT re-entrant: never
    nest it (a second ``flock`` in the same process, on another descriptor, would block).
    Lock order: ``.campaign.lock`` ⊃ ``.ledger.lock``, never the reverse.
    """
    return _ledger_lock(Path(target_dir))


@contextmanager
def _ledger_lock(target_dir: Path) -> Iterator[bool]:
    if not _HAVE_FCNTL:
        yield False
        return
    fd = os.open(target_dir / LEDGER_LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield True
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
