"""Persistence of the unattended caps (S4-2, PLAN « Incrément S4 » §S4.4.2, §S4.4.5).

One small JSON document per counter (``<runner_state_root>/.runner/reqcap/<t>.json``,
``<runner_state_root>/.runner/meter.json``), shared by every process of a state root:

* a read-modify-write holds ``flock(LOCK_EX)`` on a SIBLING lock file (never the file that is
  replaced, whose inode changes at each write);
* the new document replaces the old one with :func:`~bughunter.memory.durable.
  atomic_write_text` (tmp + fsync + ``os.replace`` + directory fsync): a crash leaves the old
  OR the new state, never an empty or torn file — unlike ``.ratelimit`` (§S4.0 C1);
* a read needs no lock (a replace is atomic): it never creates anything;
* an unreadable document is a ``ValueError`` (fail closed: the caller halts).

Kept out of ``halt.py`` on purpose: the kill-switch code there stays provably
``lstat``-only (I63), and this module is the caps' only write surface. It never builds a
kill path and is only ever reached by unattended processes (attended commands construct no
cap at all, I76).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from bughunter.memory.durable import atomic_write_text

try:  # flock is POSIX-only; without it the caps fail closed (ValueError => halt).
    import fcntl

    _HAVE_FCNTL = True
except ImportError:  # pragma: no cover - non-POSIX fallback
    _HAVE_FCNTL = False


def read_json(path: Path) -> object | None:
    """The parsed document, ``None`` when it does not exist; ``ValueError`` otherwise."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"cannot read {path.name} ({type(exc).__name__})") from None
    try:
        document: object = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError(f"{path.name} is not valid JSON") from None
    if document is None:  # ``null`` is NOT "absent": an existing file is never empty state
        raise ValueError(f"{path.name} holds no document")
    return document


def write_json(path: Path, document: object) -> None:
    """Replace ``path`` atomically and durably (caller holds :func:`locked`)."""
    atomic_write_text(path, json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n")


@contextmanager
def locked(lock_path: Path) -> Iterator[None]:
    """Hold ``flock(LOCK_EX)`` (blocking) on ``lock_path``, creating it and its parents."""
    if not _HAVE_FCNTL:  # pragma: no cover - non-POSIX
        raise ValueError("the unattended caps need POSIX flock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the lock


__all__ = ["locked", "read_json", "write_json"]
