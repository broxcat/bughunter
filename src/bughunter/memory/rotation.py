"""Ledger cap + rotation (inspired by the reference platform's memory-gc).

The ledgers are append-only and our update model re-appends a record with the same id
(an endpoint gaining ``tested_for``, a finding moving to ``validated``). Over a long run
that churn bloats the file with superseded records. Compaction GARBAGE-COLLECTS those:
it folds by id (last record wins — IDENTICAL to how readers fold) and rewrites the live
file, so the current state is byte-for-byte equivalent while the dead history is dropped.

The pre-compaction file is preserved as a capped ring of ``.bak.N`` backups for audit.
Compaction is correctness-preserving; it never drops a record that is still current.

Durability (PLAN §S1.5.1): the live file is NEVER renamed — ``.bak.1`` is a hard link to it
(fallback: an fsync-ed copy) and the fold replaces it via ``durable.atomic_write_text``, so at
any instant ``path`` holds either the whole old state or the whole new one. A torn last line
(never acknowledged) is not copied. The caller holds the writers' lock (``Memory``: the
ledger lock).
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from .durable import atomic_write_text, read_jsonl


@dataclass(frozen=True)
class CompactionResult:
    path: Path
    records_before: int
    records_after: int
    compacted: bool

    @property
    def dropped(self) -> int:
        return self.records_before - self.records_after


def _fold_last_wins(records: list[dict[str, object]]) -> list[dict[str, object]]:
    """Keep the LAST record for each id, in order of first appearance of that id."""
    folded: dict[object, dict[str, object]] = {}
    for record in records:
        folded[record["id"]] = record  # last write for this id wins
    return list(folded.values())


def _rotate_backups(path: Path, backups: int) -> None:
    """Shift ``path.bak.1 .. .bak.N``; drop the oldest beyond ``backups``."""
    if backups <= 0:
        return
    oldest = path.with_name(f"{path.name}.bak.{backups}")
    if oldest.exists():
        oldest.unlink()
    for i in range(backups - 1, 0, -1):
        src = path.with_name(f"{path.name}.bak.{i}")
        if src.exists():
            src.rename(path.with_name(f"{path.name}.bak.{i + 1}"))


def _backup_live(path: Path, backup: Path) -> None:
    """``backup`` = the live file, which stays in place: a hard link (same inode, so the
    later ``os.replace`` of ``path`` leaves it holding the old state), else an fsync-ed copy."""
    try:
        os.link(path, backup)
    except OSError:
        shutil.copyfile(path, backup)
        with backup.open("rb+") as fh:
            os.fsync(fh.fileno())


def compact_ledger(path: Path, *, backups: int = 3) -> CompactionResult:
    """Fold a ledger in place (last-wins). No-op when nothing is superseded.

    Older backups shift up (capped at ``backups``), the live file is backed up as
    ``<name>.bak.1`` WITHOUT being moved, then the folded records replace it atomically.
    The caller holds the ledger's writers' lock.
    """
    path = Path(path)
    if not path.exists():
        return CompactionResult(path, 0, 0, compacted=False)
    records = read_jsonl(path)
    folded = _fold_last_wins(records)
    if len(folded) == len(records):
        # Nothing superseded: compaction would not shrink the file, so leave it (and its
        # current state) untouched rather than churn backups.
        return CompactionResult(path, len(records), len(records), compacted=False)

    if backups > 0:
        _rotate_backups(path, backups)
        backup = path.with_name(f"{path.name}.bak.1")
        backup.unlink(missing_ok=True)  # already shifted to .bak.2 / dropped by the rotation
        _backup_live(path, backup)

    atomic_write_text(path, "".join(
        json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n" for record in folded
    ))
    return CompactionResult(path, len(records), len(folded), compacted=True)
