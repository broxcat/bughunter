"""Ledger cap + rotation (inspired by the reference platform's memory-gc).

The ledgers are append-only and our update model re-appends a record with the same id
(an endpoint gaining ``tested_for``, a finding moving to ``validated``). Over a long run
that churn bloats the file with superseded records. Compaction GARBAGE-COLLECTS those:
it folds by id (last record wins — IDENTICAL to how readers fold) and rewrites the live
file, so the current state is byte-for-byte equivalent while the dead history is dropped.

The pre-compaction file is preserved as a capped ring of ``.bak.N`` backups for audit.
Compaction is correctness-preserving; it never drops a record that is still current.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CompactionResult:
    path: Path
    records_before: int
    records_after: int
    compacted: bool

    @property
    def dropped(self) -> int:
        return self.records_before - self.records_after


def _read_records(path: Path) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if raw:
                records.append(json.loads(raw))
    return records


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


def compact_ledger(path: Path, *, backups: int = 3) -> CompactionResult:
    """Fold a ledger in place (last-wins). No-op when nothing is superseded.

    The prior file is moved to ``<name>.bak.1`` (older backups shift up, capped at
    ``backups``) before the folded records are written atomically.
    """
    path = Path(path)
    if not path.exists():
        return CompactionResult(path, 0, 0, compacted=False)
    records = _read_records(path)
    folded = _fold_last_wins(records)
    if len(folded) == len(records):
        # Nothing superseded: compaction would not shrink the file, so leave it (and its
        # current state) untouched rather than churn backups.
        return CompactionResult(path, len(records), len(records), compacted=False)

    _rotate_backups(path, backups)
    if backups > 0:
        path.rename(path.with_name(f"{path.name}.bak.1"))

    tmp = path.with_name(f"{path.name}.tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        for record in folded:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    tmp.replace(path)
    return CompactionResult(path, len(records), len(folded), compacted=True)
