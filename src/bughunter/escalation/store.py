"""``escalations.jsonl``: the workspace's append-only escalation store (PLAN §S18.4).

One line per ``dedup_key`` by construction: :func:`upsert_many` INSERTS a record only when
its key is absent (from the file or earlier in the batch); a present key is left exactly as
stored — a re-emission never reopens nor overwrites a human decision (hyp. 749). Nothing is
ever rewritten, deleted or compacted; nothing new => no write at all. Durability, the torn
tail rules and the writers' lock are those of :mod:`bughunter.memory.durable`.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Final

from bughunter.memory.durable import append_jsonl, ledger_lock, read_jsonl

from .record import SCHEMA, EscalationRecord, from_json_dict, to_json_dict

ESCALATIONS_FILE: Final = "escalations.jsonl"


class StoreError(ValueError):
    """``escalations.jsonl`` holds a line that is not a JSON object or not a valid
    ``bughunter/escalation@1`` record: refused whole, nothing written."""


def load(target_dir: Path) -> dict[str, EscalationRecord]:
    """The stored records by ``dedup_key`` (a duplicated key: the last line wins). Absent
    file => ``{}``; a torn LAST line is ignored; any other defect => :class:`StoreError`."""
    try:
        rows = read_jsonl(Path(target_dir) / ESCALATIONS_FILE)
    except ValueError as exc:  # a corrupt / non-object / undecodable line
        raise StoreError(f"{ESCALATIONS_FILE}: a line is not a JSON object") from exc
    records: dict[str, EscalationRecord] = {}
    for number, row in enumerate(rows, start=1):
        try:
            record = from_json_dict(row)
        except ValueError as exc:
            raise StoreError(f"{ESCALATIONS_FILE}: record {number} is not a valid {SCHEMA} "
                             "record") from exc
        records[record.dedup_key] = record
    return records


def upsert_many(target_dir: Path, records: Iterable[EscalationRecord]) -> tuple[int, int]:
    """Insert-if-absent by ``dedup_key``; ``(created, unchanged)``. An empty batch takes no
    lock and reads nothing. Otherwise ONE ``ledger_lock`` (never nested) and ONE
    :func:`load` BEFORE any write (a :class:`StoreError` therefore writes nothing)."""
    batch = tuple(records)
    if not batch:
        return 0, 0
    target_dir = Path(target_dir)
    path = target_dir / ESCALATIONS_FILE
    created = unchanged = 0
    with ledger_lock(target_dir) as locked:
        present = set(load(target_dir))
        for record in batch:
            if record.dedup_key in present:
                unchanged += 1
                continue
            append_jsonl(path, to_json_dict(record), repair=locked)
            present.add(record.dedup_key)
            created += 1
    return created, unchanged
