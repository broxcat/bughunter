"""Outcome of one ``bughunter burp import`` and its append-only record (PLAN §S11.5).

One :class:`BurpImportReport` per run, ``ran`` or not; :func:`append_import_record` appends it
to ``<target_dir>/burp/imports.jsonl``. Counters, fixed notes and SCRUBBED out-of-scope
origins only (scheme + authority, never a path): no URL of an imported entry, no value, no
Burp text ever reaches the record.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from bughunter.memory.durable import append_jsonl, ledger_lock
from bughunter.tools.safety import redact_observation_text

from .ingest import DROP_KINDS, MAX_DROPPED_ORIGINS, ORIGIN_MAX_CHARS

__all__ = [
    "IMPORTS_FILE",
    "NOTE_CONFIG",
    "NOTE_NOT_RESOLVED",
    "NOTE_REFUSED",
    "NOTE_UNAVAILABLE",
    "BurpImportReport",
    "append_import_record",
]

NOTE_CONFIG: Final = "burp config invalid or absent"
NOTE_UNAVAILABLE: Final = "burp unavailable"
NOTE_NOT_RESOLVED: Final = "proxy_history not resolved on this server"
NOTE_REFUSED: Final = "burp refused the read (approval pending or denied in Burp?)"
IMPORTS_FILE: Final = "imports.jsonl"  # <target_dir>/burp/imports.jsonl
_RECORD_TYPE: Final = "burp_import"
_OP: Final = "proxy_history"
_NOTE_MAX_CHARS: Final = 200


def _zero_drops() -> dict[str, int]:
    return dict.fromkeys(DROP_KINDS, 0)


@dataclass(frozen=True)
class BurpImportReport:
    ran: bool
    note: str
    fetched: int
    imported: int
    updated: int
    duplicates: int
    dropped: Mapping[str, int]
    truncated: bool
    dropped_origins: tuple[tuple[str, str], ...]

    def to_record(self, ts: str) -> dict[str, Any]:
        """The ``imports.jsonl`` record: ``dropped`` carries EXACTLY the 8 ``DROP_KINDS``
        (absent => 0), ``note`` scrubbed and capped, ``dropped_origins`` capped."""
        return {
            "type": _RECORD_TYPE,
            "ts": ts,
            "ran": self.ran,
            "note": redact_observation_text(self.note)[:_NOTE_MAX_CHARS],
            "op": _OP,
            "fetched": self.fetched,
            "imported": self.imported,
            "updated": self.updated,
            "duplicates": self.duplicates,
            "dropped": {kind: int(self.dropped.get(kind, 0)) for kind in DROP_KINDS},
            "truncated": self.truncated,
            "dropped_origins": [
                {"origin": origin[:ORIGIN_MAX_CHARS], "reason": reason}
                for origin, reason in self.dropped_origins[:MAX_DROPPED_ORIGINS]
            ],
        }

    @classmethod
    def not_run(cls, note: str) -> BurpImportReport:
        """A run that imported nothing (config, Burp unavailable / refused): counters 0,
        ``dropped`` = the 8 kinds at 0."""
        return cls(ran=False, note=note, fetched=0, imported=0, updated=0, duplicates=0,
                   dropped=_zero_drops(), truncated=False, dropped_origins=())


def append_import_record(path: Path, report: BurpImportReport, *, ts: str) -> None:
    """Append ``report.to_record(ts)`` to ``path`` (parents created): ONE durable line
    (``durable.append_jsonl``, ``sort_keys``) under the folder's ledger lock, a torn tail
    repaired first."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_lock(path.parent) as held:
        append_jsonl(path, report.to_record(ts), repair=held)
