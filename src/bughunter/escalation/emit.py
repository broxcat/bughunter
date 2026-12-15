"""Emitters of escalation records (PLAN §S18.5). Tranche 1: ONE emitter, the hosts of the
candidate leads the routing dropped as out of scope (``SCOPE_AMBIGUOUS_ASSET``).

Recording ONLY: nothing here reads a server signal, changes a behaviour or widens the scope;
the lead stays dropped exactly as before. :func:`scope_ambiguous_records` is pure;
:func:`emit_scope_ambiguous` reads the clock once and writes through the store, and never
raises on an ``OSError`` / ``ValueError`` (the error is reported by its class name only).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from .record import EscalationRecord, ReasonCode, Subject, Trigger, TriggerSource, make_record
from .store import upsert_many

MAX_SCOPE_RECORDS: Final = 50
SCOPE_RAW_REF: Final = "leads.json"


@dataclass(frozen=True)
class ScopeEmit:
    created: int
    unchanged: int
    skipped: int
    error: str | None


def _iso_utc(ts: float) -> str:
    """ISO-8601 UTC, milliseconds, trailing ``Z`` (the ledgers' timestamp format)."""
    return (datetime.fromtimestamp(ts, tz=UTC).isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"))


def scope_ambiguous_records(target: str, hosts: Iterable[str],
                            ts: str) -> tuple[tuple[EscalationRecord, ...], int]:
    """One OPEN ``SCOPE_AMBIGUOUS_ASSET`` record per unique host, sorted; a host whose record
    is refused (§S18.2) is left out, then the list is capped at :data:`MAX_SCOPE_RECORDS`.
    The second value counts the hosts NOT recorded (refused + beyond the cap)."""
    records: list[EscalationRecord] = []
    refused = 0
    for host in sorted(set(hosts)):
        try:
            records.append(make_record(
                ReasonCode.SCOPE_AMBIGUOUS_ASSET, target=target, subject=Subject(host=host),
                trigger=Trigger(TriggerSource.notebook, raw_ref=SCOPE_RAW_REF),
                dedup_key=f"scope?:{target}:{host}", ts=ts))
        except ValueError:
            refused += 1
    kept = records[:MAX_SCOPE_RECORDS]
    return tuple(kept), refused + len(records) - len(kept)


def emit_scope_ambiguous(target_dir: Path, target: str, hosts: Iterable[str], *,
                         now: Callable[[], float] = time.time) -> ScopeEmit:
    """Record the ambiguous hosts in ``<target_dir>/escalations.jsonl`` (insert-if-absent).
    EXACTLY one call to ``now``. An ``OSError`` / ``ValueError`` (``StoreError`` included) is
    caught: ``error`` = its class name (never its message), nothing raised, no existing line
    rewritten."""
    skipped = 0
    try:
        records, skipped = scope_ambiguous_records(target, hosts, _iso_utc(now()))
        created, unchanged = upsert_many(target_dir, records)
    except (OSError, ValueError) as exc:
        return ScopeEmit(created=0, unchanged=0, skipped=skipped, error=type(exc).__name__)
    return ScopeEmit(created=created, unchanged=unchanged, skipped=skipped, error=None)
