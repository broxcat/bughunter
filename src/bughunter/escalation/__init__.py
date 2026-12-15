"""Human-escalation substrate (PLAN « Incrément S18-ESCALATION-REGISTRY », tranche 1).

ADDITIVE and BENIGN: a frozen record (``bughunter/escalation@1``, :mod:`.record`), an
append-only per-workspace store deduplicated by ``dedup_key`` (``escalations.jsonl``,
:mod:`.store`) and the emitters (:mod:`.emit`). Recording only: no detector, no read of a
server signal, no behaviour change. Outside ``tools/vuln/``; its only caller in ``src/`` is
``bughunter notebook`` (``cli.cmd_notebook``).
"""

from __future__ import annotations

from .emit import MAX_SCOPE_RECORDS, ScopeEmit, emit_scope_ambiguous, scope_ambiguous_records
from .record import (
    ASK,
    DEFAULT_PENDING,
    FAMILY_OF,
    SCHEMA,
    EscalationRecord,
    Family,
    PendingBehavior,
    ReasonCode,
    Resolution,
    State,
    Subject,
    Trigger,
    TriggerSource,
    from_json_dict,
    make_record,
    make_resolution,
    record_id,
    to_json_dict,
)
from .store import ESCALATIONS_FILE, StoreError, load, upsert_many

__all__ = [
    "ASK",
    "DEFAULT_PENDING",
    "ESCALATIONS_FILE",
    "FAMILY_OF",
    "MAX_SCOPE_RECORDS",
    "SCHEMA",
    "EscalationRecord",
    "Family",
    "PendingBehavior",
    "ReasonCode",
    "Resolution",
    "ScopeEmit",
    "State",
    "StoreError",
    "Subject",
    "Trigger",
    "TriggerSource",
    "emit_scope_ambiguous",
    "from_json_dict",
    "load",
    "make_record",
    "make_resolution",
    "record_id",
    "scope_ambiguous_records",
    "to_json_dict",
    "upsert_many",
]
