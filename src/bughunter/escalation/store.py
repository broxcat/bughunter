"""``escalations.jsonl``: the workspace's append-only escalation store (PLAN §S18.4, §S18B.8).

:func:`upsert_many` INSERTS a record only when its key is absent (from the file or earlier in
the batch); a present key is left exactly as stored, WHATEVER its state — a re-emission never
reopens nor overwrites a human decision (hyp. 749). :func:`transition` is the DISTINCT human
path (S18-B): it APPENDS one superseding line carrying the new state and the resolution
(open → acked → resolved / dismissed; never back to open). :func:`load` keeps the LAST line
per ``dedup_key``. Nothing is ever rewritten, deleted or compacted; nothing new => no write at
all. Durability, the torn tail rules and the writers' lock are those of
:mod:`bughunter.memory.durable`.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final

from bughunter.memory.durable import append_jsonl, ledger_lock, read_jsonl

from .record import SCHEMA, EscalationRecord, Resolution, State, from_json_dict, to_json_dict

ESCALATIONS_FILE: Final = "escalations.jsonl"
RECORD_ID_RE: Final = re.compile(r"esc_[0-9a-f]{24}")
# §S18B.8, frozen: the human transitions. resolved / dismissed are TERMINAL (hyp. 771); the
# same state is an idempotent no-op; nothing ever goes back to open (hyp. 749).
TRANSITIONS: Final[Mapping[State, frozenset[State]]] = {
    State.open: frozenset({State.acked, State.resolved, State.dismissed}),
    State.acked: frozenset({State.resolved, State.dismissed}),
    State.resolved: frozenset(),
    State.dismissed: frozenset(),
}


class StoreError(ValueError):
    """``escalations.jsonl`` holds a line that is not a JSON object or not a valid
    ``bughunter/escalation@1`` record: refused whole, nothing written."""


class UnknownEscalation(LookupError):
    """No current record has this id (malformed id, absent store or unknown id): nothing
    written."""


class TransitionRefused(ValueError):
    """The current state does not allow the requested one (§S18B.8): nothing written. The
    message names the two states only, never a file content."""

    def __init__(self, current: State, requested: State) -> None:
        super().__init__(f"a {current.value} escalation cannot become {requested.value}")
        self.current = current
        self.requested = requested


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


def transition(target_dir: Path, record_id: str, new_state: State,
               resolution: Resolution) -> tuple[State, EscalationRecord, bool]:
    """The HUMAN state change of one stored record (§S18B.8), DISTINCT from the upsert:
    ``(previous_state, record_after, written)``, a bare tuple. ``previous_state`` is the state
    of the current record as read by the ONE :func:`load` under the ONE ``ledger_lock`` (never
    a read before nor after the lock): the ONLY source of the "old" state for any caller
    (hyp. 780).

    A wrong ``new_state`` (``open`` or not a :class:`State`) or ``resolution`` =>
    ``ValueError``, a malformed id or an absent store => :class:`UnknownEscalation`: nothing
    read, nothing locked, nothing created. Otherwise ONE ``ledger_lock`` (never nested) and ONE
    :func:`load` BEFORE any write (a :class:`StoreError` propagates, nothing written); no
    current record with this id => :class:`UnknownEscalation`; the same state =>
    ``(current.state, current, False)``, nothing written (the stored resolution is kept); a
    transition outside :data:`TRANSITIONS` => :class:`TransitionRefused`, nothing written. Else
    EXACTLY one superseding line is appended: the stored record with the new state and
    resolution (id, first-seen ``ts``, code, family, target, subject, trigger, ask, pending,
    ``dedup_key`` unchanged) => ``(current.state, new, True)``. No existing line is ever
    rewritten nor removed."""
    if not isinstance(new_state, State) or new_state is State.open:
        raise ValueError("new_state: acked, resolved or dismissed")
    if not isinstance(resolution, Resolution):
        raise ValueError("resolution: not a Resolution")
    if not isinstance(record_id, str) or RECORD_ID_RE.fullmatch(record_id) is None:
        raise UnknownEscalation("no escalation with this id")
    target_dir = Path(target_dir)
    path = target_dir / ESCALATIONS_FILE
    if not path.exists():
        raise UnknownEscalation("no escalation with this id")
    with ledger_lock(target_dir) as locked:
        current = next((r for r in load(target_dir).values() if r.id == record_id), None)
        if current is None:
            raise UnknownEscalation("no escalation with this id")
        previous = current.state
        if previous is new_state:
            return previous, current, False
        if new_state not in TRANSITIONS[previous]:
            raise TransitionRefused(previous, new_state)
        new = dataclasses.replace(current, state=new_state, resolution=resolution)
        append_jsonl(path, to_json_dict(new), repair=locked)
    return previous, new, True
