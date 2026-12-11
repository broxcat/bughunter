"""Campaign persistence (PLAN §S1.5, FIGÉ v1.12) — the ONLY campaign module doing I/O.

* ``campaign.jsonl`` — append-only, fold last-wins by ``id`` (``wi_`` work items and ``dr_``
  dropped candidates; disjoint prefixes, so ``memory.compact_ledger`` folds it as is).
* ``checkpoints.jsonl`` — append-only, fold last-wins (``pending`` then ``decided``).
* ``campaign.json`` — :class:`CampaignMeta`, rewritten ATOMICALLY (tmp + fsync +
  ``os.replace`` + fsync of the directory, ``memory.durable.atomic_write_text``).
* ``campaign_cards.jsonl`` — append-only (S2-3, §S2.5): ONE :class:`CardUse` per run/resume
  (the cards actually used, their trajectory run ids); O(1) per execution, never rewritten.
* ``.campaign.lock`` — ``flock(LOCK_EX|LOCK_NB)`` held for a whole run/resume/decision.

The torn-tail rules and the durable append are the shared ones of ``memory/durable.py``
(PLAN §S1.5.1): a torn LAST line is skipped on read and repaired (truncated, or terminated
when complete) by the next append under the lock; each append is fsync-ed; a corrupt middle
line raises. Records are written with ``sort_keys=True`` like ``Memory._append``. Every
WRITE requires this store to hold the lock (a second concurrent run can therefore never
write), and ``put(create=True)`` — the creation path — is reserved to
``campaign/admission.py``.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from bughunter.memory.durable import append_jsonl, atomic_write_text, read_jsonl

from .model import (
    CampaignMeta,
    CardUse,
    Checkpoint,
    DroppedCandidate,
    WorkItem,
    validate_config,
)
from .transitions import check_successor

try:  # flock is POSIX-only; campaigns are refused on platforms without it (hyp. 22).
    import fcntl

    _HAVE_FCNTL = True
except ImportError:  # pragma: no cover - non-POSIX
    _HAVE_FCNTL = False


class CampaignLocked(RuntimeError):
    """The campaign lock is held by another run on the same target."""


def _iso_utc(ts: float) -> str:
    """ISO-8601 UTC with a trailing ``Z`` (same format as the memory ledgers)."""
    return (
        datetime.fromtimestamp(ts, tz=UTC).isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _fold(records: list[dict[str, Any]], rtype: str) -> list[dict[str, Any]]:
    """Fold by id (last wins) over ALL records, then keep ``rtype`` ones."""
    folded: dict[str, dict[str, Any]] = {}
    for record in records:
        folded[str(record["id"])] = record
    return [r for r in folded.values() if r.get("type") == rtype]


class CampaignStore:
    """File-backed campaign state under ``bughunter_<target>/``."""

    def __init__(self, target_dir: Path, *, clock: Callable[[], float] = time.time) -> None:
        self._dir = Path(target_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self.campaign_path: Path = self._dir / "campaign.jsonl"
        self.checkpoints_path: Path = self._dir / "checkpoints.jsonl"
        self.meta_path: Path = self._dir / "campaign.json"
        self.cards_path: Path = self._dir / "campaign_cards.jsonl"
        self.lock_path: Path = self._dir / ".campaign.lock"
        self._lock_fh: IO[str] | None = None

    # -- lock ---------------------------------------------------------------

    def lock(self) -> AbstractContextManager[None]:
        """Hold ``.campaign.lock`` (non-blocking). Raises :class:`CampaignLocked` if held."""
        if not _HAVE_FCNTL:  # pragma: no cover - non-POSIX
            raise RuntimeError("campaign mode needs POSIX flock (fcntl unavailable)")
        return self._lock_cm()

    @contextmanager
    def _lock_cm(self) -> Iterator[None]:
        if self._lock_fh is not None:
            raise CampaignLocked("this store already holds the campaign lock")
        fh = self.lock_path.open("a+", encoding="utf-8")  # never truncates before we own it
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.close()
            raise CampaignLocked(f"campaign lock held: {self.lock_path}") from exc
        try:
            fh.seek(0)
            fh.truncate()
            fh.write(f"{os.getpid()} {_iso_utc(self._clock())}\n")  # diagnostic only
            fh.flush()
            self._lock_fh = fh
            yield
        finally:
            self._lock_fh = None
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            fh.close()

    @property
    def locked(self) -> bool:
        """True while THIS store holds the lock."""
        return self._lock_fh is not None

    def _require_lock(self) -> None:
        if not self.locked:
            raise RuntimeError("campaign store is not locked: writes need store.lock()")

    # -- ids & io -----------------------------------------------------------

    def new_id(self, prefix: str) -> str:
        """Same generator as ``Memory.new_id``: ``<prefix>_<micros:016x><rand8>``."""
        micros = int(self._clock() * 1_000_000)
        return f"{prefix}_{micros:016x}{uuid.uuid4().hex[:8]}"

    def _stamp(self, ts: str) -> str:
        return ts if ts else _iso_utc(self._clock())

    def _append(self, path: Path, record: dict[str, Any]) -> None:
        """Under the lock: repair a torn tail (truncate a never-acknowledged record, or
        terminate a complete one that only lost its newline — otherwise the new line would
        be glued to it and corrupt BOTH records), then ONE fsync-ed append."""
        self._require_lock()
        append_jsonl(path, record, repair=True)

    # -- meta ---------------------------------------------------------------

    def load_meta(self) -> CampaignMeta | None:
        if not self.meta_path.exists():
            return None
        data = json.loads(self.meta_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("campaign.json must be a JSON object")
        return CampaignMeta.from_record(data)

    def save_meta(self, meta: CampaignMeta) -> None:
        """Atomic rewrite: tmp file in the same dir, fsync, ``os.replace``, fsync of the dir."""
        self._require_lock()
        validate_config(meta.config)
        payload = json.dumps(meta.to_record(), ensure_ascii=False, sort_keys=True, indent=2)
        atomic_write_text(self.meta_path, payload + "\n")

    # -- work items -----------------------------------------------------------

    def _all_items(self) -> list[WorkItem]:
        return [WorkItem.from_record(r) for r in _fold(read_jsonl(self.campaign_path),
                                                       "work_item")]

    def put(self, item: WorkItem, *, create: bool = False) -> WorkItem:
        """Append ``item`` (stamps ``ts``).

        ``create=True``: id AND key (within the campaign) must be unknown — passed ONLY by
        ``admission.py``. ``create=False``: the id must be known (``KeyError`` otherwise) and
        the update a legal successor of the stored item (``transitions.check_successor``):
        identity unchanged (never re-pointed at an unchecked endpoint/asset), a same-state
        update only touches ts/priority/first approval, a transition follows ``LEGAL_EDGES``.
        """
        current = {i.id: i for i in self._all_items()}
        if create:
            if item.id in current:
                raise ValueError(f"work item {item.id} already exists")
            if any(i.campaign_id == item.campaign_id and i.key == item.key
                   for i in current.values()):
                raise ValueError(f"work item key already queued: {item.key}")
            if item.last is not None and item.last.src is not None:
                raise ValueError("a created item's last transition must have src=None")
        else:
            previous = current.get(item.id)
            if previous is None:
                raise KeyError(item.id)
            check_successor(previous, item)  # identity, edges, attempts, feedback, approval
            if item.last == previous.last and item.approved_by != previous.approved_by:
                self._check_approval_checkpoint(item)
        stamped = replace(item, ts=self._stamp(item.ts))
        self._append(self.campaign_path, stamped.to_record())
        return stamped

    def _check_approval_checkpoint(self, item: WorkItem) -> None:
        """A same-state FIRST approval is a human decision: ``approved_by`` must name a
        DECIDED checkpoint of this campaign whose ``approved_ids`` list the item (``decide``
        writes the checkpoint first). Admission approvals (scope/import/auto:no-gate) are
        set at creation and ``"human"`` by the HUMAN_REQUEUE transition: never here."""
        if not any(c.id == item.approved_by and c.campaign_id == item.campaign_id
                   and c.state == "decided" and item.id in c.approved_ids
                   for c in self._all_checkpoints()):
            raise ValueError(f"work item {item.id}: approval {item.approved_by!r} has no "
                             "decided checkpoint approving it")

    def items(self, campaign_id: str) -> list[WorkItem]:
        """Fold last-wins, this campaign only, ordered by id."""
        return sorted((i for i in self._all_items() if i.campaign_id == campaign_id),
                      key=lambda i: i.id)

    # -- dropped ----------------------------------------------------------------

    def put_dropped(self, rec: DroppedCandidate) -> DroppedCandidate:
        """Append a dropped candidate (stamps ``ts``), deduped on (candidate, reason, source)
        within the campaign: a duplicate appends nothing and returns the EXISTING record."""
        for known in self.dropped(rec.campaign_id):
            if (known.candidate, known.reason, known.source) == (
                rec.candidate, rec.reason, rec.source
            ):
                self._require_lock()  # a write call stays a write call, even when deduped
                return known
        stamped = replace(rec, ts=self._stamp(rec.ts))
        self._append(self.campaign_path, stamped.to_record())
        return stamped

    def dropped(self, campaign_id: str) -> list[DroppedCandidate]:
        recs = [DroppedCandidate.from_record(r)
                for r in _fold(read_jsonl(self.campaign_path), "dropped")]
        return sorted((r for r in recs if r.campaign_id == campaign_id), key=lambda r: r.id)

    # -- checkpoints --------------------------------------------------------------

    def _all_checkpoints(self) -> list[Checkpoint]:
        return [Checkpoint.from_record(r)
                for r in _fold(read_jsonl(self.checkpoints_path), "checkpoint")]

    def put_checkpoint(self, ck: Checkpoint, *, per_gate: bool = False) -> Checkpoint:
        """Append (stamps ``ts``). A decided checkpoint is final; one pending per campaign —
        or, with ``per_gate`` (S4-8, a ``gating: per_gate`` campaign), one pending per
        (campaign, gate): a pending checkpoint of ANOTHER gate is then accepted."""
        existing = {c.id: c for c in self._all_checkpoints()}
        previous = existing.get(ck.id)
        if previous is not None and previous.state == "decided":
            raise ValueError(f"checkpoint {ck.id} is already decided")
        if previous is not None and (previous.campaign_id, previous.gate, previous.item_ids) != (
            ck.campaign_id, ck.gate, ck.item_ids
        ):
            raise ValueError(f"checkpoint {ck.id}: campaign/gate/item_ids are immutable")
        if per_gate:
            if ck.state == "pending" and any(
                c.state == "pending" and c.campaign_id == ck.campaign_id
                and c.gate == ck.gate and c.id != ck.id
                for c in existing.values()
            ):
                raise ValueError("another checkpoint is already pending for this gate")
        elif ck.state == "pending" and any(
            c.state == "pending" and c.campaign_id == ck.campaign_id and c.id != ck.id
            for c in existing.values()
        ):
            raise ValueError("another checkpoint is already pending for this campaign")
        stamped = replace(ck, ts=self._stamp(ck.ts))
        self._append(self.checkpoints_path, stamped.to_record())
        return stamped

    def checkpoints(self, campaign_id: str) -> list[Checkpoint]:
        return sorted((c for c in self._all_checkpoints() if c.campaign_id == campaign_id),
                      key=lambda c: c.id)

    def pending_checkpoints(self, campaign_id: str) -> list[Checkpoint]:
        """Every pending checkpoint of the campaign, ordered by id (S4-8: several only under
        ``gating: per_gate``, at most one per gate)."""
        return [c for c in self.checkpoints(campaign_id) if c.state == "pending"]

    def pending_checkpoint(self, campaign_id: str) -> Checkpoint | None:
        """THE pending checkpoint (``None``: none). Several pending (``per_gate``) =>
        ``ValueError``: a caller never silently picks one of them."""
        pending = self.pending_checkpoints(campaign_id)
        if len(pending) > 1:
            raise ValueError("several checkpoints are pending for this campaign; use "
                             "pending_checkpoints")
        return pending[0] if pending else None

    # -- card-use history (S2-3, §S2.5) --------------------------------------------

    def append_card_use(self, use: CardUse) -> CardUse:
        """Append ONE card-use line (stamps ``ts``); the lock is required like any write."""
        self._require_lock()
        stamped = replace(use, ts=self._stamp(use.ts))
        self._append(self.cards_path, stamped.to_record())
        return stamped

    def card_uses(self, campaign_id: str) -> list[CardUse]:
        """This campaign's card uses, in file order (no lock; a torn last line is skipped,
        any other bad line raises)."""
        uses = [CardUse.from_record(r) for r in read_jsonl(self.cards_path)]
        return [u for u in uses if u.campaign_id == campaign_id]
