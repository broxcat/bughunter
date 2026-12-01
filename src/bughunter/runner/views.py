"""Read-only views of the campaigns a runner supervises (S4-3, PLAN « Incrément S4 »
§S4.4.7/§S4.4.8).

:func:`read_view` is ``RunnerDeps.read_view``: a lock-free read of ``state/<t>/`` (like
``campaign status``) that NEVER writes there (I73) — it opens the campaign store only once
``campaign.json`` exists (the store's constructor would otherwise create the directory).
Anything unreadable gives ``readable=False`` (the target is then simply not eligible).

:func:`review_queue` is the async review queue (§S4.4.8): the union of the pending
checkpoints of the configured targets, plus the targets waiting on a human (needs_human,
capped) or suspended. It lists the EXISTING commands a human runs; it decides nothing.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from bughunter import config
from bughunter.campaign import CampaignStore, Checkpoint
from bughunter.campaign.engine import next_pick_is_recon

from .config import RunnerConfig
from .plan import CampaignView, TargetState

_READ_ERRORS = (ValueError, TypeError, KeyError, OSError)


def fingerprint(iterations: int, counts: Mapping[str, int], pending: tuple[str, str, int] | None,
                decided: int, max_iterations: int) -> str:
    """Hash of what a human action changes (§S4.4.7): iterations, count per status, the
    pending checkpoint, the number of decided checkpoints, ``max_iterations``."""
    doc = json.dumps([iterations, sorted(counts.items()), list(pending) if pending else None,
                      decided, max_iterations], sort_keys=True)
    return hashlib.sha256(doc.encode("utf-8")).hexdigest()[:32]


def unreadable_view(target: str) -> CampaignView:
    return CampaignView(target=target, campaign_id=None, state=None, last_exit=None,
                        iterations=0, max_iterations=0, gates=frozenset(), pending=None,
                        needs_human=0, confirmed=0, readable=False, fingerprint="")


def _store(target: str) -> CampaignStore | None:
    """The store of an EXISTING campaign, else ``None`` (never creates ``state/<t>/``):
    ``campaign.json`` must be a REGULAR file per ``lstat`` (a link is not followed)."""
    try:
        mode = os.lstat(config.target_dir(target) / "campaign.json").st_mode
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(mode):
        return None
    return CampaignStore(config.target_dir(target))


def read_view(target: str) -> CampaignView:
    """The read-only :class:`CampaignView` of ``target`` (no lock, no write)."""
    try:
        store = _store(target)
        meta = store.load_meta() if store is not None else None
        if store is None or meta is None:
            return unreadable_view(target)
        items = store.items(meta.id)
        checkpoints = store.checkpoints(meta.id)
    except _READ_ERRORS:
        return unreadable_view(target)
    counts: dict[str, int] = {}
    for item in items:
        counts[item.status] = counts.get(item.status, 0) + 1
    pending_ck = next((c for c in checkpoints if c.state == "pending"), None)
    pending = (None if pending_ck is None
               else (pending_ck.id, pending_ck.gate, len(pending_ck.item_ids)))
    decided = sum(1 for c in checkpoints if c.state == "decided")
    return CampaignView(
        target=target, campaign_id=meta.id, state=meta.state, last_exit=meta.last_exit,
        iterations=meta.iterations, max_iterations=meta.config.max_iterations,
        gates=meta.config.gates, pending=pending,
        needs_human=counts.get("needs_human", 0), confirmed=counts.get("confirmed", 0),
        readable=True,
        fingerprint=fingerprint(meta.iterations, counts, pending, decided,
                                meta.config.max_iterations),
        recon_next=next_pick_is_recon(items))


def pending_checkpoint(target: str) -> Checkpoint | None:
    """The pending checkpoint of ``target``'s campaign (read-only; ``None`` if unreadable)."""
    try:
        store = _store(target)
        meta = store.load_meta() if store is not None else None
        if store is None or meta is None:
            return None
        return store.pending_checkpoint(meta.id)
    except _READ_ERRORS:
        return None


def _age(ts: str, now: float) -> float | None:
    try:
        return max(0.0, now - datetime.fromisoformat(ts).timestamp())
    except (ValueError, TypeError):
        return None


@dataclass(frozen=True)
class ReviewEntry:
    target: str
    alias: str
    kind: str                       # checkpoint | needs_human | capped | suspended
    campaign_id: str | None
    checkpoint_id: str | None = None
    gate: str | None = None
    items: int | None = None
    age_s: float | None = None
    detail: str | None = None
    commands: tuple[str, ...] = ()

    def to_record(self) -> dict[str, Any]:
        return {"target": self.target, "alias": self.alias, "kind": self.kind,
                "campaign_id": self.campaign_id, "checkpoint_id": self.checkpoint_id,
                "gate": self.gate, "items": self.items, "age_s": self.age_s,
                "detail": self.detail, "commands": list(self.commands)}


def review_queue(cfg: RunnerConfig, targets: Mapping[str, TargetState], now: float,
                 ) -> list[ReviewEntry]:
    """What waits on a human, in config order (read-only)."""
    entries: list[ReviewEntry] = []
    for tc in cfg.targets:
        t, q = tc.target, shlex.quote(tc.target)
        view = read_view(t)
        st = targets.get(t, TargetState())
        if view.pending is not None:
            ck = pending_checkpoint(t)
            ck_id, gate, n = view.pending
            entries.append(ReviewEntry(
                t, tc.alias, "checkpoint", view.campaign_id, ck_id, gate, n,
                _age(ck.ts, now) if ck is not None else None, commands=(
                    f"bughunter campaign review {q}",
                    f"bughunter campaign approve {q} {ck_id} --all | --only #1[,#2…] "
                    "| --reject #n[,…]",
                    f"bughunter campaign reject {q} {ck_id}")))
        if view.readable and view.needs_human:
            entries.append(ReviewEntry(
                t, tc.alias, "needs_human", view.campaign_id, items=view.needs_human,
                commands=(f"bughunter campaign status {q}",
                          f"bughunter campaign requeue {q} <wi_id>",
                          f"bughunter campaign discard {q} <wi_id>")))
        if view.readable and (view.state == "capped" or st.last_exit == 12):
            entries.append(ReviewEntry(
                t, tc.alias, "capped", view.campaign_id,
                detail=f"iterations {view.iterations}/{view.max_iterations}",
                commands=(f"bughunter <cards> campaign resume {q} --extend N",)))
        if st.suspended is not None:
            entries.append(ReviewEntry(
                t, tc.alias, "suspended", view.campaign_id, detail=st.suspended,
                commands=(f"bughunter runner release --config <runner.yaml> --target {q}",)))
    return entries


__all__ = ["ReviewEntry", "fingerprint", "pending_checkpoint", "read_view", "review_queue",
           "unreadable_view"]
