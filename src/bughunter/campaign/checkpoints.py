"""Human checkpoints (PLAN §S1.10, FIGÉ v1.12) — the agent proposes, the human decides.

Gates: ``after_recon`` approves DISCOVERED assets before their own recon; ``before_hunt``
approves each lead before its first hunt (and a ``mutating`` vertical's imported draft
before its replay); ``before_report`` selects the ``confirmed`` items of the local report.

Every write goes through :class:`CampaignStore` (lock required). ``decide`` approves ONLY
with the checkpoint's own ``ck_…`` id, scrubs + caps the human note, and always decides
EVERY item of the checkpoint (``approved ∪ rejected == item_ids``). All updates are
computed (pure ``with_approval`` / ``transition``) BEFORE anything is written, so an
invalid decision writes nothing; the decided checkpoint is then written FIRST, so a crash
mid-way re-gates the not-yet-updated items in a NEW checkpoint (fail closed) instead of
leaving a pending checkpoint whose items are already approved.
"""

from __future__ import annotations

import json
import time
from collections.abc import Collection, Sequence
from dataclasses import replace
from typing import Any, Literal

from bughunter.memory import Memory
from bughunter.orchestrator.verticals import Lead, LeadKeyVersion, Vertical
from bughunter.security import ScopeGuard
from bughunter.security.scope import parse_http_url
from bughunter.tools.safety import redact_observation_text, safe_observation_url

from .admission import in_scope
from .feedback import push_feedback
from .model import (
    NOTE_MAX_CHARS,
    PARTIAL_REFUSED_REASONS,
    SCOPE_REFUSED_REASONS,
    STEP_BUDGET_REASONS,
    CampaignMeta,
    Checkpoint,
    Gate,
    WorkItem,
)
from .store import CampaignStore, _iso_utc
from .transitions import transition, with_approval

_REVIEW_MAX_UNCONFIGURED = 50
_REASON_MAX_CHARS = 160


def _scrub_note(note: str) -> str:
    if not isinstance(note, str):
        raise TypeError("note must be a str")
    return redact_observation_text(note)[:NOTE_MAX_CHARS] if note else ""


def _items_by_id(store: CampaignStore, meta: CampaignMeta) -> dict[str, WorkItem]:
    return {i.id: i for i in store.items(meta.id)}


def _gate_accepts(gate: Gate, item: WorkItem) -> bool:
    """Which items a gate may hold (fail closed on anything else)."""
    if gate == "after_recon":
        return item.kind == "asset" and item.status == "to_recon" and item.approved_by is None
    if gate == "before_hunt":
        return item.kind == "endpoint" and item.status in ("to_hunt", "to_validate") and (
            item.approved_by is None
        )
    return item.status == "confirmed"


def open_checkpoint(
    store: CampaignStore, meta: CampaignMeta, gate: Gate, item_ids: Sequence[str]
) -> Checkpoint:
    """Write a ``pending`` checkpoint (no decision, unique ids in a FROZEN order)."""
    if isinstance(item_ids, str):
        raise TypeError("item_ids must be a sequence of ids, not a bare str")
    ids = tuple(item_ids)
    if not ids:
        raise ValueError("a checkpoint needs at least one item")
    known = _items_by_id(store, meta)
    for item_id in ids:
        item = known.get(item_id)
        if item is None:
            raise ValueError(f"unknown work item: {item_id}")
        if not _gate_accepts(gate, item):
            raise ValueError(f"{item_id} ({item.status}) cannot be held by a {gate} gate")
    return store.put_checkpoint(Checkpoint(
        id=store.new_id("ck"), ts="", campaign_id=meta.id, gate=gate, state="pending",
        item_ids=ids,
    ), per_gate=(meta.config.gating == "per_gate"))


def resolve_selector(ck: Checkpoint, tokens: Sequence[str]) -> list[str]:
    """``wi_…`` ids or ``#n`` (1-based, in the checkpoint's frozen order) -> item ids.

    Unknown id, out-of-range or malformed ``#n`` => ``ValueError``. Order kept, duplicates
    dropped.
    """
    if isinstance(tokens, str):
        raise TypeError("tokens must be a sequence of selectors, not a bare str")
    out: list[str] = []
    for raw in tokens:
        token = str(raw).strip()
        if token.startswith("#"):
            digits = token[1:]
            if not digits.isdigit() or not 1 <= int(digits) <= len(ck.item_ids):
                raise ValueError(f"selector {token!r} is not #1..#{len(ck.item_ids)}")
            item_id = ck.item_ids[int(digits) - 1]
        elif token in ck.item_ids:
            item_id = token
        else:
            raise ValueError(f"unknown selector for {ck.id}: {token!r}")
        if item_id not in out:
            out.append(item_id)
    return out


def _approve(item: WorkItem, approver: str) -> WorkItem:
    """``with_approval`` narrowed to a checkpoint id: the ONLY approver ``decide`` uses."""
    if not isinstance(approver, str) or not approver.startswith("ck_") or len(approver) <= 3:
        raise ValueError(f"decide approves only with a checkpoint id (ck_…), got {approver!r}")
    return with_approval(item, approver)


def decide(
    store: CampaignStore, meta: CampaignMeta, checkpoint_id: str, *,
    approve: Collection[str] | Literal["all"] | None = None,
    reject: Collection[str] | Literal["all"] | None = None, note: str = "",
) -> Checkpoint:
    """Decide a pending checkpoint: exactly ONE of ``approve``/``reject``; the complement
    takes the other decision. ``after_recon``/``before_hunt``: approved =>
    ``with_approval(item, ck.id)``; rejected => ``HUMAN_DISCARD``. ``before_report``: no
    transition (confirmed is terminal) — it fixes the report CONTENT."""
    if (approve is None) == (reject is None):
        raise ValueError("decide takes exactly one of approve= / reject=")
    ck = next((c for c in store.checkpoints(meta.id) if c.id == checkpoint_id), None)
    if ck is None:
        raise ValueError(f"unknown checkpoint: {checkpoint_id}")
    if ck.state != "pending":
        raise ValueError(f"checkpoint {ck.id} is not pending")
    chosen_raw = approve if approve is not None else reject
    if chosen_raw == "all":
        chosen = list(ck.item_ids)
    else:
        assert chosen_raw is not None
        if isinstance(chosen_raw, str):
            raise TypeError("pass 'all' or a collection of selectors, not a bare str")
        chosen = resolve_selector(ck, list(chosen_raw))
    others = [i for i in ck.item_ids if i not in chosen]
    approved, rejected = (chosen, others) if approve is not None else (others, chosen)
    approved = [i for i in ck.item_ids if i in approved]          # frozen checkpoint order
    rejected = [i for i in ck.item_ids if i in rejected]
    clean_note = _scrub_note(note)

    updates: list[WorkItem] = []
    if ck.gate != "before_report":
        known = _items_by_id(store, meta)
        for item_id in approved:
            updates.append(_approve(known[item_id], ck.id))
        for item_id in rejected:
            item = known[item_id]
            if item.status == "discarded":
                continue                       # already discarded by the human: a no-op
            updates.append(transition(item, "HUMAN_DISCARD", actor="human",
                                      step=meta.iterations, note=clean_note))
    decided = store.put_checkpoint(replace(
        ck, ts="", state="decided", approved_ids=tuple(approved), rejected_ids=tuple(rejected),
        note=clean_note, decided_ts=_iso_utc(time.time()),
    ))
    for update in updates:
        store.put(update)
    return decided


def _lead_for(
    verticals: Sequence[Vertical], memory: Memory, item: WorkItem, *,
    key_version: LeadKeyVersion,
) -> Lead | None:
    for vertical in verticals:
        if vertical.family != item.family:
            continue
        for lead in vertical.leads(memory, key_version=key_version):
            if lead.key == item.key and lead.endpoint.id == item.ref_id:
                return lead
    return None


def requeue(
    store: CampaignStore, meta: CampaignMeta, guard: ScopeGuard, memory: Memory,
    verticals: Sequence[Vertical], item_id: str, *, note: str = "",
) -> WorkItem:
    """``HUMAN_REQUEUE`` a ``needs_human`` item — its scope is re-checked FIRST (out of scope
    or no longer configured => ``ValueError``, item unchanged)."""
    item = _items_by_id(store, meta).get(item_id)
    if item is None:
        raise ValueError(f"unknown work item: {item_id}")
    if item.kind == "asset":
        allowed = in_scope(guard, item, None)
    else:
        lead = _lead_for(verticals, memory, item, key_version=meta.lead_key_version)
        if lead is None:
            raise ValueError(f"{item_id}: its lead is no longer configured")
        allowed = in_scope(guard, item, lead)
    if not allowed:
        raise ValueError(f"{item_id} is out of scope: not requeued")
    return store.put(transition(item, "HUMAN_REQUEUE", actor="human", step=meta.iterations,
                                note=_scrub_note(note)))


def discard(
    store: CampaignStore, meta: CampaignMeta, item_ids: Sequence[str], *, note: str = "",
) -> list[WorkItem]:
    """``HUMAN_DISCARD`` each item (all validated before any write)."""
    if isinstance(item_ids, str):
        raise TypeError("item_ids must be a sequence of ids, not a bare str")
    known = _items_by_id(store, meta)
    clean_note = _scrub_note(note)
    updates: list[WorkItem] = []
    for item_id in dict.fromkeys(item_ids):
        item = known.get(item_id)
        if item is None:
            raise ValueError(f"unknown work item: {item_id}")
        updates.append(transition(item, "HUMAN_DISCARD", actor="human", step=meta.iterations,
                                  note=clean_note))
    return [store.put(update) for update in updates]


# --- review rendering (read-only) -------------------------------------------------------


def _safe_key(key: str) -> str:
    """An asset key for display: URLs via ``safe_observation_url``, hosts scrubbed."""
    if parse_http_url(key) is not None:
        return safe_observation_url(key)
    return redact_observation_text(key)


def _surface_reasons(memory: Memory) -> dict[str, str]:
    """``endpoint_id -> reason`` from ``surface.json`` (LLM text: scrubbed + capped)."""
    path = memory.endpoints_path.parent / "surface.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, str] = {}
    for entry in raw if isinstance(raw, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("endpoint_id"), str):
            reason = redact_observation_text(str(entry.get("reason", "")))
            out[entry["endpoint_id"]] = reason[:_REASON_MAX_CHARS]
    return out


def render_review(
    ck: Checkpoint, items: Sequence[WorkItem], memory: Memory, *, as_json: bool
) -> str:
    """Human review of a checkpoint (text or JSON). Scrubbed; never any raw evidence.

    Per item: ``#n``, id, kind, family, METHOD + URL (``safe_observation_url``), priority +
    surface reason, attempts, feedback, last reason (``step budget reached`` for a
    ``STEP_BUDGET*`` one, ``scope refused`` for a ``*SCOPE_REFUSED`` one, S2-6;
    ``partial: requests sent before a refusal`` for a ``*PARTIAL_REFUSED`` one, S2.5-2);
    ``before_report`` adds title / severity / CWE / WSTG, hunter & validator model ids and
    evidence refs. ``after_recon``/``before_hunt`` also list,
    for information, discovered endpoints that no work item covers.
    """
    by_id = {i.id: i for i in items}
    endpoints = {e.id: e for e in memory.endpoints()}
    findings = {f.id: f for f in memory.findings()}
    hyps = {h.id: h for h in memory.hypotheses()}
    reasons = _surface_reasons(memory)
    rows: list[dict[str, Any]] = []
    for n, item_id in enumerate(ck.item_ids, 1):
        item = by_id.get(item_id)
        row: dict[str, Any] = {"n": n, "id": item_id}
        if item is None:
            row["missing"] = True
            rows.append(row)
            continue
        ep = endpoints.get(item.ref_id) if item.kind == "endpoint" else None
        row.update({
            "kind": item.kind, "family": item.family, "status": item.status,
            "method": ep.method if ep is not None else "",
            "url": safe_observation_url(ep.url) if ep is not None else _safe_key(item.key),
            "priority": item.priority, "surface_reason": reasons.get(item.ref_id, ""),
            "attempts": item.attempts, "max_attempts": item.max_attempts,
            "feedback": [push_feedback((), e)[0] for e in item.feedback],
            # v1.13 (§S1.5.3): the cause of the LAST transition (a fixed literal, or None).
            "last_reason": item.last.reason if item.last is not None else None,
        })
        finding = findings.get(item.finding_id) if item.finding_id else None
        if ck.gate == "before_report" and finding is not None:
            hyp = hyps.get(finding.hypothesis_id)
            row.update({
                "title": redact_observation_text(finding.title),
                "severity": redact_observation_text(finding.severity),
                "cwe": [redact_observation_text(c) for c in finding.cwe],
                "wstg": [redact_observation_text(w) for w in finding.wstg],
                "hunter_model_id": redact_observation_text(hyp.model_id) if hyp else "",
                "validator_model_id": redact_observation_text(finding.validator.model_id)
                if finding.validator else "",
                "evidence_refs": [redact_observation_text(r) for r in (
                    finding.evidence.request_ref, finding.evidence.response_ref,
                    finding.validator.evidence_ref if finding.validator else "") if r],
            })
        rows.append(row)
    unconfigured: list[str] = []
    if ck.gate != "before_report":
        covered = {i.ref_id for i in items if i.kind == "endpoint"}
        unconfigured = [f"{e.method} {safe_observation_url(e.url)}"
                        for e in sorted(endpoints.values(), key=lambda e: e.id)
                        if e.id not in covered]
    more = max(0, len(unconfigured) - _REVIEW_MAX_UNCONFIGURED)
    unconfigured = unconfigured[:_REVIEW_MAX_UNCONFIGURED]
    if as_json:
        return json.dumps({
            "checkpoint": ck.id, "gate": ck.gate, "state": ck.state, "items": rows,
            "unconfigured_endpoints": unconfigured, "unconfigured_more": more,
            "note": redact_observation_text(ck.note) if ck.note else "",
        }, ensure_ascii=False, sort_keys=True, indent=2)
    lines = [f"checkpoint {ck.id} gate={ck.gate} state={ck.state} items={len(ck.item_ids)}"]
    for row in rows:
        if row.get("missing"):
            lines.append(f"#{row['n']} {row['id']} (unknown item)")
            continue
        prio = "-" if row["priority"] is None else str(row["priority"])
        lines.append(
            f"#{row['n']} {row['id']} {row['kind']} {row['family'] or '-'} "
            f"{(row['method'] + ' ') if row['method'] else ''}{row['url']} "
            f"status={row['status']} priority={prio} "
            f"attempts={row['attempts']}/{row['max_attempts']}"
        )
        if row["surface_reason"]:
            lines.append(f"    surface: {row['surface_reason']}")
        lines += [f"    feedback: {entry}" for entry in row["feedback"]]
        if row["last_reason"] in STEP_BUDGET_REASONS:
            lines.append(f"    last: {row['last_reason']} — step budget reached")
        if row["last_reason"] in SCOPE_REFUSED_REASONS:
            lines.append(f"    last: {row['last_reason']} — scope refused")
        if row["last_reason"] in PARTIAL_REFUSED_REASONS:
            lines.append(f"    last: {row['last_reason']} — partial: requests sent before a "
                         "refusal")
        if "title" in row:
            lines.append(f"    [{row['severity']}] {row['title']} "
                         f"CWE={','.join(row['cwe']) or '-'} WSTG={','.join(row['wstg']) or '-'}")
            lines.append(f"    hunter={row['hunter_model_id']} "
                         f"validator={row['validator_model_id']}")
            lines += [f"    evidence: {ref}" for ref in row["evidence_refs"]]
    if unconfigured:
        lines.append("discovered endpoints not configured (informative):")
        lines += [f"  {entry}" for entry in unconfigured]
        if more:
            lines.append(f"  … +{more} more")
    return "\n".join(lines)


__all__ = ["decide", "discard", "open_checkpoint", "render_review", "requeue",
           "resolve_selector"]
