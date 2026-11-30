"""Scope admission — the ONLY way into the campaign queue (PLAN §S1.8, FIGÉ v1.12).

Every WorkItem is created here (``store.put(create=True)`` appears in no other module —
architecture test). Scope is decided by the SAME guard instance as the egress, without
consuming its rate limit:

* asset ``source="scope"``: the candidate must be one of ``guard.assets`` (normalised);
* asset ``source="recon"``: http(s) URL => its origin ``scheme://host[:port]/`` must be
  ``guard.covers_url`` (a path-restricted URL asset is therefore never widened); bare host
  => ``guard.check_host(host).allow``;
* lead: ``lead.targets`` must be NON-EMPTY and EVERY target ``guard.covers_url``.

A refusal yields a traced :class:`DroppedCandidate` and never a WorkItem. Scope is checked
BEFORE de-duplication (an out-of-scope candidate is always traced, never folded into an
existing item) and a duplicate never modifies the existing item: it keeps the ``ref_id``/
targets that were scope-checked when IT was admitted. ``in_scope`` replays the same test
(resume + before every dispatch), and additionally binds the lead to the item.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from bughunter.orchestrator.verticals import Lead
from bughunter.security import ScopeError, ScopeGuard, detect_scope_asset
from bughunter.security.scope import asset_allows_host, parse_http_url
from bughunter.tools.safety import redact_observation_text, safe_observation_url

from .model import (
    CANDIDATE_MAX_CHARS,
    CampaignMeta,
    DroppedCandidate,
    DropReason,
    Status,
    Transition,
    WorkItem,
    is_valid_approver,
)
from .store import CampaignStore

AdmissionReason = Literal["ALLOW", "DUPLICATE", "OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "CAP_ITEMS"]

_HOST_FORMATS = frozenset({"DOMAIN", "SUBDOMAIN", "HOSTNAME", "IP"})
_SAFE_HOST_RE = re.compile(r"[A-Za-z0-9.:*\[\]-]{1,253}")
_LEAD_STATUSES: frozenset[Status] = frozenset({"to_hunt", "to_validate", "confirmed"})


@dataclass(frozen=True)
class Admission:
    admitted: bool                   # True iff reason == "ALLOW" (a NEW item was created)
    item: WorkItem | None            # new, or the existing one if DUPLICATE
    dropped: DroppedCandidate | None
    reason: AdmissionReason


def _cap(text: str) -> str:
    return text[:CANDIDATE_MAX_CHARS]


def _safe_candidate(value: str) -> str:
    """Scrubbed, capped rendering of a candidate for the audit trail."""
    if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", value):
        return _cap(safe_observation_url(value))
    if _SAFE_HOST_RE.fullmatch(value):
        return _cap(value.lower())
    return "[REDACTED]"


def _url_asset_key(candidate: str) -> tuple[str | None, DropReason | None]:
    """Origin ``scheme://host[:port]/`` of an http(s) URL, as a normalised scope asset."""
    split = parse_http_url(candidate)
    if split is None or split.username or split.password:
        return None, "BAD_URL"
    default = (split.scheme == "http" and split.port == 80) or (
        split.scheme == "https" and split.port == 443
    )
    port = "" if split.port is None or default else f":{split.port}"
    host = f"[{split.hostname}]" if ":" in split.hostname else split.hostname  # IPv6
    try:
        asset = detect_scope_asset(f"{split.scheme}://{host}{port}/")
    except (ScopeError, ValueError):
        return None, "BAD_URL"
    # The key is what recon re-parses and in_scope replays: it must round-trip to the SAME
    # origin (an IPv6 literal normalises without brackets => refused, fail closed).
    again = parse_http_url(asset.normalized)
    expected_port = None if default else split.port
    if again is None or (again.hostname, again.port) != (split.hostname, expected_port):
        return None, "BAD_URL"
    return asset.normalized, None


def _host_asset_key(candidate: str) -> tuple[str | None, DropReason | None]:
    try:
        asset = detect_scope_asset(candidate)
    except (ScopeError, ValueError):
        return None, "BAD_URL"
    if asset.fmt not in _HOST_FORMATS:  # no wildcard/CIDR/URL smuggled in as a "host"
        return None, "BAD_URL"
    return asset.normalized, None


def _discovered_asset_decision(
    guard: ScopeGuard, key: str
) -> tuple[bool, DropReason | None, str]:
    """Scope test for a DISCOVERED asset key (origin URL or bare host). No rate limit."""
    split = parse_http_url(key)
    if split is not None:
        if guard.covers_url(key):
            return True, None, ""
        host = guard.check_host(split.hostname)
        reason: DropReason = "EXCLUDED" if host.reason == "EXCLUDED" else "OUT_OF_SCOPE"
        return False, reason, f"no asset covers {_safe_candidate(key)}"
    # Bare host: a URL asset authorises only its ORIGIN + PATH, never the whole host — its
    # host must not widen a path-restricted scope (check_host alone ignores the path).
    decision = guard.check_host(key)
    if decision.allow and any(
        a.fmt != "URL" and asset_allows_host(a, key) for a in guard.assets
    ):
        return True, None, ""
    host_reason: DropReason = "OUT_OF_SCOPE"
    if decision.reason == "EXCLUDED":
        host_reason = "EXCLUDED"
    elif decision.reason == "BAD_URL":
        host_reason = "BAD_URL"
    return False, host_reason, f"{host_reason.lower()}: {_safe_candidate(key)}"


def _drop(
    store: CampaignStore, meta: CampaignMeta, candidate: str, source: str,
    reason: DropReason, detail: str,
) -> Admission:
    rec = store.put_dropped(DroppedCandidate(  # a duplicate returns the EXISTING record
        id=store.new_id("dr"), ts="", campaign_id=meta.id,
        candidate=_safe_candidate(candidate), source=source, reason=reason,
        detail=_cap(redact_observation_text(detail)),
    ))
    out_reason: AdmissionReason = reason
    return Admission(admitted=False, item=None, dropped=rec, reason=out_reason)


def _existing(store: CampaignStore, meta: CampaignMeta, key: str) -> WorkItem | None:
    for item in store.items(meta.id):
        if item.key == key:
            return item
    return None


def _check_approver(approved_by: str | None, expected: str | None) -> None:
    if approved_by is not None and not is_valid_approver(approved_by):
        raise ValueError(f"invalid approver: {approved_by!r}")
    if approved_by != expected:
        raise ValueError(f"approved_by must be {expected!r} here, got {approved_by!r}")


def _create(
    store: CampaignStore, meta: CampaignMeta, item: WorkItem, candidate: str, source: str,
) -> Admission:
    """De-duplicate by key, enforce ``max_items``, then create (the ONLY create=True)."""
    existing = _existing(store, meta, item.key)
    if existing is not None:
        return Admission(admitted=False, item=existing, dropped=None, reason="DUPLICATE")
    if len(store.items(meta.id)) >= meta.config.max_items:
        return _drop(store, meta, candidate, source, "CAP_ITEMS",
                     f"max_items={meta.config.max_items} reached")
    created = store.put(item, create=True)
    return Admission(admitted=True, item=created, dropped=None, reason="ALLOW")


def admit_asset(
    store: CampaignStore, guard: ScopeGuard, meta: CampaignMeta, candidate: str, *,
    source: Literal["scope", "recon"], approved_by: str | None,
) -> Admission:
    """Admit an asset to recon. Out of scope => traced ``dropped``, never a WorkItem.

    ``approved_by`` must match the frozen config: ``"scope"`` for a scope.json asset; for a
    discovered (recon) asset ``None`` when ``after_recon`` is gated, else ``"auto:no-gate"``.
    """
    if not isinstance(candidate, str):
        raise TypeError("candidate must be a str")
    if source == "scope":
        _check_approver(approved_by, "scope")
        if candidate not in {a.normalized for a in guard.assets}:
            return _drop(store, meta, candidate, source, "OUT_OF_SCOPE",
                         f"not a scope asset: {_safe_candidate(candidate)}")
        key = candidate
    elif source == "recon":
        _check_approver(
            approved_by, None if "after_recon" in meta.config.gates else "auto:no-gate"
        )
        if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", candidate):
            maybe_key, bad = _url_asset_key(candidate)
        else:
            maybe_key, bad = _host_asset_key(candidate)
        if maybe_key is None:
            return _drop(store, meta, candidate, source, bad or "BAD_URL",
                         f"unparseable candidate: {_safe_candidate(candidate)}")
        key = maybe_key
        allowed, reason, detail = _discovered_asset_decision(guard, key)
        if not allowed:
            return _drop(store, meta, candidate, source, reason or "OUT_OF_SCOPE", detail)
    else:
        raise ValueError(f"unknown asset source: {source!r}")
    item = WorkItem(
        id=store.new_id("wi"), ts="", campaign_id=meta.id, kind="asset", key=key,
        ref_id=key, family=None, status="to_recon", max_attempts=meta.config.max_attempts,
        approved_by=approved_by, source=source,
        last=Transition(src=None, dst="to_recon", event="CREATED", reason="CREATED",
                        actor="engine", step=meta.iterations),
    )
    return _create(store, meta, item, key, source)


_INVALID_TARGET = "<invalid target>"  # renders as BAD_URL / "[REDACTED]"


def _uncovered_target(guard: ScopeGuard, lead: Lead) -> str | None:
    """First target NOT covered by the guard; ``""`` if there is no target at all.

    Fails closed: empty targets, or a bare ``str``/non-sequence ``targets`` (which would
    iterate characters), are refused like an uncovered target.
    """
    targets: object = lead.targets
    if not isinstance(targets, (tuple, list)) or not targets:
        return ""
    for target in targets:
        if not isinstance(target, str):
            return _INVALID_TARGET
        if not guard.covers_url(target):
            return target
    return None


def admit_lead(
    store: CampaignStore, guard: ScopeGuard, meta: CampaignMeta, lead: Lead, *,
    status: Status, finding_id: str | None, approved_by: str | None,
    source: Literal["config", "import"],
) -> Admission:
    """Admit a lead (endpoint x family). EVERY ``lead.targets`` must be ``covers_url``.

    ``status``/``finding_id``/``source`` come from ``initial_lead_status``: ``to_hunt`` has no
    finding; ``to_validate`` carries the draft; ``confirmed`` carries the validated finding
    and is the only IMPORTED status (``source="import"``, ``approved_by="import"``).
    Otherwise ``approved_by`` is ``None`` when ``before_hunt`` is gated, else
    ``"auto:no-gate"``.
    """
    if status not in _LEAD_STATUSES:
        raise ValueError(f"a lead cannot be created in status {status!r}")
    if (status == "to_hunt") != (finding_id is None):
        raise ValueError("finding_id must be None iff status is to_hunt")
    if (status == "confirmed") != (source == "import"):
        raise ValueError("confirmed <=> source='import' (IMPORTED)")
    if source == "import":
        _check_approver(approved_by, "import")
    elif source == "config":
        _check_approver(
            approved_by, None if "before_hunt" in meta.config.gates else "auto:no-gate"
        )
    else:
        raise ValueError(f"unknown lead source: {source!r}")

    uncovered = _uncovered_target(guard, lead)
    if uncovered == "":
        return _drop(store, meta, lead.endpoint.url, source, "BAD_URL",
                     f"lead {lead.key} has no target")
    if uncovered is not None:
        split = parse_http_url(uncovered)
        excluded = split is not None and guard.check_host(split.hostname).reason == "EXCLUDED"
        reason: DropReason = (
            "BAD_URL" if split is None else "EXCLUDED" if excluded else "OUT_OF_SCOPE"
        )
        return _drop(store, meta, uncovered, source, reason,
                     f"lead {lead.key}: target not covered: {_safe_candidate(uncovered)}")

    event = "IMPORTED" if source == "import" else "CREATED"
    item = WorkItem(
        id=store.new_id("wi"), ts="", campaign_id=meta.id, kind="endpoint", key=lead.key,
        ref_id=lead.endpoint.id, family=lead.family, status=status,
        max_attempts=meta.config.max_attempts, finding_id=finding_id,
        approved_by=approved_by, source=source,
        last=Transition(src=None, dst=status, event=event, reason=event, actor="engine",
                        step=meta.iterations),
    )
    return _create(store, meta, item, lead.targets[0], source)


def in_scope(guard: ScopeGuard, item: WorkItem, lead: Lead | None) -> bool:
    """Replay the admission scope test (resume + before every dispatch). Fails CLOSED.

    Asset: scope.json assets must still be in ``guard.assets``; discovered assets must
    still pass the origin/host test. Endpoint: ``lead`` must be THIS item's lead (same key,
    family and endpoint id) and every one of its (non-empty) targets ``covers_url``.
    """
    if item.kind == "asset":
        if lead is not None:
            return False
        if item.source == "scope":
            return item.key in {a.normalized for a in guard.assets}
        if item.source == "recon":
            return _discovered_asset_decision(guard, item.key)[0]
        return False
    if lead is None:
        return False
    if lead.key != item.key or lead.family != item.family or lead.endpoint.id != item.ref_id:
        return False
    return _uncovered_target(guard, lead) is None
