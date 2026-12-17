"""Deterministic filtered views over the ledgers (PLAN §7).

A *script*, never the LLM, derives the targets for a hunt from the ledgers. Every
function here is pure and deterministic with a stable (id-sorted) order so the
map-reduce planner is reproducible.

BH24 (PLAN §BH24.6): ``group_findings`` is the ONE report view shared by ``bughunter report``
and ``campaign report`` — one entry per vulnerability class (``dedup_key``), affected hosts
listed, severity = MAX; ``clone_of`` (``assets.json``) is an annotation only. Read-only.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from bughunter.memory.ledger import (
    Endpoint,
    Finding,
    FindingIdentity,
    Hypothesis,
    Memory,
    derive_identity,
    is_dedup_key,
)


def untested_endpoints(
    memory: Memory,
    family: str,
    auth: bool | None = None,
) -> list[Endpoint]:
    """Endpoints not yet tested for ``family``, optionally filtered by ``auth``.

    Deterministic: pure fold over the ledger, stable order by id.
    """
    result = [
        ep
        for ep in memory.endpoints()
        if family not in ep.tested_for and (auth is None or ep.auth == auth)
    ]
    return sorted(result, key=lambda ep: ep.id)


def open_hypotheses(
    memory: Memory,
    family: str | None = None,
) -> list[Hypothesis]:
    """Open hypotheses, optionally filtered by ``family``. Stable order by id."""
    result = [
        h
        for h in memory.hypotheses()
        if h.state == "open" and (family is None or h.family == family)
    ]
    return sorted(result, key=lambda h: h.id)


def draft_findings(memory: Memory) -> list[Finding]:
    """Findings still in ``draft`` status (awaiting validation). Stable order by id."""
    result = [f for f in memory.findings() if f.status == "draft"]
    return sorted(result, key=lambda f: f.id)


def surface_candidates(memory: Memory, *, limit: int = 50) -> list[dict[str, object]]:
    """Compact, SCRIPT-generated view of the attack surface for the surface agent.

    Pure and deterministic: the script selects and shapes the candidates (every endpoint
    not yet tested for IDOR), the LLM decides their PRIORITY. Object-id endpoints behind
    auth are surfaced first as a stable pre-sort, but the ranking is the model's job.
    """
    candidates = []
    for ep in memory.endpoints():
        if "idor" in ep.tested_for:
            continue
        has_id = any(p.get("in") == "path" for p in ep.params)
        candidates.append(
            {
                "id": ep.id,
                "method": ep.method,
                "path": ep.path,
                "host": ep.host,
                "auth": ep.auth,
                "has_id": has_id,
                "status": ep.status,
                "notes": ep.notes,
            }
        )
    # Stable pre-sort (auth+object-id first), then id; the agent re-orders by judgement.
    candidates.sort(
        key=lambda c: (not (c["auth"] and c["has_id"]), not c["has_id"], str(c["id"]))
    )
    return candidates[:limit]


# === BH24 (PLAN §BH24.6 / §BH24.8): the shared report grouping view ==========================

SEVERITY_RANK: Final = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
UNKNOWN_SEVERITY_RANK: Final = 9  # same fallback as cmd_report's order.get(..., 9)
NO_ORIGIN: Final = "?"  # the MH1 fixed marker
ASSETS_FILE: Final = "assets.json"  # == recon_pipeline.ASSETS_FILE (anti-drift test)
ASSETS_SCHEMAS: Final = ("bughunter/assets@1", "bughunter/assets@2")  # == notebook.scoring's


@dataclass(frozen=True)
class GroupMember:
    finding: Finding
    origin: str  # resolved origin or NO_ORIGIN


@dataclass(frozen=True)
class MirrorNote:
    clone_of: str  # cluster representative hostname (lower-case)
    hosts: tuple[str, ...]  # >= 2 distinct hostnames of the group, sorted


@dataclass(frozen=True)
class FindingGroup:
    dedup_key: str
    severity: str  # == representative.severity (the MAX)
    representative: Finding  # min over members of (severity_rank, id)
    members: tuple[GroupMember, ...]  # sorted (_origin_order(origin), severity_rank, id)
    origins: tuple[str, ...]  # distinct, sorted by _origin_order ("?" last)
    mirrors: tuple[MirrorNote, ...] = ()  # annotation ONLY (PLAN §BH24.8)


def severity_rank(severity: object) -> int:
    """CRITICAL 0 ... INFO 4; anything else is the LOWEST (9)."""
    if isinstance(severity, str) and severity in SEVERITY_RANK:
        return SEVERITY_RANK[severity]
    return UNKNOWN_SEVERITY_RANK


def resolve_identity(
    f: Finding,
    hypotheses: Mapping[str, Hypothesis],
    endpoints: Mapping[str, Endpoint],
) -> FindingIdentity:
    """A stored key in the CURRENT format wins, else it is derived (v1 records); a stored
    non-empty origin wins, else it is derived. Never writes anything."""
    derived: list[FindingIdentity] = []

    def derive() -> FindingIdentity:
        if not derived:
            hyp = hypotheses.get(f.hypothesis_id)
            ep = endpoints.get(hyp.endpoint_id) if hyp is not None else None
            derived.append(derive_identity(f, hyp, ep))
        return derived[0]

    key = f.dedup_key if is_dedup_key(f.dedup_key) else None
    origin = f.origin if isinstance(f.origin, str) and f.origin else None
    return FindingIdentity(
        origin=origin if origin is not None else derive().origin,
        dedup_key=key if key is not None else derive().dedup_key,
    )


def _origin_order(origin: str) -> tuple[bool, str]:
    return (origin == NO_ORIGIN, origin)


def _origin_hostname(origin: str) -> str | None:
    if origin == NO_ORIGIN:
        return None
    try:
        return urlsplit(origin).hostname or None
    except ValueError:
        return None


def load_clone_map(target_dir: Path) -> dict[str, str]:
    """``{host: clone_of}`` (lower-case) from ``<target_dir>/assets.json``. TOLERANT: any
    missing / unreadable / malformed file or entry is ignored. Never raises, never writes."""
    try:
        doc = json.loads((Path(target_dir) / ASSETS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(doc, dict) or doc.get("schema") not in ASSETS_SCHEMAS:
        return {}
    entries = doc.get("assets")
    if not isinstance(entries, list):
        return {}
    seen: set[str] = set()
    out: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        host = entry.get("host")
        if not isinstance(host, str) or not host or host.lower() in seen:
            continue
        name = host.lower()
        seen.add(name)
        clone_of = entry.get("clone_of")
        if isinstance(clone_of, str) and clone_of and clone_of.lower() != name:
            out[name] = clone_of.lower()
    return out


def mirror_notes(origins: Iterable[str], clone_map: Mapping[str, str]) -> tuple[MirrorNote, ...]:
    """One note per clone cluster holding >= 2 distinct hostnames of the group."""
    clusters: dict[str, set[str]] = {}
    for origin in origins:
        name = _origin_hostname(origin)
        if name is None:
            continue
        clusters.setdefault(clone_map.get(name, name), set()).add(name)
    return tuple(
        MirrorNote(clone_of=cluster, hosts=tuple(sorted(names)))
        for cluster, names in sorted(clusters.items())
        if len(names) >= 2
    )


def group_findings(
    findings: Iterable[Finding],
    hypotheses: Mapping[str, Hypothesis],
    endpoints: Mapping[str, Endpoint],
    *,
    clone_map: Mapping[str, str] | None = None,
) -> list[FindingGroup]:
    """One group per (dedup_key, retracted?) — pure, deterministic, input-order independent.

    Severity = the MAX of the group; ``clone_map`` is consulted AFTER bucketing (annotation
    only: it never changes a bucket, a member, an origin or a severity).
    """
    by_id: dict[str, Finding] = {}
    for f in findings:
        by_id[f.id] = f
    buckets: dict[tuple[str, bool], list[GroupMember]] = {}
    for f in by_id.values():
        ident = resolve_identity(f, hypotheses, endpoints)
        member = GroupMember(finding=f, origin=ident.origin or NO_ORIGIN)
        buckets.setdefault((ident.dedup_key, f.status == "retracted"), []).append(member)
    groups: list[FindingGroup] = []
    for (key, _retracted), members in buckets.items():
        rep = min((m.finding for m in members), key=lambda f: (severity_rank(f.severity), f.id))
        origins = tuple(sorted({m.origin for m in members}, key=_origin_order))
        ordered = tuple(sorted(members, key=lambda m: (
            _origin_order(m.origin), severity_rank(m.finding.severity), m.finding.id)))
        groups.append(FindingGroup(
            dedup_key=key,
            severity=rep.severity,
            representative=rep,
            members=ordered,
            origins=origins,
            mirrors=mirror_notes(origins, clone_map) if clone_map else (),
        ))
    groups.sort(key=lambda g: (severity_rank(g.severity), g.representative.id))
    return groups
