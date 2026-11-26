"""Deterministic filtered views over the ledgers (PLAN §7).

A *script*, never the LLM, derives the targets for a hunt from the ledgers. Every
function here is pure and deterministic with a stable (id-sorted) order so the
map-reduce planner is reproducible.
"""

from __future__ import annotations

from bughunter.memory.ledger import Endpoint, Finding, Hypothesis, Memory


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
