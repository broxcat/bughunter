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
