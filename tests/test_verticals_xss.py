"""S1a-3 — xss vertical: gating, seed, Lead.key/targets (PLAN §S1.3).

Hermetic: inert placeholder config, a tmp ledger, no HTTP, no payload strings. The probe
itself stays covered by the existing, unchanged xss test files.
"""

from __future__ import annotations

from pathlib import Path

from bughunter.memory import Memory
from bughunter.orchestrator.verticals import Vertical, build_verticals
from bughunter.security import Scope, detect_scope_asset


def _scope() -> Scope:
    return Scope(assets=[detect_scope_asset("example.test")], exclusions=[])


def _vertical() -> Vertical:
    verts = build_verticals(
        {"xss": {"identity": "A", "points": [{"endpoint": "/s", "param": "q",
                                               "method": "POST"}]}},
        enable_mutation=False, enable_timing=False, enable_second_order=False,
    )
    assert [v.family for v in verts] == ["xss"]
    return verts[0]


def test_present_by_default_and_read_only() -> None:
    assert _vertical().mutating is False


def test_seed_lead_key_and_targets(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical()
    assert vert.seed(memory, _scope()) == 1
    assert vert.seed(memory, _scope()) == 0  # idempotent
    leads = vert.leads(memory)
    assert [lead.key for lead in leads] == ["xss:POST:/s:q"]
    assert leads[0].targets == ("https://example.test/s",)
