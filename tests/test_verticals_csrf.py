"""S1a-3 — csrf vertical: mutation gating, seed, Lead.key/targets (PLAN §S1.3).

Hermetic: inert placeholder config, a tmp ledger, no HTTP. The (mutating) probe itself
stays covered by the existing, unchanged csrf test files.
"""

from __future__ import annotations

from pathlib import Path

from bughunter.memory import Memory
from bughunter.orchestrator.verticals import Vertical, build_verticals
from bughunter.security import Scope, detect_scope_asset

ACCOUNTS: dict[str, object] = {
    "csrf": {"identity": "A", "points": [{"endpoint": "/action", "method": "GET",
                                          "fields": {"f": "1"}, "success": "ok",
                                          "restore": {"f": "0"}}]},
}


def _scope() -> Scope:
    return Scope(assets=[detect_scope_asset("example.test")], exclusions=[])


def _vertical() -> Vertical:
    verts = build_verticals(
        ACCOUNTS, enable_mutation=True, enable_timing=False, enable_second_order=False,
    )
    assert [v.family for v in verts] == ["csrf"]
    return verts[0]


def test_absent_without_enable_mutation() -> None:
    assert build_verticals(
        ACCOUNTS, enable_mutation=False, enable_timing=True, enable_second_order=True,
    ) == []


def test_present_and_mutating_with_enable_mutation() -> None:
    assert _vertical().mutating is True


def test_seed_lead_key_and_targets(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical()
    assert vert.seed(memory, _scope()) == 1
    assert vert.seed(memory, _scope()) == 0  # idempotent
    leads = vert.leads(memory)
    assert [lead.key for lead in leads] == ["csrf:GET:/action:csrf"]
    assert leads[0].targets == ("https://example.test/action",)
