"""S10-B1 — ssti vertical: gating, seed, Lead.key/targets, last-wins point (PLAN §S1.3).

Hermetic: inert placeholder config, a tmp ledger, no HTTP, no payload strings. The probe
itself stays covered by the dedicated ssti_probe test files.
"""

from __future__ import annotations

from pathlib import Path

from bughunter.memory import Memory
from bughunter.orchestrator.verticals import Vertical, _SstiVertical, build_verticals
from bughunter.security import Scope, detect_scope_asset


def _scope() -> Scope:
    return Scope(assets=[detect_scope_asset("example.test")], exclusions=[])


def _vertical(points: list[dict[str, object]]) -> Vertical:
    verts = build_verticals(
        {"ssti": {"identity": "A", "points": points}},
        enable_mutation=False, enable_timing=False, enable_second_order=False,
    )
    assert [v.family for v in verts] == ["ssti"]
    return verts[0]


def test_present_by_default_and_read_only() -> None:
    # ssti is active read-only: present with NO enable flag, and never mutating.
    assert _vertical([{"endpoint": "/c", "param": "p"}]).mutating is False


def test_seed_lead_key_and_targets(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical([{"endpoint": "/c", "param": "p", "method": "GET"}])
    assert vert.seed(memory, _scope()) == 1
    assert vert.seed(memory, _scope()) == 0  # idempotent
    leads = vert.leads(memory)
    assert [lead.key for lead in leads] == ["ssti:GET:/c:p"]
    assert leads[0].targets == ("https://example.test/c",)


def test_point_lookup_is_last_wins(tmp_path: Path) -> None:
    # Same (endpoint, param) twice: the LAST entry wins, like run_hunt_ssti's dict lookup.
    memory = Memory(tmp_path / "state")
    vert = _vertical([
        {"endpoint": "/c", "param": "p", "extra_params": {"k": "first"}},
        {"endpoint": "/c", "param": "p", "extra_params": {"k": "last"}},
    ])
    vert.seed(memory, _scope())
    assert isinstance(vert, _SstiVertical)
    point = vert._point(vert.leads(memory)[0].endpoint)
    assert point is not None
    assert point.extra_params == {"k": "last"}
