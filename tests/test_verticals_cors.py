"""S10-B1 — cors vertical: gating, seed, Lead.key/targets, last-wins point (PLAN §S1.3).

Hermetic: inert placeholder config, a tmp ledger, no HTTP. CORS is header analysis, so the
point has no param (keyed by path, like csrf). The probe itself stays covered by the
dedicated cors_probe test files.
"""

from __future__ import annotations

from pathlib import Path

from bughunter.memory import Memory
from bughunter.orchestrator.verticals import Vertical, _CorsVertical, build_verticals
from bughunter.security import Scope, detect_scope_asset


def _scope() -> Scope:
    return Scope(assets=[detect_scope_asset("example.test")], exclusions=[])


def _vertical(points: list[dict[str, object]]) -> Vertical:
    verts = build_verticals(
        {"cors": {"identity": "A", "points": points}},
        enable_mutation=False, enable_timing=False, enable_second_order=False,
    )
    assert [v.family for v in verts] == ["cors"]
    return verts[0]


def test_present_by_default_and_read_only() -> None:
    # cors is active read-only: present with NO enable flag (unlike csrf), and never mutating.
    assert _vertical([{"endpoint": "/action", "method": "GET"}]).mutating is False


def test_seed_lead_key_and_targets(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical([{"endpoint": "/action", "method": "GET"}])
    assert vert.seed(memory, _scope()) == 1
    assert vert.seed(memory, _scope()) == 0  # idempotent
    leads = vert.leads(memory)
    # Keyed by path only (CORS has no param): the lead key carries an EMPTY param field.
    assert [lead.key for lead in leads] == ["cors:GET:/action:"]
    assert leads[0].targets == ("https://example.test/action",)


def test_point_lookup_is_last_wins(tmp_path: Path) -> None:
    # Same path twice: the LAST entry wins, like run_hunt_cors's ``{p.endpoint: p}`` lookup.
    memory = Memory(tmp_path / "state")
    vert = _vertical([
        {"endpoint": "/action", "method": "GET"},
        {"endpoint": "/action", "method": "POST"},
    ])
    vert.seed(memory, _scope())
    assert isinstance(vert, _CorsVertical)
    point = vert._point(vert.leads(memory)[0].endpoint)
    assert point is not None
    assert point.method == "POST"
