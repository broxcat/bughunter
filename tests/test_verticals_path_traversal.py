"""S10-B2 — path_traversal vertical: gating, seed, Lead.key/targets, last-wins (PLAN §S1.3).

Hermetic: inert placeholder config, a tmp ledger, no HTTP, no payload strings. The probe
itself stays covered by the dedicated path_traversal_probe test files. Points carry the
required PUBLIC ``known_file`` marker.
"""

from __future__ import annotations

from pathlib import Path

from bughunter.memory import Memory
from bughunter.orchestrator.verticals import (
    Vertical,
    _PathTraversalVertical,
    build_verticals,
)
from bughunter.security import Scope, detect_scope_asset


def _scope() -> Scope:
    return Scope(assets=[detect_scope_asset("example.test")], exclusions=[])


def _vertical(points: list[dict[str, object]]) -> Vertical:
    verts = build_verticals(
        {"path_traversal": {"identity": "A", "points": points}},
        enable_mutation=False, enable_timing=False, enable_second_order=False,
    )
    assert [v.family for v in verts] == ["path_traversal"]
    return verts[0]


def test_present_by_default_and_read_only() -> None:
    # path_traversal is active read-only: present with NO enable flag, and never mutating.
    vert = _vertical([{"endpoint": "/c", "param": "p", "known_file": "/robots.txt"}])
    assert vert.mutating is False


def test_missing_known_file_skips_the_vertical() -> None:
    # known_file is REQUIRED: a point without it makes the whole config invalid (no vertical).
    verts = build_verticals(
        {"path_traversal": {"points": [{"endpoint": "/c", "param": "p"}]}},
        enable_mutation=False, enable_timing=False, enable_second_order=False,
    )
    assert verts == []


def test_seed_lead_key_and_targets(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical([{"endpoint": "/c", "param": "p", "known_file": "/robots.txt",
                       "method": "GET"}])
    assert vert.seed(memory, _scope()) == 1
    assert vert.seed(memory, _scope()) == 0  # idempotent
    leads = vert.leads(memory)
    assert [lead.key for lead in leads] == ["path_traversal:GET:/c:p"]
    assert leads[0].targets == ("https://example.test/c",)


def test_point_lookup_is_last_wins(tmp_path: Path) -> None:
    # Same (endpoint, param) twice: the LAST entry wins, like the run_hunt_* dict lookup.
    memory = Memory(tmp_path / "state")
    vert = _vertical([
        {"endpoint": "/c", "param": "p", "known_file": "/first.txt"},
        {"endpoint": "/c", "param": "p", "known_file": "/last.txt"},
    ])
    vert.seed(memory, _scope())
    assert isinstance(vert, _PathTraversalVertical)
    point = vert._point(vert.leads(memory)[0].endpoint)
    assert point is not None
    assert point.known_file == "/last.txt"
