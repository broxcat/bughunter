"""S1a-3 — sqli vertical: second-order gating, seed, Lead.key/targets (PLAN §S1.3).

Hermetic: inert reader/setter placeholders, a tmp ledger, no HTTP, no payload strings. The
probe itself (incl. second-order) stays covered by the existing, unchanged sqli test files.
"""

from __future__ import annotations

from pathlib import Path

from bughunter.memory import Memory
from bughunter.orchestrator.verticals import Vertical, build_verticals
from bughunter.security import Scope, detect_scope_asset

_PLAIN: dict[str, object] = {"endpoint": "/read", "param": "id", "method": "GET"}
_SECOND_ORDER: dict[str, object] = {
    "endpoint": "/reader", "param": "id", "method": "GET",
    "setter": {"endpoint": "/write", "param": "id", "method": "POST"},
}


def _scope() -> Scope:
    return Scope(assets=[detect_scope_asset("example.test")], exclusions=[])


def _build(points: list[dict[str, object]], *, enable_second_order: bool) -> list[Vertical]:
    return build_verticals(
        {"sqli": {"identity": "A", "points": points}},
        enable_mutation=False, enable_timing=False, enable_second_order=enable_second_order,
    )


def _vertical(*, enable_second_order: bool) -> Vertical:
    verts = _build([_PLAIN, _SECOND_ORDER], enable_second_order=enable_second_order)
    assert [v.family for v in verts] == ["sqli"]
    return verts[0]


def test_no_vertical_when_only_second_order_points_and_flag_off() -> None:
    assert _build([_SECOND_ORDER], enable_second_order=False) == []
    assert [v.family for v in _build([_SECOND_ORDER], enable_second_order=True)] == ["sqli"]


def test_setter_dropped_without_second_order(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical(enable_second_order=False)
    assert vert.mutating is False
    vert.seed(memory, _scope())
    leads = vert.leads(memory)
    assert [lead.key for lead in leads] == ["sqli:GET:/read:id"]
    assert leads[0].targets == ("https://example.test/read",)


def test_second_order_target_includes_setter_url(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical(enable_second_order=True)
    assert vert.mutating is True  # a live setter WRITES server state
    vert.seed(memory, _scope())
    leads = {lead.key: lead for lead in vert.leads(memory)}
    assert set(leads) == {"sqli:GET:/read:id", "sqli:GET:/reader:id"}
    # Both the reader and the setter are hit, so admission must check both.
    assert leads["sqli:GET:/reader:id"].targets == (
        "https://example.test/reader",
        "https://example.test/write",
    )
    assert leads["sqli:GET:/read:id"].targets == ("https://example.test/read",)
