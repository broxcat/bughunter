"""S1a-3 — IDOR vertical: gating, seed, Lead.key/targets, feedback forwarding (PLAN §S1.3).

Hermetic: inert id-map placeholders and a tmp ledger. The feedback-forwarding test reuses the
existing benign mock-shop deps from ``test_pipeline`` (cross-user read only, MockTransport,
no real network) and records provider requests to check the hunter STATE SLICE.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.memory import Memory
from bughunter.orchestrator.verticals import Vertical, build_verticals
from bughunter.security import Scope, detect_scope_asset
from test_pipeline import _balanced, _deps


def _scope(host: str = "example.test") -> Scope:
    return Scope(assets=[detect_scope_asset(host)], exclusions=[])


def _vertical(id_map: dict[str, list[int]] | None = None) -> Vertical:
    accounts: dict[str, object] = {
        "attacker": "alice", "victim": "bob", "id_map": id_map or {"/item/{id}": [1, 2]},
    }
    verts = build_verticals(
        accounts, enable_mutation=False, enable_timing=False, enable_second_order=False,
    )
    assert [v.family for v in verts] == ["idor"]
    return verts[0]


def test_present_by_default_and_read_only() -> None:
    assert _vertical().mutating is False


def test_seed_is_idempotent(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical()
    assert vert.seed(memory, _scope()) == 1
    assert vert.seed(memory, _scope()) == 0
    assert [e.path for e in memory.endpoints()] == ["/item/{id}"]


def test_lead_key_and_concrete_targets(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "state")
    vert = _vertical()
    vert.seed(memory, _scope())
    leads = vert.leads(memory)
    assert len(leads) == 1
    lead = leads[0]
    assert lead.family == "idor"
    assert lead.key == "idor:GET:/item/{id}:id"
    # Template expanded with BOTH ids (self + other): the URLs the probe will hit.
    assert lead.targets == ("https://example.test/item/1", "https://example.test/item/2")


def test_leads_ignore_tested_for(tmp_path: Path) -> None:
    # Unlike run_hunt, leads() does NOT filter on tested_for (the campaign decides re-queue).
    memory = Memory(tmp_path / "state")
    vert = _vertical()
    vert.seed(memory, _scope())
    memory.add_endpoint(replace(memory.endpoints()[0], ts="", tested_for=["idor"]))
    assert len(vert.leads(memory)) == 1


class _Recorder:
    """Wraps a provider and records every request it receives."""

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        return self._inner.complete(req)  # type: ignore[attr-defined]


def _hunter_slices(requests: list[CompletionRequest]) -> list[dict[str, object]]:
    slices: list[dict[str, object]] = []
    for req in requests:
        users = [m for m in req.messages if m.role == "user"]
        if users and users[0].content.startswith("TASK (hunter / skill:idor)"):
            state = _balanced(users[0].content, "STATE SLICE:")
            assert state is not None
            slices.append(state)
    return slices


def _hunt_slices(tmp_path: Path, feedback: tuple[str, ...]) -> list[dict[str, object]]:
    deps, memory, _, http = _deps(tmp_path)
    rec = _Recorder(deps.provider)
    deps.provider = rec  # type: ignore[assignment]
    vert = _vertical({"/rest/basket/{id}": [10, 11]})
    vert.seed(memory, _scope("shop.test"))
    (lead,) = vert.leads(memory)
    with http, deps.logger:
        vert.hunt(deps, lead, feedback)
    slices = _hunter_slices(rec.requests)
    assert slices, "no hunter/idor TASK was issued"
    return slices


def test_hunt_forwards_feedback_to_the_hunter_slice(tmp_path: Path) -> None:
    note = "previous attempt was not probed"
    for state in _hunt_slices(tmp_path, (note,)):
        assert state["feedback"] == [note]


def test_hunt_without_feedback_adds_no_key(tmp_path: Path) -> None:
    for state in _hunt_slices(tmp_path, ()):
        assert "feedback" not in state
