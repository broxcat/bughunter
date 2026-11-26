"""Surface agent: script-generated view + LLM ranking, with id filtering + unranked tail."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import Budget, CompletionRequest, CompletionResult, get_template
from bughunter.llm.model_card import load_model_card
from bughunter.memory import Endpoint, Memory, surface_candidates
from bughunter.orchestrator.pipeline import RuntimeDeps, run_surface
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx, SessionStore
from bughunter.tools.http import HttpClient

_CARD = Path(__file__).resolve().parents[1] / "models" / "smoke-local.yaml"


def _balanced(text: str, marker: str) -> dict[str, object]:
    idx = text.find(marker)
    start = text.find("{", idx)
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                obj = json.loads(text[start : i + 1])
                return obj if isinstance(obj, dict) else {}
    return {}


class _SurfaceBrain:
    """Ranks the provided endpoints in REVERSE id order, injects a bogus id, omits one."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:")
        endpoints = state.get("endpoints", []) if isinstance(state, dict) else []
        ids = [str(e["id"]) for e in endpoints]  # type: ignore[index]
        ranked = list(reversed(ids))[:-1] if len(ids) > 1 else list(reversed(ids))
        ranking = [{"endpoint_id": eid, "reason": "model says so"} for eid in ranked]
        ranking.append({"endpoint_id": "ep_bogus", "reason": "not in the view"})
        return CompletionResult(
            text=json.dumps({"action": {"tool": "final", "args": {"ranking": ranking}}}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None,
        )


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _deps(tmp_path: Path) -> tuple[RuntimeDeps, Memory]:
    card = load_model_card(_CARD)
    guard = ScopeGuard(
        [detect_scope_asset("shop.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    transport = httpx.MockTransport(lambda r: httpx.Response(404))
    http = HttpClient(guard, client=httpx.Client(transport=transport))
    tools, specs = build_runtime_tools(http, SessionStore())
    state = tmp_path / "state"
    memory = Memory(state)
    pkg = Path("src/bughunter").resolve()
    deps = RuntimeDeps(
        card=card, provider=_SurfaceBrain(), template=get_template(card.chat_template),
        budget=Budget(card, _Counter()), guard=guard,
        ctx=RunCtx(target="t", raw_dir=state / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split())),
        memory=memory, logger=TrajectoryLogger(state / "t.jsonl", run_id="r", model_id=card.id),
        tools=tools, tool_specs=specs, pkg_root=pkg, skills_root=pkg / "skills",
    )
    return deps, memory


def _ep(memory: Memory, id_: str, *, auth: bool, has_id: bool) -> None:
    memory.add_endpoint(Endpoint(
        id=id_, ts="", method="GET", url=f"https://shop.test/{id_}", host="shop.test",
        path=f"/{id_}", params=[{"name": "id", "in": "path"}] if has_id else [], auth=auth,
        source="recon", tested_for=[],
    ))


def test_surface_candidates_pre_sorts_auth_object_id_first(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "s")
    _ep(memory, "ep_a", auth=False, has_id=False)
    _ep(memory, "ep_b", auth=True, has_id=True)
    _ep(memory, "ep_c", auth=False, has_id=True)
    view = surface_candidates(memory)
    assert view[0]["id"] == "ep_b"  # auth + object id ranked first by the script pre-sort


def test_surface_excludes_already_tested(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "s")
    memory.add_endpoint(Endpoint(
        id="ep_x", ts="", method="GET", url="https://shop.test/x", host="shop.test",
        path="/x", auth=True, source="recon", tested_for=["idor"],
    ))
    assert surface_candidates(memory) == []


def test_run_surface_ranks_filters_and_persists(tmp_path: Path) -> None:
    deps, memory = _deps(tmp_path)
    _ep(memory, "ep_1", auth=True, has_id=True)
    _ep(memory, "ep_2", auth=True, has_id=True)
    _ep(memory, "ep_3", auth=True, has_id=True)
    with deps.logger:
        ranking = run_surface(deps)
    ids = [r["endpoint_id"] for r in ranking]
    # the bogus id the model invented is dropped (never trust an id not in the view)
    assert "ep_bogus" not in ids
    # every real endpoint appears exactly once (ranked ones + the unranked tail)
    assert set(ids) == {"ep_1", "ep_2", "ep_3"}
    assert len(ids) == 3
    # the omitted endpoint is appended by the script, flagged as unranked
    tail = [r for r in ranking if "unranked" in r["reason"]]
    assert len(tail) == 1
    # persisted to surface.json
    written = json.loads((memory.endpoints_path.parent / "surface.json").read_text())
    assert [r["endpoint_id"] for r in written] == ids


def test_run_surface_empty_when_no_candidates(tmp_path: Path) -> None:
    deps, _ = _deps(tmp_path)
    with deps.logger:
        assert run_surface(deps) == []
