"""Deterministic recon->hunt->validate pipeline over a mock IDOR server (no live target).

One endpoint is vulnerable (no ownership check) and one is properly authorized, so both
the finding path and the "rejected, no finding" path are exercised without Juice Shop.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.budget import Budget
from bughunter.llm.model_card import load_model_card
from bughunter.llm.templates import get_template
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.pipeline import (
    CmdiPoint,
    RuntimeDeps,
    run_hunt,
    run_hunt_cmdi,
    run_recon,
    run_validate,
)
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient

_CARD = Path(__file__).resolve().parents[1] / "models" / "smoke-local.yaml"
BASE = "https://shop.test"


def _balanced(text: str, marker: str) -> dict[str, object] | None:
    idx = text.find(marker)
    if idx == -1 or text.find("{", idx) == -1:
        return None
    start = text.find("{", idx)
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                obj = json.loads(text[start : i + 1])
                return obj if isinstance(obj, dict) else None
    return None


class _Brain:
    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages)
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or _balanced(user, "CLAIM:") or {}
        if done:
            action: dict[str, object] = {"tool": "final", "args": {}}
        elif "base" in state:
            action = {"tool": "recon_probe", "args": {"base": state["base"]}}
        elif "url_template" in state:
            action = {"tool": "idor_probe", "args": {
                k: state[k] for k in
                ("url_template", "id_self", "id_other", "identity_self", "identity_other")
            }}
        else:
            action = {"tool": "final", "args": {}}
        return CompletionResult(
            text=json.dumps({"action": action}), prompt_tokens=5, completion_tokens=5,
            finish_reason="stop", tool_calls=None,
        )


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _mock_shop() -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        path, auth = request.url.path, request.headers.get("authorization", "")
        if path == "/rest/basket/1" and not auth:
            return httpx.Response(401)  # recon: auth required
        if path == "/api/Cards/1" and not auth:
            return httpx.Response(401)
        if path == "/api/Products":
            return httpx.Response(200, json=[])
        if path.startswith("/rest/basket/"):  # VULNERABLE: no OWNERSHIP check (but auth required)
            if not auth:
                return httpx.Response(401)
            bid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"bid": bid, "items": [f"item-of-{bid}"]})
        if path.startswith("/api/Cards/"):  # SAFE: only the owner's card
            cid = path.rsplit("/", 1)[-1]
            owner = "alice" if cid == "20" else "bob"
            if owner in auth:
                return httpx.Response(200, json={"card": cid})
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(404)

    return httpx.MockTransport(handle)


def _deps(tmp_path: Path) -> tuple[RuntimeDeps, Memory, SessionStore, HttpClient]:
    card = load_model_card(_CARD)
    guard = ScopeGuard(
        [detect_scope_asset("shop.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=_mock_shop(), follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("alice", {"Authorization": "Bearer TOK-alice"}))
    sessions.set(Identity("bob", {"Authorization": "Bearer TOK-bob"}))
    tools, specs = build_runtime_tools(http, sessions)
    state = tmp_path / "state"
    memory = Memory(state)
    pkg = Path("src/bughunter").resolve()
    deps = RuntimeDeps(
        card=card, provider=_Brain(), template=get_template(card.chat_template),
        budget=Budget(card, _Counter()), guard=guard,
        ctx=RunCtx(target="t", raw_dir=state / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split())),
        memory=memory, logger=TrajectoryLogger(state / "t.jsonl", run_id="r", model_id=card.id),
        tools=tools, tool_specs=specs, pkg_root=pkg, skills_root=pkg / "skills",
    )
    return deps, memory, sessions, http


def test_pipeline_finds_and_validates_only_the_real_idor(tmp_path: Path) -> None:
    deps, memory, _, http = _deps(tmp_path)
    id_map = {"/rest/basket/{id}": (10, 11), "/api/Cards/{id}": (20, 21)}
    with http, deps.logger:
        run_recon(deps, BASE)
        findings = run_hunt(deps, attacker="alice", victim="bob", id_map=id_map)
        validated = run_validate(deps, attacker="alice", victim="bob", id_map=id_map)

    # exactly one finding: the basket IDOR; the properly-authorized card is not a finding
    assert len(findings) == 1
    assert findings[0].title == "IDOR on /rest/basket/{id}"
    assert findings[0].evidence.captured is True
    assert len(validated) == 1 and validated[0].validator is not None
    assert validated[0].validator.verdict == "CONFIRMED"
    assert validated[0].status == "validated"

    # the card endpoint produced a REJECTED hypothesis and no finding
    states = {(h.endpoint_id, h.state) for h in memory.hypotheses()}
    assert any(state == "rejected" for _, state in states)
    assert all(f.title != "IDOR on /api/Cards/{id}" for f in memory.findings())
    assert len(memory.findings()) == 1


def test_validator_sees_no_hunter_reasoning(tmp_path: Path) -> None:
    deps, memory, _, http = _deps(tmp_path)
    captured: list[CompletionRequest] = []
    brain = deps.provider

    class _Recording:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            captured.append(req)
            return brain.complete(req)  # type: ignore[attr-defined]

    deps.provider = _Recording()  # type: ignore[assignment]
    id_map = {"/rest/basket/{id}": (10, 11)}
    with http, deps.logger:
        run_recon(deps, BASE)
        run_hunt(deps, attacker="alice", victim="bob", id_map=id_map)
        # poison the hypothesis rationale with a sentinel the validator must NOT see
        memory.add_hypothesis(
            __import__("dataclasses").replace(
                memory.hypotheses()[0], ts="", rationale="HUNTER_SECRET_RATIONALE"
            )
        )
        before = len(captured)
        run_validate(deps, attacker="alice", victim="bob", id_map=id_map)

    validator_prompts = "\n".join(
        m.content for req in captured[before:] for m in req.messages
    )
    assert "HUNTER_SECRET_RATIONALE" not in validator_prompts
    assert "VALIDATION TASK" in validator_prompts  # it did run the validator context


class _CmdiBrain:
    """Emits cmdi_probe from the state slice (for the cmdi vertical)."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages)
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or {}
        if done or "param" not in state:
            action: dict[str, object] = {"tool": "final", "args": {}}
        else:
            action = {"tool": "cmdi_probe", "args": {
                k: state.get(k) for k in ("url", "param", "method", "identity")
            }}
        return CompletionResult(
            text=json.dumps({"action": action}), prompt_tokens=5, completion_tokens=5,
            finish_reason="stop", tool_calls=None,
        )


def test_scope_denied_cmdi_probe_does_not_freeze_the_endpoint(tmp_path: Path) -> None:
    # A probe that is scope-denied (here: an out-of-scope endpoint URL) must NOT mark the
    # endpoint tested_for cmdi, or a later run would silently never retry it.
    deps, memory, sessions, http = _deps(tmp_path)
    tools, specs = build_runtime_tools(http, sessions, include_cmdi=True)
    deps.tools, deps.tool_specs = tools, specs
    deps.provider = _CmdiBrain()  # type: ignore[assignment]
    memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url="https://evil.test/x",
        host="evil.test", path="/x", params=[{"name": "q", "in": "query"}],
        auth=True, source="test", tested_for=[],
    ))
    points = [CmdiPoint(endpoint="/x", param="q", method="GET")]
    with http, deps.logger:
        findings = run_hunt_cmdi(deps, identity=None, points=points)
    assert findings == []
    ep = next(e for e in memory.endpoints() if e.path == "/x")
    assert "cmdi" not in ep.tested_for, "scope-denied probe wrongly froze the endpoint"


def test_clean_cmdi_probe_still_marks_endpoint_tested(tmp_path: Path) -> None:
    # The flip side of the poisoning fix: a REAL probe result (here a clean negative — the
    # in-scope sink returns 404, no computed marker) MUST still mark the endpoint tested, so
    # a tested-and-clean endpoint is not re-probed forever.
    deps, memory, sessions, http = _deps(tmp_path)
    tools, specs = build_runtime_tools(http, sessions, include_cmdi=True)
    deps.tools, deps.tool_specs = tools, specs
    deps.provider = _CmdiBrain()  # type: ignore[assignment]
    memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url=f"{BASE}/api/ping",
        host="shop.test", path="/api/ping", params=[{"name": "q", "in": "query"}],
        auth=True, source="test", tested_for=[],
    ))
    points = [CmdiPoint(endpoint="/api/ping", param="q", method="GET")]
    with http, deps.logger:
        findings = run_hunt_cmdi(deps, identity=None, points=points)
    assert findings == []  # not vulnerable -> no finding
    ep = next(e for e in memory.endpoints() if e.path == "/api/ping")
    assert "cmdi" in ep.tested_for  # but a real result DID mark it tested


def test_scope_denied_idor_probe_does_not_freeze_the_endpoint(tmp_path: Path) -> None:
    deps, memory, _, http = _deps(tmp_path)
    memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url="https://evil.test/obj/{id}",
        host="evil.test", path="/obj/{id}", params=[{"name": "id", "in": "path"}],
        auth=True, source="test", tested_for=[],
    ))
    id_map = {"/obj/{id}": (1, 2)}
    with http, deps.logger:
        findings = run_hunt(deps, attacker="alice", victim="bob", id_map=id_map)
    assert findings == []
    ep = next(e for e in memory.endpoints() if e.path == "/obj/{id}")
    assert "idor" not in ep.tested_for, "scope-denied probe wrongly froze the endpoint"


def test_validator_rejects_when_the_bug_no_longer_reproduces(tmp_path: Path) -> None:
    # The IDOR is present during hunt (draft finding written) but "fixed" before the
    # independent validation: the validator must REJECT, not rubber-stamp.
    vulnerable = [True]

    def handle(request: httpx.Request) -> httpx.Response:
        path, auth = request.url.path, request.headers.get("authorization", "")
        if path == "/rest/basket/1" and not auth:
            return httpx.Response(401)
        if path == "/api/Products":
            return httpx.Response(200, json=[])
        if path.startswith("/rest/basket/"):
            if not auth:
                return httpx.Response(401)
            bid = path.rsplit("/", 1)[-1]
            own = (bid == "10" and "alice" in auth) or (bid == "11" and "bob" in auth)
            if own or vulnerable[0]:
                return httpx.Response(200, json={"bid": bid})
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(404)

    card = load_model_card(_CARD)
    guard = ScopeGuard(
        [detect_scope_asset("shop.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False)
    http = HttpClient(guard, client=client)
    sessions = SessionStore()
    sessions.set(Identity("alice", {"Authorization": "Bearer TOK-alice"}))
    sessions.set(Identity("bob", {"Authorization": "Bearer TOK-bob"}))
    tools, specs = build_runtime_tools(http, sessions)
    state = tmp_path / "state"
    memory = Memory(state)
    pkg = Path("src/bughunter").resolve()
    deps = RuntimeDeps(
        card=card, provider=_Brain(), template=get_template(card.chat_template),
        budget=Budget(card, _Counter()), guard=guard,
        ctx=RunCtx(target="t", raw_dir=state / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split())),
        memory=memory, logger=TrajectoryLogger(state / "t.jsonl", run_id="r", model_id=card.id),
        tools=tools, tool_specs=specs, pkg_root=pkg, skills_root=pkg / "skills",
    )
    id_map = {"/rest/basket/{id}": (10, 11)}
    with http, deps.logger:
        run_recon(deps, BASE)
        findings = run_hunt(deps, attacker="alice", victim="bob", id_map=id_map)
        assert len(findings) == 1  # found while vulnerable
        vulnerable[0] = False      # the bug is fixed before validation
        validated = run_validate(deps, attacker="alice", victim="bob", id_map=id_map)

    assert len(validated) == 1
    assert validated[0].validator is not None
    assert validated[0].validator.verdict == "REJECTED"
    assert validated[0].status == "retracted"
