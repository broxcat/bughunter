"""End-to-end ReAct smoke: scripted provider + MockTransport probe through the guard."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from bughunter.agents.base import HUNTER
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import Budget, CompletionRequest, CompletionResult, get_template
from bughunter.llm.model_card import load_model_card
from bughunter.orchestrator.react import run_react
from bughunter.orchestrator.tools_registry import build_tools, tool_specs
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.http import HttpClient

_MODEL_CARD = Path(__file__).resolve().parents[1] / "models" / "smoke-local.yaml"


class _ScriptedProvider:
    """A Provider that returns pre-baked completions in order."""

    def __init__(self, texts: list[str]) -> None:
        self._texts = list(texts)
        self.calls = 0

    def complete(self, req: CompletionRequest) -> CompletionResult:
        text = self._texts[min(self.calls, len(self._texts) - 1)]
        self.calls += 1
        return CompletionResult(
            text=text,
            prompt_tokens=10,
            completion_tokens=5,
            finish_reason="stop",
            tool_calls=None,
        )


class _WordCounter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _html_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        headers={"Content-Type": "text/html", "Server": "nginx", "Set-Cookie": "sid=SECRET"},
        content=b"<html><head><title>Acme</title></head><body>hi</body></html>",
    )


def test_react_loop_probes_then_finishes(tmp_path: Path) -> None:
    card = load_model_card(_MODEL_CARD)
    template = get_template("generic")
    budget = Budget(card, _WordCounter())

    guard = ScopeGuard(
        [detect_scope_asset("example.com")],
        ExecutionPolicy(required_user_agent="bughunter-test/1.0"),
    )
    inner = httpx.Client(transport=httpx.MockTransport(_html_handler), follow_redirects=False)
    http = HttpClient(guard, client=inner)
    tools = build_tools(http)

    ctx = RunCtx(
        target="smoke",
        raw_dir=tmp_path / "raw",
        tool_output_max_tokens=1500,
        count_tokens=lambda s: len(s.split()),
    )
    traj = tmp_path / "trajectories.jsonl"
    logger = TrajectoryLogger(traj, run_id="run1", model_id=card.id)

    provider = _ScriptedProvider(
        [
            json.dumps(
                {
                    "thought": "probe the seed",
                    "action": {"tool": "http_probe", "args": {"url": "https://example.com/"}},
                }
            ),
            json.dumps({"action": {"tool": "final", "args": {"summary": "probed"}}}),
        ]
    )

    task = HUNTER.make_task("probe", {"seeds": ["https://example.com/"]}, max_steps=4)
    with http, logger:
        steps = run_react(
            task,
            card=card,
            provider=provider,
            template=template,
            budget=budget,
            guard=guard,
            tools=tools,
            tool_specs=tool_specs(),
            ctx=ctx,
            logger=logger,
        )

    assert len(steps) == 2
    assert steps[0].observation is not None
    assert steps[0].observation.tool == "http_probe"
    assert "SECRET" not in steps[0].observation.summary  # scrubbed
    assert steps[1].done and steps[1].action.tool == "final"

    lines = traj.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["model_id"] == card.id
    assert first["action"]["tool"] == "http_probe"
    assert json.loads(lines[1])["outcome"] == "done"


def test_react_stops_at_max_steps(tmp_path: Path) -> None:
    card = load_model_card(_MODEL_CARD)
    guard = ScopeGuard(
        [detect_scope_asset("example.com")],
        ExecutionPolicy(required_user_agent="bughunter-test/1.0"),
    )
    inner = httpx.Client(transport=httpx.MockTransport(_html_handler), follow_redirects=False)
    http = HttpClient(guard, client=inner)
    ctx = RunCtx(
        target="smoke",
        raw_dir=tmp_path / "raw",
        tool_output_max_tokens=1500,
        count_tokens=lambda s: len(s.split()),
    )
    logger = TrajectoryLogger(tmp_path / "t.jsonl", run_id="r", model_id=card.id)
    # Never emits `final`: always probes.
    provider = _ScriptedProvider(
        [json.dumps({"action": {"tool": "http_probe", "args": {"url": "https://example.com/"}}})]
    )
    task = HUNTER.make_task("loop", {}, max_steps=3)
    with http, logger:
        steps = run_react(
            task,
            card=card,
            provider=provider,
            template=get_template("generic"),
            budget=Budget(card, _WordCounter()),
            guard=guard,
            tools=build_tools(http),
            tool_specs=tool_specs(),
            ctx=ctx,
            logger=logger,
        )
    assert len(steps) == 3
    assert all(not s.done for s in steps)
