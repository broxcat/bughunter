"""Native tool-calling: the ReAct loop parses server ``tool_calls`` AND falls back to the
prompted envelope, driven only by ``card.tool_calling`` — no code/skill change."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import httpx

from bughunter.agents.base import HUNTER
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import (
    Budget,
    CompletionRequest,
    CompletionResult,
    ToolSpec,
    get_template,
    native_tool_schema,
)
from bughunter.llm.model_card import load_model_card
from bughunter.llm.tool_protocol import parse_native_tool_calls
from bughunter.orchestrator.react import run_react
from bughunter.orchestrator.tools_registry import build_tools, tool_specs
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.http import HttpClient

_CARD = Path(__file__).resolve().parents[1] / "models" / "smoke-local.yaml"


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


class _NativeProvider:
    """Returns server-style ``tool_calls`` (and records what it was asked)."""

    def __init__(self, scripted: list[CompletionResult]) -> None:
        self._scripted = scripted
        self.calls = 0
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        res = self._scripted[min(self.calls, len(self._scripted) - 1)]
        self.calls += 1
        return res


def _html(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<title>x</title>")


def _run(tmp_path: Path, provider: _NativeProvider, *, native: bool):  # type: ignore[no-untyped-def]
    card = load_model_card(_CARD)
    card = dataclasses.replace(card, tool_calling="native" if native else "prompted")
    guard = ScopeGuard(
        [detect_scope_asset("example.com")],
        ExecutionPolicy(required_user_agent="t/1.0"),
    )
    inner = httpx.Client(transport=httpx.MockTransport(_html), follow_redirects=False)
    http = HttpClient(guard, client=inner)
    ctx = RunCtx(
        target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=1500,
        count_tokens=lambda s: len(s.split()),
    )
    logger = TrajectoryLogger(tmp_path / "t.jsonl", run_id="r", model_id=card.id)
    with http, logger:
        return run_react(
            HUNTER.make_task("t", {}, max_steps=4), card=card, provider=provider,
            template=get_template("qwen3"), budget=Budget(card, _Counter()), guard=guard,
            tools=build_tools(http), tool_specs=tool_specs(), ctx=ctx, logger=logger,
        )


def _tc(name: str, args: dict[str, object]) -> dict[str, object]:
    return {"id": "call_1", "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


def _result(text: str = "", tool_calls=None) -> CompletionResult:  # type: ignore[no-untyped-def]
    return CompletionResult(
        text=text, prompt_tokens=5, completion_tokens=5, finish_reason="stop",
        tool_calls=tool_calls,
    )


def test_native_schema_shape() -> None:
    specs = [ToolSpec(name="http_probe", description="GET a url", parameters={"url": "the url"})]
    schema = native_tool_schema(specs)
    assert schema[0]["type"] == "function"
    fn = schema[0]["function"]
    assert fn["name"] == "http_probe"
    assert fn["parameters"]["properties"]["url"]["type"] == "string"
    assert fn["parameters"]["required"] == ["url"]


def test_native_tool_calls_execute(tmp_path: Path) -> None:
    provider = _NativeProvider([
        _result(tool_calls=[_tc("http_probe", {"url": "https://example.com/"})]),
        _result(tool_calls=[_tc("final", {"summary": "done"})]),
    ])
    steps = _run(tmp_path, provider, native=True)
    assert steps[0].observation is not None and steps[0].observation.tool == "http_probe"
    assert steps[-1].done and steps[-1].action.tool == "final"
    # native path => the request advertised the tools schema to the server
    assert provider.requests[0].tools is not None
    assert provider.requests[0].tools[0]["function"]["name"] == "http_probe"


def test_native_card_falls_back_to_prompted_when_no_tool_calls(tmp_path: Path) -> None:
    # A native card whose server answered with CONTENT (no tool_calls) still parses via
    # the prompted envelope — both modes resolve a call.
    probe = json.dumps(
        {"action": {"tool": "http_probe", "args": {"url": "https://example.com/"}}}
    )
    final = json.dumps({"action": {"tool": "final", "args": {}}})
    provider = _NativeProvider([_result(text=probe), _result(text=final)])
    steps = _run(tmp_path, provider, native=True)
    assert steps[0].observation is not None and steps[0].observation.tool == "http_probe"
    assert steps[-1].done


def test_prompted_card_ignores_native_tool_calls(tmp_path: Path) -> None:
    # A prompted card never advertises tools; it parses the text envelope only.
    probe = json.dumps(
        {"action": {"tool": "http_probe", "args": {"url": "https://example.com/"}}}
    )
    final = json.dumps({"action": {"tool": "final", "args": {}}})
    provider = _NativeProvider([_result(text=probe), _result(text=final)])
    steps = _run(tmp_path, provider, native=False)
    assert provider.requests[0].tools is None  # prompted: no tools advertised
    assert steps[0].observation is not None and steps[0].observation.tool == "http_probe"


def test_parse_native_tool_calls_handles_string_and_dict_args() -> None:
    calls = parse_native_tool_calls([
        {"function": {"name": "a", "arguments": '{"x": 1}'}},
        {"function": {"name": "b", "arguments": {"y": 2}}},
        {"function": {"name": "", "arguments": "{}"}},  # unnamed -> skipped
    ])
    assert [c.tool for c in calls] == ["a", "b"]
    assert calls[0].args == {"x": 1} and calls[1].args == {"y": 2}
