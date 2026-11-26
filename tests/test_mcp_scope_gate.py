"""The SCOPE GATE — the reviewer-priority invariant, mutation-tested.

The decisive test: a tools/call aimed at an OUT-OF-SCOPE host must be refused IN CODE
BEFORE the handler runs. We prove it with a spy handler that would "succeed" for any
URL (as if it forgot to check scope): the gate must stop it. If the gate's per-URL check
is relaxed/removed, the spy runs for the out-of-scope URL and these tests FALL.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bughunter.mcp import McpRuntime, McpServer, McpTool, ScopeGate
from bughunter.mcp.tools import _http_targets, _login_targets
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def _guard(host: str = "example.com") -> ScopeGuard:
    scope = Scope(assets=[detect_scope_asset(host)], exclusions=[])
    return ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="bh-test/1.0"))


class _Spy:
    """A handler that records invocation and 'succeeds' for ANY url — it never self-checks."""

    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def __call__(self, runtime: McpRuntime, args: dict[str, object]):  # type: ignore[no-untyped-def]
        from bughunter.mcp.runtime import ToolOutcome

        self.calls.append(args)
        return ToolOutcome("spy ran")


def _server_with_spy(
    spy: _Spy, *, enable_mutation: bool = False, mutating: bool = False
) -> McpServer:
    guard = _guard()
    scope = Scope(assets=guard.assets, exclusions=[])
    runtime = McpRuntime(
        target="example.com", scope=scope, guard=guard, card=None,
        enable_mutation=enable_mutation,
        http_factory=lambda g: pytest.fail("http must not be built for a gated-out call"),  # type: ignore[arg-type,return-value]
    )
    tool = McpTool(
        name="probe", description="spy", input_schema={"type": "object"},
        handler=spy, targets=_http_targets, mutating=mutating,
    )
    return McpServer(runtime, registry=[tool])


def _call(server: McpServer, url: str, name: str = "probe") -> dict[str, object]:
    resp = server.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": name, "arguments": {"url": url}}}
    )
    assert resp is not None
    return resp["result"]  # type: ignore[index,return-value]


# --- the mutation-sensitive pair ---------------------------------------------


def test_out_of_scope_call_is_refused_before_the_handler_runs() -> None:
    spy = _Spy()
    server = _server_with_spy(spy)
    result = _call(server, "https://evil.example.org/x")
    assert result["isError"] is True
    assert "OUT_OF_SCOPE" in result["content"][0]["text"]  # type: ignore[index]
    # THE INVARIANT: the handler never ran, so nothing was ever sent out of scope.
    assert spy.calls == []


def test_in_scope_call_reaches_the_handler() -> None:
    spy = _Spy()
    server = _server_with_spy(spy)
    result = _call(server, "https://example.com/account")
    assert result["isError"] is False
    assert spy.calls == [{"url": "https://example.com/account"}]


# --- scope must be loaded at all ---------------------------------------------


def test_gate_refuses_every_scoped_tool_when_no_scope_is_loaded() -> None:
    gate = ScopeGate(None, enable_mutation=True, has_model=True)
    tool = McpTool(
        name="http_probe", description="", input_schema={}, handler=lambda r, a: None,  # type: ignore[arg-type,return-value]
        targets=_http_targets,
    )
    decision = gate.authorize(tool, {"url": "https://example.com/"})
    assert not decision.allow and decision.reason == "SCOPE_NOT_LOADED"


def test_gate_allows_a_no_scope_tool_without_a_scope() -> None:
    gate = ScopeGate(None, enable_mutation=False, has_model=False)
    status = McpTool(
        name="status", description="", input_schema={}, handler=lambda r, a: None,  # type: ignore[arg-type,return-value]
        requires_scope=False,
    )
    assert gate.authorize(status, {}).allow


# --- mutation gate -----------------------------------------------------------


def test_mutating_tool_is_blocked_by_default_and_handler_never_runs() -> None:
    spy = _Spy()
    server = _server_with_spy(spy, enable_mutation=False, mutating=True)
    result = _call(server, "https://example.com/")  # in scope, but mutating + disabled
    assert result["isError"] is True
    assert "MUTATION_DISABLED" in result["content"][0]["text"]  # type: ignore[index]
    assert spy.calls == []  # the decisive bit: disabled mutation never dispatches


def test_mutating_tool_runs_once_explicitly_enabled() -> None:
    spy = _Spy()
    server = _server_with_spy(spy, enable_mutation=True, mutating=True)
    result = _call(server, "https://example.com/")
    assert result["isError"] is False and len(spy.calls) == 1


# --- model gate --------------------------------------------------------------


def test_model_backed_tool_refused_without_a_card() -> None:
    gate = ScopeGate(_guard(), enable_mutation=False, has_model=False)
    tool = McpTool(
        name="surface", description="", input_schema={}, handler=lambda r, a: None,  # type: ignore[arg-type,return-value]
        requires_model=True,
    )
    decision = gate.authorize(tool, {})
    assert not decision.allow and decision.reason == "MODEL_NOT_LOADED"


# --- multi-URL tools: every target must be in scope --------------------------


def test_login_target_derivation_is_scope_checked() -> None:
    gate = ScopeGate(_guard(), enable_mutation=True, has_model=False)
    tool = McpTool(
        name="auth_login", description="", input_schema={}, handler=lambda r, a: None,  # type: ignore[arg-type,return-value]
        mutating=True, targets=_login_targets,
    )
    assert gate.authorize(tool, {"base": "https://example.com"}).allow
    oos = gate.authorize(tool, {"base": "https://evil.example.org"})
    assert not oos.allow and oos.reason == "OUT_OF_SCOPE"
