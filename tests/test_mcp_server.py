"""End-to-end MCP dispatch with the REAL probe tools over a mocked HTTP target.

Shows an in-scope call accepted (actual probe) and an out-of-scope call refused (defense
in depth: the gate's membership check AND the HttpClient's own guard), the mutating tool
hidden until enabled, and that auth_login never leaks the bearer to the MCP client.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from bughunter.mcp import InMemoryTransport, McpRuntime, McpServer
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient

HOST = "shop.test"


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


def _scope_guard() -> tuple[Scope, ScopeGuard]:
    scope = Scope(assets=[detect_scope_asset(HOST)], exclusions=[])
    guard = ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="bh-test/1.0"))
    return scope, guard


def _mock_shop() -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        auth = request.headers.get("authorization", "")
        if path == "/":
            return httpx.Response(200, html="<title>Shop</title>", headers={"server": "mock"})
        if path.startswith("/rest/user/login"):
            return httpx.Response(
                200, json={"authentication": {"token": "SECRET-TOKEN-xyz", "bid": 42}}
            )
        if path.startswith("/rest/basket/"):
            if not auth:  # anonymous authz control
                return httpx.Response(401)
            bid = path.rsplit("/", 1)[-1]
            # VULNERABLE: returns the basket regardless of who owns it (no ownership check).
            return httpx.Response(200, json={"bid": bid, "items": [f"item-of-{bid}"]})
        return httpx.Response(404)

    return httpx.MockTransport(handle)


def _runtime(*, enable_mutation: bool = False, card=None) -> McpRuntime:  # type: ignore[no-untyped-def]
    scope, guard = _scope_guard()
    mock = _mock_shop()
    return McpRuntime(
        target=HOST, scope=scope, guard=guard, card=card, enable_mutation=enable_mutation,
        http_factory=lambda g: HttpClient(
            g, client=httpx.Client(transport=mock, follow_redirects=False)
        ),
    )


def _call(server: McpServer, name: str, args: dict[str, object]) -> dict[str, object]:
    resp = server.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": name, "arguments": args}}
    )
    assert resp is not None
    return resp["result"]  # type: ignore[index,return-value]


# --- probes end to end -------------------------------------------------------


def test_http_probe_in_scope_is_accepted_and_probes() -> None:
    with _runtime() as rt:
        server = McpServer(rt)
        result = _call(server, "http_probe", {"url": f"https://{HOST}/"})
    assert result["isError"] is False
    assert "200" in result["content"][0]["text"]  # type: ignore[index]


def test_http_probe_out_of_scope_is_refused() -> None:
    with _runtime() as rt:
        server = McpServer(rt)
        result = _call(server, "http_probe", {"url": "https://evil.example.org/"})
    assert result["isError"] is True
    assert "OUT_OF_SCOPE" in result["content"][0]["text"]  # type: ignore[index]


def test_idor_probe_confirms_cross_user_access_from_captured_evidence() -> None:
    accounts = {"identities": {
        "A": {"Authorization": "Bearer tokA"}, "B": {"Authorization": "Bearer tokB"},
    }, "model_hunt_identities": {"A": [f"https://{HOST}"], "B": [f"https://{HOST}"]}}
    import os

    target_dir = Path(os.environ["BUGHUNTER_STATE_DIR"]) / f"bughunter_{HOST}"
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")

    with _runtime() as rt:
        server = McpServer(rt)
        result = _call(server, "idor_probe", {
            "url_template": f"https://{HOST}/rest/basket/{{id}}",
            "id_self": 1, "id_other": 2, "identity_self": "A", "identity_other": "B",
        })
    assert result["isError"] is False
    facts = result["structuredContent"]["facts"]  # type: ignore[index]
    assert facts["cross_user_access"] is True and facts["captured"] is True


def test_idor_probe_unknown_identity_is_a_clean_tool_error() -> None:
    with _runtime() as rt:
        server = McpServer(rt)
        result = _call(server, "idor_probe", {
            "url_template": f"https://{HOST}/rest/basket/{{id}}",
            "id_self": 1, "id_other": 2, "identity_self": "A", "identity_other": "B",
        })
    # no identities loaded -> KeyError surfaces as an isError result, not a crash.
    assert result["isError"] is True
    assert "tool error" in result["content"][0]["text"]  # type: ignore[index]


# --- mutating tool visibility + secret handling ------------------------------


def test_mutating_tool_hidden_until_enabled() -> None:
    with _runtime(enable_mutation=False) as rt:
        names = [t["name"] for t in McpServer(rt).handle(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        )["result"]["tools"]]  # type: ignore[index]
    assert "auth_login" not in names
    with _runtime(enable_mutation=True) as rt:
        names = [t["name"] for t in McpServer(rt).handle(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        )["result"]["tools"]]  # type: ignore[index]
    assert "auth_login" in names


def test_auth_login_succeeds_without_leaking_the_bearer() -> None:
    with _runtime(enable_mutation=True) as rt:
        server = McpServer(rt)
        result = _call(server, "auth_login", {
            "base": f"https://{HOST}", "email": "a@shop.test", "password": "pw", "label": "A",
        })
    assert result["isError"] is False
    blob = json.dumps(result)
    assert "SECRET-TOKEN-xyz" not in blob  # the credential never reaches the MCP client
    assert "basket_id" in blob and "42" in blob


# --- protocol loop -----------------------------------------------------------


def test_serve_loop_answers_requests_and_drops_notifications() -> None:
    with _runtime() as rt:
        server = McpServer(rt)
        transport = InMemoryTransport([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}},
            {"jsonrpc": "2.0", "id": 4, "method": "bogus/method", "params": {}},
        ])
        server.serve(transport)
    ids = [m.get("id") for m in transport.sent]
    assert ids == [1, 2, 3, 4]  # the notification got no response
    assert transport.sent[0]["result"]["serverInfo"]["name"] == "bughunter"
    assert transport.sent[-1]["error"]["code"] == -32601  # METHOD_NOT_FOUND


def test_unknown_tool_is_a_tool_error_not_a_protocol_error() -> None:
    with _runtime() as rt:
        result = _call(McpServer(rt), "nope", {})
    assert result["isError"] is True and "unknown tool" in result["content"][0]["text"]  # type: ignore[index]
