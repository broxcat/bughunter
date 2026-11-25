"""recon_probe enumeration + auth helpers + SessionStore."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.auth import AuthError, login_juiceshop, register_juiceshop
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.enumerate import ReconProbe


def _http(handler: httpx.MockTransport) -> HttpClient:
    policy = ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100)
    guard = ScopeGuard([detect_scope_asset("api.test")], policy)
    return HttpClient(guard, client=httpx.Client(transport=handler, follow_redirects=False))


def test_recon_classifies_present_absent_and_auth(tmp_path: Path) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/rest/basket/1":
            return httpx.Response(401)  # auth required
        if path == "/api/Products":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    probe = ReconProbe(_http(httpx.MockTransport(handle)))
    ctx = RunCtx(
        target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len
    )
    dummy_guard = ScopeGuard([], ExecutionPolicy("t/1"))
    facts = probe.run({"base": "https://api.test"}, dummy_guard, ctx).facts
    by_path = {e["path"]: e for e in facts["endpoints"]}
    assert by_path["/rest/basket/{id}"]["auth"] is True
    assert by_path["/rest/basket/{id}"]["has_id"] is True
    assert by_path["/api/Products"]["auth"] is False
    assert "/api/Users/{id}" not in by_path  # 404 -> not recorded


def test_login_returns_identity_and_bid() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"authentication": {"token": "TOK", "bid": 7}})

    http = _http(httpx.MockTransport(handle))
    identity, bid = login_juiceshop(http, "https://api.test", "a@x", "p")
    assert identity.headers["Authorization"] == "Bearer TOK"
    assert bid == 7


def test_login_failure_raises() -> None:
    http = _http(httpx.MockTransport(lambda r: httpx.Response(401, json={"error": "nope"})))
    with pytest.raises(AuthError):
        login_juiceshop(http, "https://api.test", "a@x", "bad")


def test_register_tolerates_duplicate() -> None:
    http = _http(httpx.MockTransport(lambda r: httpx.Response(400, json={"error": "exists"})))
    register_juiceshop(http, "https://api.test", "a@x", "p")  # no raise on 400


def test_session_store_get_missing_raises() -> None:
    store = SessionStore()
    store.set(Identity("A", {"Authorization": "Bearer x"}))
    assert store.get("A").label == "A"
    with pytest.raises(KeyError):
        store.get("ghost")
