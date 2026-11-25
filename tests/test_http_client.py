"""Scope-guarded HTTP client: refuses un-checked sends, never follows redirects."""

from __future__ import annotations

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import ScopeViolation
from bughunter.tools.http import HttpClient


def _guard() -> ScopeGuard:
    asset = detect_scope_asset("example.com")
    policy = ExecutionPolicy(required_user_agent="bughunter-test/1.0")
    return ScopeGuard([asset], policy)


def _client(handler: httpx.MockTransport, guard: ScopeGuard) -> HttpClient:
    inner = httpx.Client(transport=handler, follow_redirects=False)
    return HttpClient(guard, client=inner)


def test_refuses_out_of_scope_without_sending() -> None:
    calls: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200)

    transport = httpx.MockTransport(handle)
    with _client(transport, _guard()) as client, pytest.raises(ScopeViolation) as exc:
        client.get("https://evil.test/", "PASSIVE_RECON")
    assert exc.value.decision.reason == "OUT_OF_SCOPE"
    assert calls == []  # nothing was ever sent


def test_does_not_follow_redirects() -> None:
    calls: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://evil.test/next"})

    transport = httpx.MockTransport(handle)
    with _client(transport, _guard()) as client:
        resp = client.get("https://example.com/", "PASSIVE_RECON")
    assert resp.status == 302
    assert resp.location == "https://evil.test/next"
    assert len(calls) == 1  # redirect was NOT followed


def test_identification_headers_forced() -> None:
    seen: dict[str, str] = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen.update({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handle)
    guard = _guard()
    with _client(transport, guard) as client:
        client.get("https://example.com/", "PASSIVE_RECON", headers={"User-Agent": "spoof"})
    assert seen["user-agent"] == "bughunter-test/1.0"  # caller UA overridden


def test_unsafe_action_url_rejected_on_read() -> None:
    guard = _guard()
    transport = httpx.MockTransport(lambda r: httpx.Response(200))
    with _client(transport, guard) as client, pytest.raises(ScopeViolation) as exc:
        client.get("https://example.com/account/delete", "ACTIVE_SCANNING")
    assert exc.value.decision.reason == "UNSAFE_ACTION"
