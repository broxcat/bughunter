"""S2.5-2 — ``HttpClient.sent_count``, the emission counter (PLAN §H.2(a), I53).

``sent_count`` is the MONOTONIC number of requests handed to the transport by ONE client: +1
after the guard allowed the request and ``identify`` ran, immediately before the transport
call. A guard refusal does not count; a transport error already counted ("maybe sent",
hyp. 104); ``get`` goes through ``request``. Structural half (AST): in
``src/bughunter/{tools,orchestrator,agents,campaign}/**`` only ``tools/http.py`` builds an
``httpx.Client``/``AsyncClient`` or calls an ``httpx.<verb>`` helper, and in ``tools/http.py``
only ``HttpClient.request`` reaches ``self._client`` (besides ``close``).

Hermetic: ``httpx.MockTransport`` only, placeholder hosts, benign JSON bodies, any socket
connect refused (I9).
"""

from __future__ import annotations

import ast
import contextlib
import socket
from pathlib import Path

import httpx
import pytest

from bughunter.security import ExecutionPolicy, ScopeGuard, detect_scope_asset
from bughunter.tools import ScopeViolation
from bughunter.tools.http import HttpClient

_SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
_IN = "https://shop.example"
_FROZEN = 1_700_000_000.0


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a sent_count test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _guard(rps: float = 100.0) -> ScopeGuard:
    return ScopeGuard([detect_scope_asset("shop.example")],
                      ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=rps),
                      clock=lambda: _FROZEN)


class Rig:
    """A real guard + an HttpClient on a MockTransport that records what it sees (and the
    client's ``sent_count`` at the moment the transport is reached)."""

    def __init__(self, guard: ScopeGuard, *, fail: bool = False) -> None:
        self.seen: list[str] = []
        self.count_at_transport: list[int] = []
        self.fail = fail
        self.http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(
            self.handle)))

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(f"{request.method} {request.url}")
        self.count_at_transport.append(self.http.sent_count)
        if self.fail:
            raise httpx.ConnectError("benign simulated connect failure", request=request)
        return httpx.Response(200, json={"id": 1, "name": "placeholder"})


def test_starts_at_zero_and_counts_every_allowed_request() -> None:
    rig = Rig(_guard())
    assert rig.http.sent_count == 0
    rig.http.get(f"{_IN}/a", "PASSIVE_RECON")
    rig.http.request("GET", f"{_IN}/b", "PASSIVE_RECON")
    rig.http.request("POST", f"{_IN}/c", "AUTHENTICATED_TESTING", mutating=True,
                     content=b"{}")
    rig.http.get(f"{_IN}/d", "PASSIVE_RECON")
    assert rig.http.sent_count == len(rig.seen) == 4


def test_counted_immediately_before_the_transport_call() -> None:
    rig = Rig(_guard())
    for n in range(1, 4):
        rig.http.get(f"{_IN}/{n}", "PASSIVE_RECON")
    # Inside the transport the counter already includes the request being sent.
    assert rig.count_at_transport == [1, 2, 3]


def test_counted_after_identify() -> None:
    guard = _guard()
    rig = Rig(guard)
    at_identify: list[int] = []
    real = guard.identify

    def spy(headers: dict[str, str]) -> dict[str, str]:
        at_identify.append(rig.http.sent_count)
        return real(headers)

    guard.identify = spy  # type: ignore[method-assign]
    rig.http.get(f"{_IN}/a", "PASSIVE_RECON")
    rig.http.get(f"{_IN}/b", "PASSIVE_RECON")
    assert at_identify == [0, 1] and rig.http.sent_count == 2


@pytest.mark.parametrize(("url", "reason"), [
    ("https://other.invalid/x", "OUT_OF_SCOPE"),
    ("not a url", "BAD_URL"),
], ids=["out_of_scope", "bad_url"])
def test_a_guard_refusal_does_not_count(url: str, reason: str) -> None:
    rig = Rig(_guard())
    rig.http.get(f"{_IN}/a", "PASSIVE_RECON")
    with pytest.raises(ScopeViolation) as info:
        rig.http.get(url, "PASSIVE_RECON")
    assert info.value.decision.reason == reason
    assert rig.http.sent_count == 1 and len(rig.seen) == 1


def test_rate_limit_refusal_does_not_count() -> None:
    rig = Rig(_guard(rps=2))           # frozen clock: two allowed, then RATE_LIMITED
    rig.http.get(f"{_IN}/1", "PASSIVE_RECON")
    rig.http.get(f"{_IN}/2", "PASSIVE_RECON")
    for _ in range(3):
        with pytest.raises(ScopeViolation) as info:
            rig.http.get(f"{_IN}/3", "PASSIVE_RECON")
        assert info.value.decision.reason == "RATE_LIMITED"
    assert rig.http.sent_count == len(rig.seen) == 2


def test_a_transport_error_already_counted() -> None:
    rig = Rig(_guard(), fail=True)
    with pytest.raises(httpx.ConnectError):
        rig.http.get(f"{_IN}/a", "PASSIVE_RECON")
    assert rig.http.sent_count == 1 == len(rig.seen)
    with pytest.raises(httpx.ConnectError):
        rig.http.request("GET", f"{_IN}/b", "PASSIVE_RECON")
    assert rig.http.sent_count == 2


def test_get_goes_through_request(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig(_guard())
    calls: list[str] = []
    real = HttpClient.request

    def spy(self: HttpClient, method: str, url: str, *a: object, **k: object) -> object:
        calls.append(method)
        return real(self, method, url, *a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(HttpClient, "request", spy)
    rig.http.get(f"{_IN}/a", "PASSIVE_RECON")
    assert calls == ["GET"] and rig.http.sent_count == 1


def test_monotonic_and_read_only() -> None:
    rig = Rig(_guard(rps=3))
    values = [rig.http.sent_count]
    for url in (f"{_IN}/1", "https://other.invalid/", f"{_IN}/2", f"{_IN}/3", f"{_IN}/4"):
        with contextlib.suppress(ScopeViolation):
            rig.http.get(url, "PASSIVE_RECON")
        values.append(rig.http.sent_count)
    assert values == [0, 1, 1, 2, 3, 3]
    assert values == sorted(values)
    with pytest.raises(AttributeError):
        rig.http.sent_count = 0  # type: ignore[misc]
    rig.http.close()
    assert rig.http.sent_count == 3                     # never reset


def test_each_client_counts_its_own_requests() -> None:
    a, b = Rig(_guard()), Rig(_guard())
    a.http.get(f"{_IN}/a", "PASSIVE_RECON")
    a.http.get(f"{_IN}/b", "PASSIVE_RECON")
    b.http.get(f"{_IN}/c", "PASSIVE_RECON")
    assert (a.http.sent_count, b.http.sent_count) == (2, 1)


# --- I53 structural half: HttpClient.request is the only path to the transport ---------------

_HTTPX_EGRESS = frozenset({"Client", "AsyncClient", "request", "get", "post", "put", "patch",
                           "delete", "head", "options", "stream"})
_GUARDED_DIRS = ("tools", "orchestrator", "agents", "campaign")


def _sources() -> list[Path]:
    files = sorted(p for d in _GUARDED_DIRS for p in (_SRC / d).rglob("*.py"))
    assert files and _SRC / "tools" / "http.py" in files
    return files


def _httpx_egress(tree: ast.AST) -> list[str]:
    """Every httpx construction/verb call, ``from httpx import <egress>`` or aliased import."""
    found: list[str] = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "httpx"
                and node.func.attr in _HTTPX_EGRESS):
            found.append(f"httpx.{node.func.attr}() line {node.lineno}")
        if isinstance(node, ast.ImportFrom) and node.module == "httpx":
            found += [f"from httpx import {a.name} line {node.lineno}"
                      for a in node.names if a.name in _HTTPX_EGRESS or a.name == "*"]
        if isinstance(node, ast.Import):
            found += [f"import httpx as {a.asname} line {node.lineno}"
                      for a in node.names if a.name == "httpx" and a.asname]
    return found


def test_only_tools_http_reaches_httpx() -> None:
    offenders = {str(p.relative_to(_SRC)): hits for p in _sources()
                 if (hits := _httpx_egress(ast.parse(p.read_text(encoding="utf-8"))))
                 and p != _SRC / "tools" / "http.py"}
    assert offenders == {}
    own = _httpx_egress(ast.parse((_SRC / "tools" / "http.py").read_text(encoding="utf-8")))
    # the default client, and BH72 (PLAN §BH72.15) the client of one declared TLS origin
    assert [h.split(" line")[0] for h in own] == ["httpx.Client()"] * 2


def _client_uses(tree: ast.Module) -> list[tuple[str, str, str]]:
    """(class, method, kind) of every ``self._client`` reference: kind = the called attribute
    for ``self._client.<m>(...)``, ``"<store>"`` for an assignment, ``"<ref>"`` otherwise."""
    uses: list[tuple[str, str, str]] = []
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
        for fn in (n for n in cls.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)):
            called: set[int] = set()
            for node in ast.walk(fn):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and _is_self_client(node.func.value)):
                    uses.append((cls.name, fn.name, node.func.attr))
                    called.add(id(node.func.value))
            for node in ast.walk(fn):
                if _is_self_client(node) and id(node) not in called:
                    assert isinstance(node, ast.Attribute)
                    kind = "<store>" if isinstance(node.ctx, ast.Store) else "<ref>"
                    uses.append((cls.name, fn.name, kind))
    return uses


def _is_self_client(node: ast.AST) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "_client"
            and isinstance(node.value, ast.Name) and node.value.id == "self")


def test_only_http_client_request_calls_the_transport() -> None:
    tree = ast.parse((_SRC / "tools" / "http.py").read_text(encoding="utf-8"))
    uses = _client_uses(tree)
    allowed = {("HttpClient", "__init__", "<store>"), ("HttpClient", "request", "request"),
               ("HttpClient", "close", "close")}
    assert set(uses) <= allowed, sorted(set(uses) - allowed)
    assert ("HttpClient", "request", "request") in uses       # non-vacuous
    # Every module-level function/class of http.py was walked (no free function hides a call).
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            assert not any(_is_self_client(n) for n in ast.walk(node))
