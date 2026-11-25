"""idor_probe: cross-user detection, false-positive exclusion, evidence, no token leak."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.idor_probe import IdorProbe

_TMPL = "https://api.test/obj/{id}"


def _env(handler: httpx.MockTransport, tmp_path: Path) -> tuple[IdorProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")], ExecutionPolicy(required_user_agent="t/1.0")
    )
    http = HttpClient(guard, client=httpx.Client(transport=handler, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Authorization": "Bearer A-TOKEN"}))
    sessions.set(Identity("B", {"Authorization": "Bearer B-TOKEN"}))
    ctx = RunCtx(
        target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len
    )
    return IdorProbe(http, sessions), guard, ctx


def _args() -> dict[str, object]:
    return {
        "url_template": _TMPL, "id_self": 1, "id_other": 2,
        "identity_self": "A", "identity_other": "B",
    }


def test_cross_user_access_detected_with_evidence(tmp_path: Path) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if not request.headers.get("authorization"):
            return httpx.Response(401)  # object IS access-controlled
        if request.url.path.endswith("/1"):
            return httpx.Response(200, json={"owner": "A", "items": []})
        return httpx.Response(200, json={"owner": "B", "items": ["secret-plan"]})

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    result = probe.run(_args(), guard, ctx)
    assert result.facts["cross_user_access"] is True
    assert result.facts["captured"] is True
    assert Path(result.facts["response_ref"]).exists()
    assert Path(result.facts["request_ref"]).exists()
    assert "A-TOKEN" not in result.summary and "B-TOKEN" not in result.summary
    assert "A-TOKEN" not in Path(result.facts["request_ref"]).read_text(encoding="utf-8")
    # the victim's data IS in the evidence file (that is the proof), the token is not
    assert "B-TOKEN" not in Path(result.facts["response_ref"]).read_text(encoding="utf-8")


def test_proper_authorization_is_not_flagged(tmp_path: Path) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path.endswith("/2") and "A-TOKEN" in auth:
            return httpx.Response(403, json={"error": "forbidden"})
        owner = "A" if request.url.path.endswith("/1") else "B"
        return httpx.Response(200, json={"owner": owner})

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    result = probe.run(_args(), guard, ctx)
    assert result.facts["cross_user_access"] is False
    assert result.facts["status_self_other"] == 403


def test_shared_resource_is_excluded(tmp_path: Path) -> None:
    # Everyone sees the same body for every id: not an IDOR (self_own == self_other).
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"public": "catalogue"})

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["cross_user_access"] is False


def test_requires_id_placeholder(tmp_path: Path) -> None:
    probe, guard, ctx = _env(httpx.MockTransport(lambda r: httpx.Response(200)), tmp_path)
    with pytest.raises(ValueError, match="url_template"):
        probe.run({**_args(), "url_template": "https://api.test/obj/x"}, guard, ctx)


def test_filtered_view_is_not_idor(tmp_path: Path) -> None:
    # Attacker gets HTTP 200 on the other object but a DIFFERENT (own-scoped) body than
    # the victim's real view: not cross-user access.
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/1"):
            return httpx.Response(200, json={"owner": "A"})
        if "A-TOKEN" in request.headers.get("authorization", ""):
            return httpx.Response(200, json={"scoped": "A-only view"})
        return httpx.Response(200, json={"owner": "B", "items": ["real"]})

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["cross_user_access"] is False


def test_shared_error_page_is_not_idor(tmp_path: Path) -> None:
    # The victim object returns the same 500 to everyone; only /1 differs. Identical
    # bodies must not be read as cross-user access when they are not 200.
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/1"):
            return httpx.Response(200, json={"owner": "A"})
        return httpx.Response(500, json={"error": "boom"})

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["cross_user_access"] is False


def test_victim_own_read_failing_is_not_idor(tmp_path: Path) -> None:
    # Attacker gets an empty 200 on the victim object, but the victim's OWN read fails:
    # the empty body is not the victim's data. (pins r_other_own.status == 200)
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/1"):
            return httpx.Response(200, json={"owner": "A"})
        if "A-TOKEN" in request.headers.get("authorization", ""):
            return httpx.Response(200, content=b"")       # attacker: empty 200
        return httpx.Response(500, content=b"")           # victim's own read: error

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["cross_user_access"] is False


def test_attacker_cross_read_failing_is_not_idor(tmp_path: Path) -> None:
    # Attacker's cross read errors (empty 500) while the victim reads own fine (empty
    # 200): no successful cross read. (pins r_self_other.status == 200)
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/1"):
            return httpx.Response(200, json={"owner": "A"})
        if "A-TOKEN" in request.headers.get("authorization", ""):
            return httpx.Response(500, content=b"")       # attacker cross read: error
        return httpx.Response(200, content=b"")           # victim own: empty 200

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["cross_user_access"] is False


def test_public_per_id_resource_is_not_idor(tmp_path: Path) -> None:
    # Distinct per-id content readable WITHOUT auth: the attacker is authorized, so even
    # though self sees "the other's" object, it is public, not an IDOR. (pins the anon
    # authz-control read)
    def handle(request: httpx.Request) -> httpx.Response:
        idn = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json={"id": idn, "data": f"public-{idn}"})

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["cross_user_access"] is False
    assert facts["status_anon_other"] == 200
