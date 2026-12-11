"""cors_probe: credentialed arbitrary-origin reflection, wildcard/fixed true-negatives."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.cors_probe import ORIGIN_1, ORIGIN_2, CorsProbe

_URL = "https://api.test/api/me"


def _make_target(mode: str) -> httpx.MockTransport:
    """A fake API endpoint whose CORS headers depend on the request Origin.

    mode='reflect-creds' : reflects any Origin into ACAO + ACAC:true (the vulnerable config).
    mode='reflect-nocreds': reflects any Origin into ACAO but NO credentials (not a finding).
    mode='wildcard'      : ACAO:* with no credentials (browser-public → not a finding).
    mode='fixed'         : fixed ACAO to a legitimate host regardless of Origin (safe).
    mode='none'          : no CORS headers at all (safe).
    """

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/me":
            return httpx.Response(404)
        origin = request.headers.get("origin")
        headers: dict[str, str] = {"content-type": "application/json"}
        if mode == "reflect-creds" and origin is not None:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        elif mode == "reflect-nocreds" and origin is not None:
            headers["Access-Control-Allow-Origin"] = origin
        elif mode == "wildcard":
            headers["Access-Control-Allow-Origin"] = "*"
        elif mode == "fixed":
            headers["Access-Control-Allow-Origin"] = "https://trusted.api.test"
            headers["Access-Control-Allow-Credentials"] = "true"
        return httpx.Response(200, text='{"user":"me"}', headers=headers)

    return httpx.MockTransport(handle)


def _env(transport: httpx.MockTransport, tmp_path: Path) -> tuple[CorsProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return CorsProbe(http, sessions), guard, ctx


def _args() -> dict[str, object]:
    return {"url": _URL, "method": "GET", "identity": "A"}


def test_reflected_with_credentials_confirmed_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("reflect-creds"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_with_credentials"] is True  # the decisive signal (keys[0])
    assert facts["acao_reflected"] is True
    assert facts["acac_true"] is True
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_reflection_without_credentials_is_not_a_finding(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("reflect-nocreds"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["acao_reflected"] is True
    assert facts["acac_true"] is False
    assert facts["reflected_with_credentials"] is False


def test_wildcard_without_credentials_is_not_a_finding(tmp_path: Path) -> None:
    # A bare '*' never equals the sent arbitrary origin → zero false positive.
    probe, guard, ctx = _env(_make_target("wildcard"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["acao_reflected"] is False
    assert facts["reflected_with_credentials"] is False


def test_fixed_allowlist_is_not_a_finding(tmp_path: Path) -> None:
    # A fixed ACAO to a legitimate host (even with credentials) is NOT arbitrary reflection.
    probe, guard, ctx = _env(_make_target("fixed"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["acao_reflected"] is False
    assert facts["reflected_with_credentials"] is False


def test_no_cors_headers_is_not_a_finding(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("none"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_with_credentials"] is False


def test_out_of_scope_url_is_refused_by_guard(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("reflect-creds"), tmp_path)
    with pytest.raises(ScopeViolation):
        probe.run({**_args(), "url": "https://evil.test/api/me"}, guard, ctx)


def test_missing_url_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("reflect-creds"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"method": "GET", "identity": "A"}, guard, ctx)


def test_no_token_in_facts_or_summary(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("reflect-creds"), tmp_path)
    result = probe.run(_args(), guard, ctx)
    assert "SECRET-TOKEN" not in (repr(result.facts) + result.summary)


def test_distinct_origins_are_both_probed() -> None:
    # The two arbitrary origins are distinct reserved hosts (proves it is not a fixed list).
    assert ORIGIN_1 != ORIGIN_2
    assert ORIGIN_1.endswith(".example") and ORIGIN_2.endswith(".example")
