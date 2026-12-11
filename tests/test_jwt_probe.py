"""jwt_probe: alg-none/sig-break acceptance, verifying + token-ignoring true-negatives, no leak."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.jwt_probe import JwtProbe, build_variants, extract_jwt

_URL = "https://api.test/api/me"
# A realistic HS256 JWT. header={"alg":"HS256"}, payload={"sub":"a"}; the signature segment is
# the secret we must never leak. ("eyJ" in a test file is fine per the contract.)
_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.SIGSEGMENTSECRET0123"
_SIG = "SIGSEGMENTSECRET0123"


def _make_target(mode: str) -> httpx.MockTransport:
    """A fake authenticated endpoint whose acceptance of a bearer depends on ``mode``.

    mode='noverify': 200 whenever ANY Authorization bearer is present, 401 otherwise (the vuln:
                     no signature verification).
    mode='verify'  : 200 only when the bearer EXACTLY equals the valid token, else 401 (safe).
    mode='ignore'  : 200 for everything, even with NO Authorization (keys off a cookie / ignores
                     the token — a documented false positive the no-token control must catch).
    """

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/me":
            return httpx.Response(404)
        auth = request.headers.get("authorization")
        if mode == "noverify":
            ok = bool(auth) and auth.lower().startswith("bearer ")
            return httpx.Response(200 if ok else 401, text='{"user":"a"}' if ok else "no")
        if mode == "verify":
            return httpx.Response(200 if auth == f"Bearer {_JWT}" else 401)
        if mode == "ignore":
            return httpx.Response(200, text='{"user":"a"}')
        return httpx.Response(401)

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path
) -> tuple[JwtProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(
        Identity("A", {"Authorization": f"Bearer {_JWT}", "Cookie": "session=SECRET-TOKEN"})
    )
    sessions.set(Identity("B", {"Cookie": "session=plain-not-a-jwt"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return JwtProbe(http, sessions), guard, ctx


def _args(identity: str = "A") -> dict[str, object]:
    return {"url": _URL, "method": "GET", "identity": identity}


def test_signature_not_verified_confirmed_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("noverify"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["accepted"] is True  # the decisive signal (keys[0])
    assert facts["variant_used"] == "alg-none"  # first broken variant accepted
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    blob = Path(facts["response_ref"]).read_text(encoding="utf-8")
    assert _SIG not in blob and "SECRET-TOKEN" not in blob


def test_verifying_endpoint_is_not_a_finding(tmp_path: Path) -> None:
    # Signature is enforced: every broken variant is rejected → accepted False.
    probe, guard, ctx = _env(_make_target("verify"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["accepted"] is False
    assert facts["variant_used"] is None


def test_token_ignoring_endpoint_is_not_a_finding(tmp_path: Path) -> None:
    # 200 even with NO Authorization → the no-token control fails → accepted False (no FP).
    probe, guard, ctx = _env(_make_target("ignore"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["accepted"] is False


def test_no_jwt_on_identity_returns_cleanly(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("noverify"), tmp_path)
    facts = probe.run(_args(identity="B"), guard, ctx).facts
    assert facts["accepted"] is False
    assert facts["captured"] is False


def test_out_of_scope_url_is_refused_by_guard(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("noverify"), tmp_path)
    with pytest.raises(ScopeViolation):
        probe.run({**_args(), "url": "https://evil.test/api/me"}, guard, ctx)


def test_missing_identity_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("noverify"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"url": _URL, "method": "GET"}, guard, ctx)


def test_missing_url_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("noverify"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"identity": "A"}, guard, ctx)


def test_no_token_or_signature_in_facts_or_summary(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("noverify"), tmp_path)
    result = probe.run(_args(), guard, ctx)
    blob = repr(result.facts) + result.summary
    assert _SIG not in blob
    assert _JWT not in blob
    assert "SECRET-TOKEN" not in blob


def test_variants_leave_payload_unchanged() -> None:
    header_b64, payload_b64, sig_b64 = _JWT.split(".")
    variants = build_variants(header_b64, payload_b64, sig_b64)
    labels = [label for label, _tok in variants]
    assert labels == ["alg-none", "sig-stripped", "sig-altered"]
    for _label, token in variants:
        # The payload segment is identical in every variant; no signature is a real one.
        assert token.split(".")[1] == payload_b64
    assert _SIG not in "".join(tok for _label, tok in variants)


def test_extract_prefers_authorization_bearer() -> None:
    assert extract_jwt({"Authorization": f"Bearer {_JWT}"}) == _JWT
    assert extract_jwt({"Cookie": "session=plain-not-a-jwt"}) is None
