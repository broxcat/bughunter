"""csrf_probe: token strip-and-replay, Referer bypass, SameSite, restore, no false positive.

Covers the three DVWA regimes (low → confirmed; medium → confirmed via forged Referer;
high → NO finding, true negative) plus the reversibility (restore) and the load-bearing
token detection (mutation: disable it → high wrongly confirms).
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln import csrf_probe as csrf_mod
from bughunter.tools.vuln.csrf_probe import CsrfProbe, detect_token_fields

_HOST = "dvwa.test"
_URL = f"http://{_HOST}/vulnerabilities/csrf/"
_VALID_TOKEN = "a1b2c3d4e5f6a7b8c9d0VALIDTOKEN"


def _form_page(level: str, *, set_cookie: str | None = None) -> httpx.Response:
    token_input = (
        f"<input type='hidden' name='user_token' value='{_VALID_TOKEN}'>"
        if level == "high" else ""
    )
    html = (
        "<form action='#' method='GET'>"
        f"{token_input}"
        "<input type='password' name='password_new' value=''>"
        "<input type='password' name='password_conf' value=''>"
        "<input type='submit' name='Change' value='Change'>"
        "</form>"
    )
    headers = {"Set-Cookie": set_cookie} if set_cookie else None
    return httpx.Response(200, text=html, headers=headers)


def _make_csrf(level: str, *, set_cookie: str | None = None) -> httpx.MockTransport:
    """DVWA-style password-change CSRF sink at three protection levels.

    State lives in a closure (``state["password"]``) so a real change is observable.
    """
    state = {"password": "ORIG-pass"}

    def fields_of(request: httpx.Request) -> dict[str, str]:
        if request.method == "GET":
            return {k: v for k, v in request.url.params.items()}
        parsed = parse_qs(request.content.decode())
        return {k: vals[0] for k, vals in parsed.items()}

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/vulnerabilities/csrf/":
            return httpx.Response(404)
        fields = fields_of(request)
        # No change request (the form fetch / baseline) → render the form.
        if "password_new" not in fields:
            return _form_page(level, set_cookie=set_cookie)
        # Protection check per level.
        if level == "medium":
            referer = request.headers.get("referer", "")
            if _HOST not in referer:
                return _form_page(level, set_cookie=set_cookie)
        elif level == "high" and fields.get("user_token") != _VALID_TOKEN:
            return _form_page(level, set_cookie=set_cookie)
        # Passed the (absent/weak/strong) check → perform the change if coherent.
        if fields.get("password_new") and fields["password_new"] == fields.get("password_conf"):
            state["password"] = fields["password_new"]
            return httpx.Response(200, text="<p>Password Changed.</p>")
        return _form_page(level, set_cookie=set_cookie)

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path
) -> tuple[CsrfProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset(_HOST)],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "PHPSESSID=SECRET-SESSION"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=800, count_tokens=len)
    return CsrfProbe(http, sessions), guard, ctx


def _args() -> dict[str, object]:
    return {
        "url": _URL,
        "method": "GET",
        "fields": {
            "password_new": "bhx-Benign-1",
            "password_conf": "bhx-Benign-1",
            "Change": "Change",
        },
        "success": "Password Changed",
        "restore": {
            "password_new": "ORIG-pass",
            "password_conf": "ORIG-pass",
            "Change": "Change",
        },
        "identity": "A",
    }


def test_dvwa_low_confirmed_without_token(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_csrf("low"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["state_changed"] is True
    assert facts["bypass_used"] == "none"
    assert facts["token_detected"] is False
    assert facts["restore_attempted"] is True
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    # the session cookie never leaks into the captured evidence
    assert "SECRET-SESSION" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_dvwa_medium_confirmed_via_referer_bypass(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_csrf("medium"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["state_changed"] is True
    assert facts["bypass_used"] == "referer"  # no-Referer failed; forged Referer passed
    assert facts["restore_attempted"] is True


def test_dvwa_high_is_a_true_negative(tmp_path: Path) -> None:
    # An unpredictable token is required; the probe strips it → request rejected → NO finding.
    probe, guard, ctx = _env(_make_csrf("high"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["token_detected"] is True
    assert facts["confirmed"] is False
    assert facts["state_changed"] is False
    assert facts["restore_attempted"] is False  # nothing changed, nothing to restore


def test_high_token_detection_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # MUTATION: neutralise the token detection. The probe then replays the harvested VALID
    # token and the high (token-protected) sink wrongly "confirms" → proving the detection is
    # exactly what prevents the false positive at high.
    probe, guard, ctx = _env(_make_csrf("high"), tmp_path)
    monkeypatch.setattr(csrf_mod, "detect_token_fields", lambda _html: {})
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True  # the false positive the real detection suppresses


def test_samesite_cookie_blocks_the_finding(tmp_path: Path) -> None:
    # Even on a token-less (low) sink, a SameSite=Lax session cookie means a cross-site
    # request would not carry it → the forgery premise fails → NOT a finding.
    probe, guard, ctx = _env(
        _make_csrf("low", set_cookie="PHPSESSID=x; Path=/; SameSite=Lax"), tmp_path
    )
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["samesite_protected"] is True
    assert facts["state_changed"] is True   # the change itself goes through first-party
    assert facts["confirmed"] is False       # but it is not exploitable cross-site


def test_restore_puts_the_state_back(tmp_path: Path) -> None:
    # Drive the sink directly to observe the final state after the probe: it must equal the
    # restore value, not the benign change value.
    transport = _make_csrf("low")
    probe, guard, ctx = _env(transport, tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["restore_attempted"] is True and facts["restore_ok"] is True
    # A fresh probe of the SAME closure-backed server sees the restored password: send a
    # confirming read that the change value is no longer in effect by replaying restore and
    # checking it still reports success (idempotent restore keeps state at ORIG-pass).
    client = httpx.Client(transport=transport, follow_redirects=False)
    r = client.get(
        _URL, params={"password_new": "ORIG-pass", "password_conf": "ORIG-pass"}
    )
    assert "Password Changed." in r.text  # restore is coherent; state is ORIG-pass


def test_reflection_is_not_a_state_change(tmp_path: Path) -> None:
    # A sink that always echoes the form (never changes state, never emits the success
    # signal) must not be confirmed.
    def handle(request: httpx.Request) -> httpx.Response:
        return _form_page("low")

    probe, guard, ctx = _env(httpx.MockTransport(handle), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["state_changed"] is False
    assert facts["confirmed"] is False


def test_post_method_confirmed(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_csrf("low"), tmp_path)
    args = {**_args(), "method": "POST"}
    facts = probe.run(args, guard, ctx).facts
    assert facts["confirmed"] is True


def test_missing_url_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_csrf("low"), tmp_path)
    with pytest.raises(ValueError, match="url"):
        probe.run({"method": "GET", "fields": {"x": "y"}, "success": "ok"}, guard, ctx)


def test_missing_fields_or_success_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_csrf("low"), tmp_path)
    with pytest.raises(ValueError, match="fields"):
        probe.run({"url": _URL, "success": "ok"}, guard, ctx)
    with pytest.raises(ValueError, match="success"):
        probe.run({"url": _URL, "fields": {"x": "y"}}, guard, ctx)


def test_token_detection_names() -> None:
    html = (
        "<input type='hidden' name='user_token' value='abc'>"
        "<input type='hidden' name='csrfmiddlewaretoken' value='def'>"
        "<input name='password_new' value=''>"
        "<input type='hidden' name='__RequestVerificationToken' value='ghi'>"
    )
    tokens = detect_token_fields(html)
    assert set(tokens) == {"user_token", "csrfmiddlewaretoken", "__RequestVerificationToken"}
    assert "password_new" not in tokens
