"""open_redirect_probe: off-domain detection via Location/meta/JS, same-site true-negative."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.open_redirect_probe import (
    FOREIGN_HOST,
    OpenRedirectProbe,
    build_variants,
    extract_targets,
)

_URL = "https://api.test/go"


def _make_target(mode: str) -> httpx.MockTransport:
    """A fake redirector whose 'next' param controls where the browser is sent.

    mode='location' : 302 with Location: <next> (the classic open redirect).
    mode='meta'     : 200 HTML with a <meta http-equiv=refresh url=<next>>.
    mode='js'       : 200 HTML with a JS `location.href = "<next>"`.
    mode='samesite' : always redirects to a FIXED same-site path, ignoring 'next' entirely.
    mode='relative' : 302 to '/'+next as a relative same-site path (never off-domain).
    """

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/go":
            return httpx.Response(404)
        if request.method == "GET":
            nxt = request.url.params.get("next", "")
        else:
            from urllib.parse import parse_qs

            nxt = parse_qs(request.content.decode()).get("next", [""])[0]
        if mode == "location":
            return httpx.Response(302, headers={"location": nxt})
        if mode == "meta":
            body = f'<html><head><meta http-equiv="refresh" content="0; url={nxt}"></head></html>'
            return httpx.Response(200, text=body, headers={"content-type": "text/html"})
        if mode == "js":
            body = f'<html><script>window.location.href = "{nxt}";</script></html>'
            return httpx.Response(200, text=body, headers={"content-type": "text/html"})
        if mode == "samesite":
            return httpx.Response(302, headers={"location": "https://api.test/account"})
        # relative: treat the value as a same-site path, never honouring an absolute host.
        from urllib.parse import urlsplit

        tail = urlsplit(nxt).path or "/"
        return httpx.Response(302, headers={"location": tail})

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path
) -> tuple[OpenRedirectProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return OpenRedirectProbe(http, sessions), guard, ctx


def _args(method: str = "GET") -> dict[str, object]:
    return {"url": _URL, "param": "next", "method": method, "identity": "A"}


def test_location_redirect_confirmed_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("location"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["redirected_offsite"] is True
    assert facts["vector"] == "location"
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_meta_refresh_redirect_confirmed(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("meta"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["redirected_offsite"] is True
    assert facts["vector"] == "meta"


def test_js_redirect_confirmed(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("js"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["redirected_offsite"] is True
    assert facts["vector"] == "js"


def test_fixed_samesite_redirect_is_not_offsite(tmp_path: Path) -> None:
    # Server always redirects to its OWN host, ignoring the input → zero false positive.
    probe, guard, ctx = _env(_make_target("samesite"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["redirected_offsite"] is False
    assert facts["vector"] is None


def test_relative_echo_is_not_offsite(tmp_path: Path) -> None:
    # The value is coerced to a same-site relative path → no foreign host → not a finding.
    probe, guard, ctx = _env(_make_target("relative"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["redirected_offsite"] is False


def test_post_body_injection(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("location"), tmp_path)
    facts = probe.run(_args(method="POST"), guard, ctx).facts
    assert facts["redirected_offsite"] is True


# --- S11-B: opt-in JSON body mode --------------------------------------------


def _recording_location_target(
    reqs: list[tuple[str | None, bytes]]
) -> httpx.MockTransport:
    """A Location redirector recording each request; 'next' read from query/urlencoded/JSON."""

    def handle(request: httpx.Request) -> httpx.Response:
        reqs.append((request.headers.get("content-type"), request.content))
        if request.url.path != "/go":
            return httpx.Response(404)
        if request.method == "GET":
            nxt = request.url.params.get("next", "")
        elif (request.headers.get("content-type") or "").startswith("application/json"):
            nxt = json.loads(request.content or b"{}").get("next", "")
        else:
            from urllib.parse import parse_qs

            nxt = parse_qs(request.content.decode()).get("next", [""])[0]
        return httpx.Response(302, headers={"location": nxt})

    return httpx.MockTransport(handle)


def test_json_body_off_post_is_urlencoded(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_location_target(reqs), tmp_path)
    probe.run({**_args(method="POST"), "extra_params": {"q": "test"}}, guard, ctx)
    assert reqs
    for ct, body in reqs:
        assert ct == "application/x-www-form-urlencoded"
        assert body.startswith(b"q=test&next=")


def test_json_body_on_post_emits_application_json(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_location_target(reqs), tmp_path)
    facts = probe.run(
        {**_args(method="POST"), "extra_params": {"q": "test"}, "json_body": True}, guard, ctx
    ).facts
    assert facts["redirected_offsite"] is True
    assert reqs
    for ct, body in reqs:
        assert ct == "application/json"
        data = json.loads(body)
        assert data["q"] == "test"
        assert "next" in data


def test_json_body_ignored_on_get(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_location_target(reqs), tmp_path)
    facts = probe.run({**_args(method="GET"), "json_body": True}, guard, ctx).facts
    assert facts["redirected_offsite"] is True
    assert reqs
    for ct, body in reqs:
        assert body == b""
        assert ct != "application/json"


def test_out_of_scope_url_is_refused_by_guard(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("location"), tmp_path)
    with pytest.raises(ScopeViolation):
        probe.run({**_args(), "url": "https://evil.test/go"}, guard, ctx)


def test_missing_url_or_param_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("location"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"param": "next"}, guard, ctx)


def test_no_token_in_facts_or_summary(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("location"), tmp_path)
    result = probe.run(_args(), guard, ctx)
    assert "SECRET-TOKEN" not in (repr(result.facts) + result.summary)


def test_extract_targets_compares_host_not_substring() -> None:
    # A path that merely CONTAINS the foreign host as a substring is NOT off-domain.
    from bughunter.tools.http import HttpResponse
    from bughunter.tools.vuln.open_redirect_probe import _target_host

    hr = HttpResponse(
        status=302, reason="Found", headers={"location": "/redir?to=bhx.example"},
        body=b"", url=_URL, location="/redir?to=bhx.example", elapsed_ms=0,
    )
    assert extract_targets(hr) == [("location", "/redir?to=bhx.example")]
    # urlsplit host of a relative path is None, so the substring never fakes an off-domain hit.
    assert _target_host("/redir?to=bhx.example") is None


def test_variants_all_target_the_reserved_host() -> None:
    for _label, value in build_variants():
        assert FOREIGN_HOST in value
        assert "example" in value  # RFC-2606 reserved — never contacted
