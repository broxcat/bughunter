"""xss_probe: un-escaped-reflection detection, escaped/JSON/stripped exclusion, escalation.

The load-bearing decision is ``contains_unescaped``: it counts only the VERBATIM
angle-bracketed marker, never an entity-encoded (`&lt;`/`&gt;`) one. ``test_unescaped_
detection_is_load_bearing`` pins that by monkeypatching in a mutant that entity-decodes first
and showing the escaped-everywhere server then produces a FALSE finding — i.e. the real
function is what prevents the false positive.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

import bughunter.tools.vuln.xss_probe as xss_mod
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.xss_probe import XssProbe, build_variants, contains_unescaped

_URL = "https://api.test/search"


def _dvwa_xss(value: str, level: str) -> str:
    """Emulate DVWA-style reflected-XSS output filters."""
    if level in ("low", "stripped", "escaped", "json"):
        return value  # transformation handled by the caller (context/encoding)
    if level == "medium":  # str_replace('<script>', '', ...) — case-sensitive, script-only
        return value.replace("<script>", "").replace("</script>", "")
    # high: aggressively strip any tag WITHOUT an '=' attribute (bare tags), case-insensitive;
    # an event-handler tag (which carries '=') survives, as on DVWA-high-style filters.
    return re.sub(r"<[^>=]*>", "", value)


def _make_xss(level: str) -> httpx.MockTransport:
    """A fake search endpoint whose 'q' param is reflected into an HTML page."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/search":
            return httpx.Response(404)
        if request.method == "GET":
            value = request.url.params.get("q", "")
        else:
            value = parse_qs(request.content.decode()).get("q", [""])[0]
        ctype = "text/html; charset=utf-8"
        if level == "escaped":  # correct output encoding — the defence working
            shown = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        elif level == "stripped":  # '<' '>' removed entirely — nonce text only, no breakout
            shown = value.replace("<", "").replace(">", "")
        elif level == "json":  # reflected, but NOT a rendered-HTML context
            shown, ctype = value, "application/json"
        else:
            shown = _dvwa_xss(value, level)
        body = f"<html><body><p>results for {shown}</p></body></html>"
        return httpx.Response(200, text=body, headers={"content-type": ctype})

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path
) -> tuple[XssProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return XssProbe(http, sessions), guard, ctx


def _args(method: str = "GET") -> dict[str, object]:
    return {"url": _URL, "param": "q", "method": method, "identity": "A"}


def test_low_confirmed_via_raw_marker_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_xss("low"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_unescaped"] is True
    assert facts["variant_used"] == "raw"  # simplest variant works on an unfiltered sink
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    # the session cookie never leaks into the captured evidence
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_medium_confirmed_non_script_marker(tmp_path: Path) -> None:
    # medium strips the literal <script>; a benign non-script tag still reflects un-escaped.
    probe, guard, ctx = _env(_make_xss("medium"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_unescaped"] is True


def test_high_confirmed_via_event_handler_variant(tmp_path: Path) -> None:
    # high strips bare tags (no '='); only an event-handler tag survives (echelonnement).
    probe, guard, ctx = _env(_make_xss("high"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_unescaped"] is True
    assert facts["variant_used"] in ("img-onerror", "svg-onload")


def test_escaped_reflection_is_not_a_finding(tmp_path: Path) -> None:
    # The marker comes back entity-encoded (&lt;/&gt;): the encoding works → inert → NO finding.
    probe, guard, ctx = _env(_make_xss("escaped"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_unescaped"] is False
    assert facts["reflected_escaped"] is True
    assert facts["variant_used"] is None


def test_json_context_is_excluded(tmp_path: Path) -> None:
    # Reflected verbatim but in application/json — not browser-rendered as HTML → NO finding.
    probe, guard, ctx = _env(_make_xss("json"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_unescaped"] is False


def test_stripped_metacharacters_is_not_a_finding(tmp_path: Path) -> None:
    # Only the nonce text reflects; '<' '>' are removed → no breakout → NO finding.
    probe, guard, ctx = _env(_make_xss("stripped"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["reflected_unescaped"] is False


def test_post_body_injection(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_xss("low"), tmp_path)
    facts = probe.run(_args(method="POST"), guard, ctx).facts
    assert facts["reflected_unescaped"] is True


# --- S11-B: opt-in JSON body mode --------------------------------------------


def _recording_xss(reqs: list[tuple[str | None, bytes]]) -> httpx.MockTransport:
    """A low-level reflecting search endpoint recording each request; 'q' read JSON-aware."""

    def handle(request: httpx.Request) -> httpx.Response:
        reqs.append((request.headers.get("content-type"), request.content))
        if request.url.path != "/search":
            return httpx.Response(404)
        if request.method == "GET":
            value = request.url.params.get("q", "")
        elif (request.headers.get("content-type") or "").startswith("application/json"):
            value = json.loads(request.content or b"{}").get("q", "")
        else:
            value = parse_qs(request.content.decode()).get("q", [""])[0]
        body = f"<html><body><p>results for {value}</p></body></html>"
        return httpx.Response(200, text=body, headers={"content-type": "text/html; charset=utf-8"})

    return httpx.MockTransport(handle)


def test_json_body_off_post_is_urlencoded(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_xss(reqs), tmp_path)
    probe.run({**_args(method="POST"), "extra_params": {"s": "test"}}, guard, ctx)
    assert reqs
    for ct, body in reqs:
        assert ct == "application/x-www-form-urlencoded"
        assert body.startswith(b"s=test&q=")


def test_json_body_on_post_emits_application_json(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_xss(reqs), tmp_path)
    facts = probe.run(
        {**_args(method="POST"), "extra_params": {"s": "test"}, "json_body": True}, guard, ctx
    ).facts
    assert facts["reflected_unescaped"] is True
    assert reqs
    for ct, body in reqs:
        assert ct == "application/json"
        data = json.loads(body)
        assert data["s"] == "test"
        assert "q" in data


def test_json_body_ignored_on_get(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_xss(reqs), tmp_path)
    facts = probe.run({**_args(method="GET"), "json_body": True}, guard, ctx).facts
    assert facts["reflected_unescaped"] is True
    assert reqs
    for ct, body in reqs:
        assert body == b""
        assert ct != "application/json"


def _submit_gated_target() -> httpx.MockTransport:
    """Reflects un-escaped only when the co-required 'Submit' field is present."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/search":
            return httpx.Response(404)
        params = dict(request.url.params)
        if "Submit" not in params:
            return httpx.Response(200, text="<html>form</html>",
                                  headers={"content-type": "text/html"})
        body = f"<html><p>results for {params.get('q', '')}</p></html>"
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def test_extra_params_reach_a_co_required_field_sink(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_submit_gated_target(), tmp_path)
    facts = probe.run({**_args(), "extra_params": {"Submit": "Submit"}}, guard, ctx).facts
    assert facts["reflected_unescaped"] is True


def test_missing_url_or_param_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_xss("low"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"param": "q"}, guard, ctx)


def test_unescaped_detection_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Mutation test ("test des tests"): if `contains_unescaped` wrongly accepted the
    # entity-encoded marker (&lt;/&gt;) as un-escaped, the ESCAPED server would produce a
    # FALSE finding. Replacing the real detector with that mutant must flip escaped → confirmed
    # — proving the real function is exactly what prevents the false positive.
    probe, guard, ctx = _env(_make_xss("escaped"), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["reflected_unescaped"] is False  # real: safe

    def _mutant(body: str, needle: str) -> bool:
        decoded = (
            body.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
        )
        return needle in decoded  # BROKEN: counts escaped reflection as a breakout

    monkeypatch.setattr(xss_mod, "contains_unescaped", _mutant)
    probe2, guard2, ctx2 = _env(_make_xss("escaped"), tmp_path)
    assert probe2.run(_args(), guard2, ctx2).facts["reflected_unescaped"] is True  # false +


def test_contains_unescaped_rejects_entities() -> None:
    # Direct contract: the verbatim tag counts; its entity-encoded form does not.
    assert contains_unescaped("x <bhx1> y", "<bhx1>") is True
    assert contains_unescaped("x &lt;bhx1&gt; y", "<bhx1>") is False


def test_build_variants_are_benign_and_carry_metacharacters() -> None:
    variants = build_variants("bhx1234")
    labels = [label for label, _, _ in variants]
    assert labels == ["raw", "attr", "case", "img-onerror", "svg-onload"]
    for _label, payload, needle in variants:
        assert "<" in needle and ">" in needle  # the breakout proof carries metacharacters
        assert "bhx1234" in payload.lower()      # unique nonce in every payload
        assert "<script" not in payload.lower()  # never a script tag
