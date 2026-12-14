"""ssti_probe: evaluation detection, reflection exclusion, engine escalation, no token leak."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.ssti_probe import (
    MARKER,
    SstiProbe,
    build_variants,
    evaluate_template,
)

_URL = "https://api.test/greet"


def _make_target(
    *, engines: frozenset[str] | None = None, mode: str = "vuln"
) -> httpx.MockTransport:
    """A fake greeting endpoint whose 'name' param reaches a template engine.

    mode='vuln'   : renders the value through a template engine; only ``engines`` (by label)
                    are evaluated (None => all). A non-matching delimiter is echoed verbatim.
    mode='reflect': echoes the value back verbatim but NEVER evaluates it (no computation).
    mode='error'  : identical 500 to everything (no product in the body).
    """

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/greet":
            return httpx.Response(404)
        if request.method == "GET":
            value = request.url.params.get("name", "")
        else:
            value = parse_qs(request.content.decode()).get("name", [""])[0]
        if mode == "reflect":
            return httpx.Response(200, text=f"Hello {value}")
        if mode == "error":
            return httpx.Response(500, text="internal server error")
        products = _render(value, engines)
        if products:
            return httpx.Response(200, text="Hello " + " ".join(products))
        return httpx.Response(200, text=f"Hello {value}")

    return httpx.MockTransport(handle)


_DELIMS = {
    "jinja": ("{{", "}}"),
    "freemarker": ("${", "}"),
    "ruby": ("#{", "}"),
    "thymeleaf": ("*{", "}"),
    "razor": ("@(", ")"),
}


def _render(value: str, engines: frozenset[str] | None) -> list[str]:
    """Emulate a single template engine: only evaluate delimiters of the allowed labels."""
    if engines is None:
        return evaluate_template(value)
    out: list[str] = []
    for label in engines:
        open_d, close_d = _DELIMS[label]
        if value.startswith(open_d) and value.endswith(close_d):
            out += evaluate_template(value)
    return out


def _env(transport: httpx.MockTransport, tmp_path: Path) -> tuple[SstiProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return SstiProbe(http, sessions), guard, ctx


def _args(method: str = "GET") -> dict[str, object]:
    return {"url": _URL, "param": "name", "method": method, "identity": "A"}


def test_evaluation_detected_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["evaluated"] is True
    assert facts["variant_used"] == "jinja"  # first engine confirms on an unfiltered sink
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    # the session cookie never leaks into the captured evidence
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_reflection_only_is_not_evaluation(tmp_path: Path) -> None:
    # The value (the EXPRESSION) is echoed but never evaluated → not SSTI.
    probe, guard, ctx = _env(_make_target(mode="reflect"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["evaluated"] is False
    assert facts["variant_used"] is None


def test_error_page_is_not_evaluation(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(mode="error"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["evaluated"] is False


def test_engine_escalation_finds_non_jinja_engine(tmp_path: Path) -> None:
    # Only FreeMarker-style ${...} is evaluated: the probe must keep going past jinja and
    # confirm via the freemarker variant (echelonnement).
    probe, guard, ctx = _env(_make_target(engines=frozenset({"freemarker"})), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["evaluated"] is True
    assert facts["variant_used"] == "freemarker"


def test_post_body_injection(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    facts = probe.run(_args(method="POST"), guard, ctx).facts
    assert facts["evaluated"] is True


def test_out_of_scope_url_is_refused_by_guard(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    with pytest.raises(ScopeViolation):
        probe.run({**_args(), "url": "https://evil.test/greet"}, guard, ctx)


def test_missing_url_or_param_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"param": "name"}, guard, ctx)


def test_no_token_in_facts_or_summary(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    result = probe.run(_args(), guard, ctx)
    blob = repr(result.facts) + result.summary
    assert "SECRET-TOKEN" not in blob
    # the marker product is a computed number, not a payload — but the raw expression text
    # must never surface in facts/summary either.
    assert "1337*7331" not in blob


def test_marker_is_never_in_a_payload() -> None:
    # Structural guarantee: the computed product is never a substring of any expression sent.
    for _label, payload in build_variants():
        assert MARKER not in payload
    assert MARKER == "9801547"


def _recording_target(
    reqs: list[tuple[str | None, bytes]], *, engines: frozenset[str] | None = None
) -> httpx.MockTransport:
    """A vuln greeting endpoint that records every request and reads 'name' from query,
    urlencoded body OR JSON body, so the SAME decision holds across encodings (I577)."""

    def handle(request: httpx.Request) -> httpx.Response:
        reqs.append((request.headers.get("content-type"), request.content))
        if request.url.path != "/greet":
            return httpx.Response(404)
        if request.method == "GET":
            value = request.url.params.get("name", "")
        elif (request.headers.get("content-type") or "").startswith("application/json"):
            value = json.loads(request.content or b"{}").get("name", "")
        else:
            value = parse_qs(request.content.decode()).get("name", [""])[0]
        products = _render(value, engines)
        if products:
            return httpx.Response(200, text="Hello " + " ".join(products))
        return httpx.Response(200, text=f"Hello {value}")

    return httpx.MockTransport(handle)


def test_json_body_off_post_is_urlencoded(tmp_path: Path) -> None:
    # Default OFF: a POST stays byte-for-byte urlencoded (I576).
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_target(reqs), tmp_path)
    probe.run({**_args(method="POST"), "extra_params": {"q": "test"}}, guard, ctx)
    assert reqs
    for ct, body in reqs:
        assert ct == "application/x-www-form-urlencoded"
        assert body.startswith(b"q=test&name=")  # extra first, injected param last


def test_json_body_on_post_emits_application_json(tmp_path: Path) -> None:
    # json_body=True on POST => application/json {**extra, param: value}, SAME decision (I575/I577).
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_target(reqs), tmp_path)
    facts = probe.run(
        {**_args(method="POST"), "extra_params": {"q": "test"}, "json_body": True}, guard, ctx
    ).facts
    assert facts["evaluated"] is True
    assert facts["variant_used"] == "jinja"
    assert reqs
    for ct, body in reqs:
        assert ct == "application/json"
        data = json.loads(body)
        assert data["q"] == "test"
        assert "name" in data  # the injected param is a top-level JSON field


def test_json_body_ignored_on_get(tmp_path: Path) -> None:
    # json_body=True is ignored on a GET: the query-injection path is unchanged.
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_target(reqs), tmp_path)
    facts = probe.run({**_args(method="GET"), "json_body": True}, guard, ctx).facts
    assert facts["evaluated"] is True
    assert reqs
    for ct, body in reqs:
        assert body == b""
        assert ct != "application/json"


def test_variants_are_benign_integer_arithmetic_only() -> None:
    # No code gadget of any kind in the emitted payloads.
    forbidden = ("__", "config", "self", "lipsum", "cycler", "exec", "eval",
                 "system", "getclass", "popen", "subprocess")
    for _label, payload in build_variants():
        low = payload.lower()
        for bad in forbidden:
            assert bad not in low, (payload, bad)
