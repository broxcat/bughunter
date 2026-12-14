"""cmdi_probe: execution detection, reflection/WAF exclusion, escalation, no token leak."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.cmdi_probe import CmdiProbe, compute_markers

_URL = "https://api.test/ping"


def _make_target(
    *, blocked: frozenset[str] = frozenset(), mode: str = "vuln"
) -> httpx.MockTransport:
    """A fake endpoint whose 'host' param reaches a shell.

    mode='vuln'   : runs the value in a shell (computes $((A*B))); ``blocked`` separators
                    are rejected by a WAF (403) before execution.
    mode='reflect': echoes the value back verbatim but NEVER runs it (no computation).
    mode='error'  : returns an identical 500 to everything (error/WAF page, no product).
    """

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/ping":
            return httpx.Response(404)
        if request.method == "GET":
            value = request.url.params.get("host", "")
        else:
            value = parse_qs(request.content.decode()).get("host", [""])[0]
        if mode == "reflect":
            return httpx.Response(200, text=f"PING {value}")
        if mode == "error":
            return httpx.Response(500, text="internal server error")
        if any(sep in value for sep in blocked):
            return httpx.Response(403, text="request blocked by WAF")
        products = compute_markers(value)  # what a real shell would output
        if products:
            return httpx.Response(200, text="PING output\n" + "\n".join(products))
        return httpx.Response(200, text=f"PING {value}")

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path
) -> tuple[CmdiProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        # High rps: the probe fires a baseline + up to 7 separators back-to-back.
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return CmdiProbe(http, sessions), guard, ctx


def _args(method: str = "GET") -> dict[str, object]:
    return {"url": _URL, "param": "host", "method": method, "identity": "A"}


def test_execution_detected_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is True
    assert facts["computed_marker_present"] is True
    assert facts["captured"] is True
    assert facts["separator_used"] == ";"  # first separator works on an unfiltered sink
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    # the session cookie never leaks into the captured evidence
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_reflection_only_is_not_execution(tmp_path: Path) -> None:
    # The value is echoed (the EXPRESSION appears) but never computed → not RCE.
    probe, guard, ctx = _env(_make_target(mode="reflect"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is False
    assert facts["computed_marker_present"] is False
    assert facts["separator_used"] is None


def test_waf_block_is_not_execution(tmp_path: Path) -> None:
    # Every separator is blocked → 403, no computed product → no execution proven.
    all_seps = frozenset({";", "|", "&", "\n", "$(", "`"})
    probe, guard, ctx = _env(_make_target(blocked=all_seps), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is False


def test_error_page_is_not_execution(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(mode="error"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is False


def test_separator_escalation_finds_the_unfiltered_one(tmp_path: Path) -> None:
    # ';' and '&'/'&&' are filtered (DVWA-medium style) but '|' is not: the probe must
    # keep going and confirm via '|' (echelonnement).
    probe, guard, ctx = _env(_make_target(blocked=frozenset({";", "&"})), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is True
    assert facts["separator_used"] == "|"


def test_post_body_injection(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    facts = probe.run(_args(method="POST"), guard, ctx).facts
    assert facts["executed"] is True


# --- S11-B: opt-in JSON body mode --------------------------------------------


def _recording_target(reqs: list[tuple[str | None, bytes]]) -> httpx.MockTransport:
    """The vuln shell endpoint recording each request; 'host' read JSON-aware."""

    def handle(request: httpx.Request) -> httpx.Response:
        reqs.append((request.headers.get("content-type"), request.content))
        if request.url.path != "/ping":
            return httpx.Response(404)
        if request.method == "GET":
            value = request.url.params.get("host", "")
        elif (request.headers.get("content-type") or "").startswith("application/json"):
            value = json.loads(request.content or b"{}").get("host", "")
        else:
            value = parse_qs(request.content.decode()).get("host", [""])[0]
        products = compute_markers(value)
        if products:
            return httpx.Response(200, text="PING output\n" + "\n".join(products))
        return httpx.Response(200, text=f"PING {value}")

    return httpx.MockTransport(handle)


def test_json_body_off_post_is_urlencoded(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_target(reqs), tmp_path)
    probe.run({**_args(method="POST"), "extra_params": {"Submit": "test"}}, guard, ctx)
    assert reqs
    for ct, body in reqs:
        assert ct == "application/x-www-form-urlencoded"
        assert body.startswith(b"Submit=test&host=")


def test_json_body_on_post_emits_application_json(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_target(reqs), tmp_path)
    facts = probe.run(
        {**_args(method="POST"), "extra_params": {"Submit": "test"}, "json_body": True}, guard, ctx
    ).facts
    assert facts["executed"] is True
    assert reqs
    for ct, body in reqs:
        assert ct == "application/json"
        data = json.loads(body)
        assert data["Submit"] == "test"
        assert "host" in data


def test_json_body_ignored_on_get(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_target(reqs), tmp_path)
    facts = probe.run({**_args(method="GET"), "json_body": True}, guard, ctx).facts
    assert facts["executed"] is True
    assert reqs
    for ct, body in reqs:
        assert body == b""
        assert ct != "application/json"


def _submit_gated_target() -> httpx.MockTransport:
    """Executes only when the co-required 'Submit' field is present (on ANY request)."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/ping":
            return httpx.Response(404)
        params = dict(request.url.params)
        if "Submit" not in params:
            return httpx.Response(200, text="form page")
        value = params.get("host", "")
        products = compute_markers(value)
        return httpx.Response(200, text="PING\n" + "\n".join(products) if products else "PING")

    return httpx.MockTransport(handle)


def test_extra_params_reach_a_co_required_field_sink(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_submit_gated_target(), tmp_path)
    facts = probe.run({**_args(), "extra_params": {"Submit": "Submit"}}, guard, ctx).facts
    assert facts["executed"] is True


def test_without_extra_params_a_gated_sink_is_missed(tmp_path: Path) -> None:
    # No co-field -> the handler never runs -> no execution proven (the bug being fixed).
    probe, guard, ctx = _env(_submit_gated_target(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is False


def _dvwa_filter(value: str, level: str) -> str:
    """Emulate DVWA's command-injection blacklists."""
    if level == "low":
        return value
    if level == "medium":  # str_replace(['&&', ';'], '')
        return value.replace("&&", "").replace(";", "")
    # high: strips the blacklist; a BARE '|' (no trailing space) survives, as does newline.
    for s in ("&&", "||", "| ", "&", ";", "$", "(", ")", "`"):
        value = value.replace(s, "")
    return value


def _make_dvwa(level: str) -> httpx.MockTransport:
    """A sink that runs `ping -c1 <host>` through a shell after a DVWA-level filter."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/ping":
            return httpx.Response(404)
        filtered = _dvwa_filter(request.url.params.get("host", ""), level)
        products = compute_markers(filtered)  # what the shell would compute post-filter
        if products:
            return httpx.Response(200, text="PING\n" + "\n".join(products))
        return httpx.Response(200, text=f"PING {filtered}")

    return httpx.MockTransport(handle)


def test_dvwa_low_confirmed_via_arith(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_dvwa("low"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is True
    assert facts["marker_form"] == "arith"


def test_dvwa_high_requires_the_dollar_free_expr_marker(tmp_path: Path) -> None:
    # DVWA high strips $ ( ) ; & ` || -> echo-arith can never compute. Confirmation is only
    # possible with the $()-free expr form through a surviving separator (bare | / newline).
    probe, guard, ctx = _env(_make_dvwa("high"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["executed"] is True
    assert facts["marker_form"] in ("expr", "expr-split")
    assert facts["separator_used"] in ("|", "newline")


def _submit_required_404_target() -> httpx.MockTransport:
    """Returns 404 for ANY request missing the co-field; executes only when it is present."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/ping":
            return httpx.Response(404)
        params = dict(request.url.params)
        if "Submit" not in params:
            return httpx.Response(404, text="not found")
        products = compute_markers(params.get("host", ""))
        return httpx.Response(200, text="PING\n" + "\n".join(products) if products else "PING")

    return httpx.MockTransport(handle)


def test_baseline_also_carries_extra_params(tmp_path: Path) -> None:
    # Pins that the BASELINE request includes extra_params: with the co-field it reaches the
    # handler (baseline=200); drop extra from the baseline call only and baseline would 404.
    probe, guard, ctx = _env(_submit_required_404_target(), tmp_path)
    facts = probe.run({**_args(), "extra_params": {"Submit": "Submit"}}, guard, ctx).facts
    assert facts["executed"] is True
    assert "baseline=200" in facts["diff"]


def test_injected_param_in_extra_params_is_not_doubled(tmp_path: Path) -> None:
    # If an operator also lists the injected param in extra_params, the injected value wins
    # and is sent once (no confusing double-send); execution is still proven.
    probe, guard, ctx = _env(_make_target(), tmp_path)
    facts = probe.run({**_args(), "extra_params": {"host": "ignored"}}, guard, ctx).facts
    assert facts["executed"] is True


def test_missing_url_or_param_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target(), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"param": "host"}, guard, ctx)


def test_marker_is_never_in_the_payload(tmp_path: Path) -> None:
    # Structural guarantee: compute_markers extracts the product, and the product string is
    # never a substring of the expression text it was computed from.
    for expr in ("echo $((1234*5678))", "x$(echo $((9999*9999)))"):
        for product in compute_markers(expr):
            assert product not in expr
