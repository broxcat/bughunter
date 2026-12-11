"""nosqli_probe: reproducible boolean differential (query + body), literal/flaky true-negatives."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.nosqli_probe import NosqliProbe

_URL = "https://api.test/users"
_ROWS = b'[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5}]'  # a WIDE result set ($ne)
_EMPTY = b"[]"  # an EMPTY set ($eq on a non-matching marker)


def _query_op(request: httpx.Request, param: str) -> str | None:
    params = request.url.params
    if f"{param}[$ne]" in params:
        return "ne"
    if f"{param}[$eq]" in params:
        return "eq"
    return None


def _body_op(request: httpx.Request, param: str) -> str | None:
    data = json.loads(request.content.decode())
    value = data.get(param)
    if isinstance(value, dict):
        if "$ne" in value:
            return "ne"
        if "$eq" in value:
            return "eq"
    return None


def _make_target(mode: str) -> httpx.MockTransport:
    """A fake user-listing endpoint whose result set depends on the ``q`` filter operator.

    mode='vuln-query': GET ``q[$ne]`` returns all rows, ``q[$eq]`` (no match) returns [].
    mode='vuln-body' : POST json ``q:{$ne}`` returns all rows, ``q:{$eq}`` returns [].
    mode='literal'   : the operator is treated as a literal string → identical body always.
    mode='flaky'     : body length drifts with a request counter, unrelated to the operator.
    """
    counter = {"n": 0}

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/users":
            return httpx.Response(404)
        counter["n"] += 1
        if mode == "flaky":
            return httpx.Response(200, content=b"x" * (10 + counter["n"]))
        if mode == "literal":
            return httpx.Response(200, content=_ROWS)
        op = _query_op(request, "q") if mode == "vuln-query" else _body_op(request, "q")
        if op == "ne":
            return httpx.Response(200, content=_ROWS)
        if op == "eq":
            return httpx.Response(200, content=_EMPTY)
        return httpx.Response(200, content=b'[{"id":1}]')  # baseline literal

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path
) -> tuple[NosqliProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return NosqliProbe(http, sessions), guard, ctx


def _query_args() -> dict[str, object]:
    return {"url": _URL, "param": "q", "method": "GET", "identity": "A"}


def _body_args() -> dict[str, object]:
    return {
        "url": _URL, "param": "q", "method": "POST", "identity": "A",
        "body": json.dumps({"q": "x", "page": 1}),
    }


def test_query_operator_injection_confirmed(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln-query"), tmp_path)
    facts = probe.run(_query_args(), guard, ctx).facts
    assert facts["confirmed"] is True  # the decisive signal (keys[0])
    assert facts["operator_used"] == "ne"
    assert facts["location"] == "query"
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_body_operator_injection_confirmed(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln-body"), tmp_path)
    facts = probe.run(_body_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["location"] == "body"
    assert facts["operator_used"] == "ne"


def test_operator_treated_as_literal_is_not_a_finding(tmp_path: Path) -> None:
    # TRUE and FALSE bodies are identical → no boolean differential → zero false positive.
    probe, guard, ctx = _env(_make_target("literal"), tmp_path)
    facts = probe.run(_query_args(), guard, ctx).facts
    assert facts["confirmed"] is False


def test_flaky_endpoint_is_not_a_finding(tmp_path: Path) -> None:
    # The response size drifts for reasons unrelated to the operator → not reproducible.
    probe, guard, ctx = _env(_make_target("flaky"), tmp_path)
    facts = probe.run(_query_args(), guard, ctx).facts
    assert facts["confirmed"] is False


def test_out_of_scope_url_is_refused_by_guard(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln-query"), tmp_path)
    with pytest.raises(ScopeViolation):
        probe.run({**_query_args(), "url": "https://evil.test/users"}, guard, ctx)


def test_missing_url_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln-query"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"param": "q"}, guard, ctx)


def test_no_token_or_operator_sigil_in_facts_or_summary(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln-query"), tmp_path)
    result = probe.run(_query_args(), guard, ctx)
    blob = repr(result.facts) + result.summary
    assert "SECRET-TOKEN" not in blob
    assert "$" not in blob  # no operator sigil leaks into facts/summary
