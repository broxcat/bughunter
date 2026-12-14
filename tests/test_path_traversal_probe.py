"""path_traversal_probe: octet-match detection, sanitiser/404 true-negatives, no token leak."""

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
from bughunter.tools.vuln.path_traversal_probe import PathTraversalProbe, build_variants

_URL = "https://api.test/download"
_KNOWN = "/static/app.css"
# Fixed bytes for the PUBLIC marker file (what a traversal must reproduce octet-for-octet).
_CSS = b"body{--bhx:1}\n/* static asset, public */\n\x00\xffraw\n"


def _make_target(mode: str) -> httpx.MockTransport:
    """A fake file server. ``/static/app.css`` is the public marker; ``/download`` is the sink.

    mode='vuln'    : the sink serves the css bytes whenever a value traverses to app.css.
    mode='sanitize': the sink normalises away traversal and always serves an in-base file.
    mode='notfound': the sink returns a friendly 404 page for everything.
    """

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == _KNOWN:
            return httpx.Response(200, content=_CSS, headers={"content-type": "text/css"})
        if path == "/download":
            if request.method == "GET":
                value = request.url.params.get("file", "")
            else:
                value = parse_qs(request.content.decode()).get("file", [""])[0]
            if mode == "vuln":
                if "../" in value and value.endswith("app.css"):
                    return httpx.Response(200, content=_CSS)
                return httpx.Response(200, content=b"no such file in base dir\n")
            if mode == "sanitize":
                return httpx.Response(200, content=b"intended in-base file contents\n")
            if mode == "notfound":
                return httpx.Response(404, content=b"<html>file not found</html>\n")
        return httpx.Response(404)

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path
) -> tuple[PathTraversalProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return PathTraversalProbe(http, sessions), guard, ctx


def _args(method: str = "GET") -> dict[str, object]:
    return {"url": _URL, "param": "file", "method": method, "identity": "A", "known_file": _KNOWN}


def test_traversal_detected_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["traversed"] is True  # the decisive signal (keys[0])
    assert facts["variant_used"] == "depth-1"  # shallowest sequence confirms first
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_post_body_traversal_detected(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln"), tmp_path)
    facts = probe.run(_args(method="POST"), guard, ctx).facts
    assert facts["traversed"] is True


# --- S11-B: opt-in JSON body mode --------------------------------------------


def _recording_vuln_target(reqs: list[tuple[str | None, bytes]]) -> httpx.MockTransport:
    """The vuln file server recording each /download request; 'file' read JSON-aware."""

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == _KNOWN:
            return httpx.Response(200, content=_CSS, headers={"content-type": "text/css"})
        if path == "/download":
            reqs.append((request.headers.get("content-type"), request.content))
            if request.method == "GET":
                value = request.url.params.get("file", "")
            elif (request.headers.get("content-type") or "").startswith("application/json"):
                value = json.loads(request.content or b"{}").get("file", "")
            else:
                value = parse_qs(request.content.decode()).get("file", [""])[0]
            if "../" in value and value.endswith("app.css"):
                return httpx.Response(200, content=_CSS)
            return httpx.Response(200, content=b"no such file in base dir\n")
        return httpx.Response(404)

    return httpx.MockTransport(handle)


def test_json_body_off_post_is_urlencoded(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_vuln_target(reqs), tmp_path)
    probe.run({**_args(method="POST"), "extra_params": {"dir": "test"}}, guard, ctx)
    assert reqs
    for ct, body in reqs:
        assert ct == "application/x-www-form-urlencoded"
        assert body.startswith(b"dir=test&file=")


def test_json_body_on_post_emits_application_json(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_vuln_target(reqs), tmp_path)
    facts = probe.run(
        {**_args(method="POST"), "extra_params": {"dir": "test"}, "json_body": True}, guard, ctx
    ).facts
    assert facts["traversed"] is True
    assert reqs
    for ct, body in reqs:
        assert ct == "application/json"
        data = json.loads(body)
        assert data["dir"] == "test"
        assert "file" in data


def test_json_body_ignored_on_get(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_vuln_target(reqs), tmp_path)
    facts = probe.run({**_args(method="GET"), "json_body": True}, guard, ctx).facts
    assert facts["traversed"] is True
    assert reqs
    for ct, body in reqs:
        assert body == b""
        assert ct != "application/json"


def test_sanitised_target_is_not_a_finding(tmp_path: Path) -> None:
    # The sink never serves the public file → the reference bytes are never reproduced.
    probe, guard, ctx = _env(_make_target("sanitize"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["traversed"] is False
    assert facts["variant_used"] is None


def test_not_found_page_is_not_a_finding(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("notfound"), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["traversed"] is False


def test_out_of_scope_url_is_refused_by_guard(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln"), tmp_path)
    with pytest.raises(ScopeViolation):
        probe.run({**_args(), "url": "https://evil.test/download"}, guard, ctx)


def test_missing_known_file_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"url": _URL, "param": "file"}, guard, ctx)


def test_missing_url_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln"), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"param": "file", "known_file": _KNOWN}, guard, ctx)


def test_no_token_in_facts_or_summary(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_make_target("vuln"), tmp_path)
    result = probe.run(_args(), guard, ctx)
    assert "SECRET-TOKEN" not in (repr(result.facts) + result.summary)


def test_variants_escalate_depth() -> None:
    variants = build_variants("app.css")
    assert variants[0] == ("depth-1", "../app.css")
    assert variants[1] == ("depth-2", "../../app.css")
    assert all(v.endswith("app.css") for _label, v in variants)
