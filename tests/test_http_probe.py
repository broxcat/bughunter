"""http_probe tool + deterministic parser (golden-style)."""

from __future__ import annotations

from pathlib import Path

import httpx

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx, whitespace_token_count
from bughunter.tools.http import HttpClient
from bughunter.tools.parsers.http_response import parse_http_response, render_probe_summary
from bughunter.tools.recon.http_probe import HttpProbe

_RAW_HTML = (
    b"<!doctype html><html><head><title>  Acme   Login </title></head>"
    b"<body>hello</body></html>"
)


def test_parser_is_deterministic_and_scrubbed() -> None:
    facts = parse_http_response(
        status=200,
        reason="OK",
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Server": "nginx/1.25",
            "Set-Cookie": "session=TOPSECRET; HttpOnly",
        },
        body=_RAW_HTML,
    )
    assert facts["status"] == 200
    assert facts["content_type"] == "text/html"
    assert facts["server"] == "nginx/1.25"
    assert facts["has_set_cookie"] is True
    assert facts["title"] == "Acme Login"
    summary = render_probe_summary("https://example.com/login", facts)
    assert "TOPSECRET" not in summary
    assert "200 OK" in summary


def _guard() -> ScopeGuard:
    asset = detect_scope_asset("example.com")
    return ScopeGuard([asset], ExecutionPolicy(required_user_agent="bughunter-test/1.0"))


def test_probe_writes_raw_and_caps_summary(tmp_path: Path) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html", "Set-Cookie": "sid=SEKRIT"},
            content=_RAW_HTML,
        )

    inner = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False)
    guard = _guard()
    client = HttpClient(guard, client=inner)
    ctx = RunCtx(
        target="acme",
        raw_dir=tmp_path / "raw",
        tool_output_max_tokens=3,  # tiny cap -> force truncation
        count_tokens=whitespace_token_count,
    )
    probe = HttpProbe(client)
    result = probe.run({"url": "https://example.com/"}, guard, ctx)

    assert result.tool == "http_probe"
    assert result.truncated is True
    assert whitespace_token_count(result.summary) <= 3 + whitespace_token_count(
        "\n…[truncated — fetch_raw for the full output]"
    )
    assert "SEKRIT" not in result.summary
    assert Path(result.raw_ref).exists()
    assert b"SEKRIT" in Path(result.raw_ref).read_bytes()  # raw evidence kept on disk
    client.close()
