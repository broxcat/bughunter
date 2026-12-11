"""S3-1 — Streamable HTTP transport (PLAN §S3.3): I41 (no redirect, ``trust_env=False``,
exact URL, POST only, ``Mcp-Session-Id``), SSE replies, I45 caps, timeouts. Everything goes
through ``httpx.MockTransport``: no socket is ever opened."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from _fake_burp_mcp import (
    ALL_TOOLS,
    CANARIES,
    HTTP_CONFIG,
    INJECTION,
    READ_TOOL,
    ChunkStream,
    FakeBurpServer,
    FakeHttpEndpoint,
    mock_client,
    no_network,
    streamed,
    write_config,
)
from bughunter.integrations.burp_mcp import (
    BurpConfigError,
    BurpLimits,
    BurpProtocolError,
    BurpUnavailable,
    load_burp_config,
)
from bughunter.integrations.burp_mcp import transport_http as th
from bughunter.integrations.burp_mcp.client import BurpMcpClient
from bughunter.integrations.burp_mcp.jsonrpc import make_notification, make_request
from bughunter.integrations.burp_mcp.transport_http import StreamableHttpTransport

assert no_network  # autouse anti-socket fixture (imported for pytest)

URL = "http://127.0.0.1:9876/mcp"
UA = "bh-burp-test/1.0"
SMALL = BurpLimits(max_response_bytes=64 * 1024)


def _transport(endpoint: Any, limits: BurpLimits = SMALL) -> StreamableHttpTransport:
    return StreamableHttpTransport(URL, limits=limits, user_agent=UA,
                                   client=mock_client(endpoint))


def _req(i: int = 1, method: str = "tools/list") -> dict[str, Any]:
    return make_request(i, method, {})


_Stream = ChunkStream


def _json(body: dict[str, Any], headers: dict[str, str] | None = None) -> httpx.Response:
    return streamed(200, json.dumps(body).encode(),
                    {"Content-Type": "application/json", **(headers or {})})


# --------------------------------------------------------------------------- I41


def test_default_client_never_follows_redirects_nor_reads_the_env() -> None:
    transport = StreamableHttpTransport(URL, limits=BurpLimits(), user_agent=UA)
    client = transport._client
    assert client.follow_redirects is False
    assert client.trust_env is False
    assert client.timeout.connect == 5 and client.timeout.read == 60
    transport.close()
    transport.close()  # idempotent


@pytest.mark.parametrize("kwargs", [{"follow_redirects": True, "trust_env": False},
                                    {"follow_redirects": False, "trust_env": True}])
def test_injected_client_must_be_locked_down(kwargs: dict[str, bool]) -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200)), **kwargs)
    with pytest.raises(ValueError, match="follow_redirects=False"):
        StreamableHttpTransport(URL, limits=SMALL, user_agent=UA, client=client)


@pytest.mark.parametrize("url", ["http://localhost:9876/mcp", "http://example.com/mcp",
                                 "http://10.1.2.3/mcp", "http://127.0.0.1/mcp?x=1"])
def test_non_loopback_url_refused_at_the_transport_too(url: str) -> None:
    with pytest.raises(BurpConfigError):
        StreamableHttpTransport(url, limits=SMALL, user_agent=UA,
                                client=mock_client(lambda r: httpx.Response(200)))


def test_full_handshake_posts_only_to_the_exact_url(tmp_path: Path) -> None:
    server = FakeBurpServer(tools=ALL_TOOLS)
    endpoint = FakeHttpEndpoint(server)
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    with BurpMcpClient(_transport(endpoint), cfg) as client:
        info = client.connect()
        client.read_page("proxy_history", offset=0, count=2)
    assert dict(info.resolved) == {"proxy_history": READ_TOOL}
    assert [c["name"] for c in server.calls] == [READ_TOOL]
    assert {(r.method, str(r.url)) for r in endpoint.requests} == {("POST", URL)}
    for r in endpoint.requests:
        assert r.headers["accept"] == "application/json, text/event-stream"
        assert r.headers["content-type"] == "application/json"
        assert r.headers["accept-encoding"] == "identity"
        assert "authorization" not in r.headers and "cookie" not in r.headers
    first, *rest = endpoint.requests
    assert "mcp-session-id" not in first.headers
    assert "mcp-protocol-version" not in first.headers
    assert [r.headers["mcp-session-id"] for r in rest] == ["sess-0123"] * len(rest)
    assert [r.headers["mcp-protocol-version"] for r in rest] == ["2025-06-18"] * len(rest)
    assert [b.get("method") for b in endpoint.bodies()] == [
        "initialize", "notifications/initialized", "tools/list", "tools/call"]


def test_no_session_header_when_server_sends_none(tmp_path: Path) -> None:
    endpoint = FakeHttpEndpoint(FakeBurpServer(), session_id=None)
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    BurpMcpClient(_transport(endpoint), cfg).connect()
    assert all("mcp-session-id" not in r.headers for r in endpoint.requests)


@pytest.mark.parametrize("session", ["has space", "x" * 257, "é"])
def test_malformed_session_id(tmp_path: Path, session: str) -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        body = {"jsonrpc": "2.0", "id": 1,
                "result": {"protocolVersion": "2025-06-18", "serverInfo": {"name": "b"}}}
        resp = _json(body)
        resp.headers["Mcp-Session-Id"] = session.encode("utf-8").decode("latin-1")
        return resp

    transport = _transport(reply)
    with pytest.raises(BurpProtocolError, match="session id"):
        transport.request(_req(1, "initialize"), timeout_s=5)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_is_unavailable_with_exactly_one_send(status: int) -> None:
    seen: list[httpx.Request] = []

    def redirect(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return streamed(status, b"", {"Location": "http://burp.example.invalid/mcp"})

    transport = _transport(redirect)
    with pytest.raises(BurpUnavailable, match=f"status {status}"):
        transport.request(_req(), timeout_s=5)
    assert len(seen) == 1 and str(seen[0].url) == URL


@pytest.mark.parametrize("status", [400, 401, 404, 500, 503, 201, 204])
def test_non_200_is_unavailable_without_resend_nor_server_text(status: int) -> None:
    seen: list[httpx.Request] = []

    def fail(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return streamed(status, INJECTION.encode())

    with pytest.raises(BurpUnavailable) as info:
        _transport(fail).request(_req(), timeout_s=5)
    assert len(seen) == 1
    assert INJECTION not in str(info.value)


def test_notify_accepts_202_and_refuses_errors() -> None:
    seen: list[int] = []

    def accept(request: httpx.Request) -> httpx.Response:
        seen.append(1)
        return streamed(202)

    _transport(accept).notify(make_notification("notifications/initialized"))
    with pytest.raises(BurpUnavailable, match="status 500"):
        _transport(lambda r: streamed(500)).notify(make_notification("x"))
    assert seen == [1]


def test_transport_errors_are_unavailable() -> None:
    for exc in (httpx.ConnectError("refused"), httpx.ReadTimeout("slow"),
                httpx.ConnectTimeout("slow"), httpx.RemoteProtocolError("bad")):
        def boom(request: httpx.Request, exc: Exception = exc) -> httpx.Response:
            raise exc

        with pytest.raises(BurpUnavailable, match=type(exc).__name__):
            _transport(boom).request(_req(), timeout_s=5)


def test_closed_transport_refuses() -> None:
    transport = _transport(lambda r: httpx.Response(200))
    transport.close()
    with pytest.raises(BurpUnavailable, match="closed"):
        transport.request(_req(), timeout_s=5)


# --------------------------------------------------------------------------- content types


def test_json_reply_must_be_a_response() -> None:
    def notice(request: httpx.Request) -> httpx.Response:
        return _json({"jsonrpc": "2.0", "method": "notifications/x"})

    with pytest.raises(BurpProtocolError, match="no response"):
        _transport(notice).request(_req(), timeout_s=5)


def test_unexpected_content_type() -> None:
    def html(request: httpx.Request) -> httpx.Response:
        return streamed(200, INJECTION.encode(), {"Content-Type": "text/html"})

    with pytest.raises(BurpProtocolError, match="content type"):
        _transport(html).request(_req(), timeout_s=5)


def test_content_encoding_refused() -> None:
    def gz(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_Stream([b"\x1f\x8b"]),
                              headers={"Content-Type": "application/json",
                                       "Content-Encoding": "gzip"})

    with pytest.raises(BurpProtocolError, match="content encoding"):
        _transport(gz).request(_req(), timeout_s=5)


# --------------------------------------------------------------------------- SSE


def test_sse_full_handshake_ignores_notifications_and_server_requests(tmp_path: Path) -> None:
    server = FakeBurpServer()
    endpoint = FakeHttpEndpoint(server, sse=True)
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    with BurpMcpClient(_transport(endpoint), cfg) as client:
        info = client.connect()
        page = client.read_page("proxy_history", offset=0, count=1)
    assert dict(info.resolved) == {"proxy_history": READ_TOOL}
    assert len(page.texts) == 1
    # the server->client "sampling" request was never answered
    assert [b.get("method") for b in endpoint.bodies()] == [
        "initialize", "notifications/initialized", "tools/list", "tools/call"]


def _sse(chunks: list[bytes]) -> Any:
    def reply(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_Stream(chunks),
                              headers={"Content-Type": "text/event-stream; charset=utf-8"})
    return reply


def test_sse_crlf_cr_multiline_data_and_split_chunks() -> None:
    payload = json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"ok": True}})
    head, tail = payload[:10], payload[10:]  # '{"jsonrpc"' | ': "2.0", ...': joined by "\n"
    body = f"event: message\r\ndata: {head}\r\ndata:{tail}\r\n\r\n".encode()
    # 3-byte chunks: every CRLF is split somewhere, including a CR at a chunk edge
    chunks = [body[i:i + 3] for i in range(0, len(body), 3)]
    assert _transport(_sse(chunks)).request(_req(7), timeout_s=5)["result"] == {"ok": True}
    lone_cr = f"data: {head}\rdata: {tail}\r\r".encode()
    assert _transport(_sse([lone_cr])).request(_req(7), timeout_s=5)["result"] == {"ok": True}
    # a data line split inside a JSON string is invalid JSON: protocol error, never a guess
    broken = f'data: {payload[:5]}\ndata: {payload[5:]}\n\n'.encode()
    with pytest.raises(BurpProtocolError):
        _transport(_sse([broken])).request(_req(7), timeout_s=5)


def test_sse_other_event_types_ignored_then_response() -> None:
    ok = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    body = (f"event: ping\ndata: {INJECTION}\n\nid: 5\nretry: 10\ndata: {ok}\n\n").encode()
    assert _transport(_sse([body])).request(_req(1), timeout_s=5)["result"] == {}


def test_sse_response_with_wrong_id() -> None:
    other = json.dumps({"jsonrpc": "2.0", "id": 2, "result": {}})
    with pytest.raises(BurpProtocolError, match="unexpected id"):
        _transport(_sse([f"data: {other}\n\n".encode()])).request(_req(1), timeout_s=5)


def test_sse_stream_ending_without_response() -> None:
    notice = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress"})
    ok = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    # the response event is never terminated by a blank line: incomplete => dropped
    body = f"data: {notice}\n\ndata: {ok}".encode()
    with pytest.raises(BurpUnavailable, match="without a response"):
        _transport(_sse([body])).request(_req(1), timeout_s=5)


def test_sse_stops_reading_once_the_response_arrived() -> None:
    ok = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    stream = _Stream([f"data: {ok}\n\n".encode()] + [b": keep-alive\n\n"] * 1000)

    def reply(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream, headers={"Content-Type": "text/event-stream"})

    _transport(reply).request(_req(1), timeout_s=5)
    assert stream.served == 1


# --------------------------------------------------------------------------- I45 caps


def test_json_reply_over_the_cap() -> None:
    big = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"x": "a" * 70_000}}).encode()

    def reply(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_Stream([big]),
                              headers={"Content-Type": "application/json"})

    with pytest.raises(BurpUnavailable, match="larger than"):
        _transport(reply).request(_req(), timeout_s=5)


def test_lying_content_length_is_not_trusted() -> None:
    stream = _Stream([b"{" + b" " * 8192] * 100)

    def reply(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream,
                              headers={"Content-Type": "application/json",
                                       "Content-Length": "20"})

    with pytest.raises(BurpUnavailable, match="larger than"):
        _transport(reply).request(_req(), timeout_s=5)
    assert stream.served <= 9  # stopped right after crossing 64 KiB, not read to the end


def test_announced_content_length_over_the_cap_fails_before_reading() -> None:
    stream = _Stream([b"{}"])

    def reply(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream,
                              headers={"Content-Type": "application/json",
                                       "Content-Length": str(10**9)})

    with pytest.raises(BurpUnavailable, match="larger than"):
        _transport(reply).request(_req(), timeout_s=5)
    assert stream.served == 0


def test_sse_cumulative_cap_with_endless_notifications() -> None:
    notice = ("data: " + json.dumps({"jsonrpc": "2.0", "method": "n",
                                     "params": {"p": "x" * 1000}}) + "\n\n").encode()
    stream = _Stream([notice] * 10_000)
    with pytest.raises(BurpUnavailable, match="larger than"):
        _transport(_sse_stream(stream)).request(_req(), timeout_s=5)
    assert stream.served < 100


def _sse_stream(stream: _Stream) -> Any:
    def reply(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream, headers={"Content-Type": "text/event-stream"})
    return reply


def test_sse_endless_line_is_capped() -> None:
    stream = _Stream([b"data: " + b"x" * 4096] * 10_000)
    with pytest.raises(BurpUnavailable, match="larger than"):
        _transport(_sse_stream(stream)).request(_req(), timeout_s=5)


# --------------------------------------------------------------------------- deadline


def test_wall_clock_deadline_on_a_dribbling_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter(range(0, 10_000, 3))
    monkeypatch.setattr(th, "_monotonic", lambda: float(next(clock)))
    stream = _Stream([b": tick\n\n"] * 1000)
    with pytest.raises(BurpUnavailable, match="timed out"):
        _transport(_sse_stream(stream)).request(_req(), timeout_s=10)
    assert stream.served < 10


def test_per_call_timeout_is_passed_to_httpx() -> None:
    seen: list[dict[str, Any]] = []

    def reply(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions["timeout"])
        return _json({"jsonrpc": "2.0", "id": 1, "result": {}})

    _transport(reply, BurpLimits(connect_timeout_s=3)).request(_req(), timeout_s=42)
    assert seen == [{"connect": 3, "read": 42, "write": 42, "pool": 42}]


def test_errors_never_carry_server_text() -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        body = json.dumps({"jsonrpc": "2.0", "id": 1,
                           "error": {"code": 1, "message": " ".join(CANARIES)}})
        return streamed(200, body.encode(), {"Content-Type": "application/json"})

    from bughunter.integrations.burp_mcp.jsonrpc import result_of

    with pytest.raises(BurpProtocolError) as info:
        result_of(_transport(reply).request(_req(), timeout_s=5), 1)
    for canary in CANARIES:
        assert canary not in str(info.value)


# --------------------------------------------------------------------------- reviewer pins


class _CountingSearch:
    """Wraps the line-terminator regex: counts how many bytes every search may scan."""

    def __init__(self, real: Any) -> None:
        self.real = real
        self.scanned = 0

    def search(self, buf: bytes | bytearray, pos: int = 0) -> Any:
        self.scanned += len(buf) - pos
        return self.real.search(buf, pos)


def test_sse_line_splitting_is_linear(monkeypatch: pytest.MonkeyPatch) -> None:
    # A 60 KiB line fed in 1-byte chunks, then terminated: the work stays proportional to
    # the bytes (a rescan from the line start on every chunk would be ~1.8e9 bytes).
    counter = _CountingSearch(th._LINE_END)
    monkeypatch.setattr(th, "_LINE_END", counter)
    ok = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"pad": "x" * 60_000}}).encode()
    body = b"data: " + ok + b"\r\n\r\n"
    chunks = [body[i:i + 1] for i in range(len(body))]
    reply = _transport(_sse(chunks)).request(_req(1), timeout_s=5)
    assert reply["result"]["pad"] == "x" * 60_000
    assert counter.scanned <= 3 * len(body)


def test_lines_split_identically_whatever_the_chunking() -> None:
    body = b"a\r\nbb\rccc\n\r\ndd\r\r\n"
    want = [b"a", b"bb", b"ccc", b"", b"dd", b""]
    for size in (1, 2, 3, 5, len(body)):
        got = list(th._lines(iter([body[i:i + size] for i in range(0, len(body), size)])))
        assert got[:6] == want, size


def test_server_cookies_are_never_echoed(tmp_path: Path) -> None:
    server = FakeBurpServer()
    endpoint = FakeHttpEndpoint(server)

    def with_cookie(request: httpx.Request) -> httpx.Response:
        response = endpoint(request)
        response.headers["Set-Cookie"] = "sid=CANARYCOOKIE; Path=/"
        return response

    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    BurpMcpClient(_transport(with_cookie), cfg).connect()
    assert len(endpoint.requests) == 3
    assert all("cookie" not in r.headers for r in endpoint.requests)


def test_per_call_follow_redirects_false_even_if_the_client_flag_flips() -> None:
    seen: list[httpx.Request] = []

    def redirect(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return streamed(302, b"", {"Location": "http://burp.example.invalid/mcp"})

    transport = _transport(redirect)
    transport._client.follow_redirects = True  # a client mutated after construction
    with pytest.raises(BurpUnavailable, match="status 302"):
        transport.request(_req(), timeout_s=5)
    assert len(seen) == 1
