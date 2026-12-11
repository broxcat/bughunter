"""S3-1 — read-only Burp MCP client (PLAN §S3.3–§S3.4): handshake, versions, paginated
tools/list, I40 (allowlist fail-closed, three layers), JSON-RPC errors, notifications
ignored, sanitized ``BurpServerInfo``, item shape without values. In-process fake server."""

from __future__ import annotations

import dataclasses
import inspect
import json
import re
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from _fake_burp_mcp import (
    ALL_TOOLS,
    B6_ACTIVE_TOOLS,
    BYPASS_NAMES,
    CANARIES,
    CANARY_BEARER,
    HTTP_CONFIG,
    INJECTION,
    OTHER_TOOLS,
    READ_TOOL,
    SHAPE_BYPASS_NAMES,
    FakeBurpServer,
    no_network,
    write_config,
)
from bughunter.integrations.burp_mcp import (
    BurpMcpConfig,
    BurpProtocolError,
    BurpToolRefused,
    BurpUnavailable,
    load_burp_config,
)
from bughunter.integrations.burp_mcp.allowlist import (
    DEFAULT_TOOL_NAMES,
    ENABLED_OPS,
    READ_OPS,
    READ_SHAPES,
    compact_tool_name,
    deny_match,
    normalize_tool_name,
    read_shape_ok,
    resolve_tools,
)
from bughunter.integrations.burp_mcp.client import (
    MAX_ADVERTISED,
    MAX_TOOLS_LIST_PAGES,
    BurpMcpClient,
    ToolPage,
    item_shape,
    open_burp_client,
)
from bughunter.integrations.burp_mcp.jsonrpc import (
    SUPPORTED_PROTOCOL_VERSIONS,
    decode_message,
    make_notification,
    make_request,
    result_of,
)
from bughunter.integrations.burp_mcp.transport import CallableTransport

assert no_network  # autouse anti-socket fixture (imported for pytest)


class SpyTransport(CallableTransport):
    """CallableTransport that records every message put on the wire."""

    def __init__(self, server: FakeBurpServer) -> None:
        super().__init__(server.handle)
        self.sent: list[dict[str, Any]] = []
        self.closed = 0

    def request(self, message: dict[str, Any], *, timeout_s: float) -> dict[str, Any]:
        self.sent.append(message)
        return super().request(message, timeout_s=timeout_s)

    def notify(self, message: dict[str, Any]) -> None:
        self.sent.append(message)
        super().notify(message)

    def close(self) -> None:
        self.closed += 1
        super().close()


def _cfg(tmp_path: Path, extra: str = "") -> BurpMcpConfig:
    return load_burp_config(write_config(tmp_path, HTTP_CONFIG + extra))


def _client(tmp_path: Path, server: FakeBurpServer,
            extra: str = "") -> tuple[BurpMcpClient, SpyTransport]:
    spy = SpyTransport(server)
    return BurpMcpClient(spy, _cfg(tmp_path, extra)), spy


# --------------------------------------------------------------------------- allowlist (pure)


def test_allowlist_constants_are_the_plan_ones() -> None:
    assert READ_OPS == ("proxy_history", "scanner_issues", "organizer_items")
    assert frozenset({"proxy_history"}) == ENABLED_OPS
    assert dict(DEFAULT_TOOL_NAMES) == {
        "proxy_history": "get_proxy_http_history",
        "scanner_issues": "get_scanner_issues",
        "organizer_items": "get_organizer_items",
    }
    with pytest.raises(TypeError):
        DEFAULT_TOOL_NAMES["proxy_history"] = "send_http1_request"  # type: ignore[index]


@pytest.mark.parametrize("name", [
    *B6_ACTIVE_TOOLS, "output_project_options", "output_user_options",
    "get_active_editor_contents", "start_scan", "active_scan", "scan", "scan_url",
    "get_crawl_status", "run_audit", "update_issue", "edit_request", "import_project",
    "delete_history", "send_websocket_message", "websocket_send_frame", "get_config",
    "SendHttp1Request", "send-http1-request", "SEND_HTTP1_REQUEST", "Create.Repeater.Tab",
    "getCollaboratorInteractions", "setProxyInterceptState",
])
def test_deny_match_catches_active_tools(name: str) -> None:
    assert deny_match(name)


@pytest.mark.parametrize("name", [
    "get_proxy_http_history", "get_scanner_issues", "get_organizer_items",
    "get_proxy_http_history_regex", "getProxyHttpHistory", *DEFAULT_TOOL_NAMES.values(),
])
def test_deny_match_lets_read_names_through(name: str) -> None:
    # get_scanner_issues is PINNED as passing (PLAN §S3.4): "_scan|scan_" is a token match.
    assert not deny_match(name)


@pytest.mark.parametrize("name", [*BYPASS_NAMES, "SENDHTTP1REQUEST", "x_sendhttp1request",
                                  "get_history_then_send", "base64encode", "urldecode",
                                  "get_proxy_websocket_history", "scan", "fullscan",
                                  "createrepeatertab", "getcollaboratorinteractions",
                                  "deleteitems", "updatehistory", "generatepayload",
                                  "importproject", "burp_delete_items", "x_update_history"])
def test_deny_match_catches_compact_and_prefixed_names(name: str) -> None:
    assert deny_match(name)


def test_compact_form() -> None:
    assert compact_tool_name("Burp_Send-HTTP1.request") == "burpsendhttp1request"


def test_only_the_proxy_history_shape_exists() -> None:
    assert set(READ_SHAPES) == set(ENABLED_OPS) == {"proxy_history"}
    assert READ_SHAPES["proxy_history"].pattern == (
        r"(?:get|list|read|fetch)_(?:(?:proxy|http|https|web|all)_)*history")
    assert read_shape_ok("proxy_history", DEFAULT_TOOL_NAMES["proxy_history"])
    with pytest.raises(TypeError):
        READ_SHAPES["scanner_issues"] = READ_SHAPES["proxy_history"]  # type: ignore[index]


@pytest.mark.parametrize(("op", "name", "ok"), [
    ("proxy_history", "get_proxy_http_history", True),
    ("proxy_history", "get_history", True),
    ("proxy_history", "list_proxy_history", True),
    ("proxy_history", "read_http_history", True),
    ("proxy_history", "fetch_all_web_https_history", True),
    ("proxy_history", "list_history", True),
    ("proxy_history", "get_proxy_http_history_regex", False),  # unusable without its regex
    ("proxy_history", "get_history_send", False),
    ("proxy_history", "get_scan_history", False),
    ("proxy_history", "sendhttp1request", False),
    ("proxy_history", "get_items", False),
    ("proxy_history", "Get_proxy_history", False),
    ("proxy_history", "get_proxy_history\n", False),
    ("proxy_history", "get_history_", False),
    ("proxy_history", "get_proxyhistory", False),
    ("scanner_issues", "get_scanner_issues", False),  # not enabled: no shape
    ("organizer_items", "get_organizer_items", False),
    ("sitemap", "get_history", False),
])
def test_read_shape_ok(op: str, name: str, ok: bool) -> None:
    assert read_shape_ok(op, name) is ok


@pytest.mark.parametrize("name", SHAPE_BYPASS_NAMES)
def test_action_synonyms_are_off_the_closed_shape(name: str) -> None:
    assert not read_shape_ok("proxy_history", name)


def test_closed_shape_language_never_meets_the_denylist() -> None:
    # Exhaustive over the shape language (≤ 3 qualifiers): no name of the shape is denied,
    # so the shape is strictly narrower than "not denied" (both are still checked).
    import itertools

    quals = ("proxy", "http", "https", "web", "all")
    names = [f"{verb}_{''.join(q + '_' for q in combo)}history"
             for verb in ("get", "list", "read", "fetch")
             for n in range(4) for combo in itertools.product(quals, repeat=n)]
    assert len(names) == 4 * (1 + 5 + 25 + 125)
    assert all(read_shape_ok("proxy_history", n) for n in names)
    assert [n for n in names if deny_match(n)] == []


def test_raw_scan_rule_alone_catches_scan_ner() -> None:
    # Only the raw/normalised ``scan_|_scan(?!ner)`` rule catches it: the compact form reads
    # "…scanner", which the compact ``scan(?!ner)`` rule lets through.
    assert compact_tool_name("get_history_scan_ner") == "gethistoryscanner"
    assert deny_match("get_history_scan_ner")


def test_normalize_tool_name() -> None:
    assert normalize_tool_name("SendHttp1Request") == "send_http1_request"
    assert normalize_tool_name("--Send..HTTP1--") == "send_http1"


def test_resolve_tools(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    assert resolve_tools(cfg, ALL_TOOLS) == ({"proxy_history": READ_TOOL}, ())
    assert resolve_tools(cfg, [n for n in ALL_TOOLS if n != READ_TOOL]) == ({},
                                                                             ("proxy_history",))
    custom = _cfg(tmp_path, "tools:\n  proxy_history: list_proxy_history\n")
    assert resolve_tools(custom, ALL_TOOLS) == ({}, ("proxy_history",))
    assert resolve_tools(custom, ["list_proxy_history"]) == (
        {"proxy_history": "list_proxy_history"}, ())
    # non-enabled ops are never resolved, even when advertised under their default names
    resolved, unavailable = resolve_tools(cfg, list(DEFAULT_TOOL_NAMES.values()))
    assert set(resolved) == {"proxy_history"} and unavailable == ()


def test_resolve_tools_refuses_a_denied_name_even_if_config_was_forged(tmp_path: Path) -> None:
    forged = dataclasses.replace(_cfg(tmp_path),
                                 tools=MappingProxyType({"proxy_history": "send_http1_request"}))
    assert resolve_tools(forged, ALL_TOOLS) == ({}, ("proxy_history",))


# off the read shape (not denied) / of the shape but denied / reviewer bypasses
_LAYER_NAMES = [*BYPASS_NAMES, *SHAPE_BYPASS_NAMES, "get_items", "list_proxy_items",
                "get_history_send", "get_scan_history", "fetch_repeater_history"]


@pytest.mark.parametrize("name", _LAYER_NAMES)
def test_resolution_refuses_bypass_and_off_shape_names_even_if_advertised(
    tmp_path: Path, name: str
) -> None:
    # Layer 1/2 at RESOLUTION, with config validation bypassed (forged config).
    forged = dataclasses.replace(_cfg(tmp_path), tools=MappingProxyType({"proxy_history": name}))
    assert resolve_tools(forged, [*ALL_TOOLS, name]) == ({}, ("proxy_history",))
    server = FakeBurpServer(tools=[*ALL_TOOLS, name])
    spy = SpyTransport(server)
    client = BurpMcpClient(spy, forged)
    assert dict(client.connect().resolved) == {}
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client.read_page("proxy_history", offset=0, count=1)
    assert len(spy.sent) == n_sent and server.calls == []


@pytest.mark.parametrize("name", _LAYER_NAMES)
def test_call_tool_refuses_bypass_and_off_shape_names_with_zero_bytes(tmp_path: Path,
                                                                      name: str) -> None:
    # Layer 3: layers 1 and 2 bypassed by corrupting the resolved map after connect().
    server = FakeBurpServer(tools=[*ALL_TOOLS, name])
    client, spy = _client(tmp_path, server)
    info = client.connect()
    client._info = dataclasses.replace(info, resolved=MappingProxyType({"proxy_history": name}))
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client.read_page("proxy_history", offset=0, count=1)
    with pytest.raises(BurpToolRefused):
        client._call_tool(name, {"count": 1, "offset": 0})
    assert len(spy.sent) == n_sent and server.calls == []


# --------------------------------------------------------------------------- handshake


def test_handshake_initialize_initialized_then_tools_list(tmp_path: Path) -> None:
    server = FakeBurpServer()
    client, spy = _client(tmp_path, server)
    info = client.connect()
    assert server.methods() == ["initialize", "notifications/initialized", "tools/list"]
    init = server.messages[0]
    assert init["params"] == {
        "protocolVersion": SUPPORTED_PROTOCOL_VERSIONS[0],
        "capabilities": {},  # the client declares NO capability
        "clientInfo": {"name": "bughunter", "version": "0.0.0"},
    }
    assert "id" not in server.messages[1]
    assert [m["id"] for m in spy.sent if "id" in m] == [1, 2]
    assert server.calls == []  # connect() never calls a tool
    assert info.protocol_version == "2025-06-18"
    assert info.server_name == "Burp Suite MCP Server"
    assert dict(info.resolved) == {"proxy_history": READ_TOOL}
    assert info.unavailable == ()
    assert info.advertised == tuple(sorted(ALL_TOOLS))
    with pytest.raises(TypeError):
        info.resolved["proxy_history"] = "x"  # type: ignore[index]


@pytest.mark.parametrize("version", SUPPORTED_PROTOCOL_VERSIONS)
def test_supported_versions(tmp_path: Path, version: str) -> None:
    client, _ = _client(tmp_path, FakeBurpServer(protocol_version=version))
    assert client.connect().protocol_version == version


@pytest.mark.parametrize("version", ["1999-01-01", "", None, "2025-06-18 "])
def test_unsupported_version_fails_before_any_other_message(tmp_path: Path,
                                                             version: str | None) -> None:
    server = FakeBurpServer(protocol_version=version)
    client, _ = _client(tmp_path, server)
    with pytest.raises(BurpProtocolError, match="unsupported protocol version"):
        client.connect()
    assert server.methods() == ["initialize"]


def test_tools_list_pagination(tmp_path: Path) -> None:
    server = FakeBurpServer(tools_page_size=4)
    client, _ = _client(tmp_path, server)
    info = client.connect()
    lists = [m for m in server.messages if m.get("method") == "tools/list"]
    assert len(lists) == -(-len(ALL_TOOLS) // 4) <= MAX_TOOLS_LIST_PAGES
    assert lists[0]["params"] == {} and lists[1]["params"] == {"cursor": "4"}
    assert info.advertised == tuple(sorted(ALL_TOOLS))
    assert dict(info.resolved) == {"proxy_history": READ_TOOL}


def test_tools_list_pagination_is_bounded(tmp_path: Path) -> None:
    server = FakeBurpServer(tools_page_size=1, endless_cursor=True)
    client, _ = _client(tmp_path, server)
    client.connect()
    assert server.methods().count("tools/list") == MAX_TOOLS_LIST_PAGES == 10


@pytest.mark.parametrize("cursor", [123, "x" * 2000, ["a"]])
def test_malformed_cursor(tmp_path: Path, cursor: Any) -> None:
    server = FakeBurpServer()
    orig = server.handle

    def handle(msg: dict[str, Any]) -> dict[str, Any] | None:
        reply = orig(msg)
        if msg.get("method") == "tools/list" and reply is not None:
            reply["result"]["nextCursor"] = cursor
        return reply

    client = BurpMcpClient(CallableTransport(handle), _cfg(tmp_path))
    with pytest.raises(BurpProtocolError, match="cursor"):
        client.connect()


def test_connect_twice_is_a_bug(tmp_path: Path) -> None:
    client, _ = _client(tmp_path, FakeBurpServer())
    client.connect()
    with pytest.raises(RuntimeError):
        client.connect()


# --------------------------------------------------------------------------- I40


def test_i40_only_resolved_names_are_ever_called(tmp_path: Path) -> None:
    server = FakeBurpServer(tools=ALL_TOOLS)
    client, _ = _client(tmp_path, server)
    info = client.connect()
    assert set(info.denied_advertised) == {n for n in ALL_TOOLS if deny_match(n)}
    assert set(B6_ACTIVE_TOOLS) <= set(info.denied_advertised)
    assert READ_TOOL not in info.denied_advertised
    for offset in (0, 1, 2, 3):
        client.read_page("proxy_history", offset=offset, count=1)
    assert [c["name"] for c in server.calls] == [READ_TOOL] * 4


def test_i40_configured_name_not_advertised_is_unavailable(tmp_path: Path) -> None:
    server = FakeBurpServer(tools=[n for n in ALL_TOOLS if n != READ_TOOL])
    client, spy = _client(tmp_path, server)
    info = client.connect()
    assert dict(info.resolved) == {} and info.unavailable == ("proxy_history",)
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client.read_page("proxy_history", offset=0, count=1)
    assert len(spy.sent) == n_sent and server.calls == []


@pytest.mark.parametrize("op", ["scanner_issues", "organizer_items", "sitemap"])
def test_i40_ops_outside_enabled_ops_never_called(tmp_path: Path, op: str) -> None:
    server = FakeBurpServer(tools=[*ALL_TOOLS])
    client, spy = _client(tmp_path, server)
    client.connect()
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client.read_page(op, offset=0, count=1)  # type: ignore[arg-type]
    assert len(spy.sent) == n_sent and server.calls == []


@pytest.mark.parametrize("name", [*B6_ACTIVE_TOOLS, "get_scanner_issues", "url_encode",
                                  "get_proxy_http_history_regex"])
def test_i40_call_tool_refuses_unresolved_names_with_zero_bytes(tmp_path: Path,
                                                                 name: str) -> None:
    server = FakeBurpServer()
    client, spy = _client(tmp_path, server)
    client.connect()
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client._call_tool(name, {"count": 1, "offset": 0})
    assert len(spy.sent) == n_sent and server.calls == []


def test_i40_call_tool_before_connect_is_refused(tmp_path: Path) -> None:
    server = FakeBurpServer()
    client, spy = _client(tmp_path, server)
    with pytest.raises(BurpToolRefused):
        client._call_tool(READ_TOOL, {"count": 1, "offset": 0})
    with pytest.raises(BurpToolRefused):
        client.read_page("proxy_history", offset=0, count=1)
    assert spy.sent == []


def test_i40_third_layer_denylist_holds_even_if_resolution_was_corrupted(tmp_path: Path) -> None:
    # Layers 1 and 2 bypassed by corrupting the resolved map: the re-check in _call_tool
    # (denylist) still refuses before any byte is sent.
    server = FakeBurpServer()
    client, spy = _client(tmp_path, server)
    info = client.connect()
    client._info = dataclasses.replace(
        info, resolved=MappingProxyType({"proxy_history": "send_http1_request"}))
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client.read_page("proxy_history", offset=0, count=1)
    assert len(spy.sent) == n_sent and server.calls == []


@pytest.mark.parametrize("arguments", [
    {"count": 1}, {"count": 1, "offset": 0, "regex": ".*"}, {"count": "1", "offset": 0},
    {"count": True, "offset": 0}, {"count": 1.0, "offset": 0}, {"url": 1, "offset": 0},
])
def test_i40_call_tool_refuses_non_paging_arguments(tmp_path: Path,
                                                    arguments: dict[str, Any]) -> None:
    server = FakeBurpServer()
    client, spy = _client(tmp_path, server)
    client.connect()
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client._call_tool(READ_TOOL, arguments)
    assert len(spy.sent) == n_sent


def test_i40_arguments_sent_are_exactly_the_paging_ints(tmp_path: Path) -> None:
    server = FakeBurpServer(count_arg="limit", offset_arg="start")
    client, _ = _client(tmp_path, server,
                        "paging:\n  count_arg: limit\n  offset_arg: start\n")
    client.connect()
    page = client.read_page("proxy_history", offset=2, count=50)
    assert server.calls == [{"name": READ_TOOL, "arguments": {"limit": 50, "start": 2}}]
    assert page.offset == 2 and page.op == "proxy_history"


@pytest.mark.parametrize(("offset", "count"), [
    (0, 0), (0, 51), (-1, 1), (0, True), (True, 1), (0, 1.0), ("0", 1), (5001, 1),
])
def test_read_page_bounds(tmp_path: Path, offset: Any, count: Any) -> None:
    server = FakeBurpServer()
    client, spy = _client(tmp_path, server)
    client.connect()
    n_sent = len(spy.sent)
    with pytest.raises(ValueError):
        client.read_page("proxy_history", offset=offset, count=count)
    assert len(spy.sent) == n_sent


_ALLOWED_PARAMS = {"self", "transport", "config", "op", "offset", "count", "exc_type", "exc",
                   "tb"}


def test_i40_no_public_method_takes_a_tool_name() -> None:
    public = {n: m for n, m in inspect.getmembers(BurpMcpClient)
              if not n.startswith("_") or n in ("__init__", "__enter__", "__exit__")}
    assert {"connect", "read_page", "close", "info"} <= set(public)
    for name, member in public.items():
        if not callable(member):
            continue
        params = set(inspect.signature(member).parameters)
        assert params <= _ALLOWED_PARAMS, (name, params)
    sig = inspect.signature(BurpMcpClient.read_page)
    assert str(sig.parameters["op"].annotation) == "ReadOp"


# --------------------------------------------------------------------------- read_page


def test_read_page_collects_text_blocks_and_counts_others(tmp_path: Path) -> None:
    server = FakeBurpServer()
    server.extra_blocks = [{"type": "image", "data": CANARY_BEARER, "mimeType": "image/png"},
                           {"type": "text"}, "garbage"]
    client, _ = _client(tmp_path, server)
    client.connect()
    page = client.read_page("proxy_history", offset=0, count=2)
    assert len(page.texts) == 2 and page.ignored_blocks == 3 and page.is_error is False
    assert page.nbytes == sum(len(t.encode()) for t in page.texts)
    assert json.loads(page.texts[0])["port"] == 443


def test_read_page_is_error_flag(tmp_path: Path) -> None:
    client, _ = _client(tmp_path, FakeBurpServer(page_error=True))
    client.connect()
    assert client.read_page("proxy_history", offset=0, count=1).is_error is True


def test_read_page_without_content_list(tmp_path: Path) -> None:
    server = FakeBurpServer()
    orig = server.handle

    def handle(msg: dict[str, Any]) -> dict[str, Any] | None:
        reply = orig(msg)
        if msg.get("method") == "tools/call" and reply is not None:
            reply["result"] = {"content": "nope"}
        return reply

    client = BurpMcpClient(CallableTransport(handle), _cfg(tmp_path))
    client.connect()
    with pytest.raises(BurpProtocolError, match="content"):
        client.read_page("proxy_history", offset=0, count=1)


# --------------------------------------------------------------------------- JSON-RPC errors


@pytest.mark.parametrize("method", ["initialize", "tools/list", "tools/call"])
def test_jsonrpc_error_never_copies_the_server_text(tmp_path: Path, method: str) -> None:
    server = FakeBurpServer()
    server.error_for = {method}
    client, _ = _client(tmp_path, server)
    with pytest.raises(BurpProtocolError) as info:
        client.connect()
        client.read_page("proxy_history", offset=0, count=1)
    assert "code -32000" in str(info.value)
    for canary in CANARIES:
        assert canary not in str(info.value)
    assert isinstance(info.value, BurpUnavailable)


def test_result_of_validation() -> None:
    ok = {"jsonrpc": "2.0", "id": 3, "result": {"a": 1}}
    assert result_of(ok, 3) == {"a": 1}
    bad = [
        ({"jsonrpc": "1.0", "id": 3, "result": {}}, "2.0"),
        ({"id": 3, "result": {}}, "2.0"),
        ({"jsonrpc": "2.0", "id": 4, "result": {}}, "unexpected id"),
        ({"jsonrpc": "2.0", "id": "3", "result": {}}, "unexpected id"),
        ({"jsonrpc": "2.0", "id": True, "result": {}}, "unexpected id"),
        ({"jsonrpc": "2.0", "id": 3}, "exactly one"),
        ({"jsonrpc": "2.0", "id": 3, "result": {}, "error": {}}, "exactly one"),
        ({"jsonrpc": "2.0", "id": 3, "result": [1]}, "not a JSON object"),
        ({"jsonrpc": "2.0", "id": 3, "error": {"code": "x", "message": INJECTION}}, r"code \?"),
        ({"jsonrpc": "2.0", "id": 3, "error": INJECTION}, r"code \?"),
    ]
    for response, match in bad:
        with pytest.raises(BurpProtocolError, match=match) as info:
            result_of(response, 3 if response.get("id") is not True else 1)
        assert INJECTION not in str(info.value)


def test_decode_message() -> None:
    assert decode_message(b'{"a": 1}', max_bytes=100) == {"a": 1}
    with pytest.raises(BurpUnavailable) as big:
        decode_message(b"{" + b" " * 200 + b"}", max_bytes=100)
    assert type(big.value) is BurpUnavailable
    for data in (b"not json", b"\xff\xfe", b"[1, 2]", b'"str"', b"null"):
        with pytest.raises(BurpProtocolError):
            decode_message(data, max_bytes=100)
    deep = b"[" * 100_000 + b"]" * 100_000
    with pytest.raises(BurpProtocolError, match="nested"):
        decode_message(deep, max_bytes=1_000_000)


def test_make_request_and_notification() -> None:
    assert make_request(1, "tools/list", {}) == {"jsonrpc": "2.0", "id": 1,
                                                 "method": "tools/list", "params": {}}
    with pytest.raises(TypeError):
        make_request(True, "x", {})
    assert make_notification("notifications/initialized") == {
        "jsonrpc": "2.0", "method": "notifications/initialized"}


def test_callable_transport_without_reply_is_unavailable(tmp_path: Path) -> None:
    client = BurpMcpClient(CallableTransport(lambda _m: None), _cfg(tmp_path))
    with pytest.raises(BurpUnavailable, match="no response"):
        client.connect()


def test_callable_transport_closed(tmp_path: Path) -> None:
    transport = CallableTransport(FakeBurpServer().handle)
    transport.close()
    transport.close()  # idempotent
    with pytest.raises(BurpUnavailable, match="closed"):
        transport.request(make_request(1, "initialize", {}), timeout_s=1)


# --------------------------------------------------------------------------- server info


@pytest.mark.parametrize(("name", "shown"), [
    ("Burp Suite MCP Server", "Burp Suite MCP Server"),
    ("burp_mcp-1.0", "burp_mcp-1.0"),
    (INJECTION, "?"),
    ("a" * 65, "?"),
    ("", "?"),
    ("Burp\nServer", "?"),
    (12, "?"),
    (None, "?"),
])
def test_server_name_sanitized(tmp_path: Path, name: Any, shown: str) -> None:
    client, _ = _client(tmp_path, FakeBurpServer(server_name=name))
    assert client.connect().server_name == shown


def test_advertised_names_sanitized_sorted_and_capped(tmp_path: Path) -> None:
    weird = [INJECTION, "send http1", "x\ny", "", "a" * 129, CANARY_BEARER + " !"]
    many = [f"tool_{i:04d}" for i in range(400)]
    server = FakeBurpServer(tools=[*weird, *many, READ_TOOL, "send_http1_request"])
    client, _ = _client(tmp_path, server)
    info = client.connect()
    assert len(info.advertised) == MAX_ADVERTISED
    assert list(info.advertised) == sorted(info.advertised)
    assert not [n for n in info.advertised if n in weird]
    assert info.denied_advertised == ("send_http1_request",)
    assert dict(info.resolved) == {"proxy_history": READ_TOOL}


def test_tool_descriptions_and_annotations_are_never_kept(tmp_path: Path) -> None:
    client, _ = _client(tmp_path, FakeBurpServer())
    info = client.connect()
    assert INJECTION not in repr(info)


# --------------------------------------------------------------------------- item shape


def test_item_shape_shows_keys_and_types_never_values(tmp_path: Path) -> None:
    server = FakeBurpServer()
    client, _ = _client(tmp_path, server)
    client.connect()
    page = client.read_page("proxy_history", offset=1, count=1)
    lines = item_shape(page)
    text = "\n".join(lines)
    for expected in ("item: object", "item.url: string", "item.request: string",
                     "item.port: number", "item.secure: boolean", "item.highlight: null",
                     "item.meta: object", "item.meta.tags: array<string>"):
        assert expected in text, expected
    for canary in CANARIES:
        assert canary not in text


def test_item_shape_hides_data_shaped_keys_and_bounds_depth() -> None:
    item = {
        "headers": {"Authorization": "x", CANARY_BEARER + " Bearer": 1,
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln": 2, INJECTION: 3},
        "a": {"b": {"c": {"d": {"e": "deep"}}}},
        "list": [{"k": 1}, 2],
    }
    page = ToolPage("proxy_history", 0, (json.dumps(item),), False, 0)
    text = "\n".join(item_shape(page))
    assert "item.headers.Authorization: string" in text
    assert text.count("item.headers.<key>: number") == 3
    assert "item.a.b.c: object" in text and "item.a.b.c.d" not in text
    assert "item.list: array<number|object>" in text and "item.list[].k: number" in text
    assert "deep" not in text and CANARY_BEARER not in text and INJECTION not in text
    assert "eyJ" not in text


@pytest.mark.parametrize("key", [
    "ghp_" + "a" * 20, "gho_abc", "github_pat_11ABC", "sk-live-abc", "sk_live_abc",
    "xoxb-123-abc", "AKIACANARY", "ASIAxyz", "eyJhbGciOi", "glpat-abc", "AIzaSyABC",
    "x" * 33, "user_1234567", "session_deadbeefcafe1234", "k" + "0" * 5,
    "DEADBEEFCAFEBABE", "QWxhZGRpbjpvcGVuIHNlc2FtZQ", "CANARYCOOKIEVALUE42",
    "SessionTokenValueXY",
])
def test_item_shape_hides_token_like_keys(key: str) -> None:
    page = ToolPage("proxy_history", 0, (json.dumps({key: 1, "content_type": "x"}),), False, 0)
    text = "\n".join(item_shape(page))
    assert key not in text and "item.<key>: number" in text
    assert "item.content_type: string" in text


@pytest.mark.parametrize("key", ["url", "request", "Authorization", "content_type", "x-api",
                                 "x" * 32, "port_443", "http2", "XMLHttpRequest",
                                 "CONTENT_TYPE_HEADER_X", "content-security-policy",
                                 "ABCDEFGHIJKLMNOP"])
def test_item_shape_keeps_plain_keys(key: str) -> None:
    page = ToolPage("proxy_history", 0, (json.dumps({key: 1}),), False, 0)
    assert f"item.{key}: number" in item_shape(page)[-1]


@pytest.mark.parametrize("texts", [
    (INJECTION,), ("[" * 100_000 + "]" * 100_000,), ("{" + CANARY_BEARER,),
])
def test_item_shape_unparseable_blocks(texts: tuple[str, ...]) -> None:
    lines = item_shape(ToolPage("proxy_history", 0, texts, False, 0))
    assert lines[1] == "block 1: not JSON"
    assert INJECTION not in "\n".join(lines) and CANARY_BEARER not in "\n".join(lines)


def test_item_shape_arrays_concatenation_and_errors() -> None:
    arr = ToolPage("proxy_history", 0, ('[{"url": "x"}, {"url": "y"}] ',), False, 0)
    assert item_shape(arr)[1:] == ["block 1: array of 2 value(s)", "  item: object",
                                   "  item.url: string"]
    cat = ToolPage("proxy_history", 0, ('{"url": "x"}\n{"url": "y"}',), False, 0)
    assert item_shape(cat)[1] == "block 1: one JSON value (more JSON values follow)"
    err = ToolPage("proxy_history", 0, (INJECTION,), True, 0)
    assert INJECTION not in "\n".join(item_shape(err))
    many = ToolPage("proxy_history", 0, ("{}",) * 6, False, 0)
    assert item_shape(many)[-1] == "… 2 more text block(s)"


# --------------------------------------------------------------------------- lifecycle


def test_context_manager_closes_the_transport(tmp_path: Path) -> None:
    server = FakeBurpServer()
    spy = SpyTransport(server)
    with BurpMcpClient(spy, _cfg(tmp_path)) as client:
        client.connect()
    assert spy.closed == 1


def test_open_burp_client_builds_without_connecting(tmp_path: Path) -> None:
    from _fake_burp_mcp import STDIO_CONFIG
    from bughunter.integrations.burp_mcp.transport_http import StreamableHttpTransport
    from bughunter.integrations.burp_mcp.transport_stdio import StdioSubprocessTransport

    http = open_burp_client(_cfg(tmp_path), user_agent="bh/1.0")
    assert isinstance(http._transport, StreamableHttpTransport)
    assert http._transport._client.follow_redirects is False
    assert http._transport._client.trust_env is False
    http.close()
    stdio = open_burp_client(load_burp_config(write_config(tmp_path, STDIO_CONFIG, "s.yaml")),
                             user_agent="bh/1.0")
    assert isinstance(stdio._transport, StdioSubprocessTransport)
    assert stdio._transport._proc is None  # spawned lazily, at the first message only
    stdio.close()


def test_other_tools_fixture_sanity() -> None:
    assert "get_scanner_issues" in OTHER_TOOLS and not deny_match("get_scanner_issues")


# --------------------------------------------------------------------------- denylist alone


@pytest.mark.parametrize("name", ["get_history_and_send", "send_http1_request",
                                  "fetch_repeater_history", "get_history_scan_ner"])
def test_denylist_still_refuses_when_the_shape_is_wide_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # Advisory: with the positive shape forced wide open, the denylist ALONE must still
    # refuse a denied name at resolution AND in _call_tool, with zero messages sent.
    from bughunter.integrations.burp_mcp import allowlist

    monkeypatch.setattr(allowlist, "READ_SHAPES",
                        MappingProxyType({"proxy_history": re.compile(r".*", re.DOTALL)}))
    assert read_shape_ok("proxy_history", name) and deny_match(name)
    forged = dataclasses.replace(_cfg(tmp_path), tools=MappingProxyType({"proxy_history": name}))
    # layer 2: resolution
    assert resolve_tools(forged, [*ALL_TOOLS, name]) == ({}, ("proxy_history",))
    # layer 3: _call_tool, the resolved map corrupted after connect()
    server = FakeBurpServer(tools=[*ALL_TOOLS, name])
    spy = SpyTransport(server)
    client = BurpMcpClient(spy, forged)
    info = client.connect()
    assert dict(info.resolved) == {}
    client._info = dataclasses.replace(info, resolved=MappingProxyType({"proxy_history": name}))
    n_sent = len(spy.sent)
    with pytest.raises(BurpToolRefused):
        client.read_page("proxy_history", offset=0, count=1)
    with pytest.raises(BurpToolRefused):
        client._call_tool(name, {"count": 1, "offset": 0})
    assert len(spy.sent) == n_sent and server.calls == []
