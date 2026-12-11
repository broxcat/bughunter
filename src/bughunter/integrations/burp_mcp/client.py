"""Read-only Burp MCP client (PLAN §S3.3–§S3.4).

``connect()`` = ``initialize`` (the client declares NO capability) + ``notifications/
initialized`` + ``tools/list`` (≤ 10 pages) + allowlist resolution; it never calls a tool.
``read_page()`` is the ONLY producer of a ``tools/call``: its arguments are built by this code
alone (two bounded ints), and ``_call_tool`` re-checks the name against the resolved set AND
the denylist immediately before anything is sent. No public method takes a tool name.

:func:`open_burp_client` is the ONLY place a client or a real transport is built (the CLI
reaches it through ``cli._burp_client_factory`` only).

Everything the server says is untrusted: its name is reduced to a safe charset, tool names to
the MCP name charset, tool descriptions/annotations are never read, error texts never copied.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType, TracebackType
from typing import Any

from bughunter.tools.safety import redact_observation_text

from .allowlist import ENABLED_OPS, ReadOp, deny_match, read_shape_ok, resolve_tools
from .config import BurpMcpConfig
from .errors import BurpProtocolError, BurpToolRefused
from .jsonrpc import SUPPORTED_PROTOCOL_VERSIONS, make_notification, make_request, result_of
from .transport import ClientTransport

__all__ = [
    "CLIENT_NAME",
    "CLIENT_VERSION",
    "MAX_ADVERTISED",
    "MAX_TOOLS_LIST_PAGES",
    "BurpMcpClient",
    "BurpServerInfo",
    "ToolPage",
    "item_shape",
    "open_burp_client",
]

CLIENT_NAME = "bughunter"
CLIENT_VERSION = "0.0.0"
MAX_TOOLS_LIST_PAGES = 10
MAX_ADVERTISED = 256
_MAX_CURSOR_CHARS = 1024
_SERVER_NAME = re.compile(r"[A-Za-z0-9 ._-]{1,64}")
_MCP_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")


@dataclass(frozen=True)
class BurpServerInfo:
    protocol_version: str
    server_name: str  # ≤ 64 chars of [A-Za-z0-9 ._-], else "?" (untrusted server text)
    advertised: tuple[str, ...]  # tools/list names, sorted, capped at MAX_ADVERTISED
    resolved: Mapping[ReadOp, str]  # usable ops (configured AND advertised, not denied)
    unavailable: tuple[ReadOp, ...]  # enabled but not advertised (never called)
    denied_advertised: tuple[str, ...]  # advertised names matching DENY_PATTERNS (diagnostic)


@dataclass(frozen=True)
class ToolPage:
    op: ReadOp
    offset: int
    texts: tuple[str, ...]  # content[type == "text"] blocks
    is_error: bool  # the server's isError (e.g. access refused in Burp) => op skipped
    nbytes: int  # UTF-8 size of ``texts``
    ignored_blocks: int = 0  # non-text content blocks (counted, never read)


def _server_name(info: Any) -> str:
    name = info.get("name") if isinstance(info, dict) else None
    return name if isinstance(name, str) and _SERVER_NAME.fullmatch(name) else "?"


def _strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class BurpMcpClient:
    def __init__(self, transport: ClientTransport, config: BurpMcpConfig) -> None:
        self._transport = transport
        self._config = config
        self._info: BurpServerInfo | None = None
        self._next_id = 1

    def __enter__(self) -> BurpMcpClient:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()

    @property
    def info(self) -> BurpServerInfo | None:
        return self._info

    # ------------------------------------------------------------------ public

    def connect(self) -> BurpServerInfo:
        if self._info is not None:
            raise RuntimeError("BurpMcpClient.connect() called twice")
        init = self._request("initialize", {
            "protocolVersion": SUPPORTED_PROTOCOL_VERSIONS[0],
            "capabilities": {},
            "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
        })
        version = init.get("protocolVersion")
        if not isinstance(version, str) or version not in SUPPORTED_PROTOCOL_VERSIONS:
            raise BurpProtocolError("Burp MCP server negotiated an unsupported protocol version")
        server_name = _server_name(init.get("serverInfo"))
        self._transport.notify(make_notification("notifications/initialized"))
        names = self._list_tools()
        resolved, unavailable = resolve_tools(self._config, names)
        ordered = sorted(names)
        self._info = BurpServerInfo(
            protocol_version=version,
            server_name=server_name,
            advertised=tuple(ordered[:MAX_ADVERTISED]),
            resolved=MappingProxyType(dict(resolved)),
            unavailable=unavailable,
            denied_advertised=tuple([n for n in ordered if deny_match(n)][:MAX_ADVERTISED]),
        )
        return self._info

    def read_page(self, op: ReadOp, *, offset: int, count: int) -> ToolPage:
        info = self._info
        if op not in ENABLED_OPS or info is None or op not in info.resolved:
            raise BurpToolRefused(f"operation {op!r} is not resolved on this server")
        limits = self._config.limits
        if not _strict_int(count) or not 1 <= count <= limits.page_size:
            raise ValueError(f"count must be an int in 1..{limits.page_size}")
        max_offset = limits.max_pages * limits.page_size
        if not _strict_int(offset) or not 0 <= offset <= max_offset:
            raise ValueError(f"offset must be an int in 0..{max_offset}")
        paging = self._config.paging
        result = self._call_tool(info.resolved[op],
                                 {paging.count_arg: count, paging.offset_arg: offset})
        content = result.get("content")
        if not isinstance(content, list):
            raise BurpProtocolError("Burp MCP tool result has no content list")
        texts: list[str] = []
        ignored = 0
        for block in content:
            if (isinstance(block, dict) and block.get("type") == "text"
                    and isinstance(block.get("text"), str)):
                texts.append(block["text"])
            else:
                ignored += 1
        return ToolPage(
            op=op, offset=offset, texts=tuple(texts), is_error=result.get("isError") is True,
            nbytes=sum(len(t.encode("utf-8", "surrogatepass")) for t in texts),
            ignored_blocks=ignored,
        )

    def close(self) -> None:
        self._transport.close()

    # ------------------------------------------------------------------ private

    def _request(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        response = self._transport.request(
            make_request(req_id, method, params),
            timeout_s=float(self._config.limits.call_timeout_s),
        )
        return result_of(response, req_id)

    def _list_tools(self) -> set[str]:
        names: set[str] = set()
        cursor: str | None = None
        for _ in range(MAX_TOOLS_LIST_PAGES):
            result = self._request("tools/list", {} if cursor is None else {"cursor": cursor})
            tools = result.get("tools")
            if not isinstance(tools, list):
                raise BurpProtocolError("Burp MCP tools/list result has no tools list")
            for tool in tools:
                name = tool.get("name") if isinstance(tool, dict) else None
                if isinstance(name, str) and _MCP_TOOL_NAME.fullmatch(name):
                    names.add(name)
            nxt = result.get("nextCursor")
            if nxt is None or nxt == "":
                break
            if not isinstance(nxt, str) or len(nxt) > _MAX_CURSOR_CHARS:
                raise BurpProtocolError("Burp MCP tools/list cursor is malformed")
            cursor = nxt
        return names

    def _call_tool(self, name: str, arguments: Mapping[str, int]) -> dict[str, Any]:
        """The ONLY ``tools/call``. Re-checked JUST before the transport is touched: the name
        is a resolved read tool, not denied AND of the frozen read shape of its op; the
        arguments are exactly the two paging ints. Otherwise :class:`BurpToolRefused` and not
        one byte is sent."""
        info = self._info
        if info is None or name not in set(info.resolved.values()) or deny_match(name):
            raise BurpToolRefused("refused tools/call: not a resolved read-only tool")
        if not all(read_shape_ok(op, name) for op, n in info.resolved.items() if n == name):
            raise BurpToolRefused("refused tools/call: not of the read-only shape of its op")
        paging = self._config.paging
        if (set(arguments) != {paging.count_arg, paging.offset_arg}
                or not all(_strict_int(v) for v in arguments.values())):
            raise BurpToolRefused("refused tools/call: arguments are not the paging ints")
        return self._request("tools/call", {"name": name, "arguments": dict(arguments)})


def open_burp_client(config: BurpMcpConfig, *, user_agent: str) -> BurpMcpClient:
    """The ONLY factory of real transports (tests inject through ``cli._burp_client_factory``).

    Builds the transport of ``config`` WITHOUT connecting (a stdio proxy is spawned at the
    first message). ``user_agent`` (keyword REQUIRED: the resolved User-Agent, PLAN §S9.7)
    is sent on every loopback HTTP request; ignored in stdio (no HTTP at all)."""
    transport: ClientTransport
    if config.transport == "http":
        from .transport_http import StreamableHttpTransport

        if config.http_url is None:
            raise BurpProtocolError("http transport without a URL")  # pragma: no cover
        transport = StreamableHttpTransport(config.http_url, limits=config.limits,
                                            user_agent=user_agent)
    else:
        from .transport_stdio import StdioSubprocessTransport

        if config.stdio_argv is None:
            raise BurpProtocolError("stdio transport without argv")  # pragma: no cover
        transport = StdioSubprocessTransport(config.stdio_argv, limits=config.limits)
    return BurpMcpClient(transport, config)


# --------------------------------------------------------------------------- item shape

_SHAPE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,31}")  # ≤ 32 characters
_SHAPE_DATA_RUN = re.compile(r"[0-9]{5,}|[0-9a-fA-F]{12,}")  # ids, hashes, token bodies
_TOKEN_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-",
                   "sk_live", "sk_test", "rk_live", "pk_live", "eyj", "xox", "akia", "asia",
                   "aiza", "ya29", "npm_", "pypi-", "hf_", "shpat_", "sq0")
_SHAPE_MAX_KEYS = 64
_SHAPE_MAX_BLOCKS = 4
_HIDDEN_KEY = "<key>"


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _base64_like(key: str) -> bool:
    """≥ 16 ASCII alphanumerics with no separator, mixed case or all-caps-plus-digits: the
    look of base64 / a token (``QWxhZGRpbjpvcGVu…``, ``CANARYCOOKIEVALUE42``), not of a name."""
    if len(key) < 16 or not (key.isascii() and key.isalnum()):
        return False
    lower = any(c.islower() for c in key)
    upper = any(c.isupper() for c in key)
    return (lower and upper) or (upper and not lower and any(c.isdigit() for c in key))


def _safe_key(key: str) -> str:
    """A key is shown only when it is a short identifier (≤ 32 chars) with no long digit/hex
    run, not base64-like, no token prefix and nothing the scrubber would redact; otherwise a
    placeholder (a key can be data: a header value, a token, an id, a sentence)."""
    if (_SHAPE_KEY.fullmatch(key) is None or _SHAPE_DATA_RUN.search(key) or _base64_like(key)
            or key.lower().startswith(_TOKEN_PREFIXES) or redact_observation_text(key) != key):
        return _HIDDEN_KEY
    return key


def _shape(value: Any, path: str, depth: int, max_depth: int, out: list[str]) -> None:
    kind = _json_type(value)
    if kind == "array":
        kinds = sorted({_json_type(v) for v in value})
        out.append(f"{path}: array<{'|'.join(kinds) or 'empty'}>")
        first = next((v for v in value if isinstance(v, dict)), None)
        if first is not None and depth < max_depth:
            _shape(first, f"{path}[]", depth, max_depth, out)
        return
    out.append(f"{path}: {kind}")
    if kind != "object" or depth >= max_depth:
        return
    keys = sorted(value, key=str)
    for key in keys[:_SHAPE_MAX_KEYS]:
        _shape(value[key], f"{path}.{_safe_key(str(key))}", depth + 1, max_depth, out)
    if len(keys) > _SHAPE_MAX_KEYS:
        out.append(f"{path}: … {len(keys) - _SHAPE_MAX_KEYS} more keys")


def item_shape(page: ToolPage, *, max_depth: int = 3) -> list[str]:
    """The SHAPE of the first item of each text block of ``page``: nested key names
    (depth ≤ ``max_depth``) and JSON types — NEVER a value (PLAN §S3.7, Q8)."""
    lines = [f"blocks: {len(page.texts)} text, {page.ignored_blocks} other, "
             f"{page.nbytes} bytes"]
    if page.is_error:
        lines.append("the server flagged the result as an error (isError): no shape")
        return lines
    decoder = json.JSONDecoder()
    for i, text in enumerate(page.texts[:_SHAPE_MAX_BLOCKS], start=1):
        start = len(text) - len(text.lstrip())
        try:
            value, end = decoder.raw_decode(text, start)
        except (ValueError, RecursionError):
            lines.append(f"block {i}: not JSON")
            continue
        rest = text[end:].strip()
        tail = "" if not rest else " (more JSON values follow)"
        if isinstance(value, list):
            lines.append(f"block {i}: array of {len(value)} value(s){tail}")
            value = value[0] if value else None
            if value is None:
                continue
        else:
            lines.append(f"block {i}: one JSON value{tail}")
        out: list[str] = []
        _shape(value, "item", 0, max_depth, out)
        lines += [f"  {line}" for line in out]
    if len(page.texts) > _SHAPE_MAX_BLOCKS:
        lines.append(f"… {len(page.texts) - _SHAPE_MAX_BLOCKS} more text block(s)")
    return lines
