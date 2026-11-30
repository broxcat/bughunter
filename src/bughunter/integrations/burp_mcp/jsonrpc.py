"""JSON-RPC 2.0 framing, CLIENT side, bounded (PLAN §S3.3). Pure: no I/O.

Rewritten on purpose instead of reusing ``bughunter.mcp.protocol`` (hyp. 87): that module is
server-oriented, reads unbounded lines and importing it loads the whole LLM engine.

Every error message is bughunter's own text (type + numeric code at most): a server
``error.message`` is NEVER copied (untrusted, may carry secrets or instructions).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .errors import BurpProtocolError, BurpUnavailable

__all__ = [
    "JSONRPC_VERSION",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "decode_message",
    "encode_message",
    "is_response",
    "make_notification",
    "make_request",
    "result_of",
]

JSONRPC_VERSION = "2.0"
# À CONFIRMER — pinned in v1.17.1 (Q8). The FIRST one is what the client offers.
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")


def make_request(req_id: int, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(req_id, int) or isinstance(req_id, bool):
        raise TypeError("req_id must be an int")
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "method": method, "params": dict(params)}


def make_notification(method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
    if params is not None:
        msg["params"] = dict(params)
    return msg


def encode_message(message: Mapping[str, Any]) -> bytes:
    """Compact, ASCII-only JSON: never contains a raw newline (stdio framing safe)."""
    return json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def decode_message(data: bytes, *, max_bytes: int) -> dict[str, Any]:
    """Decode ONE JSON-RPC message.

    ``len(data) > max_bytes`` => :class:`BurpUnavailable`; invalid UTF-8/JSON, pathological
    nesting (``RecursionError``) or a non-object => :class:`BurpProtocolError`."""
    if len(data) > max_bytes:
        raise BurpUnavailable(f"Burp MCP message larger than {max_bytes} bytes")
    try:
        value = json.loads(data.decode("utf-8"))
    except RecursionError:
        raise BurpProtocolError("Burp MCP message is nested too deeply") from None
    except (UnicodeDecodeError, ValueError):
        raise BurpProtocolError("Burp MCP message is not valid JSON") from None
    if not isinstance(value, dict):
        raise BurpProtocolError("Burp MCP message is not a JSON object")
    return value


def is_response(message: Mapping[str, Any]) -> bool:
    """A response carries an ``id`` and no ``method`` (a notification has no ``id``; a
    server->client request has both — both are ignored by the client)."""
    return "id" in message and "method" not in message


def _same_id(got: Any, req_id: int) -> bool:
    return isinstance(got, int) and not isinstance(got, bool) and got == req_id


def result_of(response: Mapping[str, Any], req_id: int) -> dict[str, Any]:
    """The ``result`` object of the response to request ``req_id``.

    Requires ``jsonrpc == "2.0"``, ``id == req_id`` and exactly one of ``result``/``error``;
    an ``error`` => :class:`BurpProtocolError` naming only its integer code."""
    if response.get("jsonrpc") != JSONRPC_VERSION:
        raise BurpProtocolError("Burp MCP response is not JSON-RPC 2.0")
    if not _same_id(response.get("id"), req_id):
        raise BurpProtocolError("Burp MCP response has an unexpected id")
    has_result, has_error = "result" in response, "error" in response
    if has_result == has_error:
        raise BurpProtocolError("Burp MCP response must carry exactly one of result/error")
    if has_error:
        error = response["error"]
        code = error.get("code") if isinstance(error, dict) else None
        numeric = isinstance(code, int) and not isinstance(code, bool) and abs(code) < 2**31
        shown = str(code) if numeric else "?"
        raise BurpProtocolError(f"Burp MCP returned a JSON-RPC error (code {shown})")
    result = response["result"]
    if not isinstance(result, dict):
        raise BurpProtocolError("Burp MCP result is not a JSON object")
    return result
