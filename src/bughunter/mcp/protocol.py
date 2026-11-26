"""Minimal JSON-RPC 2.0 framing + pluggable transport for the bughunter MCP server.

This is a *stdio* Model Context Protocol server: it speaks newline-delimited JSON-RPC
2.0 over a transport (stdin/stdout by default). It is NOT a web stack — there is no
listening socket, no HTTP server, no framework. The transport is an injectable
Protocol so the whole server is testable with an in-memory transport and NO real MCP
client (PLAN constraint: CLI + files only).

Only the subset of MCP the server needs is implemented: ``initialize``,
``notifications/initialized``, ``tools/list``, ``tools/call`` and ``ping``.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import IO, Any, Protocol, runtime_checkable

# MCP protocol revision this server advertises (date-based, per the MCP spec).
PROTOCOL_VERSION = "2024-11-05"
JSONRPC_VERSION = "2.0"

# JSON-RPC 2.0 standard error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class JsonRpcError(Exception):
    """A JSON-RPC level error (protocol failure), distinct from a tool-level error.

    A tool refusal (e.g. out-of-scope) is NOT raised as this — it is returned as a
    normal ``tools/call`` result with ``isError: true`` so the model can read it.
    """

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            payload["data"] = self.data
        return payload


@dataclass(frozen=True)
class Request:
    """A parsed JSON-RPC request or notification (``id is None`` ⇒ notification)."""

    method: str
    params: dict[str, Any]
    id: Any = None

    @property
    def is_notification(self) -> bool:
        return self.id is None


@runtime_checkable
class Transport(Protocol):
    """A message transport. ``read_message`` returns ``None`` at end-of-stream."""

    def read_message(self) -> dict[str, Any] | None: ...

    def write_message(self, message: dict[str, Any]) -> None: ...


class StdioTransport:
    """Newline-delimited JSON-RPC over two text streams (default: stdin/stdout)."""

    def __init__(self, stdin: IO[str] | None = None, stdout: IO[str] | None = None) -> None:
        self._stdin = stdin if stdin is not None else sys.stdin
        self._stdout = stdout if stdout is not None else sys.stdout

    def read_message(self) -> dict[str, Any] | None:
        while True:
            line = self._stdin.readline()
            if line == "":  # EOF
                return None
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if not isinstance(obj, dict):
                raise JsonRpcError(INVALID_REQUEST, "message must be a JSON object")
            return obj

    def write_message(self, message: dict[str, Any]) -> None:
        self._stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
        self._stdout.flush()


class InMemoryTransport:
    """Test transport: a queue of inbound messages, a list of captured outbound ones."""

    def __init__(self, inbound: list[dict[str, Any]] | None = None) -> None:
        self._inbound: list[dict[str, Any]] = list(inbound or [])
        self.sent: list[dict[str, Any]] = []

    def push(self, message: dict[str, Any]) -> None:
        self._inbound.append(message)

    def read_message(self) -> dict[str, Any] | None:
        if not self._inbound:
            return None
        return self._inbound.pop(0)

    def write_message(self, message: dict[str, Any]) -> None:
        self.sent.append(message)


def parse_request(obj: dict[str, Any]) -> Request:
    """Validate the JSON-RPC envelope and return a :class:`Request`."""
    if obj.get("jsonrpc") != JSONRPC_VERSION:
        raise JsonRpcError(INVALID_REQUEST, "missing or wrong 'jsonrpc' version")
    method = obj.get("method")
    if not isinstance(method, str) or not method:
        raise JsonRpcError(INVALID_REQUEST, "missing 'method'")
    params = obj.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise JsonRpcError(INVALID_PARAMS, "'params' must be an object")
    return Request(method=method, params=params, id=obj.get("id"))


def success(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}


def error(req_id: Any, err: JsonRpcError) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "error": err.to_payload()}
