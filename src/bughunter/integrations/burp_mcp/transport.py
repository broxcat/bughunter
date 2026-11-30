"""Client transport interface + an in-process transport (PLAN §S3.3).

A transport sends ONE request and returns THE response with the matching id; server
notifications and server->client requests are ignored (the client declares NO capability:
no sampling, roots nor elicitation). Every overflow/timeout/EOF is :class:`BurpUnavailable`.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Protocol

from .errors import BurpUnavailable
from .jsonrpc import decode_message, encode_message

__all__ = ["MAX_IN_PROCESS_BYTES", "CallableTransport", "ClientTransport"]

# Upper bound of max_response_bytes (§S3.2): an in-process handler is held to the same cap.
MAX_IN_PROCESS_BYTES = 64 * 1024 * 1024


class ClientTransport(Protocol):
    def request(self, message: dict[str, Any], *, timeout_s: float) -> dict[str, Any]: ...

    def notify(self, message: dict[str, Any]) -> None: ...

    def close(self) -> None: ...


class CallableTransport:
    """In-process transport: ``handler(message) -> response | None``.

    Messages cross a JSON round-trip in both directions (as on a wire): the handler never
    shares an object with the client, and the response is held to the decode cap."""

    def __init__(self, handler: Callable[[dict[str, Any]], dict[str, Any] | None]) -> None:
        self._handler = handler
        self._closed = False

    def _wire(self, message: Mapping[str, Any]) -> dict[str, Any]:
        return decode_message(encode_message(message), max_bytes=MAX_IN_PROCESS_BYTES)

    def request(self, message: dict[str, Any], *, timeout_s: float) -> dict[str, Any]:
        if self._closed:
            raise BurpUnavailable("Burp MCP transport is closed")
        response = self._handler(self._wire(message))
        if response is None:
            raise BurpUnavailable("Burp MCP server sent no response")
        return self._wire(response)

    def notify(self, message: dict[str, Any]) -> None:
        if self._closed:
            raise BurpUnavailable("Burp MCP transport is closed")
        self._handler(self._wire(message))

    def close(self) -> None:
        self._closed = True
