"""The bughunter MCP server: wires transport + JSON-RPC + the scope gate + the registry.

One server serves BOTH Claude and ChatGPT (Livrables B and C are just packaging around
this). It is a stdio JSON-RPC process — no socket, no HTTP, no web framework. Every
``tools/call`` is authorised by :class:`~bughunter.mcp.gate.ScopeGate` BEFORE the handler
runs, so an out-of-scope or disabled call never reaches the network.
"""

from __future__ import annotations

import json
from typing import Any

from bughunter.security import Halt
from bughunter.tools.base import ScopeViolation
from bughunter.tools.safety import redact_observation_text

from .gate import ScopeGate
from .protocol import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    PROTOCOL_VERSION,
    JsonRpcError,
    Request,
    Transport,
    error,
    parse_request,
    success,
)
from .runtime import McpRuntime, ToolOutcome
from .tools import McpTool, build_registry

SERVER_NAME = "bughunter"
SERVER_VERSION = "0.1.0"

# S4-9c: the FIXED refusal of a model-backed tool under the LLM stop (no path, no detail).
LLM_STOP_REFUSAL = "refused [LLM_STOP]"

_NOTIFICATION_METHODS = frozenset({"notifications/initialized", "notifications/cancelled"})


def _content_result(outcome: ToolOutcome) -> dict[str, Any]:
    result: dict[str, Any] = {
        "content": [{"type": "text", "text": outcome.text}],
        "isError": outcome.is_error,
    }
    if outcome.structured is not None:
        result["structuredContent"] = outcome.structured
    return result


class McpServer:
    """Dispatches MCP methods against a bound :class:`McpRuntime`."""

    def __init__(
        self,
        runtime: McpRuntime,
        *,
        registry: list[McpTool] | None = None,
        name: str = SERVER_NAME,
        version: str = SERVER_VERSION,
    ) -> None:
        self._runtime = runtime
        self._registry = registry if registry is not None else build_registry()
        self._by_name = {t.name: t for t in self._registry}
        self._gate = ScopeGate(
            runtime.guard,
            enable_mutation=runtime.enable_mutation,
            has_model=runtime.card is not None,
        )
        self._name = name
        self._version = version

    # -- visibility -----------------------------------------------------------

    def _visible_tools(self) -> list[McpTool]:
        """Mutating tools are hidden from the catalog unless explicitly enabled."""
        return [
            t for t in self._registry
            if not (t.mutating and not self._runtime.enable_mutation)
        ]

    # -- dispatch -------------------------------------------------------------

    def _dispatch(self, req: Request) -> dict[str, Any]:
        method = req.method
        if method == "initialize":
            return {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self._name, "version": self._version},
            }
        if method == "ping":
            return {}
        if method in _NOTIFICATION_METHODS:
            return {}
        if method == "tools/list":
            return {
                "tools": [
                    {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
                    for t in self._visible_tools()
                ]
            }
        if method == "tools/call":
            return self._tools_call(req.params)
        raise JsonRpcError(METHOD_NOT_FOUND, f"unknown method: {method}")

    def _tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise JsonRpcError(INVALID_PARAMS, "tools/call requires a 'name'")
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            raise JsonRpcError(INVALID_PARAMS, "'arguments' must be an object")

        tool = self._by_name.get(name)
        if tool is None:
            return _content_result(ToolOutcome(f"unknown tool: {name}", is_error=True))

        # THE GATE — scope/mutation/model are enforced in code before any handler runs.
        decision = self._gate.authorize(tool, arguments)
        if not decision.allow:
            return _content_result(ToolOutcome(decision.as_text(), is_error=True))

        try:
            halts = self._runtime.guard.halts
            if tool.requires_model and halts is not None:
                halts.check_kill()  # S4-10a: first, it ends the server
                halts.check_llm()  # S4-9c: before the handler builds or writes anything
            outcome = tool.handler(self._runtime, arguments)
        except Halt as halt:  # the LLM stop only: any other halt still ends the server
            if halt.kind != "LLM_STOP":
                raise
            outcome = ToolOutcome(LLM_STOP_REFUSAL, is_error=True)
        except ScopeViolation as exc:  # inner guard caught egress the gate did not pre-model
            dec = exc.decision
            outcome = ToolOutcome(f"scope-denied [{dec.reason}]: {dec.detail}", is_error=True)
        except (ValueError, KeyError, TypeError) as exc:  # bad args / unknown identity label
            msg = redact_observation_text(f"tool error: {type(exc).__name__}: {exc}")
            outcome = ToolOutcome(msg, is_error=True)
        return _content_result(outcome)

    # -- message / run loop ---------------------------------------------------

    def handle(self, obj: dict[str, Any]) -> dict[str, Any] | None:
        """Process one parsed message. Returns the response, or None for a notification."""
        try:
            req = parse_request(obj)
        except JsonRpcError as exc:
            return error(obj.get("id"), exc)
        try:
            result = self._dispatch(req)
        except JsonRpcError as exc:
            return None if req.is_notification else error(req.id, exc)
        except Exception as exc:  # noqa: BLE001 - never let the loop die on a handler bug
            if req.is_notification:
                return None
            # Scrub for consistency with the per-handler path: no exception message ever
            # echoes a credential to the client, even from an unforeseen handler bug.
            msg = redact_observation_text(f"{type(exc).__name__}: {exc}")
            return error(req.id, JsonRpcError(INTERNAL_ERROR, msg))
        if req.is_notification:
            return None
        return success(req.id, result)

    def serve(self, transport: Transport) -> None:
        """Read/respond until the transport reaches end-of-stream."""
        while True:
            try:
                obj = transport.read_message()
            except json.JSONDecodeError as exc:
                transport.write_message(error(None, JsonRpcError(PARSE_ERROR, str(exc))))
                continue
            except JsonRpcError as exc:
                transport.write_message(error(None, exc))
                continue
            if obj is None:
                return
            response = self.handle(obj)
            if response is not None:
                transport.write_message(response)
