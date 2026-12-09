"""MCP server brain for bughunter — exposes the EXISTING engine to Claude/ChatGPT.

A single stdio JSON-RPC server (``bughunter mcp serve``) surfaces recon/surface/hunt/
validate/status and the scope-gated probes as MCP tools. It adds the "external MCP client"
brain WITHOUT removing or degrading the built-in ``hunt`` brain (a Claude model card
via the native Anthropic API): the engine, the scope_guard and the skills are shared.
Every tool call is scope-enforced in code by the :class:`ScopeGate` before any network egress.
No web stack — stdio only.
"""

from __future__ import annotations

from .doctor import McpDoctorReport, build_mcp_report
from .gate import GateDecision, ScopeGate
from .protocol import (
    InMemoryTransport,
    JsonRpcError,
    StdioTransport,
    Transport,
)
from .runtime import McpRuntime, ToolOutcome
from .server import McpServer
from .tools import McpTool, build_registry

__all__ = [
    "GateDecision",
    "InMemoryTransport",
    "JsonRpcError",
    "McpDoctorReport",
    "McpRuntime",
    "McpServer",
    "McpTool",
    "ScopeGate",
    "StdioTransport",
    "ToolOutcome",
    "Transport",
    "build_mcp_report",
    "build_registry",
]
