"""Read-only Burp MCP CLIENT (PLAN "Incrément S3"): bughunter consumes Burp's proxy history.

The opposite direction of ``bughunter.mcp`` (which IS a server). OFF by default; reached only
through the ``burp`` CLI commands (lazy imports). This package never imports
``bughunter.mcp``, ``llm``, ``agents``, ``orchestrator.react``/``pipeline`` nor
``tools.http``, and is never imported by them (AST test, I49).

PURE re-exports only (config, errors): importing the package builds no client and no
transport and imports neither ``httpx`` nor ``subprocess`` code of this package.
"""

from __future__ import annotations

from .config import (
    BURP_CONFIG_ENV,
    BurpLimits,
    BurpMcpConfig,
    ItemFields,
    Paging,
    load_burp_config,
    resolve_burp_config_path,
)
from .errors import (
    BurpConfigError,
    BurpError,
    BurpProtocolError,
    BurpToolRefused,
    BurpUnavailable,
)

__all__ = [
    "BURP_CONFIG_ENV",
    "BurpConfigError",
    "BurpError",
    "BurpLimits",
    "BurpMcpConfig",
    "BurpProtocolError",
    "BurpToolRefused",
    "BurpUnavailable",
    "ItemFields",
    "Paging",
    "load_burp_config",
    "resolve_burp_config_path",
]
