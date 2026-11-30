"""Error hierarchy of the read-only Burp MCP client (PLAN §S3.3).

Messages are built by bughunter only (exception TYPE + a fixed cause, never a server text):
anything that comes from Burp is untrusted and may carry secrets or instructions.
"""

from __future__ import annotations

__all__ = [
    "BurpConfigError",
    "BurpError",
    "BurpProtocolError",
    "BurpToolRefused",
    "BurpUnavailable",
]


class BurpError(Exception):
    """Root of every Burp MCP integration error."""


class BurpConfigError(BurpError, ValueError):
    """Invalid Burp MCP config: exit 2, nothing was built."""


class BurpUnavailable(BurpError):
    """Connection, timeout, redirect, size cap, EOF or crash of the stdio proxy."""


class BurpProtocolError(BurpUnavailable):
    """Invalid JSON-RPC envelope, unsupported protocol version or unexpected id."""


class BurpToolRefused(BurpError):
    """PROGRAMMING error: a tools/call on a name that is not resolved (never caught)."""
