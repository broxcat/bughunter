"""Tools layer: deterministic wrappers. Raw output to disk, capped scrubbed summaries.

Every outbound request passes through the scope guard (see :mod:`bughunter.tools.http`).
"""

from __future__ import annotations

from .base import RunCtx, ScopeViolation, Tool, ToolResult, cap_summary, write_raw
from .http import HttpClient, HttpResponse
from .safety import is_safe_read_url, redact_observation_text, safe_observation_url

__all__ = [
    "HttpClient",
    "HttpResponse",
    "RunCtx",
    "ScopeViolation",
    "Tool",
    "ToolResult",
    "cap_summary",
    "is_safe_read_url",
    "redact_observation_text",
    "safe_observation_url",
    "write_raw",
]
