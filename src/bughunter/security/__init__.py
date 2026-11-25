"""Security layer: deterministic scope enforcement for every outbound request."""

from __future__ import annotations

from .policy import ExecutionPolicy, TestCategory, TimeWindow
from .scope import (
    Scope,
    ScopeAsset,
    ScopeError,
    detect_scope_asset,
    load_scope,
    matches_host,
    normalize_fqdn,
)
from .scope_guard import Decision, RateLimiter, ScopeGuard, is_safe_read_url

__all__ = [
    "Decision",
    "ExecutionPolicy",
    "RateLimiter",
    "Scope",
    "ScopeAsset",
    "ScopeError",
    "ScopeGuard",
    "TestCategory",
    "TimeWindow",
    "detect_scope_asset",
    "is_safe_read_url",
    "load_scope",
    "matches_host",
    "normalize_fqdn",
]
