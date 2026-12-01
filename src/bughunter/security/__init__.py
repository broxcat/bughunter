"""Security layer: deterministic scope enforcement for every outbound request."""

from __future__ import annotations

from .halt import (
    HALT_EXIT,
    Halt,
    HaltKind,
    HaltSource,
    HourlyCap,
    KillSwitch,
    MeterUsage,
    StopFlag,
    TokenMeter,
    env_kill_path,
    global_kill_path,
    global_kill_paths,
    hourly_cap_path,
    target_kill_path,
    token_meter_path,
)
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
from .scope_guard import (
    HALT_REASONS,
    Decision,
    RateLimiter,
    ScopeGuard,
    halt_for,
    is_safe_read_url,
)

__all__ = [
    "HALT_EXIT",
    "HALT_REASONS",
    "Decision",
    "ExecutionPolicy",
    "Halt",
    "HaltKind",
    "HaltSource",
    "HourlyCap",
    "KillSwitch",
    "MeterUsage",
    "RateLimiter",
    "Scope",
    "ScopeAsset",
    "ScopeError",
    "ScopeGuard",
    "StopFlag",
    "TestCategory",
    "TimeWindow",
    "TokenMeter",
    "detect_scope_asset",
    "env_kill_path",
    "global_kill_path",
    "global_kill_paths",
    "halt_for",
    "hourly_cap_path",
    "is_safe_read_url",
    "load_scope",
    "matches_host",
    "normalize_fqdn",
    "target_kill_path",
    "token_meter_path",
]
