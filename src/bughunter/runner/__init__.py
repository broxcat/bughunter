"""Unattended runner (PLAN « Incrément S4 »). S4-2: the runner configuration schema and the
required-gates constant. S4-3: the pure planner (``plan``), the supervisor loop
(``supervisor``), its files (``state``), events journal (``events``), log notifier
(``notify``) and read-only campaign views (``views``) — import them from their modules.
S4-5: the network channels (``channels``, webhook) — never imported here (no network import
when the package is imported).

The runner never approves anything, never creates a campaign and writes only under
``<runner_state_root>/.runner/`` (§S4.4.1)."""

from __future__ import annotations

from .config import (
    RUNNER_CONFIG_ENV,
    RUNNER_CONFIG_VERSION,
    UNATTENDED_REQUIRED_GATES,
    BudgetConfig,
    EmailConfig,
    LogsConfig,
    NotifyConfig,
    RunnerConfig,
    RunnerConfigError,
    RunnerConfigUnloadable,
    TargetConfig,
    WebhookConfig,
    load_runner_config,
    parse_runner_config,
    resolve_runner_config_path,
)

__all__ = [
    "RUNNER_CONFIG_ENV",
    "RUNNER_CONFIG_VERSION",
    "UNATTENDED_REQUIRED_GATES",
    "BudgetConfig",
    "EmailConfig",
    "LogsConfig",
    "NotifyConfig",
    "RunnerConfig",
    "RunnerConfigError",
    "RunnerConfigUnloadable",
    "TargetConfig",
    "WebhookConfig",
    "load_runner_config",
    "parse_runner_config",
    "resolve_runner_config_path",
]
