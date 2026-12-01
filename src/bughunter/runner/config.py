"""Runner configuration (S4-2, PLAN « Incrément S4 » §S4.4.9; example
``configs/runner.example.yaml``).

Validated entirely at LOAD time; any problem is a :class:`RunnerConfigError` (exit 2). Rules:

* unknown keys are refused at EVERY level (like ``CampaignConfig.from_record``) — so the
  required gates (:data:`UNATTENDED_REQUIRED_GATES`, a code constant, Q10) and the budget
  breach policy (always a halt until ``runner release --budget``, Q4) cannot be configured:
  ``unattended_required_gates`` / ``on_breach`` are unknown keys;
* NO SECRET can be written here: a key that names a secret (a ``_``-separated part equal to
  ``url``, ``token``, ``password``, ``secret`` or ``key``) is refused unless it ends in
  ``_env`` (the NAME of an environment variable, S4-5) — and no ``*_env`` key exists in this
  first slice either;
* bounds > 0; ``max_concurrent_campaigns`` in 1..4; a target appears once (also after
  ``safe_target_name``: one state directory per target); exactly one of ``model`` /
  ``routing`` per target; each target's reserves fit in its hourly cap;
* error messages name the KEY and the rule, never the value.

Path: ``--config`` / ``--runner-config`` > ``$BUGHUNTER_RUNNER_CONFIG`` > NO implicit default.
The real file lives OUTSIDE the repository (``/etc/bughunter/runner.yaml``).
"""

from __future__ import annotations

import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from bughunter.campaign import DEFAULT_GATES, Gate
from bughunter.config import safe_target_name

__all__ = [
    "RUNNER_CONFIG_ENV",
    "RUNNER_CONFIG_VERSION",
    "UNATTENDED_REQUIRED_GATES",
    "BudgetConfig",
    "LogsConfig",
    "NotifyConfig",
    "RunnerConfig",
    "RunnerConfigError",
    "TargetConfig",
    "load_runner_config",
    "parse_runner_config",
    "resolve_runner_config_path",
]

# Q10 (v1.20): the three gates are MANDATORY unattended — a code constant, never configurable.
UNATTENDED_REQUIRED_GATES: frozenset[Gate] = DEFAULT_GATES

RUNNER_CONFIG_ENV = "BUGHUNTER_RUNNER_CONFIG"
RUNNER_CONFIG_VERSION = 1
_MAX_CONFIG_BYTES = 64 * 1024
_MAX_TARGETS = 256
_CHANNELS = frozenset({"log"})  # webhook = S4-5, email = S4-7 (not in this slice)
# S4-6 (§S4.16.2): bounds of logs.requests_max_bytes (64 KiB .. 1 GiB, default 20 MiB)
_REQUESTS_MAX_BYTES_MIN = 65536
_REQUESTS_MAX_BYTES_MAX = 1073741824
_REQUESTS_MAX_BYTES_DEFAULT = 20971520
_SECRET_PARTS = frozenset({"url", "token", "password", "secret", "key"})
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")


class RunnerConfigError(ValueError):
    """The runner config is missing, unreadable or invalid (exit 2)."""


@dataclass(frozen=True)
class BudgetConfig:
    tokens_per_24h: int = 15_000_000
    llm_calls_per_24h: int = 2000


@dataclass(frozen=True)
class NotifyConfig:
    channels: tuple[str, ...] = ("log",)


@dataclass(frozen=True)
class LogsConfig:
    events_max_bytes: int = 10 * 1024 * 1024
    events_keep: int = 5
    # S4-6 (§S4.16.2): the per-request journal of each unattended child
    requests_max_bytes: int = _REQUESTS_MAX_BYTES_DEFAULT
    requests_keep: int = 10


@dataclass(frozen=True)
class TargetConfig:
    """One target the runner may resume (its campaign is created by a human)."""

    target: str                   # the name given to `campaign resume`
    alias: str                    # the ONLY target identifier a notification may carry
    model: Path | None = None     # exactly one of model / routing (resolved vs the config dir)
    routing: Path | None = None
    requests_per_hour: int = 1200


@dataclass(frozen=True)
class RunnerConfig:
    source: Path
    targets: tuple[TargetConfig, ...]
    version: int = RUNNER_CONFIG_VERSION
    runner_label: str = "runner"
    poll_interval_s: float = 60.0
    max_concurrent_campaigns: int = 1
    stop_grace_s: float = 240.0
    max_child_runtime_s: float = 3600.0
    drain_grace_s: float = 900.0
    error_backoff_s: tuple[float, ...] = (60.0, 300.0, 900.0, 3600.0)
    max_consecutive_errors: int = 5
    locked_backoff_s: float = 120.0
    dispatch_reserve: int = 60
    recon_reserve: int = 300
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    logs: LogsConfig = field(default_factory=LogsConfig)

    def target(self, name: str) -> TargetConfig | None:
        """The configured entry named EXACTLY ``name`` (``None``: not a runner target)."""
        return next((t for t in self.targets if t.target == name), None)


_TOP_KEYS = frozenset({
    "version", "runner_label", "poll_interval_s", "max_concurrent_campaigns", "stop_grace_s",
    "max_child_runtime_s", "drain_grace_s", "error_backoff_s", "max_consecutive_errors",
    "locked_backoff_s", "dispatch_reserve", "recon_reserve", "budget", "notify", "logs",
    "targets",
})
_BUDGET_KEYS = frozenset({"tokens_per_24h", "llm_calls_per_24h"})
_NOTIFY_KEYS = frozenset({"channels"})
_LOGS_KEYS = frozenset({"events_max_bytes", "events_keep", "requests_max_bytes",
                        "requests_keep"})
_TARGET_KEYS = frozenset({"target", "alias", "model", "routing", "requests_per_hour"})


# --------------------------------------------------------------------------- path


def resolve_runner_config_path(flag: str | None,
                               environ: Mapping[str, str] | None = None) -> Path:
    """``flag`` > ``$BUGHUNTER_RUNNER_CONFIG`` > error (no implicit default). An EMPTY flag is
    refused (never read as "absent")."""
    if flag is not None:
        if not flag.strip():
            raise RunnerConfigError("the runner config path is empty")
        return Path(flag)
    env = os.environ if environ is None else environ
    value = env.get(RUNNER_CONFIG_ENV, "")
    if value.strip():
        return Path(value)
    raise RunnerConfigError(
        f"no runner config: pass its path or set {RUNNER_CONFIG_ENV} "
        "(example: configs/runner.example.yaml)")


# --------------------------------------------------------------------------- YAML


class _UniqueKeyLoader(yaml.SafeLoader):
    """``SafeLoader`` refusing duplicate mapping keys."""


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> Any:
    loader.flatten_mapping(node)
    seen: list[Any] = []
    for key_node, _value in node.value:
        key = loader.construct_object(key_node)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {_hint(key)}", key_node.start_mark)
        seen.append(key)
    return loader.construct_mapping(node)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def _hint(key: object) -> str:
    """A key, for an error message: only a short identifier-shaped key is echoed."""
    if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", key):
        return repr(key)
    return "<key>"


def load_runner_config(path: Path) -> RunnerConfig:
    """Read and validate ``path`` (size-bounded, UTF-8, safe YAML without duplicate keys)."""
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise RunnerConfigError(
            f"cannot read runner config {path} ({type(exc).__name__})") from None
    if len(raw) > _MAX_CONFIG_BYTES:
        raise RunnerConfigError(f"runner config {path} is larger than {_MAX_CONFIG_BYTES} bytes")
    try:
        data = yaml.load(raw.decode("utf-8"), Loader=_UniqueKeyLoader)  # SafeLoader subclass
    except UnicodeDecodeError:
        raise RunnerConfigError(f"runner config {path} is not UTF-8") from None
    except yaml.constructor.ConstructorError as exc:
        what = exc.problem if exc.problem and exc.problem.startswith("duplicate key") else (
            "unsupported YAML construct")
        raise RunnerConfigError(f"runner config {path}: {what}") from None
    except (yaml.YAMLError, RecursionError) as exc:
        raise RunnerConfigError(
            f"runner config {path} is not valid YAML ({type(exc).__name__})") from None
    return parse_runner_config(data, source=path)


# --------------------------------------------------------------------------- validation


def _secret_keys(node: object, seen: set[int] | None = None) -> None:
    """Refuse a secret-naming key anywhere (``*_env`` excepted), before any other rule.
    Each container is visited ONCE (YAML aliases share objects: an alias "billion laughs"
    stays linear in the document size)."""
    seen = set() if seen is None else seen
    if not isinstance(node, dict | list) or id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and not key.endswith("_env") and (
                    _SECRET_PARTS & set(key.lower().split("_"))):
                raise RunnerConfigError(
                    f"key {_hint(key)}: a secret never goes in the runner config (only the "
                    "NAME of an environment variable, in a *_env key)")
            _secret_keys(value, seen)
    else:
        for value in node:
            _secret_keys(value, seen)


def _mapping(value: object, where: str, allowed: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RunnerConfigError(f"{where} must be a mapping")
    for key in value:
        if not isinstance(key, str) or key not in allowed:
            raise RunnerConfigError(f"{where}: unknown key {_hint(key)}")
    return value


def _int(data: Mapping[str, Any], key: str, default: int, where: str, *,
         maximum: int | None = None, minimum: int | None = None) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RunnerConfigError(f"{where}{key} must be an integer > 0")
    if maximum is not None and value > maximum:
        raise RunnerConfigError(f"{where}{key} must be at most {maximum}")
    if minimum is not None and value < minimum:
        raise RunnerConfigError(f"{where}{key} must be at least {minimum}")
    return value


def _seconds(data: Mapping[str, Any], key: str, default: float) -> float:
    value = data.get(key, default)
    if (isinstance(value, bool) or not isinstance(value, int | float)
            or not math.isfinite(value) or value <= 0):
        raise RunnerConfigError(f"{key} must be a number of seconds > 0")
    return float(value)


def _path(value: object, where: str, base: Path) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise RunnerConfigError(f"{where} must be a non-empty path")
    path = Path(value)
    return path if path.is_absolute() else base / path


def _target(raw: object, index: int, base: Path, reserves: tuple[int, int]) -> TargetConfig:
    where = f"targets[{index}]"
    data = _mapping(raw, where, _TARGET_KEYS)
    name = data.get("target")
    if not isinstance(name, str) or not name.strip() or name != name.strip():
        raise RunnerConfigError(f"{where}.target must be a non-empty target name")
    if name.startswith("-"):  # never read as an option by the child's command line
        raise RunnerConfigError(f"{where}.target must not start with '-'")
    alias = data.get("alias", f"t{index + 1}")
    if not isinstance(alias, str) or _ALIAS.fullmatch(alias) is None:
        raise RunnerConfigError(f"{where}.alias must match [A-Za-z0-9][A-Za-z0-9_-]{{0,31}}")
    if ("model" in data) == ("routing" in data):
        raise RunnerConfigError(f"{where}: exactly one of model / routing")
    model = _path(data["model"], f"{where}.model", base) if "model" in data else None
    routing = _path(data["routing"], f"{where}.routing", base) if "routing" in data else None
    per_hour = _int(data, "requests_per_hour", 1200, f"{where}.")
    for reserve_key, reserve in zip(("dispatch_reserve", "recon_reserve"), reserves,
                                    strict=True):
        if reserve > per_hour:
            raise RunnerConfigError(
                f"{where}.requests_per_hour is below {reserve_key}: the target could never "
                "be dispatched")
    return TargetConfig(target=name, alias=alias, model=model, routing=routing,
                        requests_per_hour=per_hour)


def parse_runner_config(data: object, *, source: Path) -> RunnerConfig:
    """Validate an already-loaded document (see the module rules)."""
    try:
        _secret_keys(data)
    except RecursionError:
        raise RunnerConfigError("runner config is nested too deeply") from None
    top = _mapping(data, "runner config", _TOP_KEYS)
    version = top.get("version")
    if isinstance(version, bool) or version != RUNNER_CONFIG_VERSION:
        raise RunnerConfigError(f"version must be {RUNNER_CONFIG_VERSION}")
    label = top.get("runner_label", "runner")
    if not isinstance(label, str) or _LABEL.fullmatch(label) is None:
        raise RunnerConfigError("runner_label must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    backoff_raw = top.get("error_backoff_s", [60, 300, 900, 3600])
    if not isinstance(backoff_raw, list) or not backoff_raw or len(backoff_raw) > 32:
        raise RunnerConfigError("error_backoff_s must be a list of 1..32 numbers of seconds")
    backoff = tuple(_seconds({"error_backoff_s": v}, "error_backoff_s", 0.0)
                    for v in backoff_raw)
    budget_raw = _mapping(top.get("budget", {}), "budget", _BUDGET_KEYS)
    budget = BudgetConfig(
        tokens_per_24h=_int(budget_raw, "tokens_per_24h", 15_000_000, "budget."),
        llm_calls_per_24h=_int(budget_raw, "llm_calls_per_24h", 2000, "budget."))
    notify_raw = _mapping(top.get("notify", {}), "notify", _NOTIFY_KEYS)
    channels_raw = notify_raw.get("channels", ["log"])
    if (not isinstance(channels_raw, list) or not channels_raw
            or any(not isinstance(c, str) or c not in _CHANNELS for c in channels_raw)
            or len(set(channels_raw)) != len(channels_raw)):
        raise RunnerConfigError(
            f"notify.channels must be a non-empty list of {sorted(_CHANNELS)} (webhook and "
            "email come later)")
    logs_raw = _mapping(top.get("logs", {}), "logs", _LOGS_KEYS)
    logs = LogsConfig(events_max_bytes=_int(logs_raw, "events_max_bytes", 10 * 1024 * 1024,
                                            "logs."),
                      events_keep=_int(logs_raw, "events_keep", 5, "logs.", maximum=100),
                      requests_max_bytes=_int(
                          logs_raw, "requests_max_bytes", _REQUESTS_MAX_BYTES_DEFAULT, "logs.",
                          minimum=_REQUESTS_MAX_BYTES_MIN, maximum=_REQUESTS_MAX_BYTES_MAX),
                      requests_keep=_int(logs_raw, "requests_keep", 10, "logs.", maximum=100))
    dispatch_reserve = _int(top, "dispatch_reserve", 60, "")
    recon_reserve = _int(top, "recon_reserve", 300, "")
    targets_raw = top.get("targets")
    if not isinstance(targets_raw, list) or not targets_raw or len(targets_raw) > _MAX_TARGETS:
        raise RunnerConfigError(f"targets must be a list of 1..{_MAX_TARGETS} entries")
    base = source.parent
    targets = tuple(_target(raw, i, base, (dispatch_reserve, recon_reserve))
                    for i, raw in enumerate(targets_raw))
    for what, keys in (("target", [t.target for t in targets]),
                       ("target directory", [safe_target_name(t.target) for t in targets]),
                       ("alias", [t.alias for t in targets])):
        if len(set(keys)) != len(keys):
            raise RunnerConfigError(f"targets: duplicate {what}")
    return RunnerConfig(
        source=source, targets=targets, version=RUNNER_CONFIG_VERSION, runner_label=label,
        poll_interval_s=_seconds(top, "poll_interval_s", 60.0),
        max_concurrent_campaigns=_int(top, "max_concurrent_campaigns", 1, "", maximum=4),
        stop_grace_s=_seconds(top, "stop_grace_s", 240.0),
        max_child_runtime_s=_seconds(top, "max_child_runtime_s", 3600.0),
        drain_grace_s=_seconds(top, "drain_grace_s", 900.0),
        error_backoff_s=backoff,
        max_consecutive_errors=_int(top, "max_consecutive_errors", 5, ""),
        locked_backoff_s=_seconds(top, "locked_backoff_s", 120.0),
        dispatch_reserve=dispatch_reserve, recon_reserve=recon_reserve, budget=budget,
        notify=NotifyConfig(channels=tuple(channels_raw)), logs=logs,
    )
