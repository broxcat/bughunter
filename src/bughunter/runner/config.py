"""Runner configuration (S4-2, PLAN « Incrément S4 » §S4.4.9; example
``configs/runner.example.yaml``).

Validated entirely at LOAD time; any problem is a :class:`RunnerConfigError` (exit 2). Rules:

* unknown keys are refused at EVERY level (like ``CampaignConfig.from_record``) — so the
  required gates (:data:`UNATTENDED_REQUIRED_GATES`, a code constant, Q10) and the budget
  breach policy (always a halt until ``runner release --budget``, Q4) cannot be configured:
  ``unattended_required_gates`` / ``on_breach`` are unknown keys;
* NO SECRET can be written here: a key that names a secret (a ``_``-separated part equal to
  ``url``, ``token``, ``password``, ``secret`` or ``key``) is refused unless it ends in
  ``_env`` (the NAME of an environment variable): the only ones are
  ``notify.webhook.url_env`` / ``token_env`` (S4-5) and ``notify.email.username_env`` /
  ``password_env`` (S4-7a), resolved by ``runner/channels.py``;
* ``notify.channels`` always contains ``log`` (D2); ``webhook`` and ``email`` are opt-in and
  each goes with its ``notify.<channel>`` section (one without the other is refused);
* bounds > 0; ``max_concurrent_campaigns`` in 1..4; a target appears once (also after
  ``safe_target_name``: one state directory per target); exactly one of ``model`` /
  ``routing`` per target; each target's reserves fit in its hourly cap;
* error messages name the (KNOWN) key or the section and the rule, never a value, an unknown key
  nor the file's path; whatever else goes wrong while reading, parsing or validating (PyYAML puts
  the offending value in its own errors) is a :class:`RunnerConfigUnloadable` with one FIXED
  text (S4-10b).

Path: ``--config`` / ``--runner-config`` > ``$BUGHUNTER_RUNNER_CONFIG`` > NO implicit default.
The real file lives OUTSIDE the repository (``/etc/bughunter/runner.yaml``).
"""

from __future__ import annotations

import ipaddress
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
from bughunter.security.cost import PICO_PER_MICRO, micro_units, valid_currency

__all__ = [
    "RUNNER_CONFIG_ENV",
    "RUNNER_CONFIG_VERSION",
    "UNATTENDED_REQUIRED_GATES",
    "BudgetConfig",
    "CostCap",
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

# Q10 (v1.20): the three gates are MANDATORY unattended — a code constant, never configurable.
UNATTENDED_REQUIRED_GATES: frozenset[Gate] = DEFAULT_GATES

RUNNER_CONFIG_ENV = "BUGHUNTER_RUNNER_CONFIG"
RUNNER_CONFIG_VERSION = 1
_MAX_CONFIG_BYTES = 64 * 1024
_MAX_TARGETS = 256
_INT_MAX = 10**18  # S4-10b: bound of every integer without a maximum of its own
_CHANNELS = frozenset({"log", "webhook", "email"})  # S4-5 webhook, S4-7a email (§S4.16.4)
# S4-6 (§S4.16.2): bounds of logs.requests_max_bytes (64 KiB .. 1 GiB, default 20 MiB)
_REQUESTS_MAX_BYTES_MIN = 65536
_REQUESTS_MAX_BYTES_MAX = 1073741824
_REQUESTS_MAX_BYTES_DEFAULT = 20971520
# S4-5 (§S4.16.3): notify.webhook.timeout_s bounds (seconds) and default
_WEBHOOK_TIMEOUT_MIN, _WEBHOOK_TIMEOUT_MAX, _WEBHOOK_TIMEOUT_DEFAULT = 1.0, 10.0, 5.0
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
# S4-7a (§S4.16.4, v1.22.8): notify.email bounds
_EMAIL_TIMEOUT_MIN, _EMAIL_TIMEOUT_MAX, _EMAIL_TIMEOUT_DEFAULT = 1.0, 10.0, 5.0
_EMAIL_SECURITIES = frozenset({"starttls", "ssl", "none"})
_EMAIL_MAX_RECIPIENTS = 5
# v1.22.9 (§S4.16.18.B.1): RFC 5322 dot-atom local part <= 64, domain >= 2 DNS labels; the
# total length <= 254 is checked in _address. (The contract names the label pattern `_LABEL`;
# that name already holds the runner_label regex here, hence `_ADDRESS_LABEL`.)
_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_ADDRESS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_ADDRESS = re.compile(rf"(?={_ATEXT}(?:\.{_ATEXT})*@)(?=[^@]{{1,64}}@)"
                      rf"{_ATEXT}(?:\.{_ATEXT})*@{_ADDRESS_LABEL}(?:\.{_ADDRESS_LABEL})+")
_ADDRESS_MAX = 254
# a DNS name of [A-Za-z0-9-] labels (§S4.16.4 (a)); a literal IP is accepted separately; the
# FORM (numeric last label, trailing dot, embedded IPv4) is checked at start-up (channels.py)
_HOST_NAME = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.?")
_SECRET_PARTS = frozenset({"url", "token", "password", "secret", "key"})
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")


class RunnerConfigError(ValueError):
    """The runner config is missing, unreadable or invalid (exit 2)."""


class RunnerConfigUnloadable(RunnerConfigError):
    """Anything else the load met (S4-10b): the text is FIXED, the exception that caused it is
    never shown (it may carry a value)."""


@dataclass(frozen=True)
class CostCap:
    """``budget.cost_per_24h`` + ``budget.cost_currency`` (S4-9a): GLOBAL, rolling 24 h."""

    cap: int                      # pico-units of `currency`
    currency: str


@dataclass(frozen=True)
class BudgetConfig:
    tokens_per_24h: int = 15_000_000
    llm_calls_per_24h: int = 2000
    cost: CostCap | None = None   # S4-9a: None => no cost meter at all


@dataclass(frozen=True)
class WebhookConfig:
    """``notify.webhook`` (S4-5): the NAMES of the variables holding the URL / token (the
    values live in ``runner.env``, never here)."""

    url_env: str
    token_env: str | None = None
    timeout_s: float = _WEBHOOK_TIMEOUT_DEFAULT
    ca_file: Path | None = None


@dataclass(frozen=True)
class EmailConfig:
    """``notify.email`` (S4-7a): the SMTP endpoint, the NAMES of the credential variables
    (both or none; never with ``security: none``), one sender, 1..5 recipients."""

    host: str
    port: int
    security: str                             # "starttls" | "ssl" | "none"
    sender: str
    recipients: tuple[str, ...]
    username_env: str | None = None
    password_env: str | None = None
    timeout_s: float = _EMAIL_TIMEOUT_DEFAULT


@dataclass(frozen=True)
class NotifyConfig:
    channels: tuple[str, ...] = ("log",)
    webhook: WebhookConfig | None = None      # S4-5: set iff "webhook" in channels
    email: EmailConfig | None = None          # S4-7a: set iff "email" in channels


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
_BUDGET_KEYS = frozenset({"tokens_per_24h", "llm_calls_per_24h", "cost_per_24h",
                          "cost_currency"})
_NOTIFY_KEYS = frozenset({"channels", "webhook", "email"})
_EMAIL_KEYS = frozenset({"host", "port", "security", "username_env", "password_env", "sender",
                         "recipients", "timeout_s"})
_WEBHOOK_KEYS = frozenset({"url_env", "token_env", "timeout_s", "ca_file"})
_LOGS_KEYS = frozenset({"events_max_bytes", "events_keep", "requests_max_bytes",
                        "requests_keep"})
_TARGET_KEYS = frozenset({"target", "alias", "model", "routing", "requests_per_hour"})
# the only keys a message may name (S4-10b): any other text may be a pasted value
_KNOWN_KEYS = (_TOP_KEYS | _BUDGET_KEYS | _NOTIFY_KEYS | _EMAIL_KEYS | _WEBHOOK_KEYS | _LOGS_KEYS
               | _TARGET_KEYS)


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


class _DuplicateKey(yaml.constructor.ConstructorError):
    """A mapping key given twice; ``known`` is the key when it is one of :data:`_KNOWN_KEYS`."""

    def __init__(self, key: object) -> None:
        super().__init__(None, None, "duplicate key", None)
        self.known = key if isinstance(key, str) and key in _KNOWN_KEYS else None


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> Any:
    loader.flatten_mapping(node)
    seen: list[Any] = []
    for key_node, _value in node.value:
        key = loader.construct_object(key_node)
        if key in seen:
            raise _DuplicateKey(key)
        seen.append(key)
    return loader.construct_mapping(node)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def load_runner_config(path: Path) -> RunnerConfig:
    """Read and validate ``path`` (size-bounded, UTF-8, safe YAML without duplicate keys):
    :class:`RunnerConfigError` on ANY failure, :class:`RunnerConfigUnloadable` when it is not one
    of the known ones (S4-10b)."""
    try:
        return _load(path)
    except RunnerConfigError:
        raise
    except Exception:  # reading, YAML or validation: its text may carry a value
        raise RunnerConfigUnloadable("the runner config cannot be loaded") from None


def _load(path: Path) -> RunnerConfig:
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise RunnerConfigError(
            f"cannot read the runner config ({type(exc).__name__})") from None
    if len(raw) > _MAX_CONFIG_BYTES:
        raise RunnerConfigError(f"the runner config is larger than {_MAX_CONFIG_BYTES} bytes")
    try:
        data = yaml.load(raw.decode("utf-8"), Loader=_UniqueKeyLoader)  # SafeLoader subclass
    except UnicodeDecodeError:
        raise RunnerConfigError("the runner config is not UTF-8") from None
    except _DuplicateKey as exc:
        raise RunnerConfigError("the runner config: duplicate key"
                                + ("" if exc.known is None else f" {exc.known!r}")) from None
    except yaml.constructor.ConstructorError:
        raise RunnerConfigError("the runner config: unsupported YAML construct") from None
    except (yaml.YAMLError, RecursionError) as exc:
        raise RunnerConfigError(
            f"the runner config is not valid YAML ({type(exc).__name__})") from None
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
                    "a key names a secret: a secret never goes in the runner config (only the "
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
            raise RunnerConfigError(f"{where}: unknown key")
    return value


def _int(data: Mapping[str, Any], key: str, default: int, where: str, *,
         maximum: int = _INT_MAX, minimum: int | None = None) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RunnerConfigError(f"{where}{key} must be an integer > 0")
    if value > maximum:
        raise RunnerConfigError(f"{where}{key} must be at most {maximum}")
    if minimum is not None and value < minimum:
        raise RunnerConfigError(f"{where}{key} must be at least {minimum}")
    return value


def _seconds(data: Mapping[str, Any], key: str, default: float) -> float:
    value = data.get(key, default)
    if (isinstance(value, bool) or not isinstance(value, int | float)
            or (isinstance(value, float) and not math.isfinite(value)) or value <= 0):
        raise RunnerConfigError(f"{key} must be a number of seconds > 0")
    if isinstance(value, int) and value > _INT_MAX:  # a float has no such limit
        raise RunnerConfigError(f"{key} must be at most {_INT_MAX}")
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


def _cost_cap(budget: Mapping[str, Any]) -> CostCap | None:
    """``cost_per_24h`` and ``cost_currency``: both or neither (no default, S4-9a)."""
    if ("cost_per_24h" in budget) != ("cost_currency" in budget):
        raise RunnerConfigError("budget.cost_per_24h and budget.cost_currency go together")
    if "cost_per_24h" not in budget:
        return None
    try:
        micro = micro_units(budget["cost_per_24h"])
    except ValueError:
        micro = 0
    if micro <= 0:
        raise RunnerConfigError(
            "budget.cost_per_24h must be a quoted decimal string, > 0 and at most "
            "999999.999999 (quote the amount)")
    currency = budget["cost_currency"]
    if not valid_currency(currency):
        raise RunnerConfigError("budget.cost_currency must match [A-Z]{3}")
    return CostCap(cap=micro * PICO_PER_MICRO, currency=currency)


def _env_name(data: Mapping[str, Any], key: str, where: str) -> str:
    value = data[key]
    if not isinstance(value, str) or _ENV_NAME.fullmatch(value) is None:
        raise RunnerConfigError(
            f"{where}{key} must be the NAME of an environment variable "
            "([A-Z_][A-Z0-9_]{0,63})")
    return value


def _webhook(raw: object) -> WebhookConfig:
    """``notify.webhook`` (S4-5, §S4.16.3): exact keys, ``url_env`` mandatory."""
    where = "notify.webhook."
    data = _mapping(raw, "notify.webhook", _WEBHOOK_KEYS)
    if "url_env" not in data:
        raise RunnerConfigError(
            "notify.webhook.url_env is required (the NAME of the variable holding the URL)")
    url_env = _env_name(data, "url_env", where)
    token_env = _env_name(data, "token_env", where) if "token_env" in data else None
    timeout = data.get("timeout_s", _WEBHOOK_TIMEOUT_DEFAULT)
    if (isinstance(timeout, bool) or not isinstance(timeout, int | float)
            or not _WEBHOOK_TIMEOUT_MIN <= timeout <= _WEBHOOK_TIMEOUT_MAX):  # nan and inf included
        raise RunnerConfigError(
            f"notify.webhook.timeout_s must be a number of seconds in "
            f"{_WEBHOOK_TIMEOUT_MIN:g}..{_WEBHOOK_TIMEOUT_MAX:g}")
    ca_file: Path | None = None
    if "ca_file" in data:
        ca_raw = data["ca_file"]
        if (not isinstance(ca_raw, str) or not ca_raw.strip()
                or not Path(ca_raw).is_absolute()):
            raise RunnerConfigError("notify.webhook.ca_file must be an absolute path")
        ca_file = Path(ca_raw)
    return WebhookConfig(url_env=url_env, token_env=token_env, timeout_s=float(timeout),
                         ca_file=ca_file)


def _email_host(value: object) -> str:
    """Syntax only (ASCII, 1..253, no space or control character; a DNS name or a literal IP);
    the host FORM is checked at start-up by ``channels.check_host_form``."""
    if (not isinstance(value, str) or not value or len(value) > 253 or not value.isascii()
            or any(ord(c) <= 0x20 or ord(c) == 0x7f for c in value)):
        raise RunnerConfigError(
            "notify.email.host must be 1..253 ASCII characters without space or control")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        if _HOST_NAME.fullmatch(value) is None:
            raise RunnerConfigError(
                "notify.email.host must be a DNS name ([A-Za-z0-9-] labels) or a literal IP "
                "(no brackets)") from None
    return value


def _address(value: object, where: str) -> str:
    if (not isinstance(value, str) or not value.isascii() or len(value) > _ADDRESS_MAX
            or _ADDRESS.fullmatch(value) is None):
        raise RunnerConfigError(f"{where} must be one e-mail address (local@domain, ASCII)")
    return value


def _email(raw: object) -> EmailConfig:
    """``notify.email`` (S4-7a, §S4.16.4 v1.22.8): exact keys, the mandatory ones present."""
    where = "notify.email."
    data = _mapping(raw, "notify.email", _EMAIL_KEYS)
    for key in ("host", "port", "security", "sender", "recipients"):
        if key not in data:
            raise RunnerConfigError(f"notify.email.{key} is required")
    host = _email_host(data["host"])
    port = data["port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise RunnerConfigError("notify.email.port must be an integer in 1..65535")
    security = data["security"]
    if not isinstance(security, str) or security not in _EMAIL_SECURITIES:
        raise RunnerConfigError(
            f"notify.email.security must be one of {sorted(_EMAIL_SECURITIES)}")
    if ("username_env" in data) != ("password_env" in data):
        raise RunnerConfigError(
            "notify.email.username_env and notify.email.password_env go together")
    username_env = _env_name(data, "username_env", where) if "username_env" in data else None
    password_env = _env_name(data, "password_env", where) if "password_env" in data else None
    if security == "none" and username_env is not None:
        raise RunnerConfigError(
            "notify.email.security: none never carries credentials (no username_env / "
            "password_env)")
    sender = _address(data["sender"], "notify.email.sender")
    recipients_raw = data["recipients"]
    if (not isinstance(recipients_raw, list)
            or not 1 <= len(recipients_raw) <= _EMAIL_MAX_RECIPIENTS):
        raise RunnerConfigError(
            f"notify.email.recipients must be a list of 1..{_EMAIL_MAX_RECIPIENTS} addresses")
    recipients = tuple(_address(r, "notify.email.recipients[]") for r in recipients_raw)
    if len(set(recipients)) != len(recipients):
        raise RunnerConfigError("notify.email.recipients must be distinct")
    timeout = data.get("timeout_s", _EMAIL_TIMEOUT_DEFAULT)
    if (isinstance(timeout, bool) or not isinstance(timeout, int | float)
            or not _EMAIL_TIMEOUT_MIN <= timeout <= _EMAIL_TIMEOUT_MAX):  # nan and inf included
        raise RunnerConfigError(
            f"notify.email.timeout_s must be a number of seconds in "
            f"{_EMAIL_TIMEOUT_MIN:g}..{_EMAIL_TIMEOUT_MAX:g}")
    return EmailConfig(host=host, port=port, security=security, sender=sender,
                       recipients=recipients, username_env=username_env,
                       password_env=password_env, timeout_s=float(timeout))


def _notify(raw: object) -> NotifyConfig:
    """``notify`` (§S4.16.3, D2): ``log`` always present, a network channel opt-in WITH its
    section (and a section only with its channel)."""
    notify_raw = _mapping(raw, "notify", _NOTIFY_KEYS)
    channels_raw = notify_raw.get("channels", ["log"])
    if (not isinstance(channels_raw, list) or not channels_raw
            or any(not isinstance(c, str) or c not in _CHANNELS for c in channels_raw)
            or len(set(channels_raw)) != len(channels_raw) or "log" not in channels_raw):
        raise RunnerConfigError(
            f"notify.channels must be a non-empty list of {sorted(_CHANNELS)} without "
            "duplicates, always including 'log'")
    for channel in sorted(_CHANNELS - {"log"}):
        if (channel in channels_raw) != (channel in notify_raw):
            raise RunnerConfigError(
                f"notify.channels: the {channel!r} channel and the notify.{channel} section "
                "go together (one without the other is refused)")
    webhook = _webhook(notify_raw["webhook"]) if "webhook" in channels_raw else None
    email = _email(notify_raw["email"]) if "email" in channels_raw else None
    return NotifyConfig(channels=tuple(channels_raw), webhook=webhook, email=email)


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
        llm_calls_per_24h=_int(budget_raw, "llm_calls_per_24h", 2000, "budget."),
        cost=_cost_cap(budget_raw))
    notify = _notify(top.get("notify", {}))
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
        notify=notify, logs=logs,
    )
