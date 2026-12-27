"""Runtime configuration: env, per-target paths, and policy/guard assembly.

CLI + files only — no server, no DB (S5). A target's data lives in ``bughunter_<target>/``
under :func:`workspace_root` (``./workspaces/`` unless ``$BUGHUNTER_STATE_DIR`` is set); the GLOBAL
runner state (``.runner/``) lives under :func:`runner_state_root` (``$BUGHUNTER_STATE_DIR``,
else ``$XDG_STATE_HOME/bughunter``); shipped model cards are found by :func:`models_dir`,
never in the CWD. The user config file (S5-B) is :func:`user_config_path`, read by
:func:`load_user_config` (bounded, never blocking, never cached).
"""

from __future__ import annotations

import errno
import json
import logging
import math
import os
import re
import stat
import sys
import time
import tomllib
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal
from urllib.parse import urlsplit

from bughunter.security import (
    CostMeter,
    HaltSource,
    HourlyCap,
    KillSwitch,
    Scope,
    ScopeError,
    ScopeGuard,
    StopFlag,
    TokenMeter,
    cost_meter_path,
    detect_scope_asset,
    global_kill_paths,
    global_llm_kill_paths,
    hourly_cap_path,
    load_scope,
    target_kill_path,
    target_llm_kill_path,
    token_meter_path,
)
from bughunter.security.policy import (
    DEFAULT_REQUESTS_PER_SECOND,
    FALLBACK_USER_AGENT,
    USER_AGENT_MAX,
    ExecutionPolicy,
    is_valid_user_agent,
)
from bughunter.security.scope import ScopeAsset, host_port_rule, is_valid_identity_value

# A target name becomes a directory ``bughunter_<name>/``; keep it to a safe charset so a scope
# like "*.example.com" cannot smuggle path separators or globs into a filesystem path.
_UNSAFE_TARGET = re.compile(r"[^A-Za-z0-9._-]+")


def safe_target_name(target: str) -> str:
    name = _UNSAFE_TARGET.sub("_", target.strip()).strip("._-")
    return name or "target"


def _dotenv_pairs(text: str) -> list[tuple[str, str]]:
    """The ``KEY=value`` pairs of a ``.env`` text, in order (the ONE analysis of both loaders)."""
    pairs: list[tuple[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        pairs.append((key.strip(), value.strip()))
    return pairs


def load_dotenv(path: str | Path = ".env") -> None:
    """Minimal .env loader (no dependency). Existing env vars win. Then the user's
    ``credentials.env`` (:func:`load_user_credentials`, S9-D.4): shell > ``./.env`` >
    ``credentials.env``. :func:`try_load_dotenv` never reads the latter."""
    p = Path(path)
    if p.exists():
        for key, value in _dotenv_pairs(p.read_text(encoding="utf-8")):
            os.environ.setdefault(key, value)
    load_user_credentials()


# S4-10d: past either bound a .env is unusable for kill/unkill (a kill never stalls on it: setting
# n variables costs n^2). load_dotenv has neither.
DOTENV_MAX_BYTES = 1024 * 1024
DOTENV_MAX_PAIRS = 4096  # parsed pairs, a repeated name included
_DOTENV_ABSENT = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ELOOP})


def _read_dotenv(path: str | Path) -> bytes | None:
    """At most :data:`DOTENV_MAX_BYTES` of a REGULAR file, else ``None``: the file may have been
    swapped since it was looked at, so the open does not block, the kind is checked again on
    the descriptor, and the read itself is bounded."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = bytearray()
        while len(data) <= DOTENV_MAX_BYTES:
            chunk = os.read(fd, min(1 << 16, DOTENV_MAX_BYTES + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data += chunk
        return None
    finally:
        os.close(fd)


def try_load_dotenv(path: str | Path = ".env") -> bool:
    """``runner kill|unkill`` ONLY (S4-10d, §S4.19.9): :func:`load_dotenv` that never raises,
    never waits and loads ALL or NOTHING; the process environment still wins.

    ``True``: absent (as ``Path.exists`` says it) or loaded. ``False``: anything else — not a
    readable regular UTF-8 file of at most :data:`DOTENV_MAX_BYTES` and :data:`DOTENV_MAX_PAIRS`,
    or ONE pair that cannot be an environment variable — and ``os.environ`` is exactly what it
    was."""
    added: list[str] = []
    try:
        try:
            found = os.stat(path)
        except OSError as exc:
            return exc.errno in _DOTENV_ABSENT
        if not stat.S_ISREG(found.st_mode) or found.st_size > DOTENV_MAX_BYTES:
            return False  # never opened: a device's open may already act or wait
        data = _read_dotenv(path)
        if data is None:
            return False
        pairs = _dotenv_pairs(data.decode("utf-8"))
        if len(pairs) > DOTENV_MAX_PAIRS:
            return False
        for key, value in pairs:
            if not key or b"\0" in os.fsencode(key) + os.fsencode(value):
                return False
        for key, value in pairs:
            if key not in os.environ:
                added.append(key)
                os.environ[key] = value
    except Exception:
        for key in added:
            os.environ.pop(key, None)
        return False
    return True


# --- the user's API keys: credentials.env next to config.toml (S9-D.4) -------------------------

CREDENTIALS_FILE_NAME: Final = "credentials.env"
# A stored name can only be an API key / token variable: never PATH, LD_*, BUGHUNTER_*, XDG_*.
API_KEY_ENV_RE: Final = re.compile(r"[A-Z][A-Z0-9_]{0,62}_(?:KEY|TOKEN)")  # fullmatch
SECRET_RE: Final = re.compile(r"[\x21-\x7e]{1,1024}")  # fullmatch


class _CredentialsRefused(Exception):
    """A fixed reason (never a value) why ``credentials.env`` is ignored as a whole."""


def user_credentials_path() -> Path:
    """``user_config_dir() / credentials.env`` (evaluated on every call)."""
    return user_config_dir() / CREDENTIALS_FILE_NAME


def _credential_line(raw: str) -> tuple[str, str] | None:
    """``(name, value)`` of one ``credentials.env`` line as written (blanks around both
    removed); ``None`` for a blank or comment line; ``("", "")`` for a line without ``=``."""
    line = raw.removesuffix("\r").strip(" \t")
    if not line or line.startswith("#"):
        return None
    name, sep, value = line.partition("=")
    return (name.strip(" \t"), value.strip(" \t")) if sep else ("", "")


def _credential_entries(text: str) -> list[tuple[str, str]]:
    """The ``NAME=value`` entries of a ``credentials.env`` text, in order, ALL valid (name
    :data:`API_KEY_ENV_RE`, value :data:`SECRET_RE`) or :class:`_CredentialsRefused`."""
    found = [(n, entry) for n, raw in enumerate(text.split("\n"), 1)
             if (entry := _credential_line(raw)) is not None]
    if len(found) > DOTENV_MAX_PAIRS:
        raise _CredentialsRefused(f"more than {DOTENV_MAX_PAIRS} entries")
    for n, (name, value) in found:
        if API_KEY_ENV_RE.fullmatch(name) is None or SECRET_RE.fullmatch(value) is None:
            raise _CredentialsRefused(f"invalid entry on line {n}")
    return [entry for _, entry in found]


def _read_credentials(path: Path) -> bytes | None:
    """``None``: absent (``lstat`` ENOENT/ENOTDIR). Else the bytes of a REGULAR file (never a
    link) of mode ``0o600`` or stricter and at most :data:`DOTENV_MAX_BYTES`, else
    :class:`_CredentialsRefused`. The open never follows a link nor blocks; the kind, mode
    and size are checked again on the descriptor and the read is bounded."""
    try:
        found = os.lstat(path)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise _CredentialsRefused("unreadable") from None
    if not stat.S_ISREG(found.st_mode):
        raise _CredentialsRefused("not a regular file")
    if found.st_mode & 0o077:
        raise _CredentialsRefused("permissions too open (chmod 600)")
    if found.st_size > DOTENV_MAX_BYTES:
        raise _CredentialsRefused(f"larger than {DOTENV_MAX_BYTES} bytes")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as exc:
        reason = "not a regular file" if exc.errno == errno.ELOOP else "unreadable"
        raise _CredentialsRefused(reason) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _CredentialsRefused("not a regular file")
        if st.st_mode & 0o077:
            raise _CredentialsRefused("permissions too open (chmod 600)")
        data = bytearray()
        while len(data) <= DOTENV_MAX_BYTES:
            chunk = os.read(fd, min(1 << 16, DOTENV_MAX_BYTES + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data += chunk
        raise _CredentialsRefused(f"larger than {DOTENV_MAX_BYTES} bytes")
    except OSError:
        raise _CredentialsRefused("unreadable") from None
    finally:
        os.close(fd)


def load_user_credentials() -> bool:
    """Load :func:`user_credentials_path` ALL or NOTHING with ``setdefault`` (the process and
    ``./.env`` win); never raises. ``True``: absent (no effect) or loaded. ``False``: refused —
    ``os.environ`` exactly as it was and ONE stderr line ``warning: ignoring <path>:
    <reason>``, the reason a fixed text (never a value): a link or not a regular file, mode
    beyond ``0o600``, oversized, not UTF-8, too many entries, an invalid name or value."""
    added: list[str] = []
    path: Path | None = None
    try:
        path = user_credentials_path()
        data = _read_credentials(path)
        if data is None:
            return True
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise _CredentialsRefused("not UTF-8") from None
        for name, value in _credential_entries(text):
            if name not in os.environ:
                added.append(name)
                os.environ[name] = value
        return True
    except Exception as exc:  # noqa: BLE001 - never raises: refused as a whole
        for name in added:
            os.environ.pop(name, None)
        reason = str(exc) if isinstance(exc, _CredentialsRefused) else "unreadable"
        with suppress(Exception):
            print(f"warning: ignoring {path or CREDENTIALS_FILE_NAME}: {reason}",
                  file=sys.stderr)
        return False


STATE_DIR_ENV: Final = "BUGHUNTER_STATE_DIR"
WORKSPACE_PREFIX: Final = "bughunter_"
BENCH_DIR_NAME: Final = "bughunter_bench"
WORKSPACES_DIR_NAME: Final = "workspaces"
SCOPE_VIEW_NAME: Final = "scope.md"


def _state_dir_override() -> Path | None:
    """``Path($BUGHUNTER_STATE_DIR)`` AS IS (never made absolute) when set and non-empty;
    ``None`` otherwise (an empty value counts as unset)."""
    value = os.environ.get(STATE_DIR_ENV)
    return Path(value) if value else None


def workspace_root() -> Path:
    """Parent of the per-target folders: the override AS IS, else ``Path("workspaces")``
    (S10-WS) — RELATIVE, resolved against the CWD at use, so refs stored in ledgers never
    carry the user's home. No ``workspaces/`` level is ever added under the override.
    Evaluated on every call, never cached; never created here (the first writer's
    ``mkdir(parents=True)`` creates it)."""
    override = _state_dir_override()
    return override if override is not None else Path(WORKSPACES_DIR_NAME)


def target_dir(target: str) -> Path:
    """``<workspace_root>/bughunter_<safe name>`` — the ONLY per-target join point."""
    return workspace_root() / f"{WORKSPACE_PREFIX}{safe_target_name(target)}"


def bench_dir() -> Path:
    """The benchmark folder, a sibling of the target folders
    (``<workspace_root>/bughunter_bench``)."""
    return workspace_root() / BENCH_DIR_NAME


def xdg_state_home() -> Path:
    """``$XDG_STATE_HOME`` when ABSOLUTE, else ``~/.local/state`` (relative or empty values
    are ignored, per the XDG spec)."""
    value = os.environ.get("XDG_STATE_HOME", "")
    if value and Path(value).is_absolute():
        return Path(value)
    return Path.home() / ".local" / "state"


def runner_state_root() -> Path:
    """Root of the GLOBAL ``.runner/`` state (kill/stop/halt flags, meters, request caps and
    logs, runner lock/status/events): the override, else ``$XDG_STATE_HOME/bughunter``.
    Never created here; the existing writers create what they write, when they write it."""
    override = _state_dir_override()
    return override if override is not None else xdg_state_home() / "bughunter"


def user_config_dir() -> Path:
    """``$XDG_CONFIG_HOME/bughunter`` when absolute, else ``~/.config/bughunter`` (S5-B):
    holds ``config.toml`` and the optional user ``models/`` and ``skills/``. Never created
    here: ``bughunter setup`` is its ONLY creator."""
    value = os.environ.get("XDG_CONFIG_HOME", "")
    base = Path(value) if value and Path(value).is_absolute() else Path.home() / ".config"
    return base / "bughunter"


# --- the user config file (S5-B, PLAN §S5.10.3) ------------------------------------------------

CONFIG_FILE_NAME: Final = "config.toml"
CONFIG_MAX_BYTES: Final = 64 * 1024
CONFIG_KEYS: Final = frozenset({"user_agent", "rps", "model", "routing"})
_USER_AGENT_MAX: Final = USER_AGENT_MAX  # alias: the ONE rule is security.policy's
_TOML_POSITION = re.compile(r"\(at line (\d+), column (\d+)\)")


class ConfigFileError(Exception):
    """The user config file exists but cannot be used. NOT a ``ValueError``/``OSError``: no
    existing ``except (OSError, ValueError)`` swallows it; ``main`` reports it (exit 2). The
    reason is one of a CLOSED set of fixed texts: never a value nor a key from the file."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"invalid config file {path}: {reason}")
        self.path = path
        self.reason = reason


UA_ENV_PATH: Final = Path("$BUGHUNTER_USER_AGENT")  # pseudo-path: NEVER opened
UA_ENV_REASON: Final = "environment variable must be 1 to 256 printable ASCII characters"


class UserAgentEnvError(ConfigFileError):
    """``$BUGHUNTER_USER_AGENT`` was CONSULTED (no scope / config UA), is non-empty and fails
    :func:`is_valid_user_agent` (S9-B.5). A :class:`ConfigFileError` so every existing handler
    applies unchanged; takes NO argument: the value never reaches an attribute nor a message."""

    def __init__(self) -> None:
        super().__init__(UA_ENV_PATH, UA_ENV_REASON)


HUNTER_USERNAME_ENV_PATH: Final = Path("$BUGHUNTER_HUNTER_USERNAME")  # pseudo-path: NEVER opened
HUNTER_USERNAME_ENV_REASON: Final = ("environment variable must be 1 to 256 printable ASCII "
                                     "characters without leading or trailing space")


class HunterUsernameEnvError(ConfigFileError):
    """``$BUGHUNTER_HUNTER_USERNAME`` is non-empty and fails :func:`is_valid_identity_value`
    (T1.10: CR / LF / NUL, control, non-ASCII, edge space, > 256). A :class:`ConfigFileError` so
    every existing handler applies unchanged; takes NO argument: the value never reaches an
    attribute nor a message."""

    def __init__(self) -> None:
        super().__init__(HUNTER_USERNAME_ENV_PATH, HUNTER_USERNAME_ENV_REASON)


RECON_MAX_SECONDS_ENV_PATH: Final = Path("$BUGHUNTER_RECON_MAX_SECONDS")  # NEVER opened
RECON_MAX_SECONDS_ENV_REASON: Final = (
    "environment variable must be a finite number of seconds greater than 0")


class ReconMaxSecondsEnvError(ConfigFileError):
    """``$BUGHUNTER_RECON_MAX_SECONDS`` is non-empty and is no usable cap (BH38). A
    :class:`ConfigFileError` so every existing handler applies unchanged; takes NO argument:
    the value never reaches an attribute nor a message."""

    def __init__(self) -> None:
        super().__init__(RECON_MAX_SECONDS_ENV_PATH, RECON_MAX_SECONDS_ENV_REASON)


HTTP_TIMEOUT_SECONDS_ENV_PATH: Final = Path("$BUGHUNTER_HTTP_TIMEOUT_SECONDS")  # NEVER opened
DEFAULT_HTTP_TIMEOUT_SECONDS: Final = 120.0  # connection, TLS, sending, first byte: 30 s each


class HttpTimeoutSecondsEnvError(ConfigFileError):
    """``$BUGHUNTER_HTTP_TIMEOUT_SECONDS`` is non-empty and is no usable limit (BH72); as
    :class:`ReconMaxSecondsEnvError`, the value is never shown."""

    def __init__(self) -> None:
        super().__init__(HTTP_TIMEOUT_SECONDS_ENV_PATH, RECON_MAX_SECONDS_ENV_REASON)


@dataclass(frozen=True)
class UserConfig:
    """The user config file as read. ``model``/``routing``: a card NAME as written, or an
    ABSOLUTE path (a relative one is joined to the file's folder, never the CWD)."""

    path: Path
    present: bool
    user_agent: str | None = None
    rps: float | None = None
    model: str | None = None
    routing: str | None = None


def user_config_path() -> Path:
    """``user_config_dir() / config.toml`` (evaluated on every call)."""
    return user_config_dir() / CONFIG_FILE_NAME


def _read_config_bytes(path: Path) -> bytes | None:
    """The file's bytes; ``None`` when ``stat`` fails (any ``OSError``: absent). A non-regular
    or oversized file is refused WITHOUT being opened; the open never blocks, the kind is
    checked again on the descriptor and the read is bounded (the ``_read_dotenv`` pattern)."""
    try:
        found = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISREG(found.st_mode):
        raise ConfigFileError(path, "not a regular file")
    if found.st_size > CONFIG_MAX_BYTES:
        raise ConfigFileError(path, f"larger than {CONFIG_MAX_BYTES} bytes")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise ConfigFileError(path, "unreadable") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ConfigFileError(path, "not a regular file")
        data = bytearray()
        while len(data) <= CONFIG_MAX_BYTES:
            chunk = os.read(fd, CONFIG_MAX_BYTES + 1 - len(data))
            if not chunk:
                return bytes(data)
            data += chunk
        raise ConfigFileError(path, f"larger than {CONFIG_MAX_BYTES} bytes")
    except OSError:
        raise ConfigFileError(path, "unreadable") from None
    finally:
        os.close(fd)


def _toml_reason(exc: Exception) -> str:
    """``invalid TOML`` plus the position when the parser gives one (never its text)."""
    match = _TOML_POSITION.search(str(exc)) if isinstance(exc, ValueError) else None
    return "invalid TOML" + (f" (line {match[1]}, column {match[2]})" if match else "")


def _card_value(path: Path, key: str, value: object) -> str:
    """A ``model``/``routing`` value: a NAME as is; a path absolute as is, relative joined to
    the file's folder (never the CWD); neither ``~`` nor ``$VAR`` expanded."""
    if not isinstance(value, str) or not value or any(ord(c) < 0x20 for c in value):
        raise ConfigFileError(path, f"{key}: expected a non-empty string without control "
                                    "characters")
    from bughunter.assets import is_bare_name  # local: assets imports config

    if is_bare_name(value) or Path(value).is_absolute():
        return value
    return str(path.parent / value)


def _parse_user_config(path: Path, data: bytes) -> UserConfig:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigFileError(path, "not UTF-8") from None
    try:
        table = tomllib.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ConfigFileError(path, _toml_reason(exc)) from None
    if not set(table) <= CONFIG_KEYS:
        raise ConfigFileError(
            path, f"unknown key (allowed: {', '.join(sorted(CONFIG_KEYS))})")
    user_agent = table.get("user_agent")
    if user_agent is not None and not is_valid_user_agent(user_agent):
        raise ConfigFileError(path, f"user_agent: expected a string of 1 to {_USER_AGENT_MAX} "
                                    "printable ASCII characters")
    rps = table.get("rps")
    if rps is not None and not (
            isinstance(rps, int | float) and not isinstance(rps, bool)
            and math.isfinite(rps) and rps > 0):
        raise ConfigFileError(path, "rps: expected a finite number greater than 0")
    model, routing = table.get("model"), table.get("routing")
    return UserConfig(
        path=path, present=True, user_agent=user_agent,
        rps=None if rps is None else float(rps),
        model=None if model is None else _card_value(path, "model", model),
        routing=None if routing is None else _card_value(path, "routing", routing))


def load_user_config() -> UserConfig:
    """The user config file NOW (never cached): absent (``stat`` fails) => ``UserConfig(path,
    False)``; present but unusable => :class:`ConfigFileError`."""
    path = user_config_path()
    data = _read_config_bytes(path)
    if data is None:
        return UserConfig(path, False)
    return _parse_user_config(path, data)


def user_config_state() -> str:
    """``absent`` | ``ok`` | ``invalid: <reason>`` (doctor, status, setup). Never raises."""
    try:
        return "ok" if load_user_config().present else "absent"
    except ConfigFileError as exc:
        return f"invalid: {exc.reason}"
    except Exception:  # noqa: BLE001 - a display line never fails the command
        return "invalid: unreadable"


def checkout_models_dir() -> Path | None:
    """``<repo>/models`` when this module runs from a source checkout (``<repo>/pyproject.toml``
    is a file and ``<repo>/models`` a folder, ``<repo>`` = ``parents[2]``), else ``None`` (an
    installed wheel). The CWD is NEVER consulted."""
    repo = Path(__file__).resolve().parents[2]
    if (repo / "pyproject.toml").is_file() and (repo / "models").is_dir():
        return repo / "models"
    return None


def models_dir() -> Path:
    """The SHIPPED model cards (read only): :func:`checkout_models_dir` in a source checkout,
    else ``<package>/models`` (may not exist => zero card listed). No environment variable;
    the CWD is NEVER consulted."""
    checkout = checkout_models_dir()
    return checkout if checkout is not None else Path(__file__).resolve().parent / "models"


def raw_dir(target: str) -> Path:
    return target_dir(target) / "raw"


def trajectories_path(target: str) -> Path:
    return target_dir(target) / "trajectories.jsonl"


def scope_path(target: str) -> Path:
    return target_dir(target) / "scope.json"


def scope_view_path(target: str) -> Path:
    """The human-readable view of the target's scope, next to its ``scope.json``."""
    return target_dir(target) / SCOPE_VIEW_NAME


# Where the workspace's resolved User-Agent comes from (S9.3).
UaSource = Literal["scope", "config", "env", "fallback"]

_SCOPE_VIEW_HEADER = ("<!-- Generated from scope.json by bughunter. "
                      "Do not edit: scope.json is authoritative. -->")


# BH31 (PLAN §BH31.3): what `bughunter recon` prints of Scope.dropped; the scope view has it all.
_DROPPED_SHOWN = 10  # entries
_DROPPED_TEXT_SHOWN = 120  # characters of one entry, before escaping


def _dropped_lines(scope: Scope, text_max: int | None = None) -> list[str]:
    """BH31: one ASCII line per ``scope.dropped`` entry, in file order; its text goes through
    ``json.dumps`` (as in :func:`render_scope_md`), cut to ``text_max`` characters + ``...``."""
    lines = []
    for entry in scope.dropped:
        shown = entry.asset[:text_max]
        cut = "..." if len(shown) < len(entry.asset) else ""
        lines.append(f"{json.dumps(shown)}{cut} type={entry.asset_type} reason={entry.reason}")
    return lines


def dropped_notes(target: str, scope: Scope) -> list[str]:
    """BH31: the lines ``bughunter recon`` prints at scope load; ``[]`` when nothing was
    dropped. DISPLAY ONLY, bounded; when it hides anything, the last line names the view. EVERY
    line is ASCII, the path too (``json.dumps``): no stdout refuses it, so it stops no recon."""
    if not scope.dropped:
        return []
    lines = _dropped_lines(scope, _DROPPED_TEXT_SHOWN)[:_DROPPED_SHOWN]
    notes = [f"entries dropped by type: {len(scope.dropped)} "
             "(a host that another entry covers can still be scanned)",
             *(f"  {ln}" for ln in lines)]
    if lines != _dropped_lines(scope):
        notes.append(f"  full list: {json.dumps(str(scope_view_path(target)))}")
    return notes


def _tls_shown(asset: ScopeAsset) -> str:
    """BH72: what follows an asset of the view when it has a TLS trust of its own; else ``""``."""
    if asset.tls is None:
        return ""
    if asset.tls.file is None:
        return " tls=INSECURE (its certificate is not verified)"
    return f" tls={asset.tls.kind} {json.dumps(asset.tls.file)}"


def render_scope_md(scope: Scope, user_agent: tuple[str, UaSource]) -> str:
    """The Markdown view of ``scope`` — PURE: no date, time, path, target or local host name.

    Values go through ``json.dumps`` (ASCII-escaped) so none can start a ``~~~`` line or carry
    a control / bidi character; the file's order is kept. ``user_agent`` is the RESOLVED
    ``(value, source)`` (the caller resolves, S9.5(1)): shown last, read-only.
    ``scope.identity`` headers (T1.10) listed read-only before the User-Agent, ONLY when set.
    ``scope.dropped`` entries (BH31) listed with their reason, ONLY when there are any."""
    lines = [_SCOPE_VIEW_HEADER, "# Scope", "", f"## Assets ({len(scope.assets)})", "~~~text"]
    lines += [f"{a.fmt} {json.dumps(a.normalized)}{_tls_shown(a)}" for a in scope.assets]
    lines += ["~~~", "", f"## Exclusions ({len(scope.exclusions)})"]
    if scope.exclusions:
        lines += ["~~~text", *(json.dumps(e) for e in scope.exclusions), "~~~"]
    else:
        lines.append("(none)")
    if scope.dropped:  # BH31: absent => the view is byte-identical to v1.109.8
        lines += ["", f"## Entries dropped by type: they authorize nothing ({len(scope.dropped)})",
                  "~~~text", *_dropped_lines(scope), "~~~",
                  "a typed entry that is neither `web` nor `api` is dropped: it authorizes no "
                  "request. It is not an exclusion either: `Assets` and `Exclusions` above alone "
                  "decide what is in scope"]
    if scope.time_windows:
        lines += ["", f"## Time windows ({len(scope.time_windows)})", "~~~text"]
        lines += [f"{w.start_hhmm}-{w.end_hhmm} {w.tz}" for w in scope.time_windows]
        lines.append("~~~")
    if scope.identity is not None:  # T1.10: absent => the view is byte-identical to v1.80
        lines += ["", f"## Identity headers ({len(scope.identity.headers)}, read-only)", "~~~text"]
        lines += [f"{json.dumps(name)}: {json.dumps(value)}"
                  for name, value in scope.identity.headers]
        lines += ["~~~", "set in scope.json `identity.headers` (editing this file has no effect)"]
    value, source = user_agent
    lines += ["", "## User-Agent (read-only)", "~~~text", json.dumps(value), "~~~",
              f"source: {source}",
              "set with `bughunter user-agent <target> --set <UA>` (stored in scope.json; "
              "editing this file has no effect)"]
    return "\n".join(lines) + "\n"


def write_scope_view(target: str, scope: Scope) -> bool:
    """Write :func:`render_scope_md` to :func:`scope_view_path` (atomically) ONLY when the
    existing regular file differs; ``True`` if written. ``OSError`` / ``UnicodeDecodeError``
    are swallowed (``False``, no message): the view is always regenerable. The User-Agent
    shown is :func:`resolve_user_agent` of ``scope``; a :class:`ConfigFileError` is swallowed
    too (view NOT rewritten, ``False``) — :func:`build_policy` raises it (S9.5(2))."""
    from bughunter.memory.durable import atomic_write_text

    path = scope_view_path(target)
    try:
        text = render_scope_md(scope, resolve_user_agent(scope))
    except ConfigFileError:
        return False
    try:
        try:
            st = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISREG(st.st_mode) and path.read_text(encoding="utf-8") == text:
                return False
        atomic_write_text(path, text)
    except (OSError, UnicodeDecodeError):
        return False
    return True


def resolve_user_agent(scope: Scope | None) -> tuple[str, UaSource]:
    """The workspace's User-Agent and where it comes from (S9.3, strongest first):
    ``scope.json`` ``user_agent`` > ``config.toml`` ``user_agent`` > ``$BUGHUNTER_USER_AGENT``
    (empty/unset: ignored) > :data:`FALLBACK_USER_AGENT`. Without a scope UA the config
    file is ALWAYS read: a :class:`ConfigFileError` propagates even with the env set; with
    one, the file is not read. The env is validated ONLY when consulted (S9-B.5, hyp. 478):
    non-empty and not :func:`is_valid_user_agent` => :class:`UserAgentEnvError`."""
    if scope is not None and scope.user_agent is not None:
        return scope.user_agent, "scope"
    from_file = load_user_config().user_agent
    if from_file is not None:
        return from_file, "config"
    value = os.environ.get("BUGHUNTER_USER_AGENT")
    if value:
        if not is_valid_user_agent(value):
            raise UserAgentEnvError()
        return value, "env"
    return FALLBACK_USER_AGENT, "fallback"


def set_scope_user_agent(target: str, user_agent: str | None) -> bool:
    """Set (``str``) or remove (``None``) the ``user_agent`` key of the target's EXISTING
    ``scope.json``; ``True`` if the file was written (S9.4(3)).

    Absent or not a regular file => ``FileNotFoundError`` (nothing derived, nothing created).
    The key is replaced IN PLACE or appended LAST (the other keys keep their order and
    values); the candidate ``json.dumps(data, indent=2) + "\n"`` passes the full
    :func:`load_scope` validation (else ``ScopeError``, file intact) and is written atomically
    ONLY when its bytes differ. Removing an absent key writes nothing."""
    from bughunter.memory.durable import atomic_write_text
    from bughunter.security.scope import parse_scope

    path = scope_path(target)
    try:
        st = path.lstat()
    except FileNotFoundError:
        raise FileNotFoundError(errno.ENOENT, "scope.json not found") from None
    if not stat.S_ISREG(st.st_mode):
        raise FileNotFoundError(errno.ENOENT, "scope.json is not a regular file")
    current = path.read_bytes()
    try:
        data = json.loads(current.decode("utf-8"))
    except ValueError:  # UnicodeDecodeError / JSONDecodeError: the value is never echoed
        raise ScopeError("scope.json is not valid UTF-8 JSON") from None
    if not isinstance(data, dict):
        raise ScopeError("scope.json must be a JSON object")
    absent = "user_agent" not in data
    if user_agent is None:
        data.pop("user_agent", None)
    else:
        data["user_agent"] = user_agent  # dict order: in place if present, else last
    candidate = json.dumps(data, indent=2) + "\n"
    parse_scope(candidate)  # ScopeError (or ValueError) before ANY write
    if (user_agent is None and absent) or candidate.encode("utf-8") == current:
        return False
    atomic_write_text(path, candidate)
    return True


def required_user_agent() -> str:
    """The User-Agent without a workspace: ``resolve_user_agent(None)[0]`` (a
    :class:`ConfigFileError` propagates)."""
    return resolve_user_agent(None)[0]


def requests_per_second() -> float:
    """Outbound request budget: ``BUGHUNTER_RPS`` > the config file's ``rps`` > 5/s.

    A vulnerability probe can fire several requests per endpoint (cmdi escalates to ~11
    benign payloads), so the default 5/s throttles it against an authorised test target.
    Raise it only with the program's permission. A set ``BUGHUNTER_RPS`` that is
    non-positive / unparseable falls back to the default WITHOUT reading the file (a typo
    never re-enables a higher rate from it). A :class:`ConfigFileError` propagates.
    """
    raw = os.environ.get("BUGHUNTER_RPS")
    if not raw:
        rps = load_user_config().rps
        return DEFAULT_REQUESTS_PER_SECOND if rps is None else rps
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_REQUESTS_PER_SECOND
    return value if value > 0 else DEFAULT_REQUESTS_PER_SECOND


def recon_max_seconds() -> float | None:
    """The time cap of ONE recon (BH38, PLAN §BH38.2): ``BUGHUNTER_RECON_MAX_SECONDS``; unset or
    empty => None, no cap. Anything but a finite number of seconds greater than 0 =>
    :class:`ReconMaxSecondsEnvError`: a mistyped cap never runs an unbounded recon."""
    raw = os.environ.get("BUGHUNTER_RECON_MAX_SECONDS")
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        raise ReconMaxSecondsEnvError from None
    if not (math.isfinite(value) and value > 0):
        raise ReconMaxSecondsEnvError
    return value


def http_timeout_seconds() -> float:
    """The total time of ONE request of ``HttpClient`` (BH72, PLAN §BH72.2):
    ``BUGHUNTER_HTTP_TIMEOUT_SECONDS``; unset or empty => :data:`DEFAULT_HTTP_TIMEOUT_SECONDS`.
    Anything but a finite number of seconds greater than 0 => :class:`HttpTimeoutSecondsEnvError`:
    there is no way to turn the limit off."""
    raw = os.environ.get("BUGHUNTER_HTTP_TIMEOUT_SECONDS")
    if not raw:
        return DEFAULT_HTTP_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        raise HttpTimeoutSecondsEnvError from None
    if not (math.isfinite(value) and value > 0):
        raise HttpTimeoutSecondsEnvError
    return value


def _split_exclusions(exclusions: list[str]) -> tuple[list[str], list[str]]:
    """Classify flat scope.json exclusions into (host rules, url path prefixes). A URL that is
    a host:port rule (``http://h:8443/``) stays AS IS among the host rules, where the guard
    reads its host and port: its path alone (``/``) would exclude everything (BH68)."""
    host_rules: list[str] = []
    url_prefixes: list[str] = []
    for raw in exclusions:
        try:
            asset = detect_scope_asset(raw)
        except ScopeError:
            host_rules.append(raw)
            continue
        if host_port_rule(raw) is not None:
            host_rules.append(raw)
        elif asset.fmt == "URL":
            url_prefixes.append(urlsplit(asset.normalized).path or "/")
        else:
            host_rules.append(asset.normalized)
    return host_rules, url_prefixes


def build_policy(scope: Scope | None = None) -> ExecutionPolicy:
    """ExecutionPolicy from the workspace's resolved User-Agent (:func:`resolve_user_agent`,
    resolved ONCE here) + env identity (the env tag validated (T1.10)) + scope identity headers
    (scope wins on collision, T1) + scope exclusions (inherited rate defaults) + the scope's
    optional authorised hours (``time_windows``, S4-2; none => any hour)."""
    host_rules: list[str] = []
    url_prefixes: list[str] = []
    if scope is not None:
        host_rules, url_prefixes = _split_exclusions(scope.exclusions)
    headers: list[tuple[str, str]] = []
    username = os.environ.get("BUGHUNTER_HUNTER_USERNAME")
    if username:
        # T1.10 (PLAN §T1.10(B)): the env tag is a header value too: the identity value rule,
        # FAIL CLOSED, before any merge, the value never echoed.
        if not is_valid_identity_value(username):
            raise HunterUsernameEnvError()
        headers.append(("X-Bughunter-Researcher", username))
    # T1 (PLAN §T1.5): per-program identity headers (scope.json "identity.headers") take precedence
    # over env-derived ones: on a case-insensitive name collision the env header is DROPPED.
    # Order = surviving env headers (their order) THEN scope headers (scope.json order).
    # No identity => the list is exactly the env-derived one (v1.79 byte-identical).
    if scope is not None and scope.identity is not None:
        names = {name.lower() for name, _ in scope.identity.headers}
        headers = [h for h in headers if h[0].lower() not in names] + list(scope.identity.headers)
    return ExecutionPolicy(
        required_user_agent=resolve_user_agent(scope)[0],
        required_headers=headers,
        requests_per_second=requests_per_second(),
        host_exclusions=host_rules,
        url_exclusions=url_prefixes,
        time_windows=list(scope.time_windows) if scope is not None else [],
    )


def default_halts(target: str) -> HaltSource:
    """The attended halt source of ``target``: the kill-switch — the global flag
    ``<runner_state_root>/.runner/KILL``, ``$BUGHUNTER_KILL_FILE`` when set (an EXTRA flag, A2)
    and ``bughunter_<t>/KILL`` — and, independent of it, the LLM stop (S4-9c: the same three
    places, ``KILL_LLM`` / ``$BUGHUNTER_LLM_KILL_FILE``). Building it touches NOTHING on disk
    (paths only; checks are ``lstat`` at use, I76)."""
    root, tdir = runner_state_root(), target_dir(target)
    return HaltSource(
        kill=KillSwitch((*global_kill_paths(root), target_kill_path(tdir))),
        llm=KillSwitch((*global_llm_kill_paths(root), target_llm_kill_path(tdir))))


def unattended_halts(target: str, *, stop: StopFlag, requests_per_hour: int,
                     tokens_per_24h: int, llm_calls_per_24h: int,
                     clock: Callable[[], float] = time.time,
                     cost: tuple[int, str] | None = None) -> HaltSource:
    """The halt source of an UNATTENDED ``campaign resume`` (S4-2, §S4.4.6 step 5): the same
    kill-switch and LLM stop as :func:`default_halts`, the process's stop flag, windows as
    halts, the target's :class:`HourlyCap` (``<runner_state_root>/.runner/reqcap/<t>.json``)
    and the GLOBAL :class:`TokenMeter` (``<runner_state_root>/.runner/meter.json``). Building
    it touches NOTHING on disk (the cap files appear at the first consumption); attended
    commands never call it (I76). ``cost`` (S4-9a): ``(cap in pico-units, currency)`` => also
    the GLOBAL :class:`CostMeter` (``<runner_state_root>/.runner/cost.json``); ``None`` =>
    none is ever built (I99)."""
    root, base = runner_state_root(), default_halts(target)
    return HaltSource(
        kill=base.kill, stop=stop, window_halts=True,
        hourly=HourlyCap(hourly_cap_path(root, safe_target_name(target)),
                         limit=requests_per_hour, clock=clock),
        meter=TokenMeter(token_meter_path(root), max_tokens=tokens_per_24h,
                         max_calls=llm_calls_per_24h, clock=clock),
        cost=(None if cost is None else CostMeter(cost_meter_path(root), cap=cost[0],
                                                  currency=cost[1], clock=clock)),
        llm=base.llm,
    )


def build_guard(scope: Scope, target: str, *, halts: HaltSource | None = None) -> ScopeGuard:
    """Assemble the mandatory scope guard for a target (local rate limiter, file-locked).

    ``halts`` ``None`` => :func:`default_halts` (kill-switch only): EVERY command built here
    stops before its next outbound action once a kill flag exists (S4-1, hyp. 134)."""
    from bughunter.security import RateLimiter

    policy = build_policy(scope)
    unverified = sum(a.tls is not None and a.tls.kind == "insecure" for a in scope.assets)
    if unverified:  # BH72: a count, never a host (S4-10b)
        logging.getLogger("bughunter").warning(
            "TLS certificates are NOT verified for %d origin(s), as scope.json asks", unverified)
    limiter = RateLimiter.from_policy(policy, path=target_dir(target) / ".ratelimit")
    return ScopeGuard(scope.assets, policy, limiter=limiter,
                      halts=halts if halts is not None else default_halts(target))


def ensure_scope_file(target: str) -> tuple[Path, bool]:
    """Ensure ``bughunter_<target>/scope.json`` exists; derive it from the target if not.

    Returns ``(path, created)``. The target must itself parse as a scope asset (domain,
    wildcard, URL, IP or CIDR) for auto-creation; scope stays enforced in code, and this
    only materialises the asset the user named on the command line. Raises ``ScopeError``
    if the target is not a valid asset and no scope file exists yet. On creation the scope
    view is rendered from the file just written (its failures are swallowed).
    """
    path = scope_path(target)
    if path.exists():
        return path, False
    asset = detect_scope_asset(target)  # raises ScopeError on a non-asset target
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"assets": [asset.normalized], "exclusions": []}, indent=2) + "\n",
        encoding="utf-8",
    )
    with suppress(OSError, ValueError):  # the view is regenerable: never fails the command
        write_scope_view(target, load_scope(path))
    return path, True


def resolve_scope(target: str, *, create: bool) -> Scope:
    """Load the target's scope, optionally deriving it from the target name first; a
    successful load refreshes the scope view (a failed one leaves it untouched)."""
    if create:
        ensure_scope_file(target)
    scope = load_scope(scope_path(target))
    write_scope_view(target, scope)
    return scope


def seed_urls(scope: Scope) -> list[str]:
    """Derive concrete probe seeds from executable scope assets."""
    seeds: list[str] = []
    for asset in scope.assets:
        if asset.fmt == "URL":
            seeds.append(asset.normalized)
        elif asset.fmt == "WILDCARD_DOMAIN" and asset.normalized.startswith("*."):
            # A wildcard (*.example.com) seeds its apex; subdomain enum finds the rest.
            seeds.append(f"https://{asset.normalized[2:]}/")
        elif asset.fmt in ("DOMAIN", "SUBDOMAIN", "HOSTNAME") and asset.hostname:
            seeds.append(f"https://{asset.hostname}/")
    # de-duplicate, preserve order
    return list(dict.fromkeys(seeds))
