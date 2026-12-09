"""Runtime configuration: env, per-target paths, and policy/guard assembly.

CLI + files only — no server, no DB (S5). A target's data lives in ``bughunter_<target>/``
under :func:`workspace_root` (the CWD unless ``$BUGHUNTER_STATE_DIR`` is set); the GLOBAL
runner state (``.runner/``) lives under :func:`runner_state_root` (``$BUGHUNTER_STATE_DIR``,
else ``$XDG_STATE_HOME/bughunter``); shipped model cards are found by :func:`models_dir`,
never in the CWD.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Final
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
    ExecutionPolicy,
)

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
    """Minimal .env loader (no dependency). Existing env vars win."""
    p = Path(path)
    if not p.exists():
        return
    for key, value in _dotenv_pairs(p.read_text(encoding="utf-8")):
        os.environ.setdefault(key, value)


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


STATE_DIR_ENV: Final = "BUGHUNTER_STATE_DIR"
WORKSPACE_PREFIX: Final = "bughunter_"
BENCH_DIR_NAME: Final = "bughunter_bench"
SCOPE_VIEW_NAME: Final = "scope.md"


def _state_dir_override() -> Path | None:
    """``Path($BUGHUNTER_STATE_DIR)`` AS IS (never made absolute) when set and non-empty;
    ``None`` otherwise (an empty value counts as unset)."""
    value = os.environ.get(STATE_DIR_ENV)
    return Path(value) if value else None


def workspace_root() -> Path:
    """Parent of the per-target folders: the override, else ``Path()`` — RELATIVE, resolved
    against the CWD at use, so refs stored in ledgers never carry the user's home. Evaluated
    on every call, never cached; never created here."""
    override = _state_dir_override()
    return override if override is not None else Path()


def target_dir(target: str) -> Path:
    """``<workspace_root>/bughunter_<safe name>`` — the ONLY per-target join point."""
    return workspace_root() / f"{WORKSPACE_PREFIX}{safe_target_name(target)}"


def bench_dir() -> Path:
    """The benchmark folder, a sibling of the target folders (``bughunter_bench``)."""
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
    """PLACEHOLDER (S4B): ``$XDG_CONFIG_HOME/bughunter`` when absolute, else
    ``~/.config/bughunter``. Never created nor read yet."""
    value = os.environ.get("XDG_CONFIG_HOME", "")
    base = Path(value) if value and Path(value).is_absolute() else Path.home() / ".config"
    return base / "bughunter"


def models_dir() -> Path:
    """The SHIPPED model cards (read only): ``<repo>/models`` when this module runs from a
    source checkout (``<repo>/pyproject.toml`` is a file and ``<repo>/models`` a folder),
    else ``<package>/models`` (may not exist => zero card listed). No environment variable;
    the CWD is NEVER consulted."""
    here = Path(__file__).resolve()
    repo = here.parents[2]
    if (repo / "pyproject.toml").is_file() and (repo / "models").is_dir():
        return repo / "models"
    return here.parent / "models"


def raw_dir(target: str) -> Path:
    return target_dir(target) / "raw"


def trajectories_path(target: str) -> Path:
    return target_dir(target) / "trajectories.jsonl"


def scope_path(target: str) -> Path:
    return target_dir(target) / "scope.json"


def scope_view_path(target: str) -> Path:
    """The human-readable view of the target's scope, next to its ``scope.json``."""
    return target_dir(target) / SCOPE_VIEW_NAME


_SCOPE_VIEW_HEADER = ("<!-- Generated from scope.json by bughunter. "
                      "Do not edit: scope.json is authoritative. -->")


def render_scope_md(scope: Scope) -> str:
    """The Markdown view of ``scope`` — PURE: no date, time, path, target or local host name.

    Values go through ``json.dumps`` (ASCII-escaped) so none can start a ``~~~`` line or carry
    a control / bidi character; the file's order is kept."""
    lines = [_SCOPE_VIEW_HEADER, "# Scope", "", f"## Assets ({len(scope.assets)})", "~~~text"]
    lines += [f"{a.fmt} {json.dumps(a.normalized)}" for a in scope.assets]
    lines += ["~~~", "", f"## Exclusions ({len(scope.exclusions)})"]
    if scope.exclusions:
        lines += ["~~~text", *(json.dumps(e) for e in scope.exclusions), "~~~"]
    else:
        lines.append("(none)")
    if scope.time_windows:
        lines += ["", f"## Time windows ({len(scope.time_windows)})", "~~~text"]
        lines += [f"{w.start_hhmm}-{w.end_hhmm} {w.tz}" for w in scope.time_windows]
        lines.append("~~~")
    return "\n".join(lines) + "\n"


def write_scope_view(target: str, scope: Scope) -> bool:
    """Write :func:`render_scope_md` to :func:`scope_view_path` (atomically) ONLY when the
    existing regular file differs; ``True`` if written. ``OSError`` / ``UnicodeDecodeError``
    are swallowed (``False``, no message): the view is always regenerable."""
    from bughunter.memory.durable import atomic_write_text

    path = scope_view_path(target)
    text = render_scope_md(scope)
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


def required_user_agent() -> str:
    return os.environ.get("BUGHUNTER_USER_AGENT") or FALLBACK_USER_AGENT


def requests_per_second() -> float:
    """Outbound request budget from ``BUGHUNTER_RPS`` (default 5/s).

    A vulnerability probe can fire several requests per endpoint (cmdi escalates to ~11
    benign payloads), so the default 5/s throttles it against an authorised test target.
    Raise it only with the program's permission. A non-positive / unparseable value falls
    back to the default.
    """
    raw = os.environ.get("BUGHUNTER_RPS")
    if not raw:
        return DEFAULT_REQUESTS_PER_SECOND
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_REQUESTS_PER_SECOND
    return value if value > 0 else DEFAULT_REQUESTS_PER_SECOND


def _split_exclusions(exclusions: list[str]) -> tuple[list[str], list[str]]:
    """Classify flat scope.json exclusions into (host rules, url path prefixes)."""
    host_rules: list[str] = []
    url_prefixes: list[str] = []
    for raw in exclusions:
        try:
            asset = detect_scope_asset(raw)
        except ScopeError:
            host_rules.append(raw)
            continue
        if asset.fmt == "URL":
            url_prefixes.append(urlsplit(asset.normalized).path or "/")
        else:
            host_rules.append(asset.normalized)
    return host_rules, url_prefixes


def build_policy(scope: Scope | None = None) -> ExecutionPolicy:
    """ExecutionPolicy from env identity + scope exclusions (inherited rate defaults) + the
    scope's optional authorised hours (``time_windows``, S4-2; none => any hour)."""
    host_rules: list[str] = []
    url_prefixes: list[str] = []
    if scope is not None:
        host_rules, url_prefixes = _split_exclusions(scope.exclusions)
    headers: list[tuple[str, str]] = []
    username = os.environ.get("BUGHUNTER_HUNTER_USERNAME")
    if username:
        headers.append(("X-Bughunter-Researcher", username))
    return ExecutionPolicy(
        required_user_agent=required_user_agent(),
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
