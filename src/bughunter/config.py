"""Runtime configuration: env, per-target paths, and policy/guard assembly.

CLI + files only — no server, no DB. State lives under ``state/<target>/`` (gitignored).
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import time
from collections.abc import Callable
from pathlib import Path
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

# A target name becomes a directory under state/; keep it to a safe charset so a scope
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


def state_root() -> Path:
    return Path(os.environ.get("BUGHUNTER_STATE_DIR", "state"))


def target_dir(target: str) -> Path:
    return state_root() / safe_target_name(target)


def raw_dir(target: str) -> Path:
    return target_dir(target) / "raw"


def trajectories_path(target: str) -> Path:
    return target_dir(target) / "trajectories.jsonl"


def scope_path(target: str) -> Path:
    return target_dir(target) / "scope.json"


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
    ``<state_root>/.runner/KILL``, ``$BUGHUNTER_KILL_FILE`` when set (an EXTRA flag, A2) and
    ``<state_root>/<t>/KILL`` — and, independent of it, the LLM stop (S4-9c: the same three
    places, ``KILL_LLM`` / ``$BUGHUNTER_LLM_KILL_FILE``). Building it touches NOTHING on disk
    (paths only; checks are ``lstat`` at use, I76)."""
    root, tdir = state_root(), target_dir(target)
    return HaltSource(
        kill=KillSwitch((*global_kill_paths(root), target_kill_path(tdir))),
        llm=KillSwitch((*global_llm_kill_paths(root), target_llm_kill_path(tdir))))


def unattended_halts(target: str, *, stop: StopFlag, requests_per_hour: int,
                     tokens_per_24h: int, llm_calls_per_24h: int,
                     clock: Callable[[], float] = time.time,
                     cost: tuple[int, str] | None = None) -> HaltSource:
    """The halt source of an UNATTENDED ``campaign resume`` (S4-2, §S4.4.6 step 5): the same
    kill-switch and LLM stop as :func:`default_halts`, the process's stop flag, windows as
    halts, the target's :class:`HourlyCap` (``state/.runner/reqcap/<t>.json``) and the GLOBAL
    :class:`TokenMeter` (``state/.runner/meter.json``). Building it touches NOTHING on disk
    (the cap files appear at the first consumption); attended commands never call it (I76).
    ``cost`` (S4-9a): ``(cap in pico-units, currency)`` => also the GLOBAL
    :class:`CostMeter` (``state/.runner/cost.json``); ``None`` => none is ever built (I99)."""
    root, base = state_root(), default_halts(target)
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
    """Ensure ``state/<target>/scope.json`` exists; derive it from the target if not.

    Returns ``(path, created)``. The target must itself parse as a scope asset (domain,
    wildcard, URL, IP or CIDR) for auto-creation; scope stays enforced in code, and this
    only materialises the asset the user named on the command line. Raises ``ScopeError``
    if the target is not a valid asset and no scope file exists yet.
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
    return path, True


def resolve_scope(target: str, *, create: bool) -> Scope:
    """Load the target's scope, optionally deriving it from the target name first."""
    if create:
        ensure_scope_file(target)
    return load_scope(scope_path(target))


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
