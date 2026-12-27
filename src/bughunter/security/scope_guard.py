"""Scope guard — the MANDATORY gate for every outbound request.

Two distinct axes (PLAN correctif n°3):
  * Axis 1 — bughunter's own outbound requests: ``check_host`` / ``check_url``
    (+ ``check_redirect`` for a no-follow ``Location`` target).
  * Axis 2 — SSRF/OOB callback hosts carried by a payload: ``check_callback``,
    validated against a DEDICATED ``callback_allowlist`` separate from the target
    scope.

``tools/http.py`` must refuse to emit without an allowing :class:`Decision`, so the
runtime LLM cannot structurally leave scope on either axis.

Halts (S4-1, PLAN §S4.4.4): with a :class:`~bughunter.security.halt.HaltSource`, the
kill-switch / stop request is checked FIRST in ``check_url``/``check_redirect`` (before any
parse, before the rate limit: a halted request consumes nothing) and in the new
``check_halt``/``check_launch``; an unattended source's hourly cap is consumed LAST (S4-2).
Halts NEVER touch membership (``covers_url``, ``check_host``): admission and ``in_scope``
stay exactly what they were (I60).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, unquote
from zoneinfo import ZoneInfo

from .audit import RequestAudit
from .halt import Halt, HaltKind, HaltSource
from .policy import ExecutionPolicy, TestCategory, TimeWindow
from .scope import (
    ScopeAsset,
    asset_allows_host,
    asset_allows_url,
    canonical_path,
    is_excluded,
    is_port_excluded,
    parse_http_url,
)

try:  # file locking is POSIX-only; degrade to no-op on platforms without fcntl.
    import fcntl

    _HAVE_FCNTL = True
except ImportError:  # pragma: no cover - non-POSIX fallback
    _HAVE_FCNTL = False


DecisionReason = Literal[
    "ALLOW",
    "OUT_OF_SCOPE",
    "EXCLUDED",
    "DENY_CATEGORY",
    "RATE_LIMITED",
    "OUTSIDE_TIME_WINDOW",
    "UNSAFE_ACTION",
    "BAD_URL",
    "REDIRECT_OUT_OF_SCOPE",
    "CALLBACK_NOT_ALLOWED",
    "KILL_SWITCH",
    "STOP_REQUESTED",
    "HOURLY_CAP",
    "ORIGIN_QUARANTINED",  # S18-E: raised by HttpClient only, never by the guard
    "IDENTITY_NOT_DECLARED",  # BH73: raised by identity_carrier only, never by the guard
]

# Reasons that are a HALT (stop everything, never a scope refusal); OUTSIDE_TIME_WINDOW is
# one too when the guard's HaltSource says so (campaign: ``window_halts``).
HALT_REASONS: frozenset[str] = frozenset({"KILL_SWITCH", "STOP_REQUESTED", "HOURLY_CAP"})

_HALT_KIND_OF_REASON: Mapping[str, HaltKind] = {
    "KILL_SWITCH": "KILL_SWITCH", "STOP_REQUESTED": "STOP_REQUESTED",
    "HOURLY_CAP": "RATE_CAP", "OUTSIDE_TIME_WINDOW": "OUTSIDE_WINDOW",
}
_REASON_OF_HALT_KIND: Mapping[HaltKind, DecisionReason] = {
    "KILL_SWITCH": "KILL_SWITCH", "STOP_REQUESTED": "STOP_REQUESTED",
}


@dataclass(frozen=True)
class Decision:
    """The verdict for a single request. ``allow`` is the only thing callers trust."""

    allow: bool
    reason: DecisionReason
    detail: str = ""


def halt_for(decision: Decision) -> Halt:
    """The :class:`Halt` a halting refusal stands for (``ScopeGuard.is_halt`` first)."""
    kind = _HALT_KIND_OF_REASON.get(decision.reason)
    if kind is None:
        raise ValueError(f"not a halt decision: {decision.reason}")
    return Halt(kind, decision.detail)


# --- read-url safety (port of observationSafety.isSafeReadUrl) ---------------

_OAUTH_RE = re.compile(
    r"/(?:oauth2?|oidc)/(?:authorize|authorization|token|callback)"
    r"|/(?:authorize|consent)(?:/|$)",
    re.IGNORECASE,
)
_OAUTH_PATH_HINT_RE = re.compile(r"token|callback|consent", re.IGNORECASE)
_ACTION_RE = re.compile(
    r"(?:^|[/_-])(logout|signout|sign-out|delete|remove|destroy|purge|drop|wipe|reset"
    r"|activate|deactivate|register|signup|sign-up|purchase|checkout|pay|payment|charge"
    r"|refund|withdraw|transfer|redeem|claim|apply|confirm|complete|submit|finalize"
    r"|unsubscribe|cancel|execute|run|send|update|create|grant|revoke)(?:$|[/_?.-])",
    re.IGNORECASE,
)
_ACTION_PARAM_KEY_RE = re.compile(r"^(action|method|operation|command|cmd)$", re.IGNORECASE)
# S6-4.2 (5): a host carrying any whitespace (Unicode ``\s``) or control is refused as is,
# never stripped — ``.strip()`` judged a different string from the caller's.
_HOST_BLANK_OR_CONTROL_RE = re.compile(r"[\s\x00-\x1f\x7f]")


def is_safe_read_url(value: str) -> bool:
    """Refuse action-shaped URLs. A GET alone never makes a business action safe."""
    split = parse_http_url(value)
    if split is None or split.username or split.password:
        return False
    path = split.path
    if _OAUTH_RE.search(path):
        params = dict(parse_qsl(split.query, keep_blank_values=True))
        if (
            "client_id" in params
            or "response_type" in params
            or _OAUTH_PATH_HINT_RE.search(path)
        ):
            return False
    decoded = unquote(path)
    if _ACTION_RE.search(decoded):
        return False
    for key, val in parse_qsl(split.query, keep_blank_values=True):
        if _ACTION_PARAM_KEY_RE.match(key) and _ACTION_RE.search(f"/{val}"):
            return False
    return True


# --- rate limiter (local sliding window + file lock, no Redis) ---------------


@dataclass
class RateLimiter:
    """Sliding-window limiter. Optional file lock for inter-process coherence.

    Reimplements the INCR+TTL idea of rateLimit.ts without any server. When
    ``path`` is set, state lives at ``bughunter_<target>/.ratelimit`` under an
    exclusive lock; otherwise it is purely in-memory.
    """

    max_events: int
    window_s: float = 1.0
    path: Path | None = None
    _events: list[float] = field(default_factory=list)

    @classmethod
    def from_policy(cls, policy: ExecutionPolicy, path: Path | None = None) -> RateLimiter:
        rps = policy.requests_per_second
        if rps >= 1:
            return cls(max_events=max(1, int(rps)), window_s=1.0, path=path)
        return cls(max_events=1, window_s=1.0 / rps, path=path)

    def allow(self, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        if self.path is None:
            return self._decide(self._events, ts)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a+", encoding="utf-8") as fh:
            if _HAVE_FCNTL:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.seek(0)
                content = fh.read().strip()
                events = json.loads(content) if content else []
                if not isinstance(events, list):
                    events = []
                allowed = self._decide(events, ts)
                fh.seek(0)
                fh.truncate()
                fh.write(json.dumps(events))
                fh.flush()
                return allowed
            finally:
                if _HAVE_FCNTL:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _decide(self, events: list[float], now: float) -> bool:
        cutoff = now - self.window_s
        events[:] = [t for t in events if t > cutoff]
        if len(events) >= self.max_events:
            return False
        events.append(now)
        return True


# --- the guard ---------------------------------------------------------------


class ScopeGuard:
    """Single mandatory gate. Every outbound request must obtain an allowing Decision."""

    def __init__(
        self,
        assets: list[ScopeAsset],
        policy: ExecutionPolicy,
        clock: Callable[[], float] | None = None,
        limiter: RateLimiter | None = None,
        callback_allowlist: list[ScopeAsset] | None = None,
        *,
        halts: HaltSource | None = None,
        audit: RequestAudit | None = None,
    ) -> None:
        self.assets = assets
        self.policy = policy
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self.limiter = limiter if limiter is not None else RateLimiter.from_policy(policy)
        self.callback_allowlist = callback_allowlist or []
        self.halts = halts  # None => no halt check at all (exactly the pre-S4 guard)
        # S4-6 (§S4.16.2): the per-request journal, settable after construction. None => no
        # journal (attended). NO guard method calls it: only HttpClient.request and the recon
        # launcher (_GuardedRunner.run) do, around the guard's own decision.
        self.audit = audit

    # -- halts (S4-1) -----------------------------------------------------------------

    def _halted(self) -> Decision | None:
        """The halting refusal of the CURRENT instant (kill, then stop), else ``None``."""
        if self.halts is None:
            return None
        try:
            self.halts.check()
        except Halt as halt:
            reason = _REASON_OF_HALT_KIND.get(halt.kind)
            if reason is None:  # HaltSource.check raises KILL_SWITCH/STOP_REQUESTED only
                raise
            return Decision(False, reason, halt.detail)
        return None

    def check_halt(self) -> Decision:
        """Kill-switch / stop request only: no scope, no rate limit, consumes nothing."""
        return self._halted() or Decision(True, "ALLOW")

    def check_launch(self, category: TestCategory) -> Decision:
        """Before launching an external tool (recon): halts, then category, then time
        window. No URL, no rate limit: consumes nothing."""
        halted = self._halted()
        if halted is not None:
            return halted
        if category in self.policy.forbidden_categories:
            return Decision(False, "DENY_CATEGORY", f"category forbidden: {category}")
        if not self.within_window():
            return Decision(False, "OUTSIDE_TIME_WINDOW", "outside authorised hours")
        return Decision(True, "ALLOW")

    def is_halt(self, decision: Decision) -> bool:
        """``decision`` stops the process (``Halt``) rather than refusing one request."""
        if decision.reason in HALT_REASONS:
            return True
        return (decision.reason == "OUTSIDE_TIME_WINDOW" and self.halts is not None
                and self.halts.window_halts)

    # -- axis 1 ---------------------------------------------------------------

    def check_host(self, host: str) -> Decision:
        """Host-level check: blank/control refusal, exclusions (deny wins), asset coverage."""
        if _HOST_BLANK_OR_CONTROL_RE.search(host):
            return Decision(False, "BAD_URL", "host contains whitespace or a control character")
        h = host.lower()
        if not h:
            return Decision(False, "BAD_URL", "empty host")
        if is_excluded(h, self.policy.host_exclusions):
            return Decision(False, "EXCLUDED", f"host excluded: {h}")
        if not any(asset_allows_host(a, h) for a in self.assets):
            return Decision(False, "OUT_OF_SCOPE", f"no asset covers {h}")
        return Decision(True, "ALLOW")

    def check_url(
        self,
        url: str,
        category: TestCategory,
        *,
        mutating: bool = False,
    ) -> Decision:
        """Full axis-1 check. Halts FIRST (before parse: a halted request consumes nothing);
        rate limit LAST so denials cost no tokens."""
        halted = self._halted()
        if halted is not None:
            return halted
        return self._check_url(url, category, mutating=mutating, redirect=False)

    def check_redirect(
        self,
        location: str,
        base_url: str,
        category: TestCategory,
        *,
        mutating: bool = False,
    ) -> Decision:
        """Validate a 3xx ``Location`` target before any follow (no auto-follow).

        Resolves a relative ``location`` against ``base_url``. An out-of-scope
        redirect yields ``REDIRECT_OUT_OF_SCOPE`` and is never followed. Halts first.
        """
        halted = self._halted()
        if halted is not None:
            return halted
        target = self._resolve_location(location, base_url)
        if target is None:
            return Decision(False, "BAD_URL", "unparseable redirect target")
        return self._check_url(target, category, mutating=mutating, redirect=True)

    def _check_url(
        self, url: str, category: TestCategory, *, mutating: bool, redirect: bool
    ) -> Decision:
        split = parse_http_url(url)
        if split is None:
            return Decision(False, "BAD_URL", "unparseable or unsafe URL")
        host = split.hostname
        if not any(asset_allows_url(a, url) for a in self.assets):
            reason: DecisionReason = "REDIRECT_OUT_OF_SCOPE" if redirect else "OUT_OF_SCOPE"
            return Decision(False, reason, f"no asset covers {url}")
        if (is_excluded(host, self.policy.host_exclusions)
                or is_port_excluded(url, self.policy.host_exclusions)
                or self._url_excluded(split.path)):
            return Decision(False, "EXCLUDED", f"excluded: {url}")
        if category in self.policy.forbidden_categories:
            return Decision(False, "DENY_CATEGORY", f"category forbidden: {category}")
        if not self.within_window():
            return Decision(False, "OUTSIDE_TIME_WINDOW", "outside authorised hours")
        if not mutating and not is_safe_read_url(url):
            return Decision(False, "UNSAFE_ACTION", "action-shaped URL on a read request")
        if not self.limiter.allow(self._now()):
            return Decision(False, "RATE_LIMITED", "local rate limit reached")
        return self._hourly_cap() or Decision(True, "ALLOW")

    def _hourly_cap(self) -> Decision | None:
        """S4-2: the target's hourly cap, consumed LAST (after every refusal: a refused request
        never counts). Reached — or its state unreadable (fail closed) — => ``HOURLY_CAP``, a
        halt (``Halt(RATE_CAP)``), never a scope refusal. Unattended processes only."""
        hourly = self.halts.hourly if self.halts is not None else None
        if hourly is None:
            return None
        try:
            if hourly.try_consume(1):
                return None
        except (OSError, ValueError):
            return Decision(False, "HOURLY_CAP", "hourly cap state unreadable (fail closed)")
        return Decision(False, "HOURLY_CAP", "hourly request cap reached")

    def covers_url(self, url: str) -> bool:
        """Scope MEMBERSHIP for recon enumeration (axis 1), at URL granularity.

        True iff ``url`` is covered by an asset AND not excluded — enforced at PATH
        granularity for URL assets (``asset_allows_url``), so a path-restricted scope
        (``https://host/app/``) rejects sibling paths. Unlike :meth:`check_url` it does
        NOT consume the rate limit, check the category/time window or the read-safety
        heuristic: the external recon tool performs the egress, this only decides whether
        a discovered host/URL is in scope before we hand it to that tool or persist it.
        It never looks at a halt either (kill/stop/caps): membership is not permission to
        emit, and a halt here would WITHDRAW items irreversibly (I60).
        """
        split = parse_http_url(url)
        if split is None:
            return False
        if is_excluded(split.hostname, self.policy.host_exclusions):
            return False
        if is_port_excluded(url, self.policy.host_exclusions):
            return False
        if self._url_excluded(split.path):
            return False
        return any(asset_allows_url(a, url) for a in self.assets)

    # -- axis 2 ---------------------------------------------------------------

    def check_callback(self, url_or_host: str) -> Decision:
        """SSRF/OOB callback host, validated against the DEDICATED callback allowlist."""
        split = parse_http_url(url_or_host)
        host = split.hostname if split is not None else url_or_host.strip().lower()
        if not host:
            return Decision(False, "BAD_URL", "empty callback host")
        if not self.callback_allowlist:
            return Decision(False, "CALLBACK_NOT_ALLOWED", "no callback allowlist configured")
        for asset in self.callback_allowlist:
            if split is not None and asset.fmt == "URL":
                if asset_allows_url(asset, url_or_host):
                    return Decision(True, "ALLOW")
            elif asset_allows_host(asset, host):
                return Decision(True, "ALLOW")
        return Decision(False, "CALLBACK_NOT_ALLOWED", f"callback host not allowed: {host}")

    # -- identity -------------------------------------------------------------

    def identify(self, headers: dict[str, str]) -> dict[str, str]:
        """Force the mandatory identifying User-Agent and headers onto a request."""
        out = dict(headers)
        for name in list(out):
            if name.lower() == "user-agent":
                del out[name]
        out["User-Agent"] = self.policy.required_user_agent
        for name, value in self.policy.required_headers:
            for existing in list(out):
                if existing.lower() == name.lower():
                    del out[existing]
            out[name] = value
        return out

    # -- helpers --------------------------------------------------------------

    def _now(self) -> float:
        return float(self._clock())

    def _url_excluded(self, path: str) -> bool:
        """S6-4.2 (3): a malformed path (``canonical_path`` None) is excluded (fail closed).
        Per rule: the legacy raw prefix test (kept verbatim: monotone by construction) OR a
        malformed rule (deny wins: excludes everything) OR a case-insensitive prefix match of
        the canonical forms (``str.lower()`` on both sides)."""
        canon = canonical_path(path)
        if canon is None:
            return True
        folded = canon.lower()
        for rule in self.policy.url_exclusions:
            prefix = rule[:-2] if rule.endswith("/*") else rule
            if path == prefix or path.startswith(prefix):
                return True
            canon_prefix = canonical_path(prefix)
            if canon_prefix is None or folded.startswith(canon_prefix.lower()):
                return True
        return False

    def within_window(self) -> bool:
        """Inside one of the policy's time windows (no window => always)."""
        windows = self.policy.time_windows
        if not windows:
            return True
        now = self._now()
        return any(self._in_window(now, w) for w in windows)

    @staticmethod
    def _in_window(epoch: float, window: TimeWindow) -> bool:
        # No fallback (S4-2, Q11): ``TimeWindow`` validated its zone at construction; a zone
        # that still fails here raises — never a silent UTC substitute.
        local = datetime.fromtimestamp(epoch, ZoneInfo(window.tz))
        minutes = local.hour * 60 + local.minute
        start = _hhmm_to_minutes(window.start_hhmm)
        end = _hhmm_to_minutes(window.end_hhmm)
        if start <= end:
            return start <= minutes <= end
        return minutes >= start or minutes <= end  # wraps past midnight

    @staticmethod
    def _resolve_location(location: str, base_url: str) -> str | None:
        from urllib.parse import urljoin

        candidate = urljoin(base_url, location)
        return candidate if parse_http_url(candidate) is not None else None


def _hhmm_to_minutes(hhmm: str) -> int:
    hours, minutes = hhmm.split(":")
    return int(hours) * 60 + int(minutes)
