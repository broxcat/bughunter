"""Scope-guarded HTTP client — the ONLY outbound network path.

Two non-negotiables (PLAN §5/§6, correctif n°3):
- Refuses to emit unless ``ScopeGuard.check_url`` returns an allowing Decision.
- Never auto-follows a 3xx (``follow_redirects=False``). A ``Location`` is returned
  in the response; following it requires a new call that re-runs ``check_redirect``.
Mandatory identification headers (User-Agent + program headers) are forced on every
request via ``guard.identify``.
A HALTING refusal (kill-switch, stop request…; ``guard.is_halt``) raises
:class:`~bughunter.security.halt.Halt` instead of ``ScopeViolation`` (S4-1, §S4.4.4): it is
not a scope refusal, and nothing is counted or sent.
Per-request journal (S4-6, §S4.16.2): when the guard carries an ``audit`` (unattended child
only) every request presented here is journaled — a refusal / halt BEFORE today's exception,
an allowed request by a DURABLE write-ahead record BEFORE the counter and the transport, then
its outcome (status, or the exception TYPE name). ``audit is None`` runs today's code.
S16 (§S16.3): an OPT-IN, SCOPED wait mode (:meth:`HttpClient.rate_limit_waiting`, OFF by
default) re-presents the SAME request after one limiter window when the guard answers
``RATE_LIMITED``, at most ``max_waits`` times per request; the guard re-checks the full gate on
every attempt and only the FINAL decision is journaled. OFF => today's ``request()`` exactly.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

import httpx

from bughunter.security import ScopeGuard, halt_for
from bughunter.security.policy import TestCategory
from bughunter.security.scope_guard import RateLimiter

from .base import ScopeViolation


@dataclass
class HttpResponse:
    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    url: str
    location: str | None
    elapsed_ms: int
    # Every ``Set-Cookie`` header verbatim (NOT collapsed like ``headers``, which keeps only the
    # last value for a repeated name). Needed to carry session continuity across a request pair —
    # e.g. a second-order setter that establishes/regenerates the session the reader must reuse.
    set_cookies: list[str] = field(default_factory=list)


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


class HttpClient:
    """Minimal HTTP client that cannot send an un-checked request."""

    def __init__(
        self,
        guard: ScopeGuard,
        *,
        client: httpx.Client | None = None,
        timeout: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._guard = guard
        self._owned = client is None
        self._client = client or httpx.Client(follow_redirects=False, timeout=timeout)
        self._sent = 0
        # S-RATE-1: self-pace under the SAME budget the guard's RateLimiter enforces, so this
        # client never presents a request the guard would DENY with RATE_LIMITED. Reuse the
        # guard's own rps->(max_events, window_s) derivation (no path => in-memory; we only read
        # its two fields, never call .allow()).
        self._clock = clock
        self._sleep = sleep
        budget = RateLimiter.from_policy(self._guard.policy)
        self._pace_max = budget.max_events
        self._pace_window = budget.window_s
        self._pace_events: list[float] = []
        # S16 (§S16.3): per-request RATE_LIMITED wait budget (0 = OFF, today's behaviour) set
        # only inside ``rate_limit_waiting``; and the MONOTONIC count of waits performed.
        self._rl_max_waits = 0
        self._rl_waits = 0

    @property
    def sent_count(self) -> int:
        """MONOTONIC number of requests HANDED to the transport by THIS client since it was
        built (never reset, never decremented; PLAN §H.2(a)). Counted after the guard allowed
        the request and ``identify`` ran, immediately before the transport call: a guard
        refusal does not count; a transport error (connect, timeout, protocol) already counted
        ("maybe sent", hyp. 104). ``get`` goes through ``request``."""
        return self._sent

    @property
    def rate_limit_waits(self) -> int:
        """MONOTONIC number of ``RATE_LIMITED`` waits PERFORMED by this client since it was
        built (S16, §S16.3; never reset, never decremented — same style as ``sent_count``)."""
        return self._rl_waits

    @contextmanager
    def rate_limit_waiting(self, max_waits: int) -> Iterator[None]:
        """S16 (§S16.3): for the duration of the block, a request the guard refuses with
        ``RATE_LIMITED`` sleeps ONE limiter window and is re-checked (full gate), at most
        ``max_waits`` times PER REQUEST; any other refusal is never waited. The previous budget
        is restored on exit (normal, exception or ``Halt``); nesting: the inner block wins.
        ``max_waits`` must be a non-negative ``int`` (not ``bool``), else ``ValueError`` before
        any state change."""
        if isinstance(max_waits, bool) or not isinstance(max_waits, int) or max_waits < 0:
            raise ValueError(f"max_waits must be a non-negative int, got {max_waits!r}")
        previous = self._rl_max_waits
        self._rl_max_waits = max_waits
        try:
            yield
        finally:
            self._rl_max_waits = previous

    def _pace(self) -> None:
        """S-RATE-1: mirror the guard's sliding window, but BLOCK instead of DENY.

        Same strict keep-rule (``t > now - window_s``) and same saturation threshold
        (``len >= max_events``) as ``RateLimiter._decide``, so a request is only presented to
        the guard once this client's own window has room — in-process, the pacer alone never
        makes the guard answer RATE_LIMITED. It cannot see what is outside this process (other
        writers of a shared ``.ratelimit``, wall/monotonic drift): that residual RATE_LIMITED is
        still raised, or absorbed under the opt-in S16 wait mode (``rate_limit_waiting``).
        A non-full window (the first request, and any burst of ``<= max_events``) sleeps ZERO
        times; only a saturated window sleeps.
        """
        now = self._clock()
        cutoff = now - self._pace_window
        self._pace_events[:] = [t for t in self._pace_events if t > cutoff]
        if len(self._pace_events) >= self._pace_max:
            wait = self._pace_events[0] + self._pace_window - now
            if wait > 0:
                self._sleep(wait)
            now = self._clock()
            cutoff = now - self._pace_window
            self._pace_events[:] = [t for t in self._pace_events if t > cutoff]
        self._pace_events.append(now)

    def request(
        self,
        method: str,
        url: str,
        category: TestCategory,
        *,
        headers: dict[str, str] | None = None,
        mutating: bool = False,
        content: bytes | None = None,
    ) -> HttpResponse:
        self._pace()  # S-RATE-1: FIRST — before the guard, journaling, transport, counter.
        audit = self._guard.audit  # S4-6: the unattended journal; None => today's code path
        decision = self._guard.check_url(url, category, mutating=mutating)
        # S16 (§S16.3): wait mode only (max_waits > 0). A RATE_LIMITED refusal sleeps ONE window
        # and the guard re-checks the FULL gate (halts first); absorbed refusals are not
        # journaled. Any other reason, or the budget spent => exactly today's path below.
        used = 0
        while (not decision.allow and decision.reason == "RATE_LIMITED"
               and used < self._rl_max_waits):
            self._sleep(self._pace_window)
            used += 1
            self._rl_waits += 1
            self._pace_events[-1] = self._clock()  # _pace stamped THIS request; it sends later
            decision = self._guard.check_url(url, category, mutating=mutating)
        if not decision.allow:
            halting = self._guard.is_halt(decision)
            if audit is not None:  # journaled, then EXACTLY today's exception (never blocked)
                audit.refused(method=method, url=url, category=category, mutating=mutating,
                              reason=decision.reason, halt=halting)
            if halting:  # BEFORE the counter: nothing is sent
                raise halt_for(decision)
            raise ScopeViolation(decision)
        sent_headers = self._guard.identify(headers or {})
        # S4-6 write-ahead: the durable `send` record BEFORE the counter and the transport
        # (Halt(JOURNAL_UNAVAILABLE) => nothing sent, sent_count unchanged).
        seq = (audit.before_send(method=method, url=url, category=category, mutating=mutating)
               if audit is not None else 0)
        started = time.monotonic()
        # S2.5-2: counted BEFORE the transport call (a transport error = "maybe sent").
        self._sent += 1
        try:
            # follow_redirects forced False per-request, regardless of how the client was built.
            resp = self._client.request(
                method, url, headers=sent_headers, content=content, follow_redirects=False
            )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            location = resp.headers.get("location")
            response = HttpResponse(
                status=resp.status_code,
                reason=resp.reason_phrase,
                headers={k: v for k, v in resp.headers.items()},
                body=resp.content,
                url=str(resp.request.url),
                location=location,
                elapsed_ms=elapsed_ms,
                # split_commas defaults False so a cookie with a comma'd Expires date stays
                # intact.
                set_cookies=list(resp.headers.get_list("set-cookie")),
            )
        except BaseException as exc:  # journaled (type name only), then re-raised UNCHANGED
            if audit is not None:
                audit.after_send(seq, status=None, error=type(exc).__name__,
                                 elapsed_ms=_elapsed_ms(started))
            raise
        if audit is not None:
            audit.after_send(seq, status=response.status, error=None,
                             elapsed_ms=max(0, elapsed_ms))
        return response

    def get(
        self,
        url: str,
        category: TestCategory,
        *,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        return self.request("GET", url, category, headers=headers, mutating=False)

    def close(self) -> None:
        if self._owned:
            self._client.close()

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
