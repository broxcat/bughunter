"""S-RATE-1: the internal HttpClient self-paces under the SAME budget the guard's
RateLimiter enforces, so it never presents a request the guard would DENY with
RATE_LIMITED. One SHARED fake clock drives both the guard's limiter and the client's
pacer (hyp. 557): timing is exact and reproducible.

Covers I290–I293 (one focused test each)."""

from __future__ import annotations

import httpx

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope_guard import RateLimiter
from bughunter.tools.http import HttpClient


class FakeClock:
    """Shared monotonic fake: the client's pacer advances it via ``sleep``; the guard's
    limiter reads the SAME ``now`` — so a request only reaches the limiter once the pacer
    has let the window age, making RATE_LIMITED structurally unreachable."""

    def __init__(self) -> None:
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        self.t += max(0.0, dt)


def _policy(rps: float = 5) -> ExecutionPolicy:
    return ExecutionPolicy(required_user_agent="t", requests_per_second=rps)


def _budget(policy: ExecutionPolicy) -> int:
    return RateLimiter.from_policy(policy).max_events


def _guard(fc: FakeClock, policy: ExecutionPolicy) -> ScopeGuard:
    asset = detect_scope_asset("example.com")
    return ScopeGuard([asset], policy, clock=fc.now)


def _client(fc: FakeClock, guard: ScopeGuard, handler: httpx.MockTransport) -> HttpClient:
    inner = httpx.Client(transport=handler, follow_redirects=False)
    return HttpClient(guard, client=inner, clock=fc.now, sleep=fc.sleep)


def test_burst_then_paced_never_rate_limited_and_terminates() -> None:
    """I290 / I291: N=12 in-scope GETs at rps=5 all pass; the guard's limiter never
    denies (no RATE_LIMITED, nothing raises); all reach the transport; the clock
    advanced so the requests were spread over whole windows."""
    fc = FakeClock()
    policy = _policy(rps=5)  # max_events=5, window_s=1.0
    guard = _guard(fc, policy)

    calls: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handle)
    n = 12
    with _client(fc, guard, transport) as client:
        for _ in range(n):
            resp = client.get("https://example.com/", "ACTIVE_SCANNING")
            assert resp.status == 200  # every request succeeded => limiter never denied

    assert len(calls) == n  # all 12 reached the transport
    assert client.sent_count == n
    # Spread: first 5 at t=0, next 5 after one window, last 2 after two windows.
    assert fc.t == float((n - 1) // _budget(policy)) * 1.0
    assert fc.t > 0.0


def test_few_request_vertical_has_zero_delay() -> None:
    """I292: a vertical emitting <= max_events requests (IDOR-shaped, 3 at rps=5) never
    sleeps — the fake clock does NOT advance — and all reach the transport."""
    fc = FakeClock()
    policy = _policy(rps=5)  # max_events=5
    guard = _guard(fc, policy)

    calls: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handle)
    with _client(fc, guard, transport) as client:
        for _ in range(3):
            client.get("https://example.com/", "ACTIVE_SCANNING")

    assert fc.t == 0.0  # sleep never called within the budget
    assert len(calls) == 3
    assert client.sent_count == 3


def test_guard_limiter_still_denies_over_budget() -> None:
    """I293(a): a direct over-budget RateLimiter check still denies — proves the pacer did
    NOT alter RateLimiter. With max_events from the policy, allow() returns True for the
    first max_events calls at a FIXED now and False on the (max_events+1)-th."""
    policy = _policy(rps=5)
    limiter = RateLimiter.from_policy(policy)  # no path => in-memory
    now = 1000.0
    results = [limiter.allow(now) for _ in range(limiter.max_events + 1)]
    assert results[:-1] == [True] * limiter.max_events
    assert results[-1] is False  # the over-budget call is still RATE_LIMITED

    # I293(b) halt-path non-regression (a tripped HaltSource => first request raises Halt,
    # sent_count stays 0, nothing paced) is covered by the existing guard/halt suite
    # (tests/test_scope_guard.py) and the http client journal tests; not duplicated here.
