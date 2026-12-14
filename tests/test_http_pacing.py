"""S-RATE-1: the internal HttpClient self-paces under the SAME budget the guard's
RateLimiter enforces, so it never presents a request the guard would DENY with
RATE_LIMITED. One SHARED fake clock drives both the guard's limiter and the client's
pacer (hyp. 557): timing is exact and reproducible.

Covers I290–I293 (one focused test each), and the S16 wait mode I558–I565 (bottom)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.halt import Halt, HaltSource, HourlyCap, KillSwitch
from bughunter.security.policy import ExecutionPolicy, TestCategory, TimeWindow
from bughunter.security.scope_guard import Decision, RateLimiter
from bughunter.tools.base import ScopeViolation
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


# --- S16-AUTOHUNT-THROTTLE (I558-I565): the opt-in, scoped RATE_LIMITED wait mode -------------
#
# Unlike the S-RATE-1 tests above, the guard and the client run on SEPARATE fake clocks (the
# guard's wall clock vs the client's monotonic one, §S16.10a) and the guard's limiter is
# pre-loaded by "another process", so the guard answers RATE_LIMITED although the pacer let the
# request through. The injected ``sleep`` advances both clocks and records every call: nothing
# ever really sleeps and no real host is contacted (httpx.MockTransport only).

URL = "https://example.com/"
WINDOW_S = 1.0  # rps=5 => max_events=5, window_s=1.0


class TwoClocks:
    """Guard clock ``g`` (wall) and client clock ``c`` (monotonic), deliberately different.
    ``sleep`` records ``dt``, advances ``c`` by ``dt`` and ``g`` by ``guard_rate * dt``
    (``< 1`` = drift: the guard sees less time pass), then runs ``on_sleep`` (a halt hook)."""

    def __init__(self, *, guard_rate: float = 1.0) -> None:
        self.g = 1_700_000_000.0
        self.c = 50.0
        self.guard_rate = guard_rate
        self.sleeps: list[float] = []
        self.on_sleep: Callable[[], None] | None = None

    def guard_now(self) -> float:
        return self.g

    def client_now(self) -> float:
        return self.c

    def sleep(self, dt: float) -> None:
        self.sleeps.append(dt)
        self.c += max(0.0, dt)
        self.g += max(0.0, dt) * self.guard_rate
        if self.on_sleep is not None:
            self.on_sleep()


class DenyLimiter(RateLimiter):
    """The guard's limiter under PERSISTENT contention: every slot is taken."""

    def allow(self, now: float | None = None) -> bool:
        return False


class SpyAudit:
    """Minimal RequestAudit spy (the three request-side records)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def before_send(self, **kw: Any) -> int:
        self.calls.append(("before_send", kw))
        return len(self.calls)

    def after_send(self, seq: int, **kw: Any) -> None:
        self.calls.append(("after_send", kw))

    def refused(self, **kw: Any) -> None:
        self.calls.append(("refused", kw))

    def names(self) -> list[str]:
        return [n for n, _ in self.calls]


class S16Rig:
    """A REAL guard on ``clocks.guard_now`` + a REAL client on ``clocks.client_now``/``sleep``;
    ``checks`` counts guard.check_url calls, ``sent`` the requests that reached the transport
    (with the guard time at which they did)."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, clocks: TwoClocks | None = None,
                 policy: ExecutionPolicy | None = None, limiter: RateLimiter | None = None,
                 preload: bool = True, halts: HaltSource | None = None) -> None:
        self.clocks = clocks or TwoClocks()
        self.policy = policy or _policy(rps=5)
        self.audit = SpyAudit()
        self.guard = ScopeGuard([detect_scope_asset("example.com")], self.policy,
                                clock=self.clocks.guard_now, limiter=limiter, halts=halts,
                                audit=self.audit)
        if preload:  # another process filled the shared window at the guard's "now"
            for _ in range(self.guard.limiter.max_events):
                assert self.guard.limiter.allow(self.clocks.guard_now())
        self.checks = 0
        real_check = self.guard.check_url

        def check(url: str, category: TestCategory, *, mutating: bool = False) -> Decision:
            self.checks += 1
            return real_check(url, category, mutating=mutating)

        monkeypatch.setattr(self.guard, "check_url", check)
        self.sent: list[httpx.Request] = []
        self.sent_at: list[float] = []

        def handle(request: httpx.Request) -> httpx.Response:
            self.sent.append(request)
            self.sent_at.append(self.clocks.g)
            return httpx.Response(200, text="ok")

        inner = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False)
        self.client = HttpClient(self.guard, client=inner, clock=self.clocks.client_now,
                                 sleep=self.clocks.sleep)


def _max_in_window(times: list[float], window_s: float) -> int:
    """Largest number of ``times`` inside any sliding window ``(t - window_s, t]``."""
    return max((sum(1 for u in times if t - window_s < u <= t) for t in times), default=0)


@pytest.mark.parametrize("entered", [False, True], ids=["never_entered", "after_exit"])
def test_i558_wait_mode_off_rate_limited_raises_immediately(
    monkeypatch: pytest.MonkeyPatch, entered: bool,
) -> None:
    rig = S16Rig(monkeypatch)
    if entered:
        with rig.client.rate_limit_waiting(3):
            pass
    with pytest.raises(ScopeViolation) as exc:
        rig.client.get(URL, "ACTIVE_SCANNING")
    assert exc.value.decision.reason == "RATE_LIMITED"
    assert rig.clocks.sleeps == []          # neither the wait nor the (empty) pacer slept
    assert rig.client.rate_limit_waits == 0
    assert rig.checks == 1
    assert rig.audit.names() == ["refused"]
    assert rig.audit.calls[0][1]["reason"] == "RATE_LIMITED"
    assert rig.audit.calls[0][1]["halt"] is False
    assert rig.client.sent_count == 0 and rig.sent == []


def test_i559_desync_waits_one_window_then_sends_the_same_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = S16Rig(monkeypatch)
    assert rig.clocks.g != rig.clocks.c  # guard clock != client clock
    with rig.client.rate_limit_waiting(3):
        resp = rig.client.request("POST", URL + "form?x=1", "ACTIVE_SCANNING",
                                  headers={"X-Probe": "p1"}, mutating=True, content=b"a=1")
    assert resp.status == 200
    assert rig.clocks.sleeps == [WINDOW_S]  # exactly ONE limiter window
    assert rig.client.rate_limit_waits == 1
    assert rig.checks == 2                  # refused once, re-checked once
    assert len(rig.sent) == 1               # the SAME request, emitted once
    req = rig.sent[0]
    assert (req.method, str(req.url)) == ("POST", URL + "form?x=1")
    assert req.headers["x-probe"] == "p1" and req.content == b"a=1"
    assert rig.client.sent_count == 1


def test_i560_sends_per_sliding_window_never_exceed_max_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Desync: the guard's clock advances only half as fast as the client's under sleep, on top
    # of a window pre-filled by another process => the guard keeps answering RATE_LIMITED.
    rig = S16Rig(monkeypatch, clocks=TwoClocks(guard_rate=0.5))
    n = 32
    with rig.client.rate_limit_waiting(3):
        for _ in range(n):
            assert rig.client.get(URL, "ACTIVE_SCANNING").status == 200
    budget = _budget(rig.policy)
    assert len(rig.sent) == rig.client.sent_count == n
    assert rig.client.rate_limit_waits > 0
    assert _max_in_window(rig.sent_at, WINDOW_S) <= budget  # on the GUARD's clock
    assert _max_in_window(rig.sent_at, WINDOW_S) == budget  # (bound reached: not vacuous)


def test_i561_exhausted_waits_raise_rate_limited_and_budget_is_per_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = S16Rig(monkeypatch, limiter=DenyLimiter(max_events=5), preload=False)
    with rig.client.rate_limit_waiting(3):
        for attempt in (1, 2):  # the next request gets the WHOLE budget again
            with pytest.raises(ScopeViolation) as exc:
                rig.client.get(URL, "ACTIVE_SCANNING")
            assert exc.value.decision.reason == "RATE_LIMITED"
            assert rig.clocks.sleeps == [WINDOW_S] * 3 * attempt
            assert rig.checks == 4 * attempt  # max_waits + 1 per request
            assert rig.client.rate_limit_waits == 3 * attempt
    assert rig.sent == [] and rig.client.sent_count == 0


@pytest.mark.parametrize(("url", "policy_kw", "reason"), [
    ("https://other.test/", {}, "OUT_OF_SCOPE"),
    ("https://example.com/admin", {"url_exclusions": ["/admin"]}, "EXCLUDED"),
    (URL, {"forbidden_categories": ["ACTIVE_SCANNING"]}, "DENY_CATEGORY"),
    (URL, {"time_windows": [TimeWindow("12:00", "13:00", "UTC")]}, "OUTSIDE_TIME_WINDOW"),
    ("https://example.com/logout", {}, "UNSAFE_ACTION"),
    ("ftp://example.com/x", {}, "BAD_URL"),
])
def test_i562_other_refusals_are_never_waited(
    monkeypatch: pytest.MonkeyPatch, url: str, policy_kw: dict[str, Any], reason: str,
) -> None:
    clocks = TwoClocks()
    clocks.g = 0.0  # 00:00 UTC: outside the 12:00-13:00 window
    # The limiter is ALSO full: only the earlier axis' own refusal may come out.
    rig = S16Rig(monkeypatch, clocks=clocks,
                 policy=ExecutionPolicy(required_user_agent="t", **policy_kw))
    with rig.client.rate_limit_waiting(3), pytest.raises(ScopeViolation) as exc:
        rig.client.get(url, "ACTIVE_SCANNING")
    assert exc.value.decision.reason == reason
    assert rig.clocks.sleeps == [] and rig.client.rate_limit_waits == 0
    assert rig.checks == 1 and rig.sent == []


@pytest.mark.parametrize("halt_reason", ["KILL_SWITCH", "HOURLY_CAP"])
def test_i563_halt_during_the_wait_raises_halt_at_the_recheck(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, halt_reason: str,
) -> None:
    clocks = TwoClocks()
    kill = tmp_path / "KILL"
    cap = HourlyCap(tmp_path / "cap.json", limit=1, clock=clocks.guard_now)
    if halt_reason == "KILL_SWITCH":  # engaged WHILE the client sleeps
        clocks.on_sleep = kill.touch
    else:  # the hourly cap is already spent: reached at the re-check (limiter now has room)
        assert cap.try_consume(1)
    halts = HaltSource(kill=KillSwitch((kill,)), hourly=cap)
    rig = S16Rig(monkeypatch, clocks=clocks, halts=halts)
    with rig.client.rate_limit_waiting(3), pytest.raises(Halt):
        rig.client.get(URL, "ACTIVE_SCANNING")
    assert rig.clocks.sleeps == [WINDOW_S] and rig.client.rate_limit_waits == 1
    assert rig.checks == 2
    assert rig.sent == [] and rig.client.sent_count == 0
    # I565 (halt branch): ONE refused record, the halting one; the absorbed one is not journaled
    assert rig.audit.names() == ["refused"]
    assert rig.audit.calls[0][1]["reason"] == halt_reason
    assert rig.audit.calls[0][1]["halt"] is True


def test_i564_budget_restored_on_every_exit_nesting_and_bad_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = S16Rig(monkeypatch, limiter=DenyLimiter(max_events=5), preload=False)
    client = rig.client

    def sleeps_for_one_request() -> int:
        before = len(rig.clocks.sleeps)
        with pytest.raises(ScopeViolation):
            client.get(URL, "ACTIVE_SCANNING")
        return len(rig.clocks.sleeps) - before

    # exit on ScopeViolation, then on Halt => OFF again (I558 holds)
    with pytest.raises(ScopeViolation), client.rate_limit_waiting(3):
        client.get(URL, "ACTIVE_SCANNING")
    assert sleeps_for_one_request() == 0
    with pytest.raises(Halt), client.rate_limit_waiting(3):
        raise Halt("KILL_SWITCH", "test")
    assert sleeps_for_one_request() == 0
    # nesting: the inner block wins, the outer value is restored at its exit
    with client.rate_limit_waiting(3):
        with client.rate_limit_waiting(1):
            assert sleeps_for_one_request() == 1
        assert sleeps_for_one_request() == 3
        # a bad value raises BEFORE any state change: the outer budget still holds
        for bad in (-1, True, 1.5, "3", None):
            with pytest.raises(ValueError):
                client.rate_limit_waiting(bad).__enter__()  # type: ignore[arg-type]
            assert sleeps_for_one_request() == 3
    assert sleeps_for_one_request() == 0  # normal exit => OFF


def test_i565_absorbed_refusals_not_journaled_final_refusal_journaled_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    absorbed = S16Rig(monkeypatch)  # pre-loaded window: one wait, then allowed
    with absorbed.client.rate_limit_waiting(3):
        absorbed.client.get(URL, "ACTIVE_SCANNING")
    assert absorbed.client.rate_limit_waits == 1
    assert absorbed.audit.names() == ["before_send", "after_send"]  # NO refused
    exhausted = S16Rig(monkeypatch, limiter=DenyLimiter(max_events=5), preload=False)
    with exhausted.client.rate_limit_waiting(3), pytest.raises(ScopeViolation):
        exhausted.client.get(URL, "ACTIVE_SCANNING")
    assert exhausted.client.rate_limit_waits == 3
    assert exhausted.audit.names() == ["refused"]  # the FINAL decision only
    assert exhausted.audit.calls[0][1]["reason"] == "RATE_LIMITED"
    assert exhausted.audit.calls[0][1]["halt"] is False
