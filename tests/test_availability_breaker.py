"""S18-E-AVAILABILITY-BREAKER (tranche 5) — ``QUARANTINE_ORIGIN`` made EFFECTIVE (PLAN §S18E.1–
§S18E.14; I639 client contract, I640 trigger = the S18-D threshold EXACTLY, I641 short-circuit
with zero trace, I642 a global ``Halt`` wins, I643 per origin, I644 opt-out, I645 auto pass skip
never aborts, I646 model paths = tool-level observation, I647 reversible / bounded / no
persistence, I648 central no-spike non-regression, I649 S16 / S-RATE-1 coexistence, I650 CLI
lines, I651 benign, I652 static shape and arming perimeter, I653 docs, I654 strict regression;
tour de revue 1, PLAN §S18E.15: I655 the ``quarantine_exempt`` scope contract, I656 the scope
skips the quarantine gate ONLY, I657 the csrf restore is sent under a spike, I658 a state change
is never exempt, I659 static shape of the one csrf use, I660 no spike / opt-out byte for byte).

A client ARMED by the CLI ``hunt`` / ``validate`` command refuses, BEFORE anything is paced,
checked, counted or sent, every request to an origin the S18-D observer has signalled, until the
end of the command (``OriginQuarantined``); a healthy origin is NEVER cut, a pass NEVER aborts on
a quarantine, the opt-out ``BUGHUNTER_AVAIL_BREAKER=0`` (exact) keeps detection + record.

Hermetic: ``chdir(tmp_path)`` + HOME / XDG / ``BUGHUNTER_STATE_DIR`` under ``tmp_path``, EVERY
``BUGHUNTER_*`` variable (``BUGHUNTER_AVAIL_BREAKER`` included) removed by a LOCAL autouse
fixture (a developer's exported opt-out cannot change a result); the CLI rig of
``tests/test_escalation_availability.py`` is REPRODUCED here, not imported (``cli.HttpClient`` = a
factory building a REAL ``HttpClient`` on ``httpx.MockTransport`` and CAPTURING it, fast guard;
config verticals / ``run_react`` / ``run_validate_*`` either faked through the command's captured
client or driven for real by a SCRIPTED provider); synthetic ``*.example`` / ``*.test`` data, no
network, no model.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args
from urllib.parse import parse_qs

import httpx
import pytest

import bughunter.escalation as esc_pkg
import bughunter.tools.http as http_mod
from bughunter import cli, config
from bughunter.escalation import emit as emit_mod
from bughunter.escalation.record import ASK, ReasonCode, record_id
from bughunter.escalation.store import ESCALATIONS_FILE
from bughunter.llm import CompletionRequest, CompletionResult, load_model_card
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.autohunt import AutoResult
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.halt import Halt, HaltSource, KillSwitch, StopFlag
from bughunter.security.policy import ExecutionPolicy, TestCategory
from bughunter.security.scope_guard import (
    HALT_REASONS,
    Decision,
    DecisionReason,
    RateLimiter,
    halt_for,
)
from bughunter.tools.base import Identity, RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import (
    AVAIL_BREAKER_ENV,
    AvailabilityObserver,
    HttpClient,
    OriginQuarantined,
    _origin,
)
from bughunter.tools.requestlog import (
    RequestJournal,
    read_request_log,
    scrub_request_url,
    validate_request_record,
)
from bughunter.tools.vuln import cmdi_probe as cmdi_probe_mod
from bughunter.tools.vuln import sqli_probe as sqli_probe_mod
from bughunter.tools.vuln import xss_probe as xss_probe_mod
from bughunter.tools.vuln.csrf_probe import CsrfProbe
from bughunter.tools.vuln.ssti_probe import SstiProbe

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
HTTP_PY = SRC / "tools" / "http.py"
CLI_PY = SRC / "cli.py"
AUTOHUNT_PY = SRC / "orchestrator" / "autohunt.py"
COMMANDS = REPO / ".claude" / "commands"
BASE = "d78cf18"  # the tranche base (S18-D + follow-ups)
# BH68 (PLAN §BH68.7): I654 reads scope_guard.py at this commit, compensated by I943
BH68_BASE = "1fb6a16"
CARD = str(REPO / "tests" / "fixtures" / "offline-card.yaml")

H = "https://h.test/x"
TARGET = "http://host-a.test"
NAME = "http_host-a.test"  # the WORKSPACE name, never the CLI argument
HOST, HOST_B = "host-a.test", "host-b.test"
ORIGIN_A, ORIGIN_B = f"{HOST}:8080", f"{HOST_B}:8081"
FIXED_NOW = 1797328800.123  # 2026-12-15T10:00:00.123Z
FIXED_TS = "2026-12-15T10:00:00.123Z"
SCAN: TestCategory = "ACTIVE_SCANNING"
DETAIL = ("origin {} quarantined for the rest of this command after a 429/503 spike; "
          "request not sent")
VECTOR = ("scope denied [ORIGIN_QUARANTINED]: origin h.test quarantined for the rest of this "
          "command after a 429/503 spike; request not sent")
BREAKER = "availability breaker"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
D78_REASONS = ("ALLOW", "OUT_OF_SCOPE", "EXCLUDED", "DENY_CATEGORY", "RATE_LIMITED",
               "OUTSIDE_TIME_WINDOW", "UNSAFE_ACTION", "BAD_URL", "REDIRECT_OUT_OF_SCOPE",
               "CALLBACK_NOT_ALLOWED", "KILL_SWITCH", "STOP_REQUESTED", "HOURLY_CAP")


def breaker_line(mode: str, n: int) -> str:
    return f"{mode}: {BREAKER} skipped_quarantined={n}"


def esc_line(created: int, unchanged: int) -> str:
    return f"escalations: {created} recorded, {unchanged} already present -> escalations.jsonl"


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)  # BUGHUNTER_AVAIL_BREAKER included: the default is ARMED
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in an availability-breaker test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    # The xss / cmdi / sqli probes draw a fresh random nonce per run: seed them (test-only
    # determinism seam, no src change) so two runs of a scene send byte-identical requests.
    seeded = SimpleNamespace(Random=lambda *a: random.Random(*(a or (1815,))))
    for module in (xss_probe_mod, cmdi_probe_mod, sqli_probe_mod):
        monkeypatch.setattr(module, "random", seeded)


# === unit rig: a REAL guard + a REAL HttpClient on httpx.MockTransport ========================

Sent = tuple[str, str, tuple[tuple[str, str], ...], bytes]


class Clock:
    """A settable ``time.monotonic`` (the observer's instant is the request's ``started``)."""

    def __init__(self) -> None:
        self.t = 0.0
        self.reads = 0

    def __call__(self) -> float:
        self.reads += 1
        return self.t


class Rig:
    """REAL guard (frozen clock) + REAL ``HttpClient`` (injected clock / sleep) on a mock
    transport. Status of a response: ``paths[path]`` if given, else the next of
    ``script[netloc]``, else ``default[netloc]``, else 200. Every transport call is recorded."""

    def __init__(self, *, armed: bool = True, script: dict[str, Iterable[int]] | None = None,
                 default: dict[str, int] | None = None, paths: dict[str, int] | None = None,
                 assets: Iterable[str] = ("h.test",), rps: float = 1000,
                 limiter: RateLimiter | None = None, halts: HaltSource | None = None,
                 audit: Any = None, guard_clock: Callable[[], float] | None = None,
                 clock: Callable[[], float] | None = None,
                 sleep: Callable[[float], None] | None = None,
                 policy: dict[str, Any] | None = None) -> None:
        self.sent: list[Sent] = []
        self.script = {k: list(v) for k, v in (script or {}).items()}
        self.default = dict(default or {})
        self.paths = dict(paths or {})
        self.clock_calls = 0
        self.sleeps: list[float] = []
        rules = ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=rps,
                                **(policy or {}))
        self.guard = ScopeGuard([detect_scope_asset(a) for a in assets], rules,
                                clock=guard_clock or (lambda: 1000.0), limiter=limiter,
                                halts=halts, audit=audit)
        inner = httpx.Client(transport=httpx.MockTransport(self._handle), follow_redirects=False)
        self.client = HttpClient(self.guard, client=inner, clock=clock or self._clock,
                                 sleep=sleep or self._sleep)
        if armed:
            assert self.client.arm_availability_breaker() is True

    def _handle(self, req: httpx.Request) -> httpx.Response:
        self.sent.append((req.method, str(req.url), tuple(req.headers.items()), req.content))
        netloc = req.url.netloc.decode("ascii")
        queue = self.script.get(netloc)
        if req.url.path in self.paths:
            status = self.paths[req.url.path]
        elif queue:
            status = queue.pop(0)
        else:
            status = self.default.get(netloc, 200)
        return httpx.Response(status, headers={"content-type": "text/plain"}, text="ok")

    def _clock(self) -> float:
        self.clock_calls += 1
        return 5.0

    def _sleep(self, dt: float) -> None:
        self.sleeps.append(dt)

    def get(self, url: str = H) -> int | str:
        """The response status, or ``"Q"`` for a quarantine refusal (nothing else caught)."""
        try:
            return self.client.get(url, SCAN).status
        except OriginQuarantined:
            return "Q"


def statuses(rig: Rig, n: int, url: str = H) -> list[int | str]:
    return [rig.get(url) for _ in range(n)]


class Audit:
    """A RequestAudit spy: every call, with its keyword arguments (``elapsed_ms`` dropped)."""

    def __init__(self) -> None:
        self.log: list[tuple[str, dict[str, Any]]] = []

    def before_send(self, **kw: Any) -> int:
        self.log.append(("before_send", kw))
        return 1

    def after_send(self, seq: int, **kw: Any) -> None:
        kw.pop("elapsed_ms")  # real wall time: never compared
        self.log.append(("after_send", kw))

    def refused(self, **kw: Any) -> None:
        self.log.append(("refused", kw))


class Limiter(RateLimiter):
    """The guard's REAL limiter, every ``allow`` recorded; refuses its next ``left`` checks."""

    left = 0

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self.calls: list[float | None] = []

    def allow(self, now: float | None = None) -> bool:
        self.calls.append(now)
        if self.left > 0:
            self.left -= 1
            return False
        return super().allow(now)


class Hourly:
    """An hourly-cap spy (``HaltSource.hourly``): every consumption counted, ``limit`` kept."""

    def __init__(self, limit: int = 10_000) -> None:
        self.limit, self.consumed = limit, 0

    def try_consume(self, n: int = 1) -> bool:
        if self.consumed + n > self.limit:
            return False
        self.consumed += n
        return True


class SharedClock:
    """ONE fake clock for the guard and the pacer; ``sleep`` advances it (S-RATE-1 rig)."""

    def __init__(self) -> None:
        self.t = 0.0
        self.reads = 0
        self.sleeps: list[float] = []

    def now(self) -> float:
        self.reads += 1
        return self.t

    def sleep(self, dt: float) -> None:
        self.sleeps.append(dt)
        self.t += max(0.0, dt)


def halts(tmp_path: Path, **kw: Any) -> tuple[HaltSource, Path]:
    kill = tmp_path / "KILL"
    return HaltSource(kill=KillSwitch((kill,)), **kw), kill


# === I639 the client contract =================================================================

def test_i639_a_the_exception_the_reason_and_the_journal(tmp_path: Path) -> None:
    assert AVAIL_BREAKER_ENV == "BUGHUNTER_AVAIL_BREAKER"
    assert issubclass(OriginQuarantined, ScopeViolation)
    assert issubclass(OriginQuarantined, RuntimeError)
    assert not issubclass(OriginQuarantined, Halt)
    assert not issubclass(OriginQuarantined, httpx.TransportError)
    exc = OriginQuarantined("h.test")
    assert exc.origin == "h.test"
    assert exc.decision == Decision(False, "ORIGIN_QUARANTINED", DETAIL.format("h.test"))
    assert str(exc) == VECTOR
    # BH73 (PLAN §BH73.13): one reason after it, raised by identity_carrier only
    assert get_args(DecisionReason)[-2:] == ("ORIGIN_QUARANTINED", "IDENTITY_NOT_DECLARED")
    assert get_args(DecisionReason)[:-2] == D78_REASONS
    assert "ORIGIN_QUARANTINED" not in HALT_REASONS
    source, _ = halts(tmp_path, window_halts=True)
    for guard in (Rig().guard, Rig(halts=source).guard):
        assert guard.is_halt(exc.decision) is False
    with pytest.raises(ValueError):
        halt_for(exc.decision)
    path = tmp_path / "requests.jsonl"
    journal = RequestJournal(path, session="0" * 32, campaign_id="cp_t", max_bytes=1 << 20,
                             keep=2)
    journal.refused(method="GET", url=H, category=SCAN, mutating=False,
                    reason="ORIGIN_QUARANTINED", halt=False)
    (row,) = read_request_log(path)
    validate_request_record(row)
    assert (row["phase"], row["reason"]) == ("refused", "ORIGIN_QUARANTINED")


def test_i639_b_a_fresh_client_is_unarmed_even_with_signals() -> None:
    assert HttpClient._breaker is False
    rig = Rig(armed=False, default={"h.test": 429})
    assert "_breaker" not in vars(rig.client) and rig.client._breaker is False
    assert statuses(rig, 20) == [429] * 20  # every request sent
    assert rig.client.availability_signals == (("h.test", 8, 8),)
    assert rig.client.quarantined_origins == () and len(rig.sent) == 20


ARMING = [None, "", "1", "true", "false", "off", "no", " 0", "0 ", "00"]


@pytest.mark.parametrize("value", ARMING, ids=repr)
def test_i639_b_every_value_but_exactly_0_arms(value: str | None,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    if value is not None:
        monkeypatch.setenv(AVAIL_BREAKER_ENV, value)
    rig = Rig(armed=False, default={"h.test": 429})
    assert rig.client.arm_availability_breaker() is True and rig.client._breaker is True
    assert statuses(rig, 10) == [429] * 8 + ["Q", "Q"]
    assert len(rig.sent) == 8


def test_i639_b_exactly_0_does_not_arm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(AVAIL_BREAKER_ENV, "0")
    rig = Rig(armed=False, default={"h.test": 429})
    assert rig.client.arm_availability_breaker() is False and rig.client._breaker is False
    assert statuses(rig, 10) == [429] * 10
    assert rig.client.availability_signals == (("h.test", 8, 8),)  # detection intact
    assert rig.client.quarantined_origins == ()


def test_i639_b_arming_is_monotone_and_read_once(monkeypatch: pytest.MonkeyPatch) -> None:
    armed = Rig(armed=False, default={"h.test": 429})
    assert armed.client.arm_availability_breaker() is True
    monkeypatch.setenv(AVAIL_BREAKER_ENV, "0")  # set AFTER the arming: read once, never again
    assert armed.client.arm_availability_breaker() is True  # never disarms
    assert statuses(armed, 9) == [429] * 8 + ["Q"]
    late = Rig(armed=False, default={"h.test": 429})
    assert late.client.arm_availability_breaker() is False
    monkeypatch.delenv(AVAIL_BREAKER_ENV)
    assert late.client.arm_availability_breaker() is True
    assert statuses(late, 9) == [429] * 8 + ["Q"]


def test_i639_c_quarantine_is_the_signals_sorted_monotone_and_read_only() -> None:
    rig = Rig(assets=("a.test", "b.test", "c.test"),
              default={"c.test": 429, "a.test": 503, "b.test": 200})
    seen: list[tuple[str, ...]] = []
    for i in range(30):
        for host in ("c.test", "b.test", "a.test"):
            rig.get(f"https://{host}/{i}")
            q = rig.client.quarantined_origins
            assert q == tuple(s.origin for s in rig.client.availability_signals)
            assert list(q) == sorted(q) and set(seen[-1] if seen else ()) <= set(q)
            seen.append(q)
    assert seen[-1] == ("a.test", "c.test")
    assert HttpClient.__dict__["quarantined_origins"].fset is None
    with pytest.raises(AttributeError):
        rig.client.quarantined_origins = ()  # type: ignore[misc]


# === I640 trigger = the S18-D threshold EXACTLY; a healthy origin is never cut ================

def test_i640_a_the_crossing_response_is_returned_and_the_next_request_refused() -> None:
    rig = Rig(script={"h.test": [429, 429, 200, 200, 200, 200, 200, 200]})
    got = statuses(rig, 8)
    assert got == [429, 429] + [200] * 6  # the 8th (crossing) response is RETURNED
    assert rig.client.quarantined_origins == ("h.test",)
    with pytest.raises(OriginQuarantined) as refused:
        rig.client.get(H, SCAN)
    assert refused.value.origin == "h.test" and len(rig.sent) == 8


def test_i640_b_one_hit_in_two_hundred_is_never_cut() -> None:
    rig = Rig(script={"h.test": [429]})
    assert statuses(rig, 200) == [429] + [200] * 199
    assert len(rig.sent) == 200 and rig.client.quarantined_origins == ()


@pytest.mark.parametrize(("served", "expected"), [
    ([200] * 17 + [429] * 3 + [200] * 100, [200] * 17 + [429] * 3 + [200] * 100),  # 15 % pile
    ([200] * 16 + [429] * 3 + [200] * 5, [200] * 16 + [429] * 3 + ["Q"] * 5),  # 3/19 > 15 %
    ([429] * 7 + [200], [429] * 7 + [200]),  # 7 < 8 samples: the 8th is sent
    ([429] * 8 + [200], [429] * 8 + ["Q"]),  # 8 of 8: the 9th is refused
], ids=["exactly-15pct-never", "just-above-cut", "seven-hits-8th-sent", "eight-of-eight-cut"])
def test_i640_c_integer_boundaries(served: list[int], expected: list[int | str]) -> None:
    rig = Rig(script={"h.test": list(served)})
    assert statuses(rig, len(served)) == expected
    assert len(rig.sent) == sum(1 for s in expected if s != "Q")


def test_i640_c_old_hits_outside_the_30s_window_never_count(
        monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    monkeypatch.setattr(http_mod.time, "monotonic", clock)

    def scene(late: float) -> list[int | str]:
        rig = Rig(script={"h.test": [429, 429]})
        clock.t = 0.0
        got = statuses(rig, 2)
        clock.t = late
        return got + statuses(rig, 40)

    assert scene(30.0) == [429, 429] + [200] * 40  # strict keep-rule: t=0 is out at t=30
    assert scene(29.5) == [429, 429] + [200] * 6 + ["Q"] * 34  # 2 of 8 inside the window
    rig = Rig(default={"h.test": 200})
    for k in range(10):  # 1 hit per 31 s among 8: never 2 hits in one window
        clock.t = 31.0 * k
        rig.script["h.test"] = [429]
        assert statuses(rig, 8) == [429] + [200] * 7
    assert rig.client.quarantined_origins == () and len(rig.sent) == 80


def test_i640_d_other_statuses_are_never_hits() -> None:
    served = [403] * 8 + [500] * 8 + [502] * 8 + [504] * 8 + [200] * 50
    rig = Rig(script={"h.test": served})
    assert statuses(rig, len(served)) == served
    assert rig.client.availability_signals == () and rig.client.quarantined_origins == ()


def test_i640_e_local_refusals_are_never_samples(tmp_path: Path) -> None:
    # (1) RATE_LIMITED raised 25 times (frozen guard clock, tiny budget), then sends again
    guard_now = [1000.0]
    raised = Rig(rps=5, guard_clock=lambda: guard_now[0], clock=iter(range(1, 10**6)).__next__)
    got = statuses(raised, 5)
    refused = 0
    for _ in range(25):
        with pytest.raises(ScopeViolation) as exc:
            raised.client.get(H, SCAN)
        assert exc.value.decision.reason == "RATE_LIMITED"
        refused += 1
    guard_now[0] += 2.0
    got += statuses(raised, 5)
    assert refused == 25 and got == [200] * 10 and len(raised.sent) == 10
    # (2) RATE_LIMITED absorbed by the S16 wait (a full shared window, waits granted)
    limiter = Limiter(max_events=1000)
    absorbed = Rig(limiter=limiter)
    with absorbed.client.rate_limit_waiting(3):
        for _ in range(20):
            limiter.left = 2
            assert absorbed.get() == 200
    assert absorbed.client.rate_limit_waits == 40
    # (3) the pacer's own sleeps (shared fake clock, saturated window)
    shared = SharedClock()
    paced = Rig(rps=5, guard_clock=shared.now, clock=shared.now, sleep=shared.sleep)
    assert statuses(paced, 30) == [200] * 30 and shared.sleeps
    # (4) HOURLY_CAP: a halt, never a sample
    source, _ = halts(tmp_path, hourly=Hourly(limit=3))
    capped = Rig(halts=source)
    assert statuses(capped, 3) == [200] * 3
    for _ in range(20):
        with pytest.raises(Halt) as halted:
            capped.client.get(H, SCAN)
        assert halted.value.kind == "RATE_CAP"
    for rig in (raised, absorbed, paced, capped):
        assert rig.client.availability_signals == () and rig.client.quarantined_origins == ()


def test_i640_f_beyond_64_signals_no_quarantine_ever() -> None:
    hosts = [f"h{i:02d}.test" for i in range(65)]
    rig = Rig(assets=hosts, default={h: 429 for h in hosts})
    for host in hosts:
        assert statuses(rig, 8, f"https://{host}/") == [429] * 8
    assert rig.client.quarantined_origins == tuple(hosts[:64])
    assert statuses(rig, 5, f"https://{hosts[64]}/") == [429] * 5  # the 65th: no signal
    assert rig.get(f"https://{hosts[0]}/") == "Q"
    assert len(rig.sent) == 65 * 8 + 5


def test_i640_g_refused_iff_armed_and_signalled_when_presented(
        monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    monkeypatch.setattr(http_mod.time, "monotonic", clock)
    origins = ["a.test", "b.test", "c.test", "d.test:8443"]
    weights = {"a.test": [200] * 3 + [429], "b.test": [200] * 12 + [503],
               "c.test": [200] * 7 + [429, 404], "d.test:8443": [200, 503]}
    for armed in (True, False):
        rnd = random.Random(1815)
        rig = Rig(armed=armed, assets=[o.split(":")[0] for o in origins])
        reference = AvailabilityObserver()  # an INDEPENDENT oracle fed with what was sent
        refused = 0
        for _ in range(400):
            origin = rnd.choice(origins)
            status = rnd.choice(weights[origin])
            clock.t += rnd.choice([0.0, 0.5, 2.0, 9.0])
            url = f"https://{origin}/p{rnd.randrange(5)}"
            expected = armed and origin in {s.origin for s in reference.signals}
            rig.script[origin] = [status]
            got = rig.get(url)
            assert (got == "Q") is expected, (origin, clock.t)
            if got == "Q":
                refused += 1
                rig.script[origin] = []
            else:
                reference.observe(url, status, clock.t)
        assert rig.client.availability_signals == reference.signals
        assert (refused > 0) is armed and len(reference.signals) >= 2
        assert len(reference.signals) < len(origins)  # one origin stays healthy throughout


# === I641 the short-circuit: zero request, zero trace =========================================

@pytest.mark.parametrize("waiting", [False, True], ids=["s16-off", "s16-waiting"])
def test_i641_a_a_quarantined_request_leaves_no_trace(
        waiting: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard_reads: list[int] = []

    def guard_clock() -> float:
        guard_reads.append(1)
        return 1000.0

    limiter, hourly, audit = Limiter(max_events=1000), Hourly(), Audit()
    source, _ = halts(tmp_path, hourly=hourly)
    rig = Rig(default={"h.test": 429}, limiter=limiter, halts=source, audit=audit,
              guard_clock=guard_clock)
    assert statuses(rig, 8) == [429] * 8

    def snapshot() -> tuple[object, ...]:
        c = rig.client
        return (len(rig.sent), c.sent_count, c.rate_limit_waits, list(c._pace_events),
                c.availability_signals, rig.clock_calls, list(rig.sleeps), len(guard_reads),
                len(limiter.calls), hourly.consumed)

    before = snapshot()
    audit.log.clear()
    seen: list[str] = []
    monkeypatch.setattr(http_mod.time, "monotonic", lambda: seen.append("monotonic") or 0.0)
    monkeypatch.setattr(rig.guard, "check_url", lambda *a, **k: seen.append("check_url"))
    monkeypatch.setattr(rig.guard, "identify", lambda *a, **k: seen.append("identify"))
    monkeypatch.setattr(AvailabilityObserver, "observe",
                        lambda *a, **k: seen.append("observe"))
    url = "https://h.test/p?q=1"
    with (rig.client.rate_limit_waiting(3) if waiting else _nothing()), \
            pytest.raises(OriginQuarantined):
        rig.client.request("POST", url, SCAN, headers={"X-P": "1"}, mutating=True,
                           content=b"a=1")
    assert snapshot() == before and seen == []
    assert audit.log == [("refused", {"method": "POST", "url": url, "category": SCAN,
                                      "mutating": True, "reason": "ORIGIN_QUARANTINED",
                                      "halt": False})]


@contextmanager
def _nothing() -> Iterator[None]:
    yield


def test_i641_b_a_real_journal_records_one_scrubbed_refused_line(tmp_path: Path) -> None:
    path = tmp_path / "requests.jsonl"
    journal = RequestJournal(path, session="0" * 32, campaign_id="cp_t", max_bytes=1 << 20,
                             keep=2)
    rig = Rig(default={"h.test": 429}, audit=journal)
    assert statuses(rig, 8) == [429] * 8
    urls = ["https://h.test/p?token=AKIAABCDEFGHIJKLMNOP&password=hunter2",
            "https://user:s3cr3t@h.test/p?tok=X", f"https://h.test/orders/{JWT}",
            "https://h.test/p#frag-s3cr3t"]
    for url in urls:
        with pytest.raises(OriginQuarantined) as exc:
            rig.client.get(url, SCAN)
        assert str(exc.value) == VECTOR
    rows = read_request_log(path)
    for row in rows:
        validate_request_record(row)
    assert [r["phase"] for r in rows] == ["send", "done"] * 8 + ["refused"] * 4
    for row, url in zip(rows[-4:], urls, strict=True):
        assert (row["reason"], row["method"], row["mutating"]) == ("ORIGIN_QUARANTINED", "GET",
                                                                   False)
        assert row["url"] == scrub_request_url(url) and "detail" not in row
        for seed in ("AKIA", "hunter2", "s3cr3t", "user", "eyJ", "frag"):
            assert seed not in json.dumps(row), (seed, row)
    assert len(rig.sent) == 8


# === I642 a global Halt wins, nothing else ====================================================

@pytest.mark.parametrize("which", ["kill", "stop"])
def test_i642_a_a_global_halt_wins_over_the_quarantine(which: str, tmp_path: Path) -> None:
    stop, limiter, hourly, audit = StopFlag(), Limiter(max_events=1000), Hourly(), Audit()
    source, kill = halts(tmp_path, stop=stop, hourly=hourly)
    rig = Rig(default={"h.test": 429}, limiter=limiter, halts=source, audit=audit)
    assert statuses(rig, 9) == [429] * 8 + ["Q"]  # not engaged => the quarantine
    if which == "kill":
        kill.touch()
    else:
        stop.request_stop()
    audit.log.clear()
    before = (len(rig.sent), len(limiter.calls), hourly.consumed, rig.client.sent_count)
    with pytest.raises(Halt) as halted:
        rig.client.get(H, SCAN)
    with pytest.raises(Halt) as witness:  # what check_url raises on the same halt source
        Rig(armed=False, halts=source).client.get(H, SCAN)
    kind = "KILL_SWITCH" if which == "kill" else "STOP_REQUESTED"
    assert halted.value.kind == witness.value.kind == kind
    assert (len(rig.sent), len(limiter.calls), hourly.consumed, rig.client.sent_count) == before
    assert audit.log == [("refused", {"method": "GET", "url": H, "category": SCAN,
                                      "mutating": False, "reason": kind, "halt": True})]
    path = tmp_path / "journal.jsonl"
    journaled = Rig(default={"h.test": 429}, halts=source,
                    audit=RequestJournal(path, session="0" * 32, campaign_id="cp_t",
                                         max_bytes=1 << 20, keep=2))
    kill.unlink(missing_ok=True)
    stop._stop = False
    assert statuses(journaled, 8) == [429] * 8
    if which == "kill":
        kill.touch()
    else:
        stop.request_stop()
    with pytest.raises(Halt):
        journaled.client.get(H, SCAN)
    last = read_request_log(path)[-1]
    assert (last["phase"], last["reason"]) == ("halted", kind)


# === I643 PER origin ===========================================================================

def test_i643_a_only_the_spiking_origin_is_cut_the_rest_is_the_witness_minus_it() -> None:
    plan: list[tuple[str, str, bytes | None]] = []
    for i in range(20):
        plan += [("GET", f"https://a.test/a{i}?n={i}", None),
                 ("POST", f"https://b.test/b{i}", f"x={i}".encode()),
                 ("GET", f"https://a.test:8443/c{i}", None)]

    def play(armed: bool) -> tuple[Rig, list[str]]:
        rig = Rig(armed=armed, assets=("a.test", "b.test"), default={"a.test": 429})
        out = []
        for method, url, body in plan:
            try:
                rig.client.request(method, url, SCAN, headers={"X-I": url},
                                   mutating=method == "POST", content=body)
                out.append("sent")
            except OriginQuarantined as exc:
                out.append(exc.origin)
        return rig, out

    armed, got = play(True)
    witness, seen = play(False)
    expected, a_count = [], 0
    for call in witness.sent:  # the witness sends everything, in presentation order
        if httpx.URL(call[1]).netloc == b"a.test":
            a_count += 1
            if a_count > 8:  # A's requests presented AFTER its crossing response
                continue
        expected.append(call)
    assert armed.sent == expected
    assert [o for o in got if o != "sent"] == ["a.test"] * 12 and set(seen) == {"sent"}
    assert armed.client.quarantined_origins == ("a.test",)


@pytest.mark.parametrize(("spike", "other"), [
    ("https://h.test/slow", "https://h.test:443/ok"),
    ("https://h.test:443/slow", "https://h.test/ok")])
def test_i643_b_default_port_spelled_or_not_are_two_origins(spike: str, other: str) -> None:
    rig = Rig(paths={"/slow": 429})
    assert statuses(rig, 9, spike) == [429] * 8 + ["Q"]
    assert statuses(rig, 10, other) == [200] * 10
    assert rig.client.quarantined_origins == (_origin(spike),)


def test_i643_c_host_case_and_userinfo_are_ignored() -> None:
    rig = Rig(default={"h.test": 429})
    assert statuses(rig, 8, "https://H.TEST/up") == [429] * 8
    for url in ("https://h.test/x", "https://U:P@H.TEST/x", "https://h.test/o?q=1#f"):
        with pytest.raises(OriginQuarantined) as exc:
            rig.client.get(url, SCAN)
        assert exc.value.origin == "h.test"
        assert exc.value.decision.detail == DETAIL.format("h.test")
    assert len(rig.sent) == 8


# === CLI rig (reproduced from tests/test_escalation_availability.py, not imported) ============

@dataclass
class Net:
    """Per-netloc behaviour of the fake transport. ``status`` = the status of EVERY response
    (default 200); ``first`` = the status of the netloc's FIRST response only (then 200);
    ``kill_after`` = (netloc, n, path): touch ``path`` once the netloc has answered n times.
    Every call is recorded (method, URL, headers, body) in ``calls``."""

    status: dict[str, int] = field(default_factory=dict)
    first: dict[str, int] = field(default_factory=dict)
    violation: dict[str, str] = field(default_factory=dict)
    halt: set[str] = field(default_factory=set)
    seeded: bool = False
    kill_after: tuple[str, int, Path] | None = None
    hits: list[str] = field(default_factory=list)
    calls: list[Sent] = field(default_factory=list)

    def handle(self, req: httpx.Request) -> httpx.Response:
        netloc = req.url.netloc.decode("ascii")
        first = netloc not in self.hits
        self.hits.append(netloc)
        self.calls.append((req.method, str(req.url), tuple(req.headers.items()), req.content))
        if netloc in self.violation:
            raise ScopeViolation(Decision(False, self.violation[netloc], "x"))  # type: ignore[arg-type]
        if netloc in self.halt:
            raise Halt("KILL_SWITCH", "test")
        status = self.status.get(netloc, 200)
        if first and netloc in self.first:
            status = self.first[netloc]
        if self.kill_after is not None:
            where, n, path = self.kill_after
            if self.hits.count(where) == n:
                path.touch()
        headers = [("content-type", "text/html")]
        body = "<html><body>ok</body></html>"
        if self.seeded:
            headers += [("set-cookie", "PHPSESSID=TOK-alice-s3cr3t"),
                        ("www-authenticate", "Bearer s3cr3tT0k3n"), ("retry-after", "120")]
            body = "<html><body>contact alice@corp.example</body></html>"
        return httpx.Response(status, headers=headers, text=body)


class _NoBrain:
    def complete(self, req: object) -> object:  # pragma: no cover - must never run
        raise AssertionError("no model call in these scenes")


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


class Script:
    """Scripted provider (prompted tool calling): the n-th request gets ``actions[n]`` (the last
    one repeats). An action is ``(tool, args)``. No model."""

    def __init__(self, actions: list[tuple[str, dict[str, Any]]]) -> None:
        self.actions = actions
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        tool, args = self.actions[min(len(self.requests), len(self.actions) - 1)]
        self.requests.append(req)
        text = json.dumps({"thought": "t", "action": {"tool": tool, "args": args}})
        return CompletionResult(text=text, prompt_tokens=5, completion_tokens=5,
                                finish_reason="stop", tool_calls=None)


FINAL: tuple[str, dict[str, Any]] = ("final", {"summary": "stop"})


def probe(url: str) -> tuple[str, dict[str, Any]]:
    return ("http_probe", {"url": url})


def wire(monkeypatch: pytest.MonkeyPatch, net: Net, *,
         limiter: Callable[[], RateLimiter] | None = None,
         halt_source: HaltSource | None = None,
         brain: object | None = None) -> list[HttpClient]:
    """Every command's HttpClient is a REAL one on ``net`` (captured, in build order); its S16
    wait sleeps are no-ops (the fast guard never makes the pacer sleep)."""
    clients: list[HttpClient] = []

    def fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        clients.append(HttpClient(guard, client=httpx.Client(
            transport=httpx.MockTransport(net.handle), follow_redirects=False),
            sleep=lambda dt: None))
        return clients[-1]

    def fast_guard(scope: Any, target: str) -> ScopeGuard:
        return ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                        requests_per_second=1000),
                          limiter=limiter() if limiter is not None else None, halts=halt_source)

    monkeypatch.setattr(cli, "make_provider", lambda card: brain or _NoBrain())
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", fake_http)
    monkeypatch.setattr(config, "build_guard", fast_guard)
    return clients


def lead(vuln_class: str, host: str = HOST, path: str | None = "/page",
         param: str | None = "name", **extra: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "target": {"host": host, "path": path, "param": param}, "vuln_class": vuln_class,
        "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
        "endpoint_ids": []}
    entry.update(extra)
    return entry


def bl(host: str = HOST_B, path: str = "/cart", param: str | None = "price") -> dict[str, object]:
    return lead("business-logic", host, path, param, signal="bl-param", confidence="medium")


SSTI_A = lead("ssti", HOST)
IDOR_A = lead("idor", HOST, "/api/users/12", None, signal="idor-objpath", confidence="medium")
NO_AUTO = [IDOR_A, bl(), lead("jwt")]  # idor + advisory + non-pilotable: NO auto-eligible lead
SSTI_CONFIG = {"identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
               "model_hunt_identities": {"alice": [TARGET, f"http://{ORIGIN_A}", f"https://{HOST}"]},
               "ssti": {"identity": "alice",
                        "points": [{"endpoint": "/page", "param": "name", "method": "GET"}]}}
MODEL_HUNT = ["--model", CARD, "hunt", TARGET]


def ws() -> Path:
    return config.target_dir(TARGET)


def write_ws(leads: Iterable[dict[str, object]] | None, *,
             accounts: dict[str, object] | None = None) -> Path:
    tdir = ws()
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [HOST, HOST_B], "exclusions": []}),
                                     encoding="utf-8")
    if leads is not None:
        doc = {"schema": "bughunter/leads@1", "leads": list(leads)}
        (tdir / "leads.json").write_text(json.dumps(doc), encoding="utf-8")
    if accounts is not None:
        (tdir / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    memory = Memory(tdir)
    for url in (f"http://{ORIGIN_A}/", f"http://{ORIGIN_B}/"):  # the recon-known origins
        u = httpx.URL(url)
        memory.add_endpoint(Endpoint(id=memory.new_id("ep"), ts="", method="GET", url=url,
                                     host=u.host, path="/", source="httpx"))
    return tdir


@pytest.fixture
def autos(monkeypatch: pytest.MonkeyPatch) -> list[AutoResult]:
    """Spy on ``cli.run_autohunt`` / ``cli.run_autovalidate``: every AutoResult returned."""
    seen: list[AutoResult] = []
    real_h, real_v = cli.run_autohunt, cli.run_autovalidate

    def spy_h(**kw: Any) -> AutoResult:
        seen.append(real_h(**kw))
        return seen[-1]

    def spy_v(**kw: Any) -> AutoResult:
        seen.append(real_v(**kw))
        return seen[-1]

    monkeypatch.setattr(cli, "run_autohunt", spy_h)
    monkeypatch.setattr(cli, "run_autovalidate", spy_v)
    return seen


@dataclass(frozen=True)
class Run:
    code: int
    out: str
    err: str
    tree: tuple[str, ...]
    autos: tuple[tuple[object, ...], ...]
    esc: bytes | None
    calls: tuple[Sent, ...]


_IDS = re.compile(r"\b(?:fd|ep|hy)_[0-9a-f]{24}\b")
_RAW = re.compile(r"[0-9]+_[0-9]+-[0-9a-f]{8}")


def _view(r: AutoResult) -> tuple[object, ...]:
    return (r.probed, [(f.title, f.status) for f in r.findings], dict(r.by_family),
            r.skipped_non_pilotable, r.skipped_out_of_scope, r.skipped_no_config_room,
            r.skipped_unreachable, tuple(r.unreachable), r.skipped_rate_limited,
            r.rate_limit_waits, r.skipped_quarantined)


V_PROBED, V_SKIPPED_RL, V_WAITS, V_QUARANTINED = 0, 8, 9, 10


def tree() -> tuple[str, ...]:
    root = config.workspace_root()
    if not root.exists():
        return ()
    return tuple(sorted(_RAW.sub("<ev>", p.relative_to(root).as_posix())
                        for p in root.rglob("*")))


def run_cli(argv: list[str], capsys: pytest.CaptureFixture[str], autos: list[AutoResult],
            net: Net) -> Run:
    autos.clear()
    net.calls.clear()
    net.hits.clear()
    capsys.readouterr()  # discard what a build step printed
    code = cli.main(argv)
    cap = capsys.readouterr()
    path = ws() / ESCALATIONS_FILE
    return Run(code, _IDS.sub("<id>", cap.out), _IDS.sub("<id>", cap.err), tree(),
               tuple(_view(r) for r in autos), path.read_bytes() if path.exists() else None,
               tuple(net.calls))


def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The REAL emitter, with a fixed injected clock."""
    real = emit_mod.emit_auto_escalations

    def wrapper(*a: Any, **k: Any) -> Any:
        return real(*a, **k, now=lambda: FIXED_NOW)

    monkeypatch.setattr(esc_pkg, "emit_auto_escalations", wrapper)


def set_mode(m: pytest.MonkeyPatch, mode: str) -> None:
    """``armed`` = the default (no variable); ``optout`` = ``BUGHUNTER_AVAIL_BREAKER=0``;
    ``unarmed`` = ``arm_availability_breaker`` replaced by a no-op (the S18-D client)."""
    assert mode in ("armed", "optout", "unarmed")
    if mode == "optout":
        m.setenv(AVAIL_BREAKER_ENV, "0")
    elif mode == "unarmed":
        m.setattr(HttpClient, "arm_availability_breaker", lambda self: False)


def play(mode: str, build: Callable[[], object], argv: list[str],
         capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
         autos: list[AutoResult], net: Net, clients: list[HttpClient], *,
         inspect: Callable[[], Any] | None = None) -> tuple[Run, list[HttpClient], Any]:
    """ONE run of the scene from scratch under ``mode`` (fixed emitter clock); ``inspect()``
    reads the workspace, then the workspace root is removed. Returns the run, the clients the
    COMMAND built and what ``inspect`` returned."""
    with monkeypatch.context() as m:
        fixed_clock(m)
        set_mode(m, mode)
        build()
        first = len(clients)
        run = run_cli(argv, capsys, autos, net)
        built = clients[first:]
        seen = inspect() if inspect is not None else None
    shutil.rmtree(config.workspace_root())
    return run, built, seen


def avail_doc(origin: str, hits: int, samples: int) -> dict[str, Any]:
    subject: dict[str, str | None] = {k: None for k in ("host", "origin", "endpoint_id",
                                                         "lead_key", "finding_id", "identity")}
    subject["origin"] = origin
    key = f"avail:{NAME}:{origin}"
    code = ReasonCode.RISK_AVAILABILITY_OR_RATE_LIMIT
    return {"schema": "bughunter/escalation@1", "id": record_id(key), "ts": FIXED_TS,
            "reason_code": code.value, "family": "RISK", "target": NAME, "subject": subject,
            "trigger": {"source": "http", "raw_ref": f"status-window/30s/{hits}-of-{samples}",
                        "seq": None},
            "ask": ASK[code], "pending_behavior": "QUARANTINE_ORIGIN", "state": "open",
            "resolution": None, "dedup_key": key}


def rows(data: bytes | None) -> list[dict[str, Any]]:
    assert data is not None
    return [json.loads(x) for x in data.splitlines()]


def _ssti_sink(req: httpx.Request) -> httpx.Response:
    value = req.url.params.get("name", "")
    rendered = "9801547" if "1337*7331" in value else value
    return httpx.Response(200, text=f"<html><body><p>Hello {rendered}</p></body></html>",
                          headers={"content-type": "text/html"})


def _make_draft(monkeypatch: pytest.MonkeyPatch) -> None:
    """REAL auto drafts to re-test (an SSTI sink), the emitter stubbed."""
    with monkeypatch.context() as m:
        m.setattr(cli, "HttpClient", lambda guard, **kw: HttpClient(
            guard, client=httpx.Client(transport=httpx.MockTransport(_ssti_sink),
                                       follow_redirects=False)))
        m.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
            scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                          requests_per_second=1000)))
        m.setattr(esc_pkg, "emit_auto_escalations", lambda *a, **k: None)
        assert cli.main(["hunt", TARGET]) == 0
    assert any(json.loads(x)["status"] == "draft"
               for x in (ws() / "findings.jsonl").read_text().splitlines())


def findings_status() -> dict[str, str]:
    """The LAST status of every finding (``findings.jsonl`` folds last-wins)."""
    last: dict[str, str] = {}
    for line in (ws() / "findings.jsonl").read_text().splitlines():
        row = json.loads(line)
        last[row["id"]] = row["status"]
    return last


class Fake:
    """A faked model-path function (config vertical, ``run_react``, ``run_validate_*``): ``n``
    GETs to each of ``origins`` through the COMMAND's captured client. ``catch``: a scope refusal
    is surfaced per request (recorded in ``refusals``, like a tool-level observation) instead of
    propagating. Then ``then()`` raised if given. No model call."""

    def __init__(self, clients: list[HttpClient], origins: tuple[str, ...], *, n: int = 8,
                 catch: bool = False, then: Callable[[], BaseException] | None = None) -> None:
        self.clients, self.origins, self.n, self.catch, self.then = (
            clients, origins, n, catch, then)
        self.refusals: list[str] = []

    def __call__(self, *a: object, **kw: object) -> list[Any]:
        http = self.clients[-1]
        for origin in self.origins:
            for i in range(self.n):
                try:
                    http.get(f"http://{origin}/model/{i}", SCAN)
                except ScopeViolation as exc:
                    if not self.catch:
                        raise
                    self.refusals.append(exc.decision.reason)
        if self.then is not None:
            raise self.then()
        return []


SITES = ("hunt_pure", "validate_pure", "mixed", "vertical_alone", "react", "react_goal",
         "validate_model")
AUTO_SITES = {"hunt_pure", "validate_pure", "mixed"}
THEN: dict[str, Callable[[], BaseException]] = {
    "abort": lambda: RuntimeError("model step failed"),
    "halt": lambda: Halt("KILL_SWITCH", "test")}


def scene(site: str, monkeypatch: pytest.MonkeyPatch, net: Net, clients: list[HttpClient], *,
          origins: tuple[str, ...] = (ORIGIN_A,), n: int = 12, then: str | None = None,
          ) -> tuple[Callable[[], object], list[str], Fake]:
    """(build, argv, fake) of ``site``: the pure passes send 6 + 6 requests per host of
    ``origins`` (hunt: ssti + xss leads; validate: 2 ssti drafts), the model sites ``n`` per
    origin through a CATCHING fake; ``then`` ("abort" / "halt") happens AFTER that traffic
    (pure passes: on ``ORIGIN_B``)."""
    hosts = [o.split(":")[0] for o in origins]
    fake = Fake(clients, origins, n=n, catch=True, then=THEN[then] if then else None)
    accounts: dict[str, object] | None = None
    hosts_then = []
    if then is not None and site in ("hunt_pure", "validate_pure"):
        assert ORIGIN_B not in origins
        if then == "abort":
            net.violation[ORIGIN_B] = "OUT_OF_SCOPE"
        else:
            net.halt.add(ORIGIN_B)
        hosts_then = [HOST_B]
    if site == "hunt_pure":
        # GUIDE1 (PLAN §GUIDE1.9): both A leads are ssti so the score-descending order keeps a
        # host's two leads ahead of the other host's lead (host tie-break) — A spikes BEFORE the
        # B lead aborts/halts. Request count per host (6 + 6) is unchanged.
        leads = [x for h in hosts for x in (lead("ssti", h), lead("ssti", h, "/search", "q"))]
        leads += [lead("ssti", h, "/zz") for h in hosts_then]
        argv = ["hunt", TARGET]
    elif site == "validate_pure":
        leads = [x for h in hosts for x in (lead("ssti", h), lead("ssti", h, "/other"))]
        leads += [lead("ssti", h, "/zz") for h in hosts_then]
        argv = ["validate", TARGET]
    elif site == "mixed":  # the fake ssti vertical, then the auto pass on the xss leads
        leads, accounts = [lead("xss", h, "/search", "q") for h in hosts], SSTI_CONFIG
        monkeypatch.setattr(cli, "run_hunt_ssti", fake)
        argv = MODEL_HUNT
    elif site == "vertical_alone":
        leads, accounts = NO_AUTO, SSTI_CONFIG
        monkeypatch.setattr(cli, "run_hunt_ssti", fake)
        argv = MODEL_HUNT
    elif site == "react":
        leads = NO_AUTO
        monkeypatch.setattr(cli, "run_react", fake)
        argv = MODEL_HUNT
    elif site == "react_goal":
        leads = [SSTI_A, IDOR_A, bl()]
        monkeypatch.setattr(cli, "run_react", fake)
        argv = [*MODEL_HUNT, "--goal", "probe"]
    else:
        assert site == "validate_model"
        leads, accounts = NO_AUTO, SSTI_CONFIG
        monkeypatch.setattr(cli, "run_validate_ssti", fake)
        argv = ["--model", CARD, "validate", TARGET]

    def build() -> None:
        write_ws(leads, accounts=accounts)
        if site == "validate_pure":
            _make_draft(monkeypatch)
        fake.refusals.clear()

    return build, argv, fake


def a_calls(run: Run, netloc: str = ORIGIN_A) -> list[Sent]:
    return [c for c in run.calls if httpx.URL(c[1]).netloc.decode("ascii") == netloc]


# === I642 (CLI) a kill after the quarantine: Halt (14), no emission =========================

def test_i642_b_cli_a_kill_after_the_quarantine_exits_14_and_records_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    source, kill = halts(tmp_path)
    net = Net(status={ORIGIN_A: 429}, kill_after=(ORIGIN_A, 8, kill))  # kill at the crossing
    clients = wire(monkeypatch, net, halt_source=source)
    leads = [lead("ssti", HOST), lead("xss", HOST, "/search", "q"), lead("ssti", HOST, "/zz")]

    def build() -> None:  # every lead on A: without the gate's halt check the pass would end 0
        kill.unlink(missing_ok=True)
        write_ws(leads)

    armed, _, _ = play("armed", build, ["hunt", TARGET], capsys, monkeypatch, autos, net,
                       clients)
    optout, _, _ = play("optout", build, ["hunt", TARGET], capsys, monkeypatch, autos, net,
                        clients)
    assert armed.code == optout.code == 14
    assert armed.esc is None and optout.esc is None  # hyp. 767: a Halt records nothing
    assert (armed.out, armed.err) == (optout.out, optout.err)
    assert len(a_calls(armed)) == len(a_calls(optout)) == 8


# === I644 the opt-out: the S18-D client, detection and record intact ==========================

@pytest.mark.parametrize("site", SITES)
def test_i644_opt_out_is_exactly_the_unarmed_client_and_keeps_the_record(
        site: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv, fake = scene(site, monkeypatch, net, clients)
    optout, o_clients, _ = play("optout", build, argv, capsys, monkeypatch, autos, net, clients)
    o_refusals = list(fake.refusals)
    unarmed, _, _ = play("unarmed", build, argv, capsys, monkeypatch, autos, net, clients)
    u_refusals = list(fake.refusals)
    armed, a_clients, _ = play("armed", build, argv, capsys, monkeypatch, autos, net, clients)
    assert optout == unarmed  # transport calls, AutoResult, stdout, stderr, code, tree, record
    assert o_refusals == u_refusals == [] and optout.code == 0
    assert o_clients and all(c._breaker is False and c.quarantined_origins == ()
                             and c.availability_signals == ((ORIGIN_A, 8, 8),)
                             for c in o_clients)
    assert len(a_calls(optout)) > 8 and BREAKER not in optout.out + optout.err
    assert all(v[V_QUARANTINED] == 0 for v in optout.autos)
    # the record is byte for byte the ARMED scene's (same fixed clock), and so is its line
    assert armed.esc == optout.esc and rows(optout.esc) == [avail_doc(ORIGIN_A, 8, 8)]
    lines = [[ln for ln in r.out.splitlines() if ln.startswith("escalations:")]
             for r in (armed, optout)]
    assert lines[0] == lines[1] == [esc_line(1, 0)]
    assert len(a_calls(armed)) == 8 and all(c._breaker is True for c in a_clients)  # not vacuous
    assert len(armed.calls) < len(optout.calls)  # no request added: only A's were cut
    assert [c for c in armed.calls if c not in a_calls(armed)] == [
        c for c in optout.calls if c not in a_calls(optout)]


# === I645 the auto pass: a per-lead skip that never aborts ====================================

# GUIDE1 (PLAN §GUIDE1.9): score-descending order (ssti sev 9 > xss sev 6). A's two ssti sort
# first: /page (6 sent, 6 hits) then /zz (2 sent: the 8th response crosses, its 3rd request is
# refused => skipped MID-probe); then B's ssti, then the xss leads (A's refused at its first
# request => skipped). Same {ssti:2, xss:1} probed / 2 quarantined aggregate as the old order.
LEADS_645 = [lead("ssti", HOST), lead("xss", HOST, "/search", "q"), lead("ssti", HOST, "/zz"),
             lead("ssti", HOST_B), lead("xss", HOST_B, "/search", "q")]


def _ledger() -> tuple[list[Endpoint], list[Any]]:
    memory = Memory(ws())
    return memory.endpoints(), memory.hypotheses()


def test_i645_a_hunt_skips_only_the_quarantined_leads_and_completes(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    reported: list[object] = []
    real_reporter = cli._collecting_reporter

    def reporter(mode: str, sink: list[str]) -> Callable[[Any], None]:
        inner = real_reporter(mode, sink)

        def spy(skip: Any) -> None:
            reported.append(skip)
            inner(skip)
        return spy

    monkeypatch.setattr(cli, "_collecting_reporter", reporter)
    build = lambda: write_ws(LEADS_645)  # noqa: E731
    armed, _, (eps, hyps) = play("armed", build, ["hunt", TARGET], capsys, monkeypatch, autos,
                                 net, clients, inspect=_ledger)
    optout, _, _ = play("optout", build, ["hunt", TARGET], capsys, monkeypatch, autos, net,
                        clients)
    assert armed.code == optout.code == 0
    (view,) = armed.autos
    assert view[V_QUARANTINED] == 2 and view[V_PROBED] == 3
    assert view[2] == {"ssti": 2, "xss": 1}  # by_family: the skipped leads are not in it
    assert view[3:10] == optout.autos[0][3:10]  # every other counter unchanged
    assert optout.autos[0][V_PROBED] == 5 and optout.autos[0][V_QUARANTINED] == 0
    # neither seeded nor decided: no endpoint, no hypothesis for the skipped leads
    seeded_a = {e.path for e in eps if e.host == HOST and e.source != "httpx"}
    assert seeded_a == {"/page"}
    assert {h.endpoint_id for h in hyps} == {e.id for e in eps if e.source != "httpx"}
    assert reported == [] and "unreachable lead" not in armed.err
    assert armed.err == optout.err == ""
    assert rows(armed.esc) == [avail_doc(ORIGIN_A, 8, 8)]  # no ACCESS record, none for B
    assert armed.esc == optout.esc  # the S18-D record, byte for byte
    assert a_calls(armed) == a_calls(optout)[:8]  # A: exactly up to the crossing
    assert a_calls(armed, ORIGIN_B) == a_calls(optout, ORIGIN_B)  # B: as the witness
    out = armed.out.splitlines()
    assert f"next: bughunter validate {TARGET}" in out and out[-1] == esc_line(1, 0)


# MH1 (PLAN §MH1.8, hyp. 903): DELIBERATE — `b_witness` = what B gets WITHOUT the breaker; the
# round-robin now gives B its share under --max-leads 3 (the old `== []` encoded the starvation).
# GUIDE1 (PLAN §GUIDE1.9): the old `--max-per-class 1` case is dropped — with the score-descending
# order A's two ssti leads cluster, so a per-class cap of 1 skips A's second ssti BEFORE A reaches
# the 8-response spike (the breaker never arms under that cap, so there is no slot to free). The
# `--max-leads 3` case still demonstrates the invariant: a quarantined A lead frees a B slot.
@pytest.mark.parametrize(("flags", "b_extra", "b_witness"), [(["--max-leads", "3"], 2, {"/page"})])
def test_i645_b_a_skipped_lead_consumes_no_budget_cap(
        flags: list[str], b_extra: int, b_witness: set[str], monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    argv = ["hunt", TARGET, *flags]
    build = lambda: write_ws(LEADS_645)  # noqa: E731
    armed, _, _ = play("armed", build, argv, capsys, monkeypatch, autos, net, clients)
    optout, _, _ = play("optout", build, argv, capsys, monkeypatch, autos, net, clients)
    assert armed.code == optout.code == 0
    # without the breaker, B gets only its round-robin share (MH1) — or nothing
    assert {httpx.URL(c[1]).path for c in a_calls(optout, ORIGIN_B)} == b_witness
    b_leads = {httpx.URL(c[1]).path for c in a_calls(armed, ORIGIN_B)}
    assert len(b_leads) == b_extra  # with it, B's leads take the slots A never used
    assert b_witness < b_leads  # the breaker ALWAYS frees more slots for B
    assert armed.autos[0][V_QUARANTINED] > 0
    # DECLARED by I645: the freed slots go to the HEALTHY origin, so the pass may send more in
    # total than the witness; the spiking origin itself never gets one request more.
    assert len(a_calls(armed)) == 8 < len(a_calls(optout))


def test_i645_c_validate_leaves_the_skipped_drafts_as_drafts(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    leads = [lead("ssti", HOST), lead("ssti", HOST, "/other"), lead("ssti", HOST_B, "/bpage")]

    def build() -> None:
        write_ws(leads)
        _make_draft(monkeypatch)

    def statuses_by_title() -> dict[str, list[str]]:
        titles: dict[str, list[str]] = {}
        for line in (ws() / "findings.jsonl").read_text().splitlines():
            row = json.loads(line)
            titles.setdefault(row["id"], []).append(row["status"])
        return titles

    armed, _, a_st = play("armed", build, ["validate", TARGET], capsys, monkeypatch, autos,
                          net, clients, inspect=statuses_by_title)
    optout, _, o_st = play("optout", build, ["validate", TARGET], capsys, monkeypatch, autos,
                           net, clients, inspect=statuses_by_title)
    assert armed.code == optout.code == 0
    assert armed.autos[0][V_QUARANTINED] == 1 and armed.autos[0][V_PROBED] == 2
    # BH84 (PLAN §BH84.2): the one that got the 429 is marked, no longer retracted
    assert sorted(a_st.values()) == [["draft"], ["draft", "draft"], ["draft", "retracted"]]
    assert sorted(o_st.values()) == [["draft", "draft"]] * 2 + [["draft", "retracted"]]
    retested = [f"on {p} [name] -> " in armed.out for p in ("/page", "/other", "/bpage")]
    assert sum(retested[:2]) == 1 and retested[2]  # ONE A draft re-tested (then cut), and B
    assert all(f"on {p} [name] -> " in optout.out for p in ("/page", "/other", "/bpage"))
    assert a_calls(armed, ORIGIN_B) == a_calls(optout, ORIGIN_B) != []  # B re-tested
    assert rows(armed.esc) == [avail_doc(ORIGIN_A, 8, 8)]


@pytest.mark.parametrize("site", ["hunt_pure", "validate_pure", "mixed"])
def test_i645_d_counters_of_a_scene_without_429_503_are_unchanged(
        site: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net()
    clients = wire(monkeypatch, net, limiter=lambda: _limiter(left=1))  # one S16 wait
    build, argv, fake = scene(site, monkeypatch, net, clients)
    armed, _, _ = play("armed", build, argv, capsys, monkeypatch, autos, net, clients)
    a_refusals = list(fake.refusals)
    optout, _, _ = play("optout", build, argv, capsys, monkeypatch, autos, net, clients)
    assert armed == optout and a_refusals == fake.refusals
    if site == "mixed":  # the vertical (outside the S16 wait mode) met the local refusal
        assert a_refusals == ["RATE_LIMITED"] and armed.autos[-1][V_WAITS] == 0
    else:
        assert armed.autos[-1][V_WAITS] == 1 and a_refusals == []
    assert armed.autos[-1][V_QUARANTINED] == 0 and armed.autos[-1][V_SKIPPED_RL] == 0


def _limiter(*, left: int) -> Limiter:
    limiter = Limiter(max_events=1000)
    limiter.left = left
    return limiter


# === I646 model paths: a tool-level observation, never an abort ===============================

def _traj() -> list[dict[str, Any]]:
    return [json.loads(x) for x in config.trajectories_path(TARGET).read_text().splitlines()]


# BH73 (PLAN §BH73.13): the free hunt no longer runs a tool it does not advertise (I1083). The two
# tests whose subject is the refusal of a PROBE under run_react serve it explicitly.
def serve_also(monkeypatch: pytest.MonkeyPatch, name: str, probe: Any) -> None:
    eyes = cli.model_hunt_eyes
    monkeypatch.setattr(cli, "model_hunt_eyes", lambda http, inner, carrier: {
        **eyes(http, inner, carrier), name: probe(http, SessionStore())})


def _react_actions() -> list[tuple[str, dict[str, Any]]]:
    actions = [probe(f"http://{ORIGIN_A}/p{i}") for i in range(7)]  # 7 x 429
    actions += [("ssti_probe", {"url": f"http://{ORIGIN_A}/page", "param": "name"}),  # 8th, cut
                probe(f"http://{ORIGIN_A}/again"), probe(f"http://{ORIGIN_B}/b"), FINAL]
    return actions


@pytest.mark.parametrize("goal", [False, True], ids=["fallback", "goal"])
def test_i646_ab_the_real_react_loop_observes_the_refusal_and_finishes(
        goal: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    brain = Script(_react_actions())
    clients = wire(monkeypatch, net, brain=brain)
    serve_also(monkeypatch, "ssti_probe", SstiProbe)
    argv = [*MODEL_HUNT, "--max-steps", "12", *(["--goal", "probe"] if goal else [])]
    leads = [SSTI_A, IDOR_A, bl()] if goal else NO_AUTO
    run, built, traj = play("armed", lambda: write_ws(leads), argv, capsys, monkeypatch, autos,
                            net, clients, inspect=_traj)
    assert run.code == 0 and run.out.splitlines()[-1] == esc_line(1, 0)
    assert [r["outcome"] for r in traj] == ["observed"] * 7 + [
        "partial_refused", "scope_denied", "observed", "done"]
    detail = DETAIL.format(ORIGIN_A)
    assert traj[7]["observation_summary"] == (
        f"scope denied after 1 request(s) sent [ORIGIN_QUARANTINED]: {detail}")
    assert traj[8]["observation_summary"] == f"scope denied [ORIGIN_QUARANTINED]: {detail}"
    assert [httpx.URL(c[1]).netloc.decode() for c in run.calls] == [ORIGIN_A] * 8 + [ORIGIN_B]
    assert rows(run.esc) == [avail_doc(ORIGIN_A, 8, 8)] and autos == []
    assert len(built) == 1 and built[0]._breaker is True


XSS_SSTI_CONFIG = {
    "identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
    "model_hunt_identities": {"alice": [TARGET, f"http://{ORIGIN_A}", f"https://{HOST}"]},
    "xss": {"identity": "alice",
            "points": [{"endpoint": "/search", "param": "q", "method": "GET"}]},
    "ssti": {"identity": "alice",
             "points": [{"endpoint": "/page", "param": "name", "method": "GET"}]}}


def test_i646_c_a_config_vertical_on_a_quarantined_origin_is_unprobed_then_retried(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={HOST: 429})  # the verticals' seeded origin: https://host-a.test
    xss = ("xss_probe", {"url": f"https://{HOST}/search", "param": "q"})
    ssti = ("ssti_probe", {"url": f"https://{HOST}/page", "param": "name"})
    brain = Script([xss, xss, FINAL, ssti, FINAL])  # xss: 6 + (2, cut); ssti: refused, 0 sent
    clients = wire(monkeypatch, net, brain=brain)
    fixed_clock(monkeypatch)
    write_ws(NO_AUTO, accounts=XSS_SSTI_CONFIG)
    first = run_cli(MODEL_HUNT, capsys, autos, net)
    assert first.code == 0 and first.out.splitlines()[-1] == esc_line(1, 0)
    eps, hyps = _ledger()
    (page,) = [e for e in eps if e.path == "/page"]
    assert "ssti" not in page.tested_for and {h.family for h in hyps} == {"xss"}
    outcomes = [r["outcome"] for r in _traj()]
    assert outcomes == ["observed", "partial_refused", "done", "scope_denied", "done"]
    assert len(first.calls) == 8 and clients[-1].quarantined_origins == (HOST,)
    # the NEXT command (origin healthy again) probes the endpoint: reversible
    net.status.clear()
    brain.actions, brain.requests = [ssti, FINAL], []
    second = run_cli(MODEL_HUNT, capsys, autos, net)
    assert second.code == 0 and len(second.calls) == 6
    eps, hyps = _ledger()
    (page,) = [e for e in eps if e.path == "/page"]
    assert "ssti" in page.tested_for and {h.family for h in hyps} == {"xss", "ssti"}
    assert clients[-1].quarantined_origins == () and clients[-1] is not clients[-2]


def test_i646_d_model_validate_fully_refused_retest_refutes_nothing(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    """hyp. 821, closed by BH84 (PLAN §BH84.2): a quarantine is no refutation."""
    net = Net(status={ORIGIN_A: 429})
    brain = Script([FINAL])
    clients = wire(monkeypatch, net, brain=brain)
    fixed_clock(monkeypatch)
    write_ws([SSTI_A])
    _make_draft(monkeypatch)
    (ws() / "accounts.json").write_text(json.dumps(SSTI_CONFIG), encoding="utf-8")  # model path
    (draft_id,) = [i for i, st in findings_status().items() if st == "draft"]
    (page,) = [e for e in Memory(ws()).endpoints() if e.path == "/page" and e.source != "httpx"]
    xss = ("xss_probe", {"url": page.url, "param": "name"})
    brain.actions = [xss, xss, ("ssti_probe", {"url": page.url, "param": "name"}), FINAL]
    run = run_cli(["--model", CARD, "validate", TARGET], capsys, autos, net)
    assert run.code == 0 and run.out.splitlines()[-1] == esc_line(1, 0)
    assert [r["outcome"] for r in _traj()][-4:] == [
        "observed", "partial_refused", "scope_denied", "done"]
    assert findings_status()[draft_id] == "draft"
    last = [json.loads(x) for x in (ws() / "findings.jsonl").read_text().splitlines()][-1]
    assert last["id"] == draft_id and last["validator"]["verdict"] == "INCONCLUSIVE:unavailable"
    assert "<id>: Server-side template injection on /page [name] -> INCONCLUSIVE:unavailable " \
           "(status=draft)" in run.out
    assert len(run.calls) == 8 and clients[-1]._breaker is True


def test_i646_e_mixed_a_quarantine_set_by_the_vertical_skips_the_auto_leads(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    monkeypatch.setattr(cli, "run_hunt_ssti", Fake(clients, (ORIGIN_A,), n=8))  # exactly 8
    leads = [lead("xss", HOST, "/search", "q"), lead("xss", HOST_B, "/search", "q")]
    build = lambda: write_ws(leads, accounts=SSTI_CONFIG)  # noqa: E731
    armed, _, _ = play("armed", build, MODEL_HUNT, capsys, monkeypatch, autos, net, clients)
    optout, _, _ = play("optout", build, MODEL_HUNT, capsys, monkeypatch, autos, net, clients)
    assert armed.code == optout.code == 0
    (view,) = armed.autos
    assert view[V_QUARANTINED] == 1 and view[V_PROBED] == 1 and view[2] == {"xss": 1}
    assert len(a_calls(armed)) == 8 and len(a_calls(optout)) == 14
    assert a_calls(armed, ORIGIN_B) == a_calls(optout, ORIGIN_B) != []
    out = armed.out.splitlines()
    i = out.index(breaker_line("auto-hunt", 1))
    assert out[i - 1].startswith("auto-hunt: probed=1 ") and out[i + 1].startswith("next: ")
    assert out[-1] == esc_line(1, 0)


# === I647 reversible, bounded, no persistence =================================================

def test_i647_a_each_command_starts_clean_and_re_triggers(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    armings: list[tuple[bool, tuple[str, ...], tuple[object, ...]]] = []
    real = HttpClient.arm_availability_breaker

    def spy(self: HttpClient) -> bool:
        armed = real(self)
        armings.append((armed, self.quarantined_origins, self.availability_signals))
        return armed

    monkeypatch.setattr(HttpClient, "arm_availability_breaker", spy)
    fixed_clock(monkeypatch)
    write_ws(LEADS_645)
    first = run_cli(["hunt", TARGET], capsys, autos, net)
    second = run_cli(["hunt", TARGET], capsys, autos, net)
    assert armings == [(True, (), ())] * 2 and clients[0] is not clients[1]
    assert a_calls(first) == a_calls(second) and len(a_calls(first)) == 8  # re-measured
    for run, line in ((first, esc_line(1, 0)), (second, esc_line(0, 1))):
        assert run.code == 0 and run.out.splitlines()[-1] == line
        assert breaker_line("auto-hunt", 2) in run.out.splitlines()
    assert [c.quarantined_origins for c in clients] == [(ORIGIN_A,)] * 2
    # healed at the next command: nothing quarantined, every request sent
    net.status.clear()
    third = run_cli(["hunt", TARGET], capsys, autos, net)
    assert third.code == 0 and third.autos[0][V_QUARANTINED] == 0
    assert len(a_calls(third)) == 18 and BREAKER not in third.out
    assert clients[-1].quarantined_origins == ()


@pytest.mark.parametrize("decision", ["ack", "dismiss"])
def test_i647_b_a_human_decision_on_the_record_does_not_change_the_next_command(
        decision: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)

    def twice(decide: bool) -> tuple[Run, Run]:
        with monkeypatch.context() as m:
            fixed_clock(m)
            write_ws(LEADS_645)
            first = run_cli(["hunt", TARGET], capsys, autos, net)
            if decide:
                (rec,) = rows(first.esc)
                assert cli.main(["escalations", TARGET, decision, rec["id"]]) == 0
                assert rows((ws() / ESCALATIONS_FILE).read_bytes())[-1]["state"] != "open"
            second = run_cli(["hunt", TARGET], capsys, autos, net)
        shutil.rmtree(config.workspace_root())
        return first, second

    _, decided = twice(True)
    _, control = twice(False)
    assert (decided.code, decided.out, decided.err, decided.autos, decided.calls, decided.tree) \
        == (control.code, control.out, control.err, control.autos, control.calls, control.tree)
    assert decided.out.splitlines()[-1] == esc_line(0, 1) and len(clients) == 4


def test_i647_c_the_breaker_writes_no_file(monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str],
                                           autos: list[AutoResult], tmp_path: Path) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build = lambda: write_ws(LEADS_645)  # noqa: E731

    def everything() -> set[str]:
        return {_RAW.sub("<ev>", p.relative_to(tmp_path).as_posix())
                for p in tmp_path.rglob("*")}

    armed, _, a_files = play("armed", build, ["hunt", TARGET], capsys, monkeypatch, autos,
                             net, clients, inspect=everything)
    optout, _, o_files = play("optout", build, ["hunt", TARGET], capsys, monkeypatch, autos,
                              net, clients, inspect=everything)
    assert a_files <= o_files and set(armed.tree) <= set(optout.tree)  # skipping only removes
    tree_ = ast.parse(HTTP_PY.read_text(encoding="utf-8"))
    io_names = {"open", "write", "write_text", "write_bytes", "Path", "load", "loads", "dump",
                "dumps", "read_text", "read_bytes", "mkdir", "unlink", "replace", "rename",
                "print", "environ", "getenv"}
    for node in _breaker_nodes(tree_):
        names = _referenced(node)
        allowed = {"environ"} if getattr(node, "name", "") == "arm_availability_breaker" else set()
        assert not (names & io_names) - allowed, (getattr(node, "name", "?"), names & io_names)


def test_i647_d_no_flapping_neither_time_nor_later_200s_lift_the_quarantine(
        monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    monkeypatch.setattr(http_mod.time, "monotonic", clock)
    monkeypatch.setattr(http_mod.time, "time", clock)
    rig = Rig(assets=("h.test", "b.test"), script={"h.test": [429] * 8}, clock=clock)
    assert statuses(rig, 9) == [429] * 8 + ["Q"]
    for t in (29.0, 31.0, 61.0, 3600.0, 10.0**6):
        clock.t = t
        for _ in range(50):  # later healthy responses, from another origin of the command
            assert rig.get("https://b.test/") == 200
        rig.client._availability.observe(H, 200, t)  # even a later 200 seen for h.test
        assert rig.get() == "Q" and rig.client.quarantined_origins == ("h.test",)
    assert sum(1 for c in rig.sent if c[1].startswith("https://h.test/")) == 8


# === I648 the CENTRAL non-regression: no spike => byte for byte ================================

@pytest.mark.parametrize("traffic", ["healthy", "below"])
@pytest.mark.parametrize("site", SITES)
def test_i648_without_a_spike_armed_is_byte_for_byte_the_opt_out(
        site: str, traffic: str, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], autos: list[AutoResult]) -> None:
    net = Net(first={ORIGIN_A: 429}) if traffic == "below" else Net()  # "below" = 1 of >= 8
    clients = wire(monkeypatch, net)
    build, argv, fake = scene(site, monkeypatch, net, clients)
    armed, a_clients, _ = play("armed", build, argv, capsys, monkeypatch, autos, net, clients)
    optout, o_clients, _ = play("optout", build, argv, capsys, monkeypatch, autos, net, clients)
    assert armed == optout  # stdout, stderr, code, tree, AutoResult, transport calls, record
    assert armed.code == 0 and len(a_calls(armed)) >= 8 and fake.refusals == []
    assert BREAKER not in armed.out + armed.err and armed.esc is None
    assert all(v[V_QUARANTINED] == 0 for v in armed.autos)
    assert (len(armed.autos) == 1) is (site in AUTO_SITES)
    assert a_clients and all(c._breaker is True and c.quarantined_origins == ()
                             and c._quarantine_exempt is False
                             for c in a_clients)  # every site IS armed, no scope left open
    assert all(c._breaker is False for c in o_clients)


def test_i648_goldens_and_fixtures_are_untouched() -> None:
    if not _git_base():
        pytest.skip("git history unavailable: the byte-for-byte scenes above are the guard")
    diff = _git("diff", "--quiet", BASE, "--", "tests/golden", "tests/fixtures",
                "tests/conftest.py",
                # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
                ":(exclude)tests/golden/routing_single_card.json",
                ":(exclude)tests/golden/burp_off.json",
                ":(exclude)tests/golden/pipeline_idor_orchestration.json",
                ":(exclude)tests/golden/campaign_report.md",
                ":(exclude)tests/golden/campaign_report.json",
                # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
                ":(exclude)tests/golden/s4_state_files.json")
    assert diff is not None and diff.returncode == 0


# === I649 coexistence with the S16 wait and the S-RATE-1 pacer on a healthy origin ============

def test_i649_a_the_pacer_is_unchanged_on_a_healthy_origin() -> None:
    def paced(armed: bool) -> tuple[object, ...]:
        clock = SharedClock()
        limiter = Limiter(max_events=5, window_s=1.0)
        rig = Rig(armed=armed, rps=5, limiter=limiter, guard_clock=clock.now, clock=clock.now,
                  sleep=clock.sleep)
        assert statuses(rig, 30) == [200] * 30
        return (clock.sleeps, clock.reads, limiter.calls, rig.sent, rig.client.sent_count,
                rig.client._pace_events, rig.client.rate_limit_waits)

    armed, unarmed = paced(True), paced(False)
    assert armed == unarmed and armed[0]  # the pacer DID sleep


class TwoClocks:
    """Guard (wall) and client (monotonic) clocks drifting apart: ``sleep`` advances the client
    clock by ``dt`` and the guard's by ``dt / 2`` (the S16 desynchronisation rig)."""

    def __init__(self) -> None:
        self.g, self.c = 1_700_000_000.0, 50.0
        self.sleeps: list[float] = []
        self.reads = 0

    def guard_now(self) -> float:
        self.reads += 1
        return self.g

    def client_now(self) -> float:
        self.reads += 1
        return self.c

    def sleep(self, dt: float) -> None:
        self.sleeps.append(dt)
        self.c += max(0.0, dt)
        self.g += max(0.0, dt) * 0.5


def test_i649_b_the_s16_wait_is_unchanged_on_a_healthy_origin() -> None:
    def desync(armed: bool) -> tuple[object, ...]:
        clocks = TwoClocks()
        limiter = Limiter(max_events=5, window_s=1.0)
        for _ in range(limiter.max_events):  # another process filled the shared window
            assert RateLimiter.allow(limiter, clocks.g)
        audit = Audit()
        rig = Rig(armed=armed, rps=5, limiter=limiter, audit=audit, guard_clock=clocks.guard_now,
                  clock=clocks.client_now, sleep=clocks.sleep)
        with rig.client.rate_limit_waiting(3):
            assert statuses(rig, 32) == [200] * 32
        return (clocks.sleeps, clocks.reads, limiter.calls, rig.sent, rig.client.sent_count,
                rig.client.rate_limit_waits, audit.log)

    armed, unarmed = desync(True), desync(False)
    assert armed == unarmed and armed[5]  # the S16 wait DID happen


def _per_request_reads(monkeypatch: pytest.MonkeyPatch, status: int,
                       n: int) -> list[tuple[int, int, int]]:
    """(time.monotonic reads, injected clock reads, sleeps) of each of ``n`` requests."""
    rig = Rig(default={"h.test": status})
    reads: list[int] = []
    real = time.monotonic

    def counting() -> float:
        reads.append(1)
        return real()

    counts = []
    with monkeypatch.context() as m:
        m.setattr(http_mod.time, "monotonic", counting)
        for _ in range(n):
            before = (len(reads), rig.clock_calls, len(rig.sleeps))
            assert rig.get() == status
            counts.append((len(reads) - before[0], rig.clock_calls - before[1],
                           len(rig.sleeps) - before[2]))
    assert rig.client._breaker is True
    return counts


def test_i649_c_no_clock_read_nor_sleep_added_on_an_armed_client(
        monkeypatch: pytest.MonkeyPatch) -> None:
    assert _per_request_reads(monkeypatch, 200, 10) == [(2, 1, 0)] * 10
    assert _per_request_reads(monkeypatch, 429, 8) == [(2, 1, 0)] * 8  # a spike's 8 too


def test_i649_d_the_healthy_origin_sees_the_witness_without_the_cut_requests() -> None:
    plan = [u for i in range(15) for u in (f"https://a.test/a{i}", f"https://b.test/b{i}")]

    def run(armed: bool, urls: list[str]) -> tuple[Rig, SharedClock, Limiter, Audit, list[Any]]:
        clock, audit = SharedClock(), Audit()
        limiter = Limiter(max_events=5, window_s=1.0)
        rig = Rig(armed=armed, rps=5, limiter=limiter, audit=audit, assets=("a.test", "b.test"),
                  default={"a.test": 429}, guard_clock=clock.now, clock=clock.now,
                  sleep=clock.sleep)
        return rig, clock, limiter, audit, [rig.get(u) for u in urls]

    armed = run(True, plan)
    a_seen, kept = 0, []
    for url in plan:
        if url.startswith("https://a.test/"):
            a_seen += 1
            if a_seen > 8:
                continue
        kept.append(url)
    witness = run(False, kept)
    assert armed[4].count("Q") == 7 and "Q" not in witness[4]
    assert [s for s in armed[4] if s != "Q"] == witness[4]
    assert armed[0].sent == witness[0].sent  # B's (and A's first 8) calls, in order
    assert armed[1].sleeps == witness[1].sleeps and armed[1].reads == witness[1].reads
    assert armed[2].calls == witness[2].calls  # the limiter's events
    sent_log = [e for e in armed[3].log if e[0] != "refused"]
    assert sent_log == witness[3].log and armed[1].sleeps  # the pacer DID sleep


# === I650 CLI lines and codes ==================================================================

def test_i650_a_the_breaker_line_follows_the_s15_line(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build = lambda: write_ws(LEADS_645)  # noqa: E731
    armed, _, _ = play("armed", build, ["hunt", TARGET], capsys, monkeypatch, autos, net,
                       clients)
    optout, _, _ = play("optout", build, ["hunt", TARGET], capsys, monkeypatch, autos, net,
                        clients)
    out = armed.out.splitlines()
    i = out.index(breaker_line("auto-hunt", 2))
    assert out[i - 1] == ("auto-hunt: probed=3 findings=0 skipped(non_pilotable=0 out_of_scope=0 "
                          "no_config_room=0 unreachable=0)")
    assert out[i + 1] == f"next: bughunter validate {TARGET}" and out[-1] == esc_line(1, 0)
    assert sum(BREAKER in ln for ln in out) == 1 and armed.err == optout.err
    assert [ln for ln in out if ln != out[i] and not ln.startswith("auto-hunt: probed=")] == [
        ln for ln in optout.out.splitlines() if not ln.startswith("auto-hunt: probed=")]


def test_i650_b_after_the_s16_line_when_there_is_one(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net, limiter=lambda: _limiter(left=1))
    armed, _, _ = play("armed", lambda: write_ws(LEADS_645), ["hunt", TARGET], capsys,
                       monkeypatch, autos, net, clients)
    out = armed.out.splitlines()
    i = out.index(breaker_line("auto-hunt", 2))
    assert out[i - 1] == "auto-hunt: rate_limit waits=1 skipped_rate_limited=0"
    assert out[i - 2].startswith("auto-hunt: probed=3 ") and out[i + 1].startswith("next: ")


def test_i650_c_validate_line(monkeypatch: pytest.MonkeyPatch,
                              capsys: pytest.CaptureFixture[str],
                              autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv, _ = scene("validate_pure", monkeypatch, net, clients)
    armed, _, _ = play("armed", build, argv, capsys, monkeypatch, autos, net, clients)
    out = armed.out.splitlines()
    i = out.index(breaker_line("auto-validate", 1))
    assert out[i - 1].startswith("auto-validate: probed=1 ") and out[i + 1] == esc_line(1, 0)
    assert armed.code == 0 and armed.err == ""


@pytest.mark.parametrize("then", ["abort", "halt"])
@pytest.mark.parametrize("site", SITES)
def test_i650_d_codes_after_a_spike_are_the_opt_out_witness_codes(
        site: str, then: str, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv, _ = scene(site, monkeypatch, net, clients, then=then)
    armed, _, _ = play("armed", build, argv, capsys, monkeypatch, autos, net, clients)
    optout, _, _ = play("optout", build, argv, capsys, monkeypatch, autos, net, clients)
    assert armed.code == optout.code == {"abort": 1, "halt": 14}[then]
    assert (armed.out, armed.err, armed.esc) == (optout.out, optout.err, optout.esc)
    assert BREAKER not in armed.out and len(a_calls(armed)) == 8


@pytest.mark.parametrize("site", SITES)
def test_i650_e_a_spike_alone_exits_0_with_the_witness_stderr(
        site: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv, _ = scene(site, monkeypatch, net, clients)
    armed, _, _ = play("armed", build, argv, capsys, monkeypatch, autos, net, clients)
    optout, _, _ = play("optout", build, argv, capsys, monkeypatch, autos, net, clients)
    assert armed.code == optout.code == 0 and armed.err == optout.err
    assert armed.out.splitlines()[-1] == esc_line(1, 0)
    has_line = any(BREAKER in ln for ln in armed.out.splitlines())
    assert has_line is (site in AUTO_SITES)  # model paths: no new CLI line (hyp. 823)


# === I651 benign ===============================================================================

SEEDS = ("u:pw", "pw@", "AKIAABCDEFGHIJKLMNOP", "hunter2", "password", "token", "eyJhbGciOi",
         "eyJzdWIiOiIxIn0", "c2lnbmF0dXJl", "frag", "s3cr3t", "PHPSESSID", "TOK-", "Bearer",
         "Retry-After", "retry-after", "alice", "corp.example", "/cart", "/orders")
SEEDED_URLS = [f"http://{ORIGIN_A}/cart?token=AKIAABCDEFGHIJKLMNOP&password=hunter2",
               f"http://{ORIGIN_A}/orders/{JWT}", f"http://{ORIGIN_A}/p#frag-s3cr3t"]
USERINFO = f"http://u:pw@{ORIGIN_A}/x"


def test_i651_seeded_traffic_never_reaches_a_refusal_a_line_nor_the_record(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429}, seeded=True)
    actions = [probe(USERINFO)] + [probe(SEEDED_URLS[i % 3]) for i in range(8)]
    actions += [probe(USERINFO), *(probe(u) for u in SEEDED_URLS), FINAL]
    brain = Script(actions)
    clients = wire(monkeypatch, net, brain=brain)
    refusals: list[tuple[str, OriginQuarantined]] = []
    real_gate = HttpClient._quarantine_gate

    def gate(self: HttpClient, method: str, url: str, category: TestCategory,
             mutating: bool) -> None:
        try:
            real_gate(self, method, url, category, mutating)
        except OriginQuarantined as exc:
            refusals.append((url, exc))
            raise

    monkeypatch.setattr(HttpClient, "_quarantine_gate", gate)
    argv = [*MODEL_HUNT, "--max-steps", "14"]

    def build() -> None:
        brain.requests = []
        write_ws(NO_AUTO)

    armed, _, traj = play("armed", build, argv, capsys, monkeypatch, autos, net, clients,
                          inspect=_traj)
    optout, _, _ = play("optout", build, argv, capsys, monkeypatch, autos, net, clients)
    assert armed.code == optout.code == 0
    assert [u for u, _ in refusals] == [USERINFO, *SEEDED_URLS]
    refused_steps = [r for r in traj if "ORIGIN_QUARANTINED" in r["observation_summary"]]
    assert len(refused_steps) == 4
    texts = [str(e) for _, e in refusals] + [e.decision.detail for _, e in refusals]
    texts += [r["observation_summary"] for r in refused_steps]
    texts += (armed.out + armed.err).splitlines()
    for _, exc in refusals:
        assert exc.decision.detail == DETAIL.format(ORIGIN_A) == DETAIL.format(_origin(USERINFO))
    assert armed.esc is not None
    for seed in SEEDS:
        assert all(seed not in t for t in texts), seed
        assert seed.encode() not in armed.esc, seed
    assert armed.esc == optout.esc and rows(armed.esc) == [avail_doc(ORIGIN_A, 8, 8)]


# === I652 static shape and the arming perimeter ===============================================

def _referenced(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            found.add(n.id)
        elif isinstance(n, ast.Attribute):
            found.add(n.attr)
    return found


def _top_defs(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.ClassDef]:
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef | ast.ClassDef)}


def _members(cls: ast.ClassDef) -> dict[str, ast.FunctionDef]:
    return {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}


def _breaker_nodes(tree: ast.Module) -> list[ast.AST]:
    """The S18-E additions of ``tools/http.py``: the exception and the client members (the
    ``quarantine_exempt`` scope included, tour de revue 1, PLAN §S18E.15.4)."""
    top = _top_defs(tree)
    cls = top["HttpClient"]
    assert isinstance(cls, ast.ClassDef)
    members = _members(cls)
    return [top["OriginQuarantined"], members["arm_availability_breaker"],
            members["quarantined_origins"], members["_quarantine_gate"],
            members["quarantine_exempt"]]


def _dump_stmt(source: str) -> str:
    return ast.dump(ast.parse(source).body[0])


GATE_EXCLUDED = {"_client", "_pace", "_pace_events", "_clock", "_sleep", "time", "monotonic",
                 "sleep", "check_url", "identify", "_sent", "_rl_waits", "_availability",
                 "observe", "before_send", "after_send", "open", "print", "write",
                 "AVAIL_MIN_SAMPLES", "AVAIL_RATE_PERCENT", "AVAIL_STATUSES", "AVAIL_WINDOW_S"}
GATE_STMT = "self._quarantine_gate(method, url, category, mutating)"
S18E_NAMES = re.compile(r"OriginQuarantined|ORIGIN_QUARANTINED|arm_availability_breaker|"
                        r"quarantined_origins|_quarantine_gate|AVAIL_BREAKER|skipped_quarantined|"
                        r"quarantine_exempt")  # tour de revue 1 (PLAN §S18E.15.4)
# PLAN §S18E.15.2: the gate's first statement, the scope's frozen body and reference docstring.
GATE_FIRST = "if not self._breaker or self._quarantine_exempt:\n    return"
EXEMPT_BODY = ("previous = self._quarantine_exempt\nself._quarantine_exempt = True\n"
               "try:\n    yield\nfinally:\n    self._quarantine_exempt = previous\n")
EXEMPT_DOC = (
    "S18-E (§S18E.15): for the duration of the block, the availability-quarantine gate refuses "
    "nothing — ONLY that gate is skipped: pacing, the guard's ``check_url`` (halts, scope, "
    "exclusions, category, rate limit, hourly cap), the S16 wait, identity, journal, counter and "
    "observation apply unchanged. Reserved for the RESTORE that undoes a state change the same "
    "probe run has just made (``csrf_probe``). The previous state is restored on exit (normal, "
    "exception or ``Halt``); nesting is allowed. No clock, no sleep, no I/O; an unarmed client "
    "is unaffected.")


def test_i652_a_http_py_the_gate_is_first_and_touches_nothing_else() -> None:
    tree = ast.parse(HTTP_PY.read_text(encoding="utf-8"))
    cls = _top_defs(tree)["HttpClient"]
    assert isinstance(cls, ast.ClassDef)
    members = _members(cls)
    assert ast.dump(members["request"].body[0]) == _dump_stmt(GATE_STMT)
    assert ast.dump(members["request"].body[1]) == _dump_stmt("self._pace()")
    gate = members["_quarantine_gate"]
    names = _referenced(gate)
    assert not names & GATE_EXCLUDED, names & GATE_EXCLUDED
    assert {"quarantined_origins", "check_halt", "_origin", "OriginQuarantined"} <= names
    # ``_breaker``: class body (False) and arm_availability_breaker (True) ONLY
    first = cls.body[1]  # right after the docstring
    assert isinstance(first, ast.AnnAssign) and isinstance(first.target, ast.Name)
    assert (first.target.id, ast.literal_eval(first.value)) == ("_breaker", False)  # type: ignore[arg-type]
    writes: list[tuple[str, object]] = []
    for name, fn in members.items():
        for node in ast.walk(fn):
            targets = (node.targets if isinstance(node, ast.Assign)
                       else [node.target] if isinstance(node, ast.AnnAssign | ast.AugAssign)
                       else [])
            for t in targets:
                if isinstance(t, ast.Attribute) and t.attr == "_breaker":
                    assert isinstance(node, ast.Assign)
                    writes.append((name, ast.literal_eval(node.value)))
    assert writes == [("arm_availability_breaker", True)]
    # tour de revue 1 (PLAN §S18E.15.2 / .4): ``_quarantine_exempt`` right after ``_breaker``,
    # written ONLY by ``quarantine_exempt`` (True, then the previous value), read by the gate
    second = cls.body[2]
    assert isinstance(second, ast.AnnAssign) and isinstance(second.target, ast.Name)
    assert (second.target.id, ast.unparse(second.annotation),
            ast.literal_eval(second.value)) == ("_quarantine_exempt", "bool", False)  # type: ignore[arg-type]
    assert ast.unparse(first.annotation) == "bool"
    exempt_writes: list[tuple[str, str]] = []
    for name, fn in members.items():
        for node in ast.walk(fn):
            targets = (node.targets if isinstance(node, ast.Assign)
                       else [node.target] if isinstance(node, ast.AnnAssign | ast.AugAssign)
                       else [])
            for t in targets:
                if isinstance(t, ast.Attribute) and t.attr == "_quarantine_exempt":
                    assert isinstance(node, ast.Assign) and node.value is not None
                    exempt_writes.append((name, ast.unparse(node.value)))
    assert exempt_writes == [("quarantine_exempt", "True"), ("quarantine_exempt", "previous")]
    assert ast.get_docstring(gate) is not None and isinstance(gate.body[0], ast.Expr)
    assert ast.dump(gate.body[1]) == _dump_stmt(GATE_FIRST)  # the FIRST statement of the gate
    assert "_quarantine_exempt" in names
    order = [n.name for n in cls.body if isinstance(n, ast.FunctionDef)]
    i = order.index("quarantine_exempt")
    assert order[i - 1:i + 2] == ["rate_limit_waiting", "quarantine_exempt", "_quarantine_gate"]
    scope = members["quarantine_exempt"]
    assert [ast.unparse(d) for d in scope.decorator_list] == ["contextmanager"]
    assert scope.returns is not None and ast.unparse(scope.returns) == "Iterator[None]"
    assert ast.unparse(scope.args) == "self"
    doc = ast.get_docstring(scope)
    assert doc is not None and " ".join(doc.split()) == EXEMPT_DOC and "escalat" not in doc
    assert [ast.dump(s) for s in scope.body[1:]] == [
        ast.dump(s) for s in ast.parse(EXEMPT_BODY).body]
    assert "_quarantine_exempt" not in _referenced(members["__init__"])
    arm = members["arm_availability_breaker"]
    assert sum(isinstance(n, ast.Attribute) and n.attr == "environ" for n in ast.walk(arm)) == 1
    others = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "environ"]
    assert len(others) == 1  # the ONLY environment read of http.py
    init = members["__init__"]
    assert "_breaker" not in _referenced(init)  # __init__ untouched (instance state on arming)


def _src_files_with(pattern: str) -> set[str]:
    found = set()
    for path in SRC.rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts:
            text = path.read_bytes().decode("utf-8", errors="replace")
            if re.search(pattern, text):
                found.add(path.relative_to(SRC).as_posix())
    return found


def test_i652_b_where_every_s18e_name_lives() -> None:
    assert _src_files_with(r"\bAVAIL_BREAKER_ENV\b") == {"tools/http.py"}
    assert _src_files_with("BUGHUNTER_AVAIL_BREAKER") == {"tools/http.py"}
    assert _src_files_with(r"\barm_availability_breaker\b") == {"tools/http.py", "cli.py"}
    assert _src_files_with(r"\bOriginQuarantined\b") == {"tools/http.py",
                                                          "orchestrator/autohunt.py"}
    assert _src_files_with("ORIGIN_QUARANTINED") == {
        "tools/http.py", "security/scope_guard.py",
        "orchestrator/pipeline.py"}  # BH84 (PLAN §BH84.2): ``_quarantined`` reads the reason
    assert _src_files_with(r"\b_breaker\b") == {"tools/http.py"}
    # tour de revue 1 (PLAN §S18E.15.4): the scope lives in http.py and its ONE user, csrf_probe
    assert _src_files_with(r"\bquarantine_exempt\b") == {"tools/http.py",
                                                         # BH73 (PLAN §BH73.13)
                                                         "tools/identity_carrier.py",
                                                         "tools/vuln/csrf_probe.py"}
    assert _src_files_with(r"\b_quarantine_exempt\b") == {"tools/http.py"}
    checked = 0
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        frozen = rel.startswith(("tools/vuln/", "campaign/", "runner/", "mcp/", "eval/",
                                 "escalation/")) or (
            rel.startswith("orchestrator/") and rel != "orchestrator/autohunt.py")
        if frozen:
            found = S18E_NAMES.findall(path.read_text(encoding="utf-8"))
            # csrf_probe.py is exempt for ``quarantine_exempt`` ONLY, exactly once (I659)
            assert found == {"tools/vuln/csrf_probe.py": ["quarantine_exempt"],
                             # BH84 (PLAN §BH84.5): the reason, read once
                             "orchestrator/pipeline.py": ["ORIGIN_QUARANTINED"],
                             }.get(rel, []), (rel, found)
            checked += rel == "tools/vuln/csrf_probe.py"
    assert checked == 1


ARMED_FUNCTIONS = ("_run_pure_autohunt", "_run_pure_autovalidate", "cmd_hunt", "cmd_validate")


def _binds_http(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Assign):
        return False
    names = [n.id for t in stmt.targets for n in ast.walk(t) if isinstance(n, ast.Name)]
    return "http" in names


def test_i652_c_cli_arms_exactly_the_four_s18d_sites_right_after_binding_http() -> None:
    tree = ast.parse(CLI_PY.read_text(encoding="utf-8"))
    per_function: dict[str, int] = {}
    for fn in tree.body:
        if isinstance(fn, ast.FunctionDef | ast.ClassDef):
            n = sum(isinstance(x, ast.Attribute) and x.attr == "arm_availability_breaker"
                    for x in ast.walk(fn))
            if n:
                per_function[fn.name] = n
    assert per_function == dict.fromkeys(ARMED_FUNCTIONS, 1)
    expected = _dump_stmt("http.arm_availability_breaker()")
    top = _top_defs(tree)
    for name in ARMED_FUNCTIONS:
        body = top[name].body
        (i,) = [k for k, s in enumerate(body) if ast.dump(s) == expected]
        assert _binds_http(body[i - 1]), name
    for name in ("_shared_runtime", "_build_deps", "_routed_deps", "_card_deps", "cmd_surface",
                 "cmd_recon", "_campaign_env", "_mcp_runtime"):
        assert "arm_availability_breaker" not in _referenced(top[name]), name


def test_i652_d_autohunt_two_clauses_each_right_before_scope_violation() -> None:
    tree = ast.parse(AUTOHUNT_PY.read_text(encoding="utf-8"))
    imports = [n for n in tree.body if isinstance(n, ast.ImportFrom)
               and n.module == "bughunter.tools.http"]
    assert [[a.name for a in n.names] for n in imports] == [["HttpClient", "OriginQuarantined"]]
    clauses = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        kinds = [ast.unparse(h.type) if h.type is not None else "" for h in node.handlers]
        if "OriginQuarantined" not in kinds:
            continue
        i = kinds.index("OriginQuarantined")
        assert kinds[i - 1:i + 2] == ["httpx.TransportError", "OriginQuarantined",
                                      "ScopeViolation"]
        body = node.handlers[i].body
        assert [ast.unparse(s) for s in body] == ["skipped_quarantined += 1", "continue"]
        clauses += 1
    # BH61 (PLAN §BH61.6): run_autohunt gains a THIRD try/except (the additive body variant,
    # §BH61.3(b)) with EXACTEMENT the same arms as the primary — the quarantine handler keeps the
    # byte-identical `skipped_quarantined += 1; continue` body asserted above. Both the auto-hunt
    # and auto-validate primaries still carry their own clause, so the invariant count is now 3.
    # BH62 (PLAN §BH62.3(c)): run_autohunt gains a FOURTH try/except (the additive GROUP variant)
    # with the SAME arms and the SAME byte-identical quarantine body, so the count is now 4.
    assert clauses == 4
    names = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "OriginQuarantined"]
    assert len(names) == 4 and b"escalation" not in AUTOHUNT_PY.read_bytes()


def test_i652_e_the_off_site_clients_are_never_armed(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    calls: list[HttpClient] = []
    real = HttpClient.arm_availability_breaker

    def spy(self: HttpClient) -> bool:
        calls.append(self)
        return real(self)

    monkeypatch.setattr(HttpClient, "arm_availability_breaker", spy)
    write_ws(NO_AUTO)
    scope = cli._resolve_scope(TARGET, create=False)
    assert scope is not None
    args = SimpleNamespace(target=TARGET, enable_mutation=False)
    card = load_model_card(CARD)
    built: list[HttpClient] = [cli._shared_runtime(args, scope).http,  # type: ignore[arg-type]
                               cli._build_deps(args, scope, card)[1]]  # type: ignore[arg-type]
    monkeypatch.setattr(cli, "phase_resolver", lambda resolved, make: (lambda phase: None))
    built.append(cli._routed_deps(args, scope, None)[1])  # type: ignore[arg-type]

    def spike() -> None:  # 8 x 429 then 2 more requests, from the command's client
        http = clients[-1]
        for i in range(10):
            http.get(f"http://{ORIGIN_A}/s/{i}", SCAN)

    class _Report:
        endpoints: list[object] = []

        def tool_lines(self) -> list[str]:
            return []

    def fake_recon(**kw: Any) -> _Report:
        spike()
        return _Report()

    monkeypatch.setattr(cli, "run_recon_pipeline", fake_recon)
    monkeypatch.setattr(cli, "run_surface", lambda deps: spike() or [])
    for http in built:  # a spike through each runtime client: never refused
        for i in range(10):
            assert http.get(f"http://{ORIGIN_A}/r/{i}", SCAN).status == 429
    assert cli.main(["recon", TARGET]) == 0
    assert cli.main(["--model", CARD, "surface", TARGET]) == 0
    assert calls == [] and len(clients) == len(built) + 2
    for http in clients:
        assert http._breaker is False and http.quarantined_origins == ()
        assert http.availability_signals == ((ORIGIN_A, 8, 8),)
    assert net.hits.count(ORIGIN_A) == 10 * len(clients)  # every request sent


# === I653 docs ================================================================================

SHARED_2 = (
    "bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la "
    "cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` "
    "(notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` "
    "(hunt/validate : origine injoignable au transport, accès manquant ou simple panne), "
    "`AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), "
    "`LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), "
    "`SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre "
    "horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de "
    "réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête "
    "à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre "
    "`AUTH_SECOND_ACCOUNT_NEEDED` et "
    "`LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne "
    "ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, "
    "N already present`). Quand une sortie affiche une ligne "
    "`escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque "
    "`reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et "
    "`dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les "
    "autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou "
    "financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans "
    "code.")
SHARED_AFTER = ("(hunt/validate : pic de réponses 429/503 du serveur sur une origine ; "
                "bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la "
                "fin de la commande).")
SHARED_BEFORE = ("(hunt/validate : pic de réponses 429/503 du serveur sur une origine, "
                 "enregistré seulement, sans action automatique).")
HUNT_BULLET = "- S'il y en a une : `auto-hunt: availability breaker skipped_quarantined=…`.\n"
HUNT_PARA_BEFORE = "bughunter ne réagit à aucun 429/503, et ce résumé n'en compte aucun."
HUNT_PARA_AFTER = (
    "Au-delà de 15 % de 429/503 sur au moins 8 réponses d'une même origine (fenêtre de 30 s), "
    "bughunter met cette origine en quarantaine jusqu'à la fin de la commande et saute les "
    "leads restants vers elle (`skipped_quarantined`) ; sous ce seuil, bughunter ne réagit à "
    "aucun 429/503, et ce résumé n'en compte aucun.")
VALIDATE_BEFORE = (
    "avec éventuellement `auto-validate: rate_limit waits=… skipped_rate_limited=…`. Ces "
    "compteurs `rate_limit` mesurent le pacing **local** de bughunter, pas des 429/503 du "
    "serveur.")
VALIDATE_AFTER = (
    "avec éventuellement `auto-validate: rate_limit waits=… skipped_rate_limited=…` puis "
    "`auto-validate: availability breaker skipped_quarantined=…`. Ces compteurs `rate_limit` "
    "mesurent le pacing **local** de bughunter, pas des 429/503 du serveur ; "
    "`skipped_quarantined` compte les findings non re-testés (laissés en brouillon) parce que "
    "leur origine a dépassé 15 % de 429/503 sur au moins 8 réponses (quarantaine jusqu'à la fin "
    "de la commande).")
DOC_EDITS: dict[str, tuple[tuple[str, str], ...]] = {  # (after, before), each EXACTLY once
    "bh-hunt": ((HUNT_BULLET, ""), (HUNT_PARA_AFTER, HUNT_PARA_BEFORE)),
    "bh-validate": ((VALIDATE_AFTER, VALIDATE_BEFORE),)}
SEVEN = ("bh", "bh-recon", "bh-notebook", "bh-hunt", "bh-validate", "bh-report",
         "bh-escalations")


def _escalation_paragraphs(name: str) -> list[str]:
    text = (COMMANDS / f"{name}.md").read_text(encoding="utf-8")
    block = text[text.index("## Escalade humaine\n"):]
    return [p.strip("\n") for p in block.split("\n\n")[1:] if p.strip()]


def test_i653_a_the_frozen_doc_texts() -> None:
    first = {name: tuple(_escalation_paragraphs(name)[:2]) for name in SEVEN}
    assert len(set(first.values())) == 1 and first["bh"][1] == SHARED_2
    hunt = (COMMANDS / "bh-hunt.md").read_text(encoding="utf-8")
    validate = (COMMANDS / "bh-validate.md").read_text(encoding="utf-8")
    assert hunt.count(HUNT_BULLET) == 1 and hunt.count(HUNT_PARA_AFTER) == 1
    assert validate.count(VALIDATE_AFTER) == 1
    rate_bullet = "- S'il y en a une : `auto-hunt: rate_limit waits=… skipped_rate_limited=…`.\n"
    assert rate_bullet + HUNT_BULLET in hunt  # IMMEDIATELY after the S16 bullet
    for root in (REPO / ".claude", REPO / "packaging"):
        for path in root.rglob("*"):
            if path.is_file():
                text = path.read_bytes().decode("utf-8", errors="replace")
                assert "enregistré seulement, sans action automatique" not in text, path
                assert "BUGHUNTER_AVAIL_BREAKER" not in text, path
    assert "BUGHUNTER_AVAIL_BREAKER" not in (REPO / "README.md").read_text(encoding="utf-8")


def test_i653_b_only_the_frozen_doc_lines_changed_since_the_base() -> None:
    if not _git_base():
        pytest.skip("git history unavailable: the text checks above are the guard")
    for name in SEVEN:
        rel = f".claude/commands/{name}.md"
        now = (REPO / rel).read_text(encoding="utf-8")
        for after, before in DOC_EDITS.get(name, ()):
            assert now.count(after) == 1, (name, after)
            now = now.replace(after, before)
        assert now.count(SHARED_AFTER) == 1, name
        assert now.replace(SHARED_AFTER, SHARED_BEFORE) == _show(rel), name
    # T1.10 (PLAN §T1.10(E)): README.md compensated by I688 (exact block)
    diff = _git("diff", "--quiet", BASE, "--", ".claude/README.md", ".claude/agents",
                "packaging",
                # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
                ":(exclude)packaging/systemd/README.md",
                # BH92 (PLAN §AGENTS): per-FILE, compensated by I1198
                ":(exclude).claude/agents/verifier.md")
    assert diff is not None and diff.returncode == 0


# === I654 strict regression: TRANCHE pins computed on `git show d78cf18:…` ====================
# Amendment rule of I611 / hyp. 792: a later increment changing one of these definitions AMENDS
# its pin explicitly (new value + a mention in its own PLAN section).

AUTOHUNT_AMENDED = frozenset({"AutoResult", "run_autohunt", "run_autovalidate"})
CLI_AMENDED = frozenset({"_run_pure_autohunt", "_run_pure_autovalidate", "cmd_hunt",
                         "cmd_validate", "_print_auto_summary"})
# BH85 (PLAN §BH85.2): the two NEW cli.py module-level names (cmd_hunt itself stays in
# CLI_AMENDED). Excluded from the d78 digest / live-vs-base def comparison like every prior
# ADDED-name set; never put in CLI_AMENDED (base has no such key to compare "never stale").
BH85_CLI_ADDED = frozenset({"_lanes_beta_enabled", "_run_lanes_hunt"})
# sha256 over the sorted "name:sha256(get_source_segment)" lines of every module-level def /
# class / assignment of the file at d78cf18, the amended names excluded.
AUTOHUNT_DEFS_D78 = "175a35f0473944688c466f8705dc8a88293f30f829a0529081db2a87691c179c"
AUTOHUNT_NAMES_D78 = "421bc2214f04db2e1a4c0d362938acc4ade134248cb2cc0b8ef14a8ed069c687"
AUTOHUNT_IMPORTS_D78 = "ac75b3b9bab21ea458368608dc11716e8415fd5646ee36a667232acb04a7ac29"
SCOPE_GUARD_DEFS_D78 = "56fe1e580fa16a5407756c3268ae7ceea36a3c5b353b6eda3695d2c0d311e6ab"
CLI_DEFS_D78 = "7006bded8281eb033e49911a28497137be6548bb1ea0f65f2ea427ff898926ce"
ADDED_IMPORT = "bughunter.tools.http.OriginQuarantined"
# MH1 (PLAN §MH1.8): per-FILE, compensated by I715 — the 2 autohunt names MH1 adds and the ONE
# cli definition it amends outside CLI_AMENDED (pinned at its 746662f value).
MH1_AUTOHUNT_ADDED = frozenset({"round_robin_order", "cap_fair_order"})
MH1_CLI_AMENDED = frozenset({"cmd_report"})
MH1_CLI_PRE = {"cmd_report": "fdbbd86a85eb9dc4a8e7dd4bdcfbd380a6111a85273091c4955ddf19382582ef"}


def _definition_hashes(source: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        for name in names:
            out[name] = hashlib.sha256(segment.encode("utf-8")).hexdigest()
    return out


def _digest(defs: dict[str, str], amended: frozenset[str]) -> str:
    lines = [f"{k}:{v}" for k, v in sorted(defs.items()) if k not in amended]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def _imports(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return sorted(out)


def _sha_lines(lines: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


CC1_CLI_PRE = {"build_parser":
               "c52e92b4228ab4c7697010c9432fbb0f95cefc15c92e85000452ae7c73f5dade"}
# GUIDE1 (PLAN §GUIDE1.7): per-FILE, compensated by I824. autohunt gains lead prioritisation:
# 3 new module names (load_assets_doc + the ASSETS_FILE/MAX_ASSETS_BYTES constants), the
# notebook.scoring import (+ collections.abc.Mapping), and eligible_leads amended (its d78 value
# is pinned so the frozen digest is restored). cli's _card_deps gains the operator_context wiring
# (its d78 value is pinned likewise).
GUIDE1_AUTOHUNT_ADDED = frozenset({"ASSETS_FILE", "MAX_ASSETS_BYTES", "load_assets_doc"})
GUIDE1_AUTOHUNT_PRE = {
    "eligible_leads": "5326d71e3cc3cb4dc826a09afb1ff5749698cd196c3abac6d5425ac32a834781"}
GUIDE1_AUTOHUNT_IMPORTS = ("collections.abc.Mapping",
                           "bughunter.notebook.scoring.FAMILY_SEVERITY",
                           "bughunter.notebook.scoring.lead_priority",
                           "bughunter.notebook.scoring.score_assets")
# BH73 (PLAN §BH73.13): _shared_runtime builds the identity gate, compensated by I1075-I1085
BH73_CLI_PRE = {"_shared_runtime":
                "8b5077fd12e45f688fee85115c118d85465b6f461484c6f40e95b2d4270b0b11"}
GUIDE1_CLI_PRE = {"_card_deps":
                  "d01e0cb37e6733ef83681a43a32b1721a5fcbb330215a5a5f8c8dc9d1cc62029"}
# BH65 (PLAN §BH65.6): cmd_burp_import hands memory + guard to the view refresh, always
BH65_CLI_PRE = {"cmd_burp_import":
                "608a709badb72173d7d5c46d0a1b557f474f6d928a53673f1beed3f184c7ed06"}
# BH33 (PLAN §BH33.6): the campaign's recon gets the client and the views of cmd_recon
BH33_CLI_PRE = {"_campaign_env":
                "6219f1f1ec5ed080e65b90991fdb5e64bacc5ff173098913fef97b7dc5c4c854"}
# BH38 (PLAN §BH38.7): cmd_recon hands the recon time cap over (_campaign_env already amended)
BH38_CLI_PRE = {"cmd_recon":
                "3f967d0adc24d7e1e3992fcd741f5c725f37857039c34d3db3fd978631f68bfa"}
# BH61 (PLAN §BH61.6): per the in-code amendment rule above (as MH1/GUIDE1 did), autohunt gains
# the JSON-body variant — 3 new module-level names (the heuristic + 2 helpers), and
# run_autohunt/run_autovalidate amended (already in AUTOHUNT_AMENDED). It adds NO import.
BH61_AUTOHUNT_ADDED = frozenset({"is_json_api_endpoint", "_is_api_path", "_endpoint_param_in"})
# BH62 (PLAN §BH62.6): per the in-code amendment rule above (as MH1/GUIDE1/BH61 did), autohunt
# gains the nosqli GROUP variant — 2 new module-level names (the group-size bounds), and
# synth_point + probe_args amended (a body-group branch / a group_params arg — both were
# byte-identical to d78 through BH61, so their d78 values are pinned and substituted exactly as
# GUIDE1 does for eligible_leads). run_autohunt/run_autovalidate stay in AUTOHUNT_AMENDED. No new
# import (NosqliPoint was already imported).
BH62_AUTOHUNT_ADDED = frozenset({"NOSQLI_GROUP_MIN_PARAMS", "NOSQLI_GROUP_MAX_PARAMS"})
BH62_AUTOHUNT_PRE = {
    "synth_point": "6c234ddfaec05e013fa2654bd584a2e8e156c9b0200bc1b99d6aebc357f29d7d",
    "probe_args": "e091300be9d9984b8a1eb963c610a02a29045bb127fe28393ba7de3f52f0ecd5"}
# BH63 (PLAN §BH63.6): per the in-code amendment rule above (as MH1/GUIDE1/BH61/BH62 did),
# autohunt gains the unified « body candidate params » accessor — ONE new module-level name
# (body_candidate_params). The GROUP path in run_autohunt/run_autovalidate switches onto it, but
# both are already in AUTOHUNT_AMENDED. No new import, no other def changes.
BH63_AUTOHUNT_ADDED = frozenset({"body_candidate_params"})


def test_i654_a_tranche_pins() -> None:
    autohunt = AUTOHUNT_PY.read_text(encoding="utf-8")
    defs = _definition_hashes(autohunt)
    # MH1 (PLAN §MH1.8): per-FILE, compensated by I715. GUIDE1 (PLAN §GUIDE1.7): + 3 names.
    # BH61 (PLAN §BH61.6): + 3 names (is_json_api_endpoint, _is_api_path, _endpoint_param_in).
    # BH62 (PLAN §BH62.6): + 2 names (NOSQLI_GROUP_MIN_PARAMS, NOSQLI_GROUP_MAX_PARAMS).
    # BH63 (PLAN §BH63.6): + 1 name (body_candidate_params).
    added_names = (MH1_AUTOHUNT_ADDED | GUIDE1_AUTOHUNT_ADDED | BH61_AUTOHUNT_ADDED
                   | BH62_AUTOHUNT_ADDED | BH63_AUTOHUNT_ADDED)
    assert set(defs) >= added_names
    ah = {k: v for k, v in defs.items() if k not in added_names}
    # GUIDE1: eligible_leads amended; BH62: synth_point + probe_args amended — substitute their
    # d78 values so the frozen digest matches.
    assert _digest({**ah, **GUIDE1_AUTOHUNT_PRE, **BH62_AUTOHUNT_PRE},
                   AUTOHUNT_AMENDED) == AUTOHUNT_DEFS_D78
    # BH62: synth_point + probe_args are amended live (never stale vs their pinned d78 values).
    assert all(ah[k] != BH62_AUTOHUNT_PRE[k] for k in BH62_AUTOHUNT_PRE)
    assert _sha_lines(sorted(ah)) == AUTOHUNT_NAMES_D78  # no OTHER module-level name added
    now = _imports(autohunt)
    assert now.count(ADDED_IMPORT) == 1
    kept = [i for i in now if i != ADDED_IMPORT and i not in GUIDE1_AUTOHUNT_IMPORTS]
    assert _sha_lines(sorted(kept)) == AUTOHUNT_IMPORTS_D78
    cli = _definition_hashes(CLI_PY.read_text(encoding="utf-8"))
    # MH1 (PLAN §MH1.8): per-FILE, compensated by I715
    assert cli["cmd_report"] != MH1_CLI_PRE["cmd_report"]
    # GUIDE1 (PLAN §GUIDE1.7): _card_deps gained the operator_context wiring (live != d78)
    assert cli["_card_deps"] != GUIDE1_CLI_PRE["_card_deps"]
    # BH65 (PLAN §BH65.6): cmd_burp_import refreshes the triage from the whole ledger
    assert cli["cmd_burp_import"] != BH65_CLI_PRE["cmd_burp_import"]
    # BH33 (PLAN §BH33.6): _campaign_env, compensated by I985
    assert cli["_campaign_env"] != BH33_CLI_PRE["_campaign_env"]
    # BH38 (PLAN §BH38.7): cmd_recon, compensated by I1023
    assert cli["cmd_recon"] != BH38_CLI_PRE["cmd_recon"]
    # BH73 (PLAN §BH73.13): _shared_runtime, compensated by I1075-I1085
    assert cli["_shared_runtime"] != BH73_CLI_PRE["_shared_runtime"]
    # CC1 (PLAN §CC1.8): build_parser gained the hunt flags, compensated by I798
    assert _digest({**cli, **MH1_CLI_PRE, **CC1_CLI_PRE, **GUIDE1_CLI_PRE, **BH65_CLI_PRE,
                    **BH33_CLI_PRE, **BH38_CLI_PRE, **BH73_CLI_PRE},
                   CLI_AMENDED | BH85_CLI_ADDED) == CLI_DEFS_D78  # BH85: + 2 new names excluded
    if not _git_base():  # BH68 (PLAN §BH68.7): last, so a missing history skips nothing else
        pytest.skip("git history unavailable: the tranche base is absent")
    guard = _definition_hashes(_show("src/bughunter/security/scope_guard.py", BH68_BASE))
    assert _digest(guard, frozenset({"DecisionReason"})) == SCOPE_GUARD_DEFS_D78


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _git_base() -> bool:
    probe_ = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    return probe_ is not None and probe_.returncode == 0


def _show(rel: str, rev: str = BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def test_i654_b_pins_match_git_show_of_the_base_and_frozen_paths() -> None:
    if not _git_base():
        pytest.skip("git history unavailable: the content pins above are the guard")
    base_ah = _show("src/bughunter/orchestrator/autohunt.py")
    now_ah = AUTOHUNT_PY.read_text(encoding="utf-8")
    base_defs, now_defs = _definition_hashes(base_ah), _definition_hashes(now_ah)
    assert _digest(base_defs, AUTOHUNT_AMENDED) == AUTOHUNT_DEFS_D78
    # MH1 (PLAN §MH1.8): per-FILE, compensated by I715. GUIDE1 (PLAN §GUIDE1.7): + 3 names and
    # eligible_leads amended live vs d78.
    # BH62 (PLAN §BH62.6): + 2 names and synth_point/probe_args amended live vs d78.
    ah_skip = (AUTOHUNT_AMENDED | MH1_AUTOHUNT_ADDED | GUIDE1_AUTOHUNT_ADDED
               | BH61_AUTOHUNT_ADDED | BH62_AUTOHUNT_ADDED | BH63_AUTOHUNT_ADDED
               | set(GUIDE1_AUTOHUNT_PRE) | set(BH62_AUTOHUNT_PRE))
    assert {k: v for k, v in now_defs.items() if k not in ah_skip} == {
        k: v for k, v in base_defs.items() if k not in ah_skip}
    assert all(now_defs[k] != base_defs[k] for k in AUTOHUNT_AMENDED)  # never stale
    assert now_defs["eligible_leads"] != base_defs["eligible_leads"]  # GUIDE1 re-sort
    assert all(now_defs[k] != base_defs[k] for k in BH62_AUTOHUNT_PRE)  # BH62 synth/probe_args
    assert sorted(now_defs) == sorted(
        [*base_defs, *MH1_AUTOHUNT_ADDED, *GUIDE1_AUTOHUNT_ADDED, *BH61_AUTOHUNT_ADDED,
         *BH62_AUTOHUNT_ADDED, *BH63_AUTOHUNT_ADDED])
    assert _imports(now_ah) == sorted(  # BH61 adds no import
        [*_imports(base_ah), ADDED_IMPORT, *GUIDE1_AUTOHUNT_IMPORTS])
    base_g = _definition_hashes(_show("src/bughunter/security/scope_guard.py"))
    now_g = _definition_hashes(_show("src/bughunter/security/scope_guard.py", BH68_BASE))
    assert {k: v for k, v in now_g.items() if k != "DecisionReason"} == {
        k: v for k, v in base_g.items() if k != "DecisionReason"}
    numstat = _git("diff", "--numstat", BASE, BH68_BASE, "--",
                   "src/bughunter/security/scope_guard.py")
    assert numstat is not None and numstat.stdout.split()[:2] == [b"1", b"0"]
    diff = _git("diff", "-U0", BASE, BH68_BASE, "--",
                "src/bughunter/security/scope_guard.py")
    assert diff is not None
    added = [ln for ln in diff.stdout.decode().splitlines()
             if ln.startswith("+") and not ln.startswith("+++")]
    assert len(added) == 1 and re.fullmatch(r'\+\s+"ORIGIN_QUARANTINED",(\s+#.*)?', added[0])
    base_cli = _definition_hashes(_show("src/bughunter/cli.py"))
    now_cli = _definition_hashes(CLI_PY.read_text(encoding="utf-8"))
    assert _digest(base_cli, CLI_AMENDED) == CLI_DEFS_D78
    # MH1 (PLAN §MH1.8): per-FILE, compensated by I715. GUIDE1 (PLAN §GUIDE1.7): + _card_deps.
    cli_skip = (CLI_AMENDED | MH1_CLI_AMENDED | set(CC1_CLI_PRE)     # CC1 (PLAN §CC1.8)
                | set(GUIDE1_CLI_PRE) | set(BH65_CLI_PRE)                # BH65 (PLAN §BH65.6)
                | set(BH33_CLI_PRE)                                      # BH33 (PLAN §BH33.6)
                | set(BH38_CLI_PRE)                                      # BH38 (PLAN §BH38.7)
                | set(BH73_CLI_PRE)                                      # BH73 (PLAN §BH73.13)
                | BH85_CLI_ADDED)                                        # BH85 (PLAN §BH85.2)
    assert {k: v for k, v in now_cli.items() if k not in cli_skip} == {
        k: v for k, v in base_cli.items() if k not in cli_skip}
    assert all(now_cli[k] != base_cli[k] for k in CLI_AMENDED)
    assert base_cli["cmd_report"] == MH1_CLI_PRE["cmd_report"] != now_cli["cmd_report"]
    # GUIDE1 (PLAN §GUIDE1.7): _card_deps amended live vs its d78 value
    assert base_cli["_card_deps"] == GUIDE1_CLI_PRE["_card_deps"] != now_cli["_card_deps"]
    # BH65 (PLAN §BH65.6): cmd_burp_import amended live vs its d78 value
    assert (base_cli["cmd_burp_import"] == BH65_CLI_PRE["cmd_burp_import"]
            != now_cli["cmd_burp_import"])
    # BH33 (PLAN §BH33.6): _campaign_env amended live vs its d78 value
    assert (base_cli["_campaign_env"] == BH33_CLI_PRE["_campaign_env"]
            != now_cli["_campaign_env"])
    # BH38 (PLAN §BH38.7): cmd_recon amended live vs its d78 value
    assert base_cli["cmd_recon"] == BH38_CLI_PRE["cmd_recon"] != now_cli["cmd_recon"]
    frozen = [f"src/bughunter/{d}" for d in (
        "notebook", "campaign", "runner", "memory", "agents", "mcp", "llm", "skills", "eval",
        "integrations", "escalation")]
    frozen += ["src/bughunter/orchestrator", ":(exclude)src/bughunter/orchestrator/autohunt.py",
               # BH85 (PLAN §BH85.2): the NEW lanes package + lane skills
               ":(exclude)src/bughunter/orchestrator/lanes",
               ":(exclude)src/bughunter/skills/lanes",
               "src/bughunter/security", ":(exclude)src/bughunter/security/scope_guard.py",
               "src/bughunter/tools", ":(exclude)src/bughunter/tools/http.py",
               # BH73 (PLAN §BH73.7): the NEW identity-carrier module (under src/bughunter/tools)
               ":(exclude)src/bughunter/tools/identity_carrier.py",
               # BH73 (PLAN §BH73.13): per FILE, compensated by I1082
               ":(exclude)src/bughunter/eval/xbow_solver.py",
               # S18-E (PLAN §S18E.15.4): per FILE, never per directory; compensated by I659
               ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
               # S19 (PLAN §S19.13(2)): per-FILE excludes of the model-path toolbelt — the 3 new
               # tools files (under src/bughunter/tools) + tools_registry.py (under orchestrator).
               ":(exclude)src/bughunter/tools/recon/http_fetch.py",
               ":(exclude)src/bughunter/tools/finding_verifier.py",
               ":(exclude)src/bughunter/tools/emit_finding.py",
               ":(exclude)src/bughunter/orchestrator/tools_registry.py",
               "src/bughunter/config.py", "tests/golden", "tests/fixtures", "tests/conftest.py",
               # T1 (PLAN §T1.6): per-FILE, compensated by I688
               ":(exclude)src/bughunter/security/scope.py",
               ":(exclude)src/bughunter/config.py",
               # MH1 (PLAN §MH1.8): per-FILE, compensated by I715
               ":(exclude)src/bughunter/orchestrator/recon_pipeline.py",
               ":(exclude)src/bughunter/tools/recon/external.py",
               # PC1 (PLAN §PC1.7): per-FILE, compensated by I783
               ":(exclude)src/bughunter/eval/logger.py",
               ":(exclude)src/bughunter/llm/anthropic_provider.py",
               ":(exclude)src/bughunter/llm/provider.py",
               ":(exclude)src/bughunter/orchestrator/react.py",
               # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
               ":(exclude)src/bughunter/llm/cost.py",
               ":(exclude)src/bughunter/llm/halting.py",
               ":(exclude)src/bughunter/llm/model_card.py",
               ":(exclude)src/bughunter/orchestrator/pipeline.py",
               ":(exclude)src/bughunter/orchestrator/run_control.py",
               # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
               ":(exclude)src/bughunter/memory/replay.py",
               ":(exclude)src/bughunter/tools/proof.py",
               ":(exclude)src/bughunter/tools/replay.py",
               ":(exclude)src/bughunter/tools/base.py",
               ":(exclude)src/bughunter/tools/recon/http_probe.py",
               ":(exclude)src/bughunter/tools/vuln/cmdi_probe.py",
               ":(exclude)src/bughunter/tools/vuln/cors_probe.py",
               ":(exclude)src/bughunter/tools/vuln/idor_probe.py",
               ":(exclude)src/bughunter/tools/vuln/jwt_probe.py",
               ":(exclude)src/bughunter/tools/vuln/nosqli_probe.py",
               ":(exclude)src/bughunter/tools/vuln/open_redirect_probe.py",
               ":(exclude)src/bughunter/tools/vuln/path_traversal_probe.py",
               ":(exclude)src/bughunter/tools/vuln/sqli_probe.py",
               ":(exclude)src/bughunter/tools/vuln/ssti_probe.py",
               ":(exclude)src/bughunter/tools/vuln/xss_probe.py",
               # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
               ":(exclude)src/bughunter/memory/ledger.py",
               ":(exclude)src/bughunter/memory/views.py",
               ":(exclude)src/bughunter/campaign/report.py",
               # BH65 (PLAN §BH65.6): per-FILE, compensated by I892
               ":(exclude)src/bughunter/integrations/burp_mcp/importer.py",
               # BH26 (PLAN §BH26.6): per-FILE, compensated by I929
               ":(exclude)src/bughunter/notebook/leads.py",
               # BH68 (PLAN §BH68.7): per-FILE, compensated by I943
               ":(exclude)src/bughunter/notebook/writer.py",
               # GUIDE1 (PLAN §GUIDE1.7): per-FILE, compensated by I824 (the tranche's own guard)
               ":(exclude)src/bughunter/orchestrator/context.py",
               ":(exclude)src/bughunter/orchestrator/verticals.py",
               ":(exclude)src/bughunter/notebook/scoring.py",
               ":(exclude)src/bughunter/agents/base.py",
               ":(exclude)tests/golden/routing_single_card.json",
               ":(exclude)tests/golden/burp_off.json",
               ":(exclude)tests/golden/pipeline_idor_orchestration.json",
               ":(exclude)tests/golden/campaign_report.md",
               ":(exclude)tests/golden/campaign_report.json",
               # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
               ":(exclude)tests/golden/s4_state_files.json",
               # BH38 (PLAN §BH38.7): per-FILE, compensated by I1023
               ":(exclude)src/bughunter/mcp/runtime.py"]
    quiet = _git("diff", "--quiet", BASE, "--", *frozen)
    assert quiet is not None and quiet.returncode == 0


def test_i652_f_campaign_run_never_arms(monkeypatch: pytest.MonkeyPatch,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net, brain=Script([FINAL]))
    calls: list[HttpClient] = []
    real = HttpClient.arm_availability_breaker

    def spy(self: HttpClient) -> bool:
        calls.append(self)
        return real(self)

    monkeypatch.setattr(HttpClient, "arm_availability_breaker", spy)
    write_ws(NO_AUTO, accounts={
        "attacker": "alice", "victim": "bob",
        "identities": {"alice": {"X-Test-User": "alice"}, "bob": {"X-Test-User": "bob"}},
        "model_hunt_identities": {"alice": [TARGET, f"http://{ORIGIN_A}", f"https://{HOST}"],
            "bob": [TARGET, f"http://{ORIGIN_A}", f"https://{HOST}"]},
        "id_map": {"/c/{id}": [1, 2]}})
    code = cli.main(["--model", CARD, "campaign", "run", TARGET, "--skip-recon", "--no-surface",
                     "--gates", "none", "--max-steps", "1"])
    assert code == 11 and "campaign " in capsys.readouterr().out  # ran (needs_human), no arm
    assert calls == [] and len(clients) == 1 and clients[0]._breaker is False


# === Tour de revue 1 (PLAN §S18E.15): ONLY the csrf restore skips the quarantine gate =========
# Scenes: the REAL ``CsrfProbe`` on a REAL ``HttpClient`` over a STATEFUL mock target that keeps
# the account e-mail (``OLD`` / ``NEW``); 429 / 503 served beforehand on the SAME origin.

CSRF_PY = SRC / "tools" / "vuln" / "csrf_probe.py"
CSRF_PATH = "/account/email"
CSRF_URL = f"http://{ORIGIN_A}{CSRF_PATH}"
OLD, NEW, CHANGED = "old@x.test", "new@x.test", "Email changed"
FORM = ("<html><body><form method='POST'><input name='email' value=''>"
        "<input type='submit' name='save' value='Save'></form></body></html>")
# 6 prior 429 / 503 on the probe's origin: the form is its 7th response, the state change its
# 8th (6 hits of 8 > 15 %) — EXACTLY the crossing response.
BUSY = [429, 503, 429, 503, 429, 503]
CSRF_ARGS: dict[str, Any] = {"url": CSRF_URL, "fields": {"email": NEW}, "success": CHANGED,
                             "restore": {"email": OLD}, "identity": "alice"}


@dataclass
class CsrfNet(Net):
    """A STATEFUL csrf sink at ``CSRF_URL``: the e-mail stays ``OLD`` until a request carrying
    ``email`` sets it (``referer``: only with a Referer containing the host, the "medium"
    regime); any other path answers the next of ``busy`` (then 200). ``qlog`` = the quarantine
    of ``watch[-1]`` (the command's client) at each send."""

    email: str = OLD
    referer: bool = False
    busy: list[int] = field(default_factory=list)
    watch: list[HttpClient] = field(default_factory=list)
    qlog: list[tuple[str, ...]] = field(default_factory=list)

    def handle(self, req: httpx.Request) -> httpx.Response:
        self.hits.append(req.url.netloc.decode("ascii"))
        self.calls.append((req.method, str(req.url), tuple(req.headers.items()), req.content))
        self.qlog.append(self.watch[-1].quarantined_origins if self.watch else ())
        html = [("content-type", "text/html")]
        if req.url.path != CSRF_PATH:
            return httpx.Response(self.busy.pop(0) if self.busy else 200, headers=html,
                                  text="busy")
        if req.method == "GET":
            fields = {k: v for k, v in req.url.params.items()}
        else:
            fields = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        if "email" not in fields or (self.referer
                                     and HOST not in req.headers.get("referer", "")):
            return httpx.Response(200, headers=html, text=FORM)
        self.email = fields["email"]
        return httpx.Response(200, headers=html, text=f"<p>{CHANGED}.</p>")


def arm(http: HttpClient, mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """``armed`` (no variable), ``optout`` (``BUGHUNTER_AVAIL_BREAKER=0``) or ``unarmed``."""
    assert mode in ("armed", "optout", "unarmed")
    if mode != "unarmed":
        with monkeypatch.context() as m:
            if mode == "optout":
                m.setenv(AVAIL_BREAKER_ENV, "0")
            assert http.arm_availability_breaker() is (mode == "armed")


@contextmanager
def scope_spy(monkeypatch: pytest.MonkeyPatch,
              net: CsrfNet) -> Iterator[list[tuple[int, int, str]]]:
    """Every entry into ``HttpClient.quarantine_exempt`` (the REAL scope runs): (transport calls
    at entry, transport calls at exit, the target's e-mail at entry)."""
    entries: list[tuple[int, int, str]] = []
    real = HttpClient.quarantine_exempt

    @contextmanager
    def spy(self: HttpClient) -> Iterator[None]:
        before, email = len(net.calls), net.email
        try:
            with real(self):
                yield
        finally:
            entries.append((before, len(net.calls), email))

    with monkeypatch.context() as m:
        m.setattr(HttpClient, "quarantine_exempt", spy)
        yield entries


@dataclass
class CsrfRun:
    outcome: str  # "completed" or "OriginQuarantined(<origin>)"
    result: tuple[object, ...] | None  # (tool, summary, truncated, facts without the refs)
    evidence: tuple[str, ...] | None  # the bytes of response_ref, request_ref
    calls: list[Sent]
    email: str
    qlog: list[tuple[str, ...]]
    scope: list[tuple[int, int, str]]
    http: HttpClient
    net: CsrfNet


def csrf_run(mode: str, monkeypatch: pytest.MonkeyPatch, *, method: str = "POST",
             busy: Iterable[int] = BUSY, referer: bool = False, restore: bool = True,
             tag: str = "") -> CsrfRun:
    """``len(busy)`` prior GETs on the probe's origin, then ONE real ``CsrfProbe.run``."""
    prior = list(busy)
    net = CsrfNet(busy=list(prior), referer=referer)
    guard = ScopeGuard([detect_scope_asset(HOST)],
                       ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000))
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(net.handle),
                                                 follow_redirects=False),
                      sleep=lambda dt: None)
    arm(http, mode, monkeypatch)
    net.watch.append(http)
    for i in range(len(prior)):  # <= 8 prior responses: at most the LAST one crosses
        http.get(f"http://{ORIGIN_A}/busy/{i}", SCAN)
    sessions = SessionStore()
    sessions.set(Identity("alice", {"Cookie": "PHPSESSID=TOK-alice"}))
    ctx = RunCtx(target="t", raw_dir=Path(f"raw-{mode}-{method}{tag}"),
                 tool_output_max_tokens=800, count_tokens=len, clock=lambda: 1.0)
    args = {**CSRF_ARGS, "method": method, "restore": CSRF_ARGS["restore"] if restore else {}}
    result: tuple[object, ...] | None = None
    evidence: tuple[str, ...] | None = None
    with scope_spy(monkeypatch, net) as entries:
        try:
            res = CsrfProbe(http, sessions).run(args, guard, ctx)
        except OriginQuarantined as exc:
            outcome = f"OriginQuarantined({exc.origin})"
        else:
            outcome = "completed"
            facts = dict(res.facts)
            refs = (str(facts.pop("response_ref")), str(facts.pop("request_ref")))
            assert res.raw_ref == refs[0]
            result = (res.tool, res.summary, res.truncated, facts)
            evidence = tuple(Path(r).read_text(encoding="utf-8") for r in refs)
    return CsrfRun(outcome, result, evidence, list(net.calls), net.email, list(net.qlog),
                   list(entries), http, net)


def assert_scope_contract(run: CsrfRun) -> None:
    """I658(e): the scope is entered at most ONCE per run, AFTER an effective change, around
    exactly ONE request."""
    assert len(run.scope) <= 1, run.scope
    for before, after, email in run.scope:
        assert email == NEW and after - before == 1, run.scope


# --- I655 the scope contract ------------------------------------------------------------------

def test_i655_a_the_flag_is_set_inside_and_restored_on_every_exit(tmp_path: Path) -> None:
    assert HttpClient._quarantine_exempt is False  # the CLASS default
    source, kill = halts(tmp_path)
    rig = Rig(default={"h.test": 429}, halts=source)
    assert statuses(rig, 9) == [429] * 8 + ["Q"]
    c = rig.client
    other = Rig(default={"h.test": 429})
    assert statuses(other, 8) == [429] * 8
    assert c._quarantine_exempt is False
    scope = c.quarantine_exempt()
    assert isinstance(scope, AbstractContextManager)
    with scope as value:
        assert value is None and c._quarantine_exempt is True
        assert other.client._quarantine_exempt is False  # per client, never shared
    assert c._quarantine_exempt is False and rig.get() == "Q"
    raised: list[BaseException] = [
        ValueError("x"), OriginQuarantined("h.test"),
        ScopeViolation(Decision(False, "OUT_OF_SCOPE", "x")), Halt("KILL_SWITCH", "t")]
    for exc in raised:  # synthetic raises
        with pytest.raises(type(exc)) as caught, c.quarantine_exempt():
            assert c._quarantine_exempt is True
            raise exc
        assert caught.value is exc and c._quarantine_exempt is False
    # real raises from inside the block: a guard refusal, another client's quarantine, a Halt
    with pytest.raises(ScopeViolation) as refused, c.quarantine_exempt():
        c.get("https://other.test/", SCAN)
    assert refused.value.decision.reason == "OUT_OF_SCOPE" and c._quarantine_exempt is False
    with pytest.raises(OriginQuarantined), c.quarantine_exempt():
        other.client.get(H, SCAN)
    assert c._quarantine_exempt is False
    kill.touch()
    with pytest.raises(Halt) as halted, c.quarantine_exempt():
        c.get(H, SCAN)
    assert halted.value.kind == "KILL_SWITCH" and c._quarantine_exempt is False
    kill.unlink()
    # nesting: the inner exit restores True (even on an exception), the outer exit False
    with c.quarantine_exempt():
        with c.quarantine_exempt():
            assert c._quarantine_exempt is True
        assert c._quarantine_exempt is True
        with pytest.raises(ValueError), c.quarantine_exempt():
            raise ValueError("inner")
        assert c._quarantine_exempt is True
        assert c.get(H, SCAN).status == 429  # still inside the outer block: sent
    assert c._quarantine_exempt is False
    assert rig.get() == "Q" and len(rig.sent) == 8 + 1  # the next request: refused again
    assert c.quarantined_origins == ("h.test",)


def test_i655_b_entering_and_leaving_touch_no_clock_sleep_guard_transport_env_or_file(
        monkeypatch: pytest.MonkeyPatch) -> None:
    guard_reads: list[int] = []

    def guard_clock() -> float:
        guard_reads.append(1)
        return 1000.0

    limiter = Limiter(max_events=1000)
    rig = Rig(default={"h.test": 429}, limiter=limiter, guard_clock=guard_clock)
    assert statuses(rig, 8) == [429] * 8
    c = rig.client
    seen: list[str] = []

    def forbid(what: str) -> Callable[..., Any]:
        def call(*_a: object, **_k: object) -> Any:
            seen.append(what)
            raise AssertionError(what)
        return call

    class NoOs:
        def __getattr__(self, name: str) -> Any:
            seen.append(f"os.{name}")
            raise AssertionError(name)

    def snapshot() -> tuple[object, ...]:
        return (rig.clock_calls, list(rig.sleeps), len(guard_reads), len(limiter.calls),
                len(rig.sent), c.sent_count, c.rate_limit_waits, list(c._pace_events),
                c.quarantined_origins, c.availability_signals)

    before = snapshot()
    inside: list[tuple[object, ...]] = []
    with monkeypatch.context() as m:
        m.setattr(rig.guard, "check_url", forbid("check_url"))
        m.setattr(rig.guard, "check_halt", forbid("check_halt"))
        m.setattr(http_mod.time, "monotonic", forbid("time.monotonic"))
        m.setattr(http_mod.time, "time", forbid("time.time"))
        m.setattr(http_mod.time, "sleep", forbid("time.sleep"))
        m.setattr(http_mod, "os", NoOs())
        m.setattr(builtins, "open", forbid("open"))
        with c.quarantine_exempt():
            inside.append(snapshot())
            with c.quarantine_exempt():
                inside.append(snapshot())
            inside.append(snapshot())
        inside.append(snapshot())
    assert seen == [] and inside == [before] * 4 and snapshot() == before
    assert before[-2] == ("h.test",)  # the quarantine is NOT lifted inside the block


@pytest.mark.parametrize("mode", ["unarmed", "optout"])
def test_i655_c_an_unarmed_or_opted_out_client_is_unaffected(
        mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plan = [H] * 10 + ["https://other.test/x", H, "https://h.test/excluded", H]

    def run(scoped: bool) -> tuple[object, ...]:
        rig = Rig(armed=False, default={"h.test": 429}, policy={"url_exclusions": ["/excluded"]})
        arm(rig.client, mode, monkeypatch)
        out: list[object] = []
        for url in plan:
            with rig.client.quarantine_exempt() if scoped else _nothing():
                try:
                    out.append(rig.client.get(url, SCAN).status)
                except ScopeViolation as exc:
                    out.append((type(exc).__name__, exc.decision.reason))
        c = rig.client
        return (rig.sent, out, c.availability_signals, c.quarantined_origins, c.sent_count,
                c._breaker)

    with_scope, without = run(True), run(False)
    assert with_scope == without  # transport calls, results, exceptions: IDENTICAL
    assert len(without[0]) == 12 and without[2] == (("h.test", 8, 8),)  # type: ignore[arg-type]
    assert without[1][10:] == [("ScopeViolation", "OUT_OF_SCOPE"), 429,  # type: ignore[index]
                               ("ScopeViolation", "EXCLUDED"), 429]
    assert without[3] == () and without[5] is False


# --- I656 the scope skips the quarantine gate ONLY ---------------------------------------------

class Ev:
    """ONE ordered log of a request's side effects (pacer clock / sleep, guard clock, limiter,
    hourly cap, identity, journal, transport, observation); ``sleep`` advances the clock."""

    def __init__(self) -> None:
        self.t = 0.0
        self.log: list[tuple[Any, ...]] = []

    def clock(self) -> float:
        self.log.append(("clock",))
        return self.t

    def guard_clock(self) -> float:
        self.log.append(("guard_clock",))
        return self.t

    def sleep(self, dt: float) -> None:
        self.log.append(("sleep", dt))
        self.t += max(0.0, dt)


class EvLimiter(Limiter):
    def __init__(self, ev: Ev, **kw: Any) -> None:
        super().__init__(**kw)
        self.ev = ev

    def allow(self, now: float | None = None) -> bool:
        self.ev.log.append(("allow", now))
        return super().allow(now)


class EvHourly(Hourly):
    def __init__(self, ev: Ev, limit: int) -> None:
        super().__init__(limit)
        self.ev = ev

    def try_consume(self, n: int = 1) -> bool:
        self.ev.log.append(("hourly", n))
        return super().try_consume(n)


class EvAudit(Audit):
    def __init__(self, ev: Ev) -> None:
        super().__init__()
        self.ev = ev

    def before_send(self, **kw: Any) -> int:
        self.ev.log.append(("before_send", dict(kw)))
        return super().before_send(**kw)

    def after_send(self, seq: int, **kw: Any) -> None:
        self.ev.log.append(("after_send", {k: v for k, v in kw.items() if k != "elapsed_ms"}))
        super().after_send(seq, **kw)

    def refused(self, **kw: Any) -> None:
        self.ev.log.append(("refused", dict(kw)))
        super().refused(**kw)


class EvRig(Rig):
    """A Rig whose every side effect lands, in order, in ``ev.log`` (paced: rps 2)."""

    def __init__(self, ev: Ev, kill: Path, *, armed: bool, hourly: int = 10_000,
                 policy: dict[str, Any] | None = None, audit: Any = None) -> None:
        self.ev = ev
        self.kill, self.stop = kill, StopFlag()
        self.hourly = EvHourly(ev, hourly)
        budget = RateLimiter.from_policy(ExecutionPolicy(required_user_agent="t/1.0",
                                                         requests_per_second=2))
        self.limiter = EvLimiter(ev, max_events=budget.max_events, window_s=budget.window_s)
        source = HaltSource(kill=KillSwitch((kill,)), stop=self.stop, hourly=self.hourly)
        super().__init__(armed=armed, default={"h.test": 429}, rps=2, limiter=self.limiter,
                         halts=source, audit=audit if audit is not None else EvAudit(ev),
                         guard_clock=ev.guard_clock, clock=ev.clock, sleep=ev.sleep,
                         policy=policy)
        identify, observe = self.guard.identify, self.client._availability.observe

        def spy_identify(headers: dict[str, str]) -> dict[str, str]:
            ev.log.append(("identify",))
            return identify(headers)

        def spy_observe(url: object, status: object, t: object) -> None:
            ev.log.append(("observe", url, status))
            observe(url, status, t)

        self.guard.identify = spy_identify  # type: ignore[method-assign]
        self.client._availability.observe = spy_observe  # type: ignore[method-assign]

    def _handle(self, req: httpx.Request) -> httpx.Response:
        self.ev.log.append(("transport", req.method, str(req.url)))
        return super()._handle(req)


def one(rig: EvRig, *, scope: bool, url: str = H, category: TestCategory = SCAN,
        waiting: int = 0) -> tuple[object, list[tuple[Any, ...]], int, int]:
    """ONE request: (outcome, its ordered side effects, sent_count delta, transport delta)."""
    rig.ev.log.clear()
    sent0, n0 = rig.client.sent_count, len(rig.sent)
    with rig.client.quarantine_exempt() if scope else _nothing(), \
            rig.client.rate_limit_waiting(waiting) if waiting else _nothing():
        try:
            outcome: object = ("sent", rig.client.get(url, category).status)
        except Halt as exc:
            outcome = ("Halt", exc.kind)
        except ScopeViolation as exc:
            outcome = (type(exc).__name__, exc.decision.reason)
    return outcome, list(rig.ev.log), rig.client.sent_count - sent0, len(rig.sent) - n0


def pair(tmp_path: Path, **kw: Any) -> tuple[EvRig, EvRig]:
    """An ARMED rig whose h.test is quarantined + an opt-out witness with the SAME history."""
    armed = EvRig(Ev(), tmp_path / "KILL-armed", armed=True, **kw)
    witness = EvRig(Ev(), tmp_path / "KILL-witness", armed=False, **kw)
    assert statuses(armed, 8) == statuses(witness, 8) == [429] * 8
    assert armed.ev.log == witness.ev.log  # the same paced history
    assert armed.client.quarantined_origins == ("h.test",)
    assert witness.client.quarantined_origins == ()
    return armed, witness


def test_i656_a_inside_the_scope_the_request_takes_the_opt_out_path(tmp_path: Path) -> None:
    armed, witness = pair(tmp_path)
    got, want = one(armed, scope=True), one(witness, scope=False)
    assert got == want and got[0] == ("sent", 429) and got[2:] == (1, 1)
    kinds = [e[0] for e in got[1]]
    for kind in ("clock", "sleep", "guard_clock", "allow", "hourly", "identify", "before_send",
                 "transport", "after_send", "observe"):
        assert kind in kinds, kind  # every step really ran (not vacuous)
    assert kinds.index("sleep") < kinds.index("allow") < kinds.index("transport")
    _, twin = pair(tmp_path / "twin")  # unarmed: the scope has no effect at all
    assert one(twin, scope=True) == want
    assert armed.client.quarantined_origins == ("h.test",)  # the observation changed nothing


@pytest.mark.parametrize("which", ["kill", "stop"])
def test_i656_b_a_global_halt_still_wins_inside_the_scope(which: str, tmp_path: Path) -> None:
    armed, witness = pair(tmp_path)
    kind = "KILL_SWITCH" if which == "kill" else "STOP_REQUESTED"
    for rig in (armed, witness):
        if which == "kill":
            rig.kill.touch()
        else:
            rig.stop.request_stop()
    got, want = one(armed, scope=True), one(witness, scope=False)
    assert got == want and got[0] == ("Halt", kind) and got[2:] == (0, 0)
    assert got[1][-1] == ("refused", {"method": "GET", "url": H, "category": SCAN,
                                      "mutating": False, "reason": kind, "halt": True})
    assert ("clock",) in got[1]  # paced first: the GUARD's halt (check_url), not the gate's
    path = tmp_path / "journal.jsonl"
    journal = RequestJournal(path, session="0" * 32, campaign_id="cp_t", max_bytes=1 << 20,
                             keep=2)
    journaled = EvRig(Ev(), tmp_path / "KILL-journal", armed=True, audit=journal)
    assert statuses(journaled, 8) == [429] * 8
    journaled.kill.touch() if which == "kill" else journaled.stop.request_stop()
    assert one(journaled, scope=True)[0] == ("Halt", kind)
    last = read_request_log(path)[-1]
    assert (last["phase"], last["reason"]) == ("halted", kind)
    assert len(journaled.sent) == 8


@pytest.mark.parametrize("case", ["OUT_OF_SCOPE", "EXCLUDED", "DENY_CATEGORY", "RATE_LIMITED",
                                  "HOURLY_CAP", "RATE_LIMITED-s16-wait"])
def test_i656_c_a_guard_refusal_keeps_the_guard_reason_inside_the_scope(
        case: str, tmp_path: Path) -> None:
    kw: dict[str, Any] = {}
    url, category, waiting = H, SCAN, 0
    if case == "EXCLUDED":
        kw["policy"], url = {"url_exclusions": ["/excluded"]}, "https://h.test/excluded"
    elif case == "DENY_CATEGORY":
        kw["policy"] = {"forbidden_categories": ["DENIAL_OF_SERVICE"]}
        category = "DENIAL_OF_SERVICE"
    elif case == "HOURLY_CAP":
        kw["hourly"] = 8
    armed, witness = pair(tmp_path, **kw)
    for rig in (armed, witness):
        if case == "OUT_OF_SCOPE":
            rig.guard.assets = [detect_scope_asset("other.test")]
        elif case.startswith("RATE_LIMITED"):
            rig.limiter.left = 1
    if case.endswith("s16-wait"):
        waiting = 2
    got = one(armed, scope=True, url=url, category=category, waiting=waiting)
    want = one(witness, scope=False, url=url, category=category, waiting=waiting)
    assert got == want  # the SAME side effects as the opt-out client, in the same order
    if case.endswith("s16-wait"):  # the S16 wait happened, then the request was sent
        assert got[0] == ("sent", 429) and got[2:] == (1, 1)
        assert armed.client.rate_limit_waits == witness.client.rate_limit_waits == 1
        assert [e[0] for e in got[1]].count("sleep") >= 2  # the pacer's AND the S16 window
    elif case == "HOURLY_CAP":
        assert got[0] == ("Halt", "RATE_CAP") and got[2:] == (0, 0)
    else:
        assert got[0] == ("ScopeViolation", case) and got[2:] == (0, 0)
    assert "ORIGIN_QUARANTINED" not in repr(got)
    assert ("clock",) in got[1]  # paced first: the request took the NORMAL path
    if not case.endswith("s16-wait"):  # refused by the guard: the transport never called
        assert not any(e[0] == "transport" for e in got[1])


def test_i656_d_before_and_after_the_block_the_same_request_is_refused(tmp_path: Path) -> None:
    armed, _ = pair(tmp_path)
    refusal = [("refused", {"method": "GET", "url": H, "category": SCAN, "mutating": False,
                            "reason": "ORIGIN_QUARANTINED", "halt": False})]
    before = one(armed, scope=False)
    inside = one(armed, scope=True)
    after = one(armed, scope=False)
    assert before == after == (("OriginQuarantined", "ORIGIN_QUARANTINED"), refusal, 0, 0)
    assert inside[0] == ("sent", 429) and inside[2:] == (1, 1)
    assert armed.client.quarantined_origins == ("h.test",)
    assert armed.client._quarantine_exempt is False


# --- I657 the csrf restore is sent when the change is the crossing response -------------------

@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize("regime", ["none", "referer"])
def test_i657_a_the_restore_is_sent_and_the_probe_completes_like_the_opt_out(
        method: str, regime: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # "referer": the 1st attempt changes nothing, the forged-Referer one is the crossing change
    busy = BUSY if regime == "none" else BUSY[:5]
    kw: dict[str, Any] = {"method": method, "busy": busy, "referer": regime == "referer"}
    armed = csrf_run("armed", monkeypatch, **kw)
    optout = csrf_run("optout", monkeypatch, **kw)
    n = len(busy)
    for run in (armed, optout):
        assert run.outcome == "completed" and run.email == OLD  # restored, like the opt-out
        assert run.http.availability_signals == ((ORIGIN_A, 8, n),)  # (origin, samples, hits)
        assert_scope_contract(run)
    probe_calls = armed.calls[n:]
    attempts = 1 if regime == "none" else 2
    assert [c[0] for c in probe_calls] == [method] * (2 + attempts)  # form, change(s), restore
    assert all(httpx.URL(c[1]).path == CSRF_PATH for c in probe_calls)
    # the crossing is EXACTLY the (successful) change: not quarantined when it was sent, the
    # restore sent while the origin IS quarantined
    assert armed.qlog[n:] == [()] * (1 + attempts) + [(ORIGIN_A,)]
    assert armed.http.quarantined_origins == (ORIGIN_A,) and optout.http.quarantined_origins == ()
    restore = probe_calls[-1]
    if method == "POST":
        assert restore[3] == b"email=old%40x.test&save=Save"
    else:
        assert httpx.URL(restore[1]).params["email"] == OLD and restore[3] == b""
    if regime == "referer":  # the restore carries the successful attempt's headers
        assert dict(restore[2])["referer"] == f"http://attacker.invalid/{HOST}/"
    assert armed.result is not None and armed.evidence is not None
    facts = armed.result[3]
    assert isinstance(facts, dict)
    assert (facts["state_changed"], facts["restore_attempted"], facts["restore_ok"],
            facts["confirmed"], facts["bypass_used"]) == (True, True, True, True, regime)
    assert all(armed.evidence) and "# restore:" in armed.evidence[0]
    # == the opt-out witness: transport sequence, ToolResult (summary, facts), evidence bytes
    assert armed.calls == optout.calls
    assert armed.result == optout.result and armed.evidence == optout.evidence
    assert armed.scope == optout.scope == [(n + 1 + attempts, n + 2 + attempts, NEW)]
    # the NEXT request to the origin, outside the scope, is refused: nothing sent
    for nxt in ("GET", "POST"):
        with pytest.raises(OriginQuarantined):
            armed.http.request(nxt, CSRF_URL, SCAN, mutating=True, content=b"email=x")
    assert len(armed.net.calls) == len(armed.calls) and armed.net.email == OLD


@pytest.mark.parametrize("prior", range(0, 9))
@pytest.mark.parametrize("referer", [False, True], ids=["low", "medium"])
def test_i657_b_with_a_restore_configured_the_target_is_never_left_modified(
        prior: int, referer: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever response crosses (before the probe, at the form, at an attempt, at the change,
    at the restore, never), the armed probe either never changes the target or restores it."""
    busy = [429] * prior
    armed = csrf_run("armed", monkeypatch, busy=busy, referer=referer)
    optout = csrf_run("optout", monkeypatch, busy=busy, referer=referer)
    assert armed.email == optout.email == OLD
    assert optout.outcome == "completed"
    assert armed.calls == optout.calls[:len(armed.calls)]  # a PREFIX of the opt-out (hyp. 830)
    assert_scope_contract(armed)
    if armed.outcome == "completed":
        assert armed.calls == optout.calls and armed.result == optout.result
        assert armed.evidence == optout.evidence and len(armed.scope) == 1
    else:
        assert armed.outcome == f"OriginQuarantined({ORIGIN_A})" and armed.scope == []
        assert len(armed.calls) == 8  # refused at the request after the crossing response
    # the crossing is at the change (low: 6 prior; medium: 5) => restored through the scope
    crossing_at_change = prior == (5 if referer else 6)
    assert (armed.outcome == "completed") is (prior <= (5 if referer else 6))
    if crossing_at_change:
        assert armed.qlog[-1] == (ORIGIN_A,)


@pytest.mark.parametrize("command", ["hunt", "validate"])
def test_i657_c_cli_enable_mutation_restores_and_records_like_the_opt_out(
        command: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = CsrfNet()
    clients = wire(monkeypatch, net, brain=CsrfBrain())
    net.watch = clients
    build, argv = csrf_cli(command, monkeypatch, net, clients, busy=BUSY)

    def inspect() -> tuple[object, ...]:
        return (net.email, net.qlog[-len(net.calls):], csrf_evidence(),
                sorted(findings_status().values()))

    armed, a_clients, a_seen = play("armed", build, argv, capsys, monkeypatch, autos, net,
                                    clients, inspect=inspect)
    optout, o_clients, o_seen = play("optout", build, argv, capsys, monkeypatch, autos, net,
                                     clients, inspect=inspect)
    assert armed == optout and armed.code == 0  # stdout, stderr, code, tree, calls, record
    assert a_seen[0] == o_seen[0] == OLD  # the target is restored
    assert a_seen[2] == o_seen[2] and a_seen[3] == o_seen[3]  # evidence bytes, findings
    assert [c[0] for c in armed.calls] == ["GET"] * 6 + ["POST"] * 3
    assert a_seen[1][-3:] == [(), (), (ORIGIN_A,)]  # the restore left while quarantined
    assert [c.quarantined_origins for c in a_clients] == [(ORIGIN_A,)]
    assert [c.quarantined_origins for c in o_clients] == [()]
    assert rows(armed.esc) == [avail_doc(ORIGIN_A, 6, 8)]  # the AVAILABILITY record, @1
    expected = ["draft"] if command == "hunt" else ["validated"]
    assert a_seen[3] == expected
    assert BREAKER not in armed.out + armed.err


# --- I658 a state change is NEVER exempt ------------------------------------------------------

@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize("case", ["a-before", "b-form", "c-none-attempt"])
def test_i658_abc_a_quarantine_before_the_change_refuses_it_and_never_enters_the_scope(
        case: str, method: str, monkeypatch: pytest.MonkeyPatch) -> None:
    busy, referer = {"a-before": (BUSY + [429, 503], False), "b-form": (BUSY + [429], False),
                     "c-none-attempt": (BUSY, True)}[case]
    armed = csrf_run("armed", monkeypatch, method=method, busy=busy, referer=referer)
    optout = csrf_run("optout", monkeypatch, method=method, busy=busy, referer=referer)
    assert armed.outcome == f"OriginQuarantined({ORIGIN_A})"
    assert armed.email == OLD and armed.scope == [] and armed.result is None
    probe_calls = armed.calls[len(busy):]
    sent = {"a-before": 0, "b-form": 1, "c-none-attempt": 2}[case]  # form, 'none' attempt
    assert len(probe_calls) == sent and len(armed.calls) == 8
    assert all(b"email=new" not in c[3] and "email=new" not in c[1]
               for c in probe_calls[:1])  # the form never carries the change
    if case == "c-none-attempt":  # sent, but it changed nothing (the medium regime)
        assert "email=new" in probe_calls[1][1] or b"email=new" in probe_calls[1][3]
    assert armed.calls == optout.calls[:len(armed.calls)]
    assert optout.outcome == "completed" and optout.email == OLD and len(optout.scope) == 1
    assert_scope_contract(armed)


def test_i658_d_no_restore_configured_means_no_restore_and_no_scope(
        monkeypatch: pytest.MonkeyPatch) -> None:
    armed = csrf_run("armed", monkeypatch, restore=False)
    optout = csrf_run("optout", monkeypatch, restore=False)
    assert armed.outcome == optout.outcome == "completed"
    assert armed.email == optout.email == NEW  # pre-existing: nothing to restore with
    assert armed.scope == optout.scope == []
    assert armed.calls == optout.calls and len(armed.calls) == len(BUSY) + 2
    assert armed.result == optout.result and armed.evidence == optout.evidence
    assert armed.result is not None
    facts = armed.result[3]
    assert isinstance(facts, dict) and facts["restore_attempted"] is False
    assert armed.http.quarantined_origins == (ORIGIN_A,)  # the change WAS the crossing


# --- I659 static shape: ONE use, around the restore only --------------------------------------

EXEMPT_WITH = "self._http.quarantine_exempt()"
RESTORE_SEND = "r_restore = self._send(method, url, restore_req, success_attempt_headers)"
RESTORE_REQ = "restore_req = self._request_fields(form_fields, restore_fields, token_fields)"
# sha256 of the version-stable ``ast.dump`` of csrf_probe.py at d78cf18 (== today's module with
# the one ``With`` replaced by its body). Amendment rule of I611 / hyp. 792.
CSRF_AST_D78 = "3a59c91b68c0a1660cabe42ba616a9e6c86d9ac598e06d4fefa862fff566829c"
CSRF_EDIT_REMOVED = ["            r_restore = self._send(method, url, restore_req, "
                     "success_attempt_headers)"]
CSRF_EDIT_ADDED = [
    "            # S18-E (PLAN §S18E.15): the restore undoes the change made just above, so the",
    "            # availability quarantine never blocks it; the guard and the pacer still apply.",
    "            with self._http.quarantine_exempt():",
    "                r_restore = self._send(method, url, restore_req, success_attempt_headers)"]


def _stable_dump(node: ast.AST) -> str:
    """``ast.dump``, stable across 3.11–3.14 (3.12+ ``type_params=[]``, 3.13+ hidden empties)."""
    kw: dict[str, Any] = {"show_empty": True} if sys.version_info >= (3, 13) else {}
    return ast.dump(node, **kw).replace(", type_params=[]", "")


class _Unwrap(ast.NodeTransformer):
    """Replace every ``with self._http.quarantine_exempt():`` by its body."""

    def visit_With(self, node: ast.With) -> Any:
        self.generic_visit(node)
        if [ast.unparse(i.context_expr) for i in node.items] == [EXEMPT_WITH]:
            return node.body
        return node


def _csrf_unwrapped(source: str) -> str:
    return _stable_dump(_Unwrap().visit(ast.parse(source)))


def test_i659_a_one_use_of_the_scope_around_the_restore_send_only() -> None:
    assert _src_files_with(r"\bquarantine_exempt\b") == {"tools/http.py",
                                                         # BH73 (PLAN §BH73.13)
                                                         "tools/identity_carrier.py",
                                                         "tools/vuln/csrf_probe.py"}
    assert _src_files_with(r"\b_quarantine_exempt\b") == {"tools/http.py"}
    source = CSRF_PY.read_text(encoding="utf-8")
    assert source.count("quarantine_exempt") == 1
    tree = ast.parse(source)
    uses = [n for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and n.attr == "quarantine_exempt"]
    withs = [n for n in ast.walk(tree) if isinstance(n, ast.With)]
    assert len(uses) == 1 and len(withs) == 1
    (w,) = withs
    assert len(w.items) == 1 and w.items[0].optional_vars is None
    assert ast.unparse(w.items[0].context_expr) == EXEMPT_WITH
    assert [ast.unparse(s) for s in w.body] == [RESTORE_SEND]
    cls = _top_defs(tree)["CsrfProbe"]
    assert isinstance(cls, ast.ClassDef)
    run = _members(cls)["run"]
    parents = [n for n in ast.walk(run) if isinstance(n, ast.If) and w in n.body]
    assert len(parents) == 1 and ast.unparse(parents[0].test) == "state_changed and restore_fields"
    body = parents[0].body
    i = body.index(w)
    assert ast.unparse(body[i - 1]) == RESTORE_REQ
    assert ast.unparse(body[0]) == "restore_attempted = True"
    assert not any(isinstance(n, ast.Try) for n in ast.walk(tree))  # no try/finally added
    # BH84 (PLAN §BH84.5): "d78cf18's once the With is replaced by its body" is I659(b)'s, on the
    # committed 7999582; what BH84 adds since is compensated by I1133
    # the http.py side: the gate READS the flag, only the scope writes it (I652(a))
    http_tree = ast.parse(HTTP_PY.read_text(encoding="utf-8"))
    http_cls = _top_defs(http_tree)["HttpClient"]
    assert isinstance(http_cls, ast.ClassDef)
    readers = {name for name, fn in _members(http_cls).items()
               if "_quarantine_exempt" in _referenced(fn)}
    assert readers == {"_quarantine_gate", "quarantine_exempt"}


def test_i659_b_csrf_probe_is_the_base_plus_the_frozen_edit() -> None:
    if not _git_base():
        pytest.skip("git history unavailable")
    rel, head = "src/bughunter/tools/vuln/csrf_probe.py", "7999582"  # BH84 (PLAN §BH84.5)
    base = _show(rel)
    assert hashlib.sha256(_stable_dump(ast.parse(base)).encode()).hexdigest() == CSRF_AST_D78
    assert _csrf_unwrapped(_show(rel, head)) == _stable_dump(ast.parse(base))
    numstat = _git("diff", "--numstat", BASE, head, "--", rel)
    assert numstat is not None and numstat.stdout.split()[:2] == [b"4", b"1"]
    diff = _git("diff", "-U0", BASE, head, "--", rel)
    assert diff is not None
    lines = diff.stdout.decode("utf-8").splitlines()
    assert [ln[1:] for ln in lines if ln.startswith("-") and not ln.startswith("---")] == \
        CSRF_EDIT_REMOVED
    assert [ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++")] == \
        CSRF_EDIT_ADDED
    quiet = _git("diff", "--quiet", BASE, "--", "src/bughunter/tools/vuln",
                 ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
                 # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
                 ":(exclude)src/bughunter/tools/vuln/cmdi_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/cors_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/idor_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/jwt_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/nosqli_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/open_redirect_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/path_traversal_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/sqli_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/ssti_probe.py",
                 ":(exclude)src/bughunter/tools/vuln/xss_probe.py",
                 )
    assert quiet is not None and quiet.returncode == 0  # every other vuln file untouched


# --- I660 no spike / opt-out: byte for byte -----------------------------------------------------

@pytest.mark.parametrize("method", ["POST", "GET"])
@pytest.mark.parametrize("traffic", ["healthy", "below"])
def test_i660_a_direct_probe_without_a_spike_armed_optout_unarmed_identical(
        method: str, traffic: str, monkeypatch: pytest.MonkeyPatch) -> None:
    busy = [200] * 6 if traffic == "healthy" else [429, 200, 200, 200, 200, 200]  # 1 of >= 8
    runs = [csrf_run(mode, monkeypatch, method=method, busy=busy, tag=traffic)
            for mode in ("armed", "optout", "unarmed")]
    views = [(r.outcome, r.result, r.evidence, r.calls, r.email, r.scope) for r in runs]
    assert views[0] == views[1] == views[2]
    armed = runs[0]
    assert armed.outcome == "completed" and armed.email == OLD and len(armed.calls) == 6 + 3
    assert armed.http._breaker is True and armed.http.quarantined_origins == ()
    assert armed.http.availability_signals == ()
    assert_scope_contract(armed)


def test_i660_b_opt_out_with_a_spike_short_circuits_nothing(
        monkeypatch: pytest.MonkeyPatch) -> None:
    busy = BUSY + [429, 503]  # quarantine-worthy BEFORE the probe
    optout = csrf_run("optout", monkeypatch, busy=busy)
    unarmed = csrf_run("unarmed", monkeypatch, busy=busy)
    views = [(r.outcome, r.result, r.evidence, r.calls, r.email, r.scope)
             for r in (optout, unarmed)]
    assert views[0] == views[1]  # the d78cf18 behaviour
    assert optout.outcome == "completed" and optout.email == OLD
    assert [c[0] for c in optout.calls[8:]] == ["POST"] * 3  # form, change, restore: all sent
    assert optout.http.availability_signals == ((ORIGIN_A, 8, 8),)
    assert optout.http._breaker is False and optout.http.quarantined_origins == ()


@pytest.mark.parametrize("command", ["hunt", "validate"])
def test_i660_c_cli_enable_mutation_without_a_spike_is_byte_for_byte(
        command: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = CsrfNet()
    clients = wire(monkeypatch, net, brain=CsrfBrain())
    net.watch = clients
    build, argv = csrf_cli(command, monkeypatch, net, clients, busy=[])

    def inspect() -> tuple[object, ...]:
        return net.email, csrf_evidence(), sorted(findings_status().values())

    runs = [play(mode, build, argv, capsys, monkeypatch, autos, net, clients, inspect=inspect)
            for mode in ("armed", "optout", "unarmed")]
    (armed, a_clients, a_seen), (optout, _, o_seen), (unarmed, _, u_seen) = runs
    assert armed == optout == unarmed and armed.code == 0  # out, err, code, tree, calls, record
    assert a_seen == o_seen == u_seen and a_seen[0] == OLD
    assert armed.esc is None and BREAKER not in armed.out + armed.err
    assert [c[0] for c in armed.calls] == ["GET"] * 6 + ["POST"] * 3
    assert [c._breaker for c in a_clients] == [True]
    assert [c.quarantined_origins for c in a_clients] == [()]


# BH73 (PLAN §BH73.13): the ONE line added, twice, to the fixtures of test_cli_csrf.py
CSRF_DECLARED = '        "model_hunt_identities": {"alice": [TARGET]},\n'


def test_i660_d_the_existing_csrf_tests_are_untouched() -> None:
    if not _git_base():
        pytest.skip("git history unavailable")
    quiet = _git("diff", "--quiet", BASE, "--", "tests/test_csrf_probe.py",
                 "tests/test_verticals_csrf.py")
    now = (REPO / "tests/test_cli_csrf.py").read_text(encoding="utf-8")
    assert now.count(CSRF_DECLARED) == 2
    assert now.replace(CSRF_DECLARED, "") == _show("tests/test_cli_csrf.py")
    assert quiet is not None and quiet.returncode == 0
    # BH25 (PLAN §BH25.9): RE-BOUNDED to the delivered range, compensated by I755
    quiet = _git("diff", "--quiet", BASE, "d0bb99b", "--", "tests/test_equiv_csrf.py")
    assert quiet is not None and quiet.returncode == 0


# --- CLI csrf rig (a scripted csrf driver; the ssti vertical faked as the prior traffic) -------

CSRF_ACCOUNTS: dict[str, object] = {
    **SSTI_CONFIG,
    "csrf": {"identity": "alice",
             "points": [{"endpoint": CSRF_URL, "method": "POST", "fields": {"email": NEW},
                         "success": CHANGED, "restore": {"email": OLD}}]}}
MUTATE_HUNT = ["--model", CARD, "hunt", "--enable-mutation", TARGET]


def _json_after(text: str, marker: str) -> dict[str, Any] | None:
    at = text.find(marker)
    start = text.find("{", at) if at != -1 else -1
    if start == -1:
        return None
    obj, _ = json.JSONDecoder().raw_decode(text, start)
    return obj if isinstance(obj, dict) else None


class CsrfBrain:
    """Scripted csrf driver (no model): the first turn of a csrf subtask calls ``csrf_probe``
    with the state slice's (hunt) / claim's (validate) arguments; every later turn finishes."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(m.role == "user" and m.content.startswith("OBSERVATION:")
                   for m in req.messages)
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _json_after(user, "STATE SLICE:") or _json_after(user, "CLAIM:") or {}
        action: dict[str, Any] = {"tool": "final", "args": {}}
        if not done and "fields" in state:
            action = {"tool": "csrf_probe", "args": {
                k: state.get(k) for k in ("url", "method", "fields", "success", "restore",
                                          "identity")}}
        return CompletionResult(text=json.dumps({"thought": "t", "action": action}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


def csrf_evidence() -> tuple[str, ...]:
    return tuple(sorted(p.read_text(encoding="utf-8") for p in ws().rglob("*")
                        if p.is_file() and p.parent.name == "csrf_probe"))


def csrf_cli(command: str, monkeypatch: pytest.MonkeyPatch, net: CsrfNet,
             clients: list[HttpClient], *, busy: list[int]) -> tuple[Callable[[], None],
                                                                     list[str]]:
    """(build, argv): the faked ssti vertical sends 6 GETs to the csrf origin (``busy``
    statuses, then 200) BEFORE the real csrf vertical; validate re-tests a draft made by a
    spike-free hunt in ``build``."""
    fake = Fake(clients, (ORIGIN_A,), n=6)

    def build() -> None:
        net.email, net.busy = OLD, list(busy)
        write_ws(None, accounts=CSRF_ACCOUNTS)
        if command == "validate":
            with monkeypatch.context() as m:
                m.setattr(cli, "run_hunt_ssti", lambda *a, **k: [])
                assert cli.main(MUTATE_HUNT) == 0
            assert net.email == OLD and "draft" in set(findings_status().values())

    if command == "hunt":
        monkeypatch.setattr(cli, "run_hunt_ssti", fake)
        return build, MUTATE_HUNT
    monkeypatch.setattr(cli, "run_validate_ssti", fake)
    return build, ["--model", CARD, "validate", "--enable-mutation", TARGET]
