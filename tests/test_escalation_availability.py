"""S18-D-AVAILABILITY-SIGNAL (tranche 4) — the READ-ONLY per-origin status window of
``tools/http.py`` and the FIRST detector: a 429 / 503 spike (> 15 % of >= 8 responses within
30 s) recorded as ``RISK_AVAILABILITY_OR_RATE_LIMIT`` by the CLI layer of ``hunt`` /
``validate`` (PLAN §S18D.3–§S18D.10; I628 pure observer, I629 read-only observation in
``HttpClient``, I630 local limiter != server detection, I631 emitter, I632 CLI wiring, I633 no
action, I634 benign, I635 schema ``@1`` unchanged, I636 strict regression, I637 docs).

Recording ONLY: nothing reads the signal to skip, delay or refuse a request
(``QUARANTINE_ORIGIN`` is the DECLARED pending behaviour, never applied). Hermetic:
``chdir(tmp_path)`` + HOME / XDG / ``BUGHUNTER_STATE_DIR`` under ``tmp_path``, the
``BUGHUNTER_*`` environment scrubbed; the rig of ``tests/test_escalation_wiring.py`` is
REPRODUCED here, not imported (``cli.HttpClient`` = a factory building a REAL ``HttpClient`` on
``httpx.MockTransport`` and CAPTURING it, fast guard; the config verticals, ``run_react`` and
``run_validate_*`` replaced by fakes that send through the command's captured client); synthetic
``*.example`` / ``*.test`` data, no network, no model.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

import bughunter.escalation as esc_pkg
import bughunter.tools.http as http_mod
from bughunter import cli, config
from bughunter.escalation import emit as emit_mod
from bughunter.escalation import store as store_mod
from bughunter.escalation.emit import (
    AVAIL_RAW_REF_PREFIX,
    MAX_AUTO_RECORDS,
    NETLOC_RE,
    EmitResult,
    availability_records,
    emit_auto_escalations,
)
from bughunter.escalation.record import (
    ASK,
    DEFAULT_PENDING,
    FAMILY_OF,
    EscalationRecord,
    Family,
    PendingBehavior,
    ReasonCode,
    TriggerSource,
    from_json_dict,
    record_id,
    to_json_dict,
)
from bughunter.escalation.store import ESCALATIONS_FILE, load
from bughunter.memory import Endpoint, Memory
from bughunter.memory.durable import LEDGER_LOCK_NAME
from bughunter.orchestrator.autohunt import AutoResult, _netloc
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.halt import Halt, HaltSource, KillSwitch
from bughunter.security.policy import ExecutionPolicy, TestCategory
from bughunter.security.scope_guard import Decision, RateLimiter
from bughunter.tools.base import ScopeViolation
from bughunter.tools.http import (
    AVAIL_MAX_ORIGINS,
    AVAIL_MAX_SAMPLES,
    AVAIL_MIN_SAMPLES,
    AVAIL_RATE_PERCENT,
    AVAIL_STATUSES,
    AVAIL_WINDOW_S,
    AvailabilityObserver,
    AvailabilitySignal,
    HttpClient,
    _origin,
)
from bughunter.tools.safety import redact_observation_text

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
HTTP_PY = SRC / "tools" / "http.py"
CLI_PY = SRC / "cli.py"
EMIT_PY = SRC / "escalation" / "emit.py"
COMMANDS = REPO / ".claude" / "commands"
BASE = "73e4d50"  # the tranche base (S18-C merged)
CARD = str(REPO / "tests" / "fixtures" / "offline-card.yaml")

H = "https://h.test/x"
TARGET = "http://host-a.test"
NAME = "http_host-a.test"  # R5: the WORKSPACE name, never the CLI argument
HOST, HOST_B = "host-a.test", "host-b.test"
ORIGIN_A, ORIGIN_B = f"{HOST}:8080", f"{HOST_B}:8081"
FIXED_NOW = 1797328800.123  # 2026-12-15T10:00:00.123Z
FIXED_TS = "2026-12-15T10:00:00.123Z"
AVAIL = ReasonCode.RISK_AVAILABILITY_OR_RATE_LIMIT
RAW_REF_RE = re.compile(r"status-window/30s/[1-9][0-9]*-of-[1-9][0-9]*")
NOTE_FAIL = ("note: escalations: not recorded ({}); no existing escalations.jsonl line "
             "rewritten")
SCAN: TestCategory = "ACTIVE_SCANNING"


def esc_line(created: int, unchanged: int, skipped: int = 0) -> str:
    line = f"escalations: {created} recorded, {unchanged} already present -> escalations.jsonl"
    return f"{line} ({skipped} not recorded)" if skipped else line


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


# === I628 the PURE observer ==================================================================

def feed(obs: AvailabilityObserver, statuses: Iterable[int], *, url: str = H,
         t: float = 0.0) -> AvailabilityObserver:
    for status in statuses:
        obs.observe(url, status, t)
    return obs


def groups(*parts: tuple[int, int]) -> tuple[AvailabilitySignal, ...]:
    """``(count, status)`` groups observed in order on ``H`` at t = 0.0."""
    obs = AvailabilityObserver()
    for count, status in parts:
        feed(obs, [status] * count)
    return obs.signals


def sig(samples: int, hits: int, origin: str = "h.test") -> tuple[AvailabilitySignal, ...]:
    return (AvailabilitySignal(origin, samples, hits),)


def test_i628_frozen_constants_and_signal_shape() -> None:
    assert (AVAIL_WINDOW_S, AVAIL_MIN_SAMPLES, AVAIL_RATE_PERCENT) == (30, 8, 15)
    assert frozenset({429, 503}) == AVAIL_STATUSES
    assert (AVAIL_MAX_ORIGINS, AVAIL_MAX_SAMPLES) == (64, 1024)
    assert AvailabilitySignal._fields == ("origin", "samples", "hits")
    one = AvailabilitySignal("h.test", 8, 2)
    assert isinstance(one, tuple) and one == ("h.test", 8, 2)
    with pytest.raises(AttributeError):
        one.hits = 3  # type: ignore[misc]


@pytest.mark.parametrize(("parts", "expected"), [
    (((2, 429), (6, 200)), sig(8, 2)),
    (((6, 200), (2, 429)), sig(8, 2)),
    (((1, 429), (7, 200)), ()),
    (((7, 429),), ()),
    (((1, 429), (1, 200)), ()),  # "1 of 2": never a signal
    (((7, 429), (1, 200)), sig(8, 7)),
    (((2, 503), (6, 200)), sig(8, 2)),
    (((1, 503), (1, 429), (6, 200)), sig(8, 2)),
    (((8, 403),), ()), (((8, 500),), ()), (((8, 502),), ()), (((8, 504),), ()),
    (((8, 403), (8, 500), (8, 502), (8, 504), (8, 302), (8, 100), (8, 999)), ()),
    # (b) INTEGER bounds: strict ``hits * 100 > 15 * samples``
    (((17, 200), (3, 429)), ()),  # 3 / 20 = 15 % exactly
    (((16, 200), (3, 429)), sig(19, 3)),
    (((34, 200), (6, 429)), ()),  # 6 / 40
    (((34, 200), (7, 429)), sig(41, 7)),
], ids=["2-of-8", "2-of-8-late", "1-of-8", "7-of-7", "1-of-2", "7-of-8", "503", "mixed-hits",
        "403", "500", "502", "504", "others", "3-of-20", "3-of-19", "6-of-40", "7-of-41"])
def test_i628_ab_vectors(parts: tuple[tuple[int, int], ...],
                         expected: tuple[AvailabilitySignal, ...]) -> None:
    assert groups(*parts) == expected


def test_i628_c_strict_sliding_window() -> None:
    obs = AvailabilityObserver()
    obs.observe(H, 429, 0.0)
    obs.observe(H, 429, 1.0)
    assert feed(obs, [200] * 6, t=29.9).signals == sig(8, 2)
    obs = AvailabilityObserver()
    obs.observe(H, 429, 0.0)
    obs.observe(H, 429, 1.0)
    assert feed(obs, [200] * 6, t=30.0).signals == ()  # 0.0 > 30.0 - 30 is false: 7 samples
    obs.observe(H, 200, 30.0)
    assert obs.signals == ()  # 1 of 8
    # sliding: the window keeps only (t - 30, t]
    obs = AvailabilityObserver()
    obs.observe(H, 429, 0.0)
    feed(obs, [200] * 7, t=10.0)
    assert obs.signals == ()  # 1 of 8
    obs.observe(H, 429, 31.0)
    assert obs.signals == ()  # the t=0.0 hit left: 1 of 8 again
    obs.observe(H, 429, 31.0)
    assert obs.signals == sig(9, 2)


def test_i628_d_independent_interleaved_origins_sorted_signals() -> None:
    obs = AvailabilityObserver()
    plan = {"https://a.test/": [429, 429] + [200] * 6, "https://b.test/": [429] + [200] * 7,
            "https://a.test:8443/": [200] * 8}
    for i in range(8):
        for url, statuses in plan.items():
            obs.observe(url, statuses[i], 0.0)
    assert obs.signals == (("a.test", 8, 2),) == sig(8, 2, "a.test")
    obs = AvailabilityObserver()
    for host in ("z.test", "m.test", "a.test"):
        feed(obs, [429] * 8, url=f"https://{host}/")
    assert [s.origin for s in obs.signals] == ["a.test", "m.test", "z.test"]


def test_i628_e_monotone_frozen_at_the_first_crossing() -> None:
    obs = feed(AvailabilityObserver(), [429, 429] + [200] * 6)
    first = obs.signals
    assert first == sig(8, 2)
    sizes = [len(first)]
    for _ in range(1000):
        obs.observe(H, 200, 0.0)
        sizes.append(len(obs.signals))
    assert obs.signals == first
    feed(obs, [429] * 8, t=100.0)  # a NEW spike later on: still the first crossing
    assert obs.signals == first
    feed(obs, [503] * 8, url="https://other.test/")
    sizes.append(len(obs.signals))
    assert obs.signals == (*first, AvailabilitySignal("other.test", 8, 8))
    assert sizes == sorted(sizes)  # never shrinks


@pytest.mark.parametrize(("url", "origin"), [
    ("https://U:P@API.Example.test:8443/p?q=1#f", "api.example.test:8443"),
    ("https://api.example.test/", "api.example.test"),
    ("http://[::1]:8080/", "[::1]:8080"),
    ("https://h.test:443/", "h.test:443"),
])
def test_i628_f_origin_form(url: str, origin: str) -> None:
    assert _origin(url) == origin == _netloc(url)  # the autohunt._netloc form (ACCESS parity)
    assert feed(AvailabilityObserver(), [429] * 8, url=url).signals == sig(8, 8, origin)


def test_i628_g_window_is_capped_at_1024_samples() -> None:
    obs = feed(AvailabilityObserver(), [200] * 1100)
    feed(obs, [429] * 300)
    assert obs.signals == sig(1024, 154)  # uncapped it would be (1295, 195)


def test_i628_g_origin_cap_forgets_only_empty_windows() -> None:
    obs = AvailabilityObserver()
    for i in range(64):
        obs.observe(f"https://live{i:02d}.test/", 200, 0.0)
    feed(obs, [429] * 8, url="https://new.test/", t=0.0)
    assert obs.signals == ()  # 64 LIVE windows: the 65th origin is ignored
    feed(obs, [429] * 8, url="https://new.test/", t=31.0)
    assert obs.signals == (("new.test", 8, 8),)  # the 64 emptied windows were forgotten


def test_i628_g_a_signalled_origin_releases_its_window() -> None:
    obs = AvailabilityObserver()
    for i in range(63):  # 63 signals: their windows are released (D4)
        feed(obs, [429] * 8, url=f"https://s{i:02d}.test/")
    obs.observe("https://live.test/", 200, 0.0)  # ONE live window tracked
    feed(obs, [429] * 8, url="https://new.test/")
    assert len(obs.signals) == 64 and ("new.test", 8, 8) in obs.signals


def test_i628_g_at_most_64_signals() -> None:
    obs = AvailabilityObserver()
    for i in range(65):
        feed(obs, [429] * 8, url=f"https://o{i:02d}.test/")
    assert [s.origin for s in obs.signals] == [f"o{i:02d}.test" for i in range(64)]
    assert {s[1:] for s in obs.signals} == {(8, 8)}


BAD_URLS: list[object] = [None, b"x", "", "not a url", "http://[::1", "http://h.test:99999/",
                          "http://h.test:abc/"]
BAD_STATUSES: list[object] = [None, "429", True, 429.0]
BAD_INSTANTS: list[object] = [None, math.nan, math.inf, -math.inf, True, "1", 10**400]


def test_i628_h_degenerate_inputs_never_raise_nor_count() -> None:
    obs = AvailabilityObserver()
    for url in BAD_URLS:
        assert _origin(url) is None
        obs.observe(url, 429, 0.0)
    for status in BAD_STATUSES:
        obs.observe(H, status, 0.0)
    for t in BAD_INSTANTS:
        obs.observe(H, 429, t)
    assert obs.signals == ()
    feed(obs, [429, 429] + [200] * 5)
    assert obs.signals == ()  # 7 valid samples: no ignored entry was counted
    obs.observe(H, 200, 0.0)
    assert obs.signals == (("h.test", 8, 2),)


PURITY_FORBIDDEN = {"open", "print", "write", "write_text", "write_bytes", "time", "monotonic",
                    "sleep", "_clock", "_sleep", "_client", "headers", "body", "content",
                    "reason", "logging", "logger"}


def _referenced(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            names.add(sub.attr)
    return names


def _top(path: Path) -> dict[str, ast.AST]:
    return {n.name: n for n in ast.parse(path.read_text(encoding="utf-8")).body
            if isinstance(n, ast.ClassDef | ast.FunctionDef)}


def test_i628_i_observer_and_origin_are_pure() -> None:
    top = _top(HTTP_PY)
    for name in ("AvailabilityObserver", "_origin"):
        found = _referenced(top[name]) & PURITY_FORBIDDEN
        assert not found, (name, sorted(found))


# === I629 read-only observation in HttpClient ================================================

class Switch(RateLimiter):
    """The guard's REAL limiter, refusing its next ``left`` checks and while ``deny`` is set
    (a LOCAL ``RATE_LIMITED``: another writer of the shared window)."""

    deny = False
    left = 0

    def allow(self, now: float | None = None) -> bool:
        if self.left > 0:
            self.left -= 1
            return False
        return not self.deny and super().allow(now)


def switch(left: int = 0) -> Switch:
    limiter = Switch(max_events=1000)
    limiter.left = left
    return limiter


class Audit:
    """A RequestAudit spy writing into a shared log; ``fail_after`` breaks ``after_send``."""

    def __init__(self, log: list[object], *, fail_after: bool = False) -> None:
        self.log, self.fail_after = log, fail_after

    def before_send(self, **kw: Any) -> int:
        self.log.append("before_send")
        return 1

    def after_send(self, seq: int, **kw: Any) -> None:
        self.log.append(("after_send", kw.get("status")))
        if self.fail_after and kw.get("status") is not None:
            raise OSError("journal unavailable")

    def refused(self, **kw: Any) -> None:
        self.log.append(("refused", kw.get("reason")))


STATUS_OF = {"/ok": 200, "/redir": 302, "/missing": 404, "/slow": 429, "/down": 503}


def respond(req: httpx.Request) -> httpx.Response:
    path = req.url.path
    if path == "/boom":
        raise httpx.ConnectError("refused", request=req)
    if path == "/timeout":
        raise httpx.ReadTimeout("slow", request=req)
    status = STATUS_OF.get(path, 200)
    headers = [("content-type", "text/plain"), ("set-cookie", "a=1"), ("set-cookie", "b=2")]
    if status == 302:
        headers.append(("location", "/ok"))
    if status == 429:
        headers.append(("retry-after", "120"))
    return httpx.Response(status, headers=headers, content=f"{path} body".encode())


class Rig:
    """A REAL guard (frozen injected clock) + a REAL HttpClient on httpx.MockTransport with an
    injected clock / sleep; every transport call is recorded."""

    def __init__(self, *, rps: float = 1000, limiter: RateLimiter | None = None,
                 halts: HaltSource | None = None, audit: Audit | None = None,
                 handler: Callable[[httpx.Request], httpx.Response] = respond) -> None:
        self.clock_calls = 0
        self.sleeps: list[float] = []
        self.sent: list[tuple[str, str, tuple[tuple[str, str], ...], bytes]] = []
        policy = ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=rps)
        self.guard = ScopeGuard([detect_scope_asset("h.test")], policy, clock=lambda: 1000.0,
                                limiter=limiter, halts=halts, audit=audit)  # type: ignore[arg-type]

        def handle(req: httpx.Request) -> httpx.Response:
            self.sent.append((req.method, str(req.url), tuple(req.headers.items()),
                              req.content))
            return handler(req)

        inner = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False)
        self.client = HttpClient(self.guard, client=inner, clock=self._clock, sleep=self._sleep)

    def _clock(self) -> float:
        self.clock_calls += 1
        return 5.0

    def _sleep(self, dt: float) -> None:
        self.sleeps.append(dt)


def noop_observer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(AvailabilityObserver, "observe", lambda self, url, status, t: None)


Step = tuple[str, str, bool]  # (method, url, the guard's limiter refuses)
SUITE: list[Step] = [("GET", "https://h.test/ok", False), ("GET", "https://h.test/redir", False),
                     ("POST", "https://h.test/missing", False),
                     ("GET", "https://h.test/slow", False), ("GET", "https://h.test/down", False),
                     ("GET", "https://other.test/", False), ("GET", "https://h.test/ok", True),
                     ("GET", "https://h.test/boom", False)]


def run_suite(steps: list[Step]) -> tuple[list[object], Rig]:
    limiter = switch()
    rig = Rig(limiter=limiter)
    trace: list[object] = []
    for method, url, deny in steps:
        limiter.deny = deny
        try:
            r = rig.client.request(method, url, SCAN, headers={"X-Probe": "p"},
                                   mutating=method == "POST",
                                   content=b"a=1" if method == "POST" else None)
            outcome: object = (r.status, r.reason, r.headers, r.body, r.url, r.location,
                               r.set_cookies)
        except ScopeViolation as exc:
            outcome = ("ScopeViolation", exc.decision.reason)
        except httpx.HTTPError as exc:
            outcome = (type(exc).__name__,)
        trace.append((outcome, list(rig.sent), rig.client.sent_count,
                      rig.client.rate_limit_waits))
    return trace, rig


def test_i629_a_twin_client_is_identical_but_for_the_signal(
        monkeypatch: pytest.MonkeyPatch) -> None:
    steps = SUITE * 2
    real, real_rig = run_suite(steps)
    with monkeypatch.context() as m:
        noop_observer(m)
        twin_trace, twin_rig = run_suite(steps)
    assert real == twin_trace
    assert ("ScopeViolation", "RATE_LIMITED") in [t[0] for t in real]  # type: ignore[index]
    assert ("ScopeViolation", "OUT_OF_SCOPE") in [t[0] for t in real]  # type: ignore[index]
    assert (real_rig.sleeps, real_rig.clock_calls) == (twin_rig.sleeps, twin_rig.clock_calls)
    # 200, 302, 404, 429, 503 twice: the 8th response is 2 hits of 8
    assert real_rig.client.availability_signals == (("h.test", 8, 2),)
    assert twin_rig.client.availability_signals == ()


def test_i629_b_no_clock_read_nor_sleep_added(monkeypatch: pytest.MonkeyPatch) -> None:
    def per_request(path: str) -> list[tuple[int, int, int]]:
        rig = Rig()
        reads: list[float] = []
        real = time.monotonic

        def counting() -> float:
            reads.append(0.0)
            return real()

        counts = []
        with monkeypatch.context() as m:
            m.setattr(http_mod.time, "monotonic", counting)
            for _ in range(10):
                before = (len(reads), rig.clock_calls, len(rig.sleeps))
                rig.client.get(f"https://h.test{path}", SCAN)
                counts.append((len(reads) - before[0], rig.clock_calls - before[1],
                               len(rig.sleeps) - before[2]))
        return counts

    for path in ("/ok", "/slow"):
        real = per_request(path)
        with monkeypatch.context() as m:
            noop_observer(m)
            twin = per_request(path)
        assert real == twin == [(2, 1, 0)] * 10, path


@pytest.fixture
def observed(monkeypatch: pytest.MonkeyPatch) -> list[tuple[object, object, object]]:
    """Spy on ``AvailabilityObserver.observe`` (the real one still runs)."""
    calls: list[tuple[object, object, object]] = []
    real = AvailabilityObserver.observe

    def spy(self: AvailabilityObserver, url: object, status: object, t: object) -> None:
        calls.append((url, status, t))
        real(self, url, status, t)

    monkeypatch.setattr(AvailabilityObserver, "observe", spy)
    return calls


def _fake_monotonic(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    values: list[float] = []

    def tick() -> float:
        values.append(100.0 + len(values))
        return values[-1]

    monkeypatch.setattr(http_mod.time, "monotonic", tick)
    return values


def test_i629_c_observed_once_per_response_with_the_presented_url_and_started(
        monkeypatch: pytest.MonkeyPatch, observed: list[tuple[object, object, object]]) -> None:
    log: list[object] = []
    rig = Rig(audit=Audit(log))
    values = _fake_monotonic(monkeypatch)
    presented = ["https://h.test:443/ok?q=1", "https://H.TEST/slow", "https://h.test/down",
                 "https://h.test:443/redir#f"]
    for url in presented:
        first = len(values)
        status = rig.client.get(url, SCAN).status
        assert observed[-1] == (url, status, values[first])  # t = the FIRST monotonic read
        assert log[-1] == ("after_send", status)  # after the journal's outcome record
    assert [c[0] for c in observed] == presented  # never resp.request.url (normalised)
    assert rig.sent[0][1] == "https://h.test/ok?q=1"
    assert rig.client.availability_signals == ()


def test_i629_c_never_observed_without_a_response(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        observed: list[tuple[object, object, object]]) -> None:
    limiter = switch()
    rig = Rig(limiter=limiter)
    with pytest.raises(ScopeViolation) as refused:
        rig.client.get("https://other.test/", SCAN)
    assert refused.value.decision.reason == "OUT_OF_SCOPE"
    limiter.deny = True
    with pytest.raises(ScopeViolation) as limited:
        rig.client.get("https://h.test/ok", SCAN)
    assert limited.value.decision.reason == "RATE_LIMITED"
    with rig.client.rate_limit_waiting(2), pytest.raises(ScopeViolation) as absorbed:
        rig.client.get("https://h.test/ok", SCAN)  # absorbed twice, then refused
    assert absorbed.value.decision.reason == "RATE_LIMITED" and rig.sleeps
    limiter.deny = False
    for path, exc in (("/boom", httpx.ConnectError), ("/timeout", httpx.ReadTimeout)):
        with pytest.raises(exc):
            rig.client.get(f"https://h.test{path}", SCAN)
    kill = tmp_path / "KILL"
    kill.touch()
    halted = Rig(halts=HaltSource(kill=KillSwitch((kill,))))
    with pytest.raises(Halt):
        halted.client.get("https://h.test/ok", SCAN)
    log: list[object] = []
    broken = Rig(audit=Audit(log, fail_after=True))
    with pytest.raises(OSError):  # a response, then the journal fails BEFORE the observation
        broken.client.get("https://h.test/slow", SCAN)
    assert log == ["before_send", ("after_send", 429)]
    assert observed == []
    assert rig.client.sent_count == 2 and broken.client.sent_count == 1
    limiter.left = 1
    with rig.client.rate_limit_waiting(2):  # absorbed once, then allowed: ONE response
        assert rig.client.get("https://h.test/ok", SCAN).status == 200
    assert observed == [("https://h.test/ok", 200, observed[0][2])]


# --- I629(d) AST vs the base (pins = sha256 of a version-stable ast.dump, computed at 73e4d50) -

HTTP_AST_PINS = {
    "HttpResponse": "d3ed434385d320c113d569c8f76002eb1e70608127d4f666a32f9982946ac9fc",
    "_elapsed_ms": "11fd5567dd6308fd4444ea3b85d95160d62c306cbec6ac154d7210035ced92c8",
    "HttpClient.__init__": "57c4536e4211c0352dcb91e8fe2e73fa1733f3f09301542be57edeb213171030",
    "HttpClient.sent_count": "d96780c4a865c669bfccbaaec1d98b6a0c007564784a5068bd2f6e8412057dfa",
    "HttpClient.rate_limit_waits":
        "9c951756bffd23e9c718441d69ed33ff9eb8e7d29a51ceda4093d42cce75a234",
    "HttpClient.rate_limit_waiting":
        "6877c536de33bb7f9d1bd65a38de0d5a494570964616366af47ee66d6971189b",
    "HttpClient._pace": "74e470363908249c9b74dd364f51364f92d77f51c8ac1bedf4df3d9cbae64a56",
    "HttpClient.request": "1e80327b19069e67654c80baa9c056249ab34e1a45abd10b2c8334753fa7a3b7",
    "HttpClient.get": "0be84496772cf415e854e00ed228affc492ea9cabe6bfa133d347201ef2fd5d2",
    "HttpClient.close": "ace607df9692372cdc18de1cea939e19a76c0e3164bac93f5d8b2f473a465544",
    "HttpClient.__enter__": "870bed3c2de8b7fbc236cba7369abd28981e3646d1bfe909cdf11732dea90226",
    "HttpClient.__exit__": "6e1eb7861781127683328fc09c471e893dec24c70a48f3322e84487c26265c96",
}
BASE_HTTP_NAMES = {"HttpClient", "HttpResponse", "_elapsed_ms"}
ADDED_HTTP_NAMES = {"AVAIL_WINDOW_S", "AVAIL_MIN_SAMPLES", "AVAIL_RATE_PERCENT", "AVAIL_STATUSES",
                    "AVAIL_MAX_ORIGINS", "AVAIL_MAX_SAMPLES", "AvailabilitySignal",
                    "AvailabilityObserver", "_origin"}
BASE_HTTP_IMPORTS = {".base.ScopeViolation", "__future__.annotations",
                     "bughunter.security.ScopeGuard", "bughunter.security.halt_for",
                     "bughunter.security.policy.TestCategory",
                     "bughunter.security.scope_guard.RateLimiter", "collections.abc.Callable",
                     "collections.abc.Iterator", "contextlib.contextmanager",
                     "dataclasses.dataclass", "dataclasses.field", "httpx", "time"}
ADDED_HTTP_IMPORTS = {"math", "typing.Final", "typing.NamedTuple", "urllib.parse.urlsplit"}
OBSERVE = "self._availability.observe(url, response.status, started)"
OBSERVER_INIT = "self._availability = AvailabilityObserver()"
# S18-E (PLAN §S18E.11(A)1): the breaker's additions to http.py — its gate is the FIRST statement
# of ``request`` (taken out before hashing: the 73e4d50 pins above stay UNCHANGED), plus two
# module-level names, two imports and three ``HttpClient`` members.
SENT_FIELD = "sent: SentRequest | None = field(default=None, repr=False)"  # RE1 (PLAN §RE1.9)
BREAKER_GATE = "self._quarantine_gate(method, url, category, mutating)"
S18E_HTTP_NAMES = {"AVAIL_BREAKER_ENV", "OriginQuarantined"}
S18E_HTTP_IMPORTS = {"os", "bughunter.security.Decision"}
# S18-E (PLAN §S18E.15.4): + the quarantine_exempt() scope (review round 1).
S18E_HTTP_METHODS = {"arm_availability_breaker", "quarantined_origins", "_quarantine_gate",
                     "quarantine_exempt"}
# BH72 (PLAN §BH72.6): the total time of one request; taken out like the rest, pins UNCHANGED
BH72_LIMIT = "self._max_seconds = config.http_timeout_seconds()"
BH72_START = "_REQUEST.ends = started + self._max_seconds"
BH72_STOP = "_REQUEST.ends = math.inf"
BH72_HTTP_NAMES = {"_REQUEST", "_left", "_check_time", "_BoundedStream", "_BoundedBackend",
                   "_bounded"}
BH72_HTTP_IMPORTS = {"bughunter.config", "collections.abc.Iterable", "httpcore", "socket", "ssl",
                     "threading", "typing.Any"}
# BH72 part B (PLAN §BH72.15): the TLS trust of single origins, given beside the client
BH72_TLS_NAMES = {"_NO_CHECK_TIME", "_PinnedContext", "_trusting", "_ByOrigin", "_by_origin"}
BH72_TLS_IMPORTS = {"bughunter.security.scope.TlsTrust", "ipaddress"}
BH72_TRUSTS = "(a.tls for a in guard.assets) if client is None else ()"


def _expr(source: str) -> ast.expr:
    return ast.parse(source, mode="eval").body


def _dump(node: ast.AST) -> str:
    """``ast.dump``, stable across 3.11–3.14 (3.12+ ``type_params=[]``, 3.13+ hidden empties)."""
    kw: dict[str, Any] = {"show_empty": True} if sys.version_info >= (3, 13) else {}
    return ast.dump(node, **kw).replace(", type_params=[]", "")


def _sha(node: ast.AST) -> str:
    return hashlib.sha256(_dump(node).encode("utf-8")).hexdigest()


def _http_parts(source: str) -> tuple[dict[str, ast.FunctionDef | ast.ClassDef], set[str],
                                      set[str]]:
    defs: dict[str, ast.FunctionDef | ast.ClassDef] = {}
    names: set[str] = set()
    imports: set[str] = set()
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            names.add(node.name)
            defs[node.name] = node
            if isinstance(node, ast.ClassDef) and node.name == "HttpClient":
                for item in node.body:
                    if isinstance(item, ast.FunctionDef):
                        defs[f"HttpClient.{item.name}"] = item
        elif isinstance(node, ast.Assign):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        elif isinstance(node, ast.Import):
            imports |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imports |= {f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names}
    return defs, names, imports


def _stripped_http(source: str) -> dict[str, str]:
    """sha of every base definition of the CURRENT http.py with the two S18-D statements taken
    out (asserted to be exactly where §S18D.3 puts them)."""
    defs, _, _ = _http_parts(source)
    request = copy.deepcopy(defs["HttpClient.request"])
    assert isinstance(request, ast.FunctionDef)
    assert _dump(request.body[-1]) == _dump(ast.parse("return response").body[0])
    assert _dump(request.body[-2]) == _dump(ast.parse(OBSERVE).body[0])
    del request.body[-2]
    # S18-E (PLAN §S18E.11(A)1): the gate is request.body[0]; taken out like the observation.
    assert _dump(request.body[0]) == _dump(ast.parse(BREAKER_GATE).body[0])
    del request.body[0]
    # RE1 (PLAN §RE1.9): ``sent`` is the LAST keyword of the response built in ``request`` and the
    # LAST field of ``HttpResponse``; both taken out, the pins stay UNCHANGED (I814)
    (built,) = [n for n in ast.walk(request) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name) and n.func.id == "HttpResponse"]
    assert built.keywords[-1].arg == "sent" and _dump(built.keywords[-1].value) == _dump(
        _expr("SentRequest(method, url, dict(headers or {}), content)"))
    del built.keywords[-1]
    record = copy.deepcopy(defs["HttpResponse"])
    assert _dump(record.body[-1]) == _dump(ast.parse(SENT_FIELD).body[0])
    del record.body[-1]
    init = copy.deepcopy(defs["HttpClient.__init__"])
    assert isinstance(init, ast.FunctionDef)
    assert _dump(init.body[-1]) == _dump(ast.parse(OBSERVER_INIT).body[0])
    del init.body[-1]
    # BH72 (PLAN §BH72.6): the start just before the ONLY ``try``, the stop its only ``finally``;
    # the limit read just before the client, the client given to ``_bounded``
    (sending,) = [n for n in request.body if isinstance(n, ast.Try)]
    at = request.body.index(sending)
    assert _dump(request.body[at - 1]) == _dump(ast.parse(BH72_START).body[0])
    del request.body[at - 1]
    assert [_dump(n) for n in sending.finalbody] == [_dump(ast.parse(BH72_STOP).body[0])]
    sending.finalbody = []
    (at,) = [i for i, n in enumerate(init.body)
             if _dump(n) == _dump(ast.parse(BH72_LIMIT).body[0])]
    built_client = init.body[at + 1]
    assert isinstance(built_client, ast.Assign) and isinstance(built_client.value, ast.Call)
    # BH72 part B (PLAN §BH72.15): the usual client goes FIRST to ``_by_origin``, whole
    assert _dump(built_client.value.func) == _dump(_expr("_by_origin"))
    assert not built_client.value.keywords
    built_client.value, trusts, wait = built_client.value.args
    assert (_dump(trusts), _dump(wait)) == (_dump(_expr(BH72_TRUSTS)), _dump(_expr("timeout")))
    assert isinstance(built_client.value, ast.Call)
    assert _dump(built_client.value.func) == _dump(_expr("_bounded"))
    (built_client.value,) = built_client.value.args
    del init.body[at]
    out = {name: _sha(defs[name]) for name in HTTP_AST_PINS}
    out["HttpResponse"] = _sha(record)
    out["HttpClient.request"], out["HttpClient.__init__"] = _sha(request), _sha(init)
    return out


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, check=False)
    except OSError:
        return None


def _git_base() -> bool:
    if not (REPO / ".git").exists():
        return False
    known = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    return known is not None and known.returncode == 0


def _show(rel: str) -> str:
    shown = _git("show", f"{BASE}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def test_i629_d_http_py_is_the_base_plus_the_three_additions() -> None:
    source = HTTP_PY.read_text(encoding="utf-8")
    assert _stripped_http(source) == HTTP_AST_PINS
    defs, names, imports = _http_parts(source)
    # S18-E (PLAN §S18E.11(A)1): + exactly the S18-E names, imports and methods.
    assert names == BASE_HTTP_NAMES | ADDED_HTTP_NAMES | S18E_HTTP_NAMES | (
        BH72_HTTP_NAMES | BH72_TLS_NAMES)
    assert imports == BASE_HTTP_IMPORTS | ADDED_HTTP_IMPORTS | S18E_HTTP_IMPORTS | {
        ".base.SentRequest"} | BH72_HTTP_IMPORTS | (  # RE1 (PLAN §RE1.9), BH72 (PLAN §BH72.6)
            BH72_TLS_IMPORTS)
    methods = {n.split(".", 1)[1] for n in defs if n.startswith("HttpClient.")}
    base_methods = {n.split(".", 1)[1] for n in HTTP_AST_PINS if n.startswith("HttpClient.")}
    assert methods == base_methods | {"availability_signals"} | S18E_HTTP_METHODS
    prop = defs["HttpClient.availability_signals"]
    assert isinstance(prop, ast.FunctionDef)
    assert [_dump(d) for d in prop.decorator_list] == [_dump(_expr("property"))]
    users = {}
    for name, node in defs.items():
        if name.startswith("HttpClient."):
            count = sum(isinstance(n, ast.Attribute) and n.attr == "_availability"
                        for n in ast.walk(node))
            if count:
                users[name] = count
    assert users == {"HttpClient.__init__": 1, "HttpClient.request": 1,
                     "HttpClient.availability_signals": 1}


def test_i629_d_pins_match_git_show_of_the_base() -> None:
    if not _git_base():
        pytest.skip("git history unavailable: the ast pins above are the guard")
    defs, names, imports = _http_parts(_show("src/bughunter/tools/http.py"))
    assert {n: _sha(defs[n]) for n in HTTP_AST_PINS} == HTTP_AST_PINS
    assert {n for n in defs if n.startswith("HttpClient.")} == {
        n for n in HTTP_AST_PINS if n.startswith("HttpClient.")}
    assert (names, imports) == (BASE_HTTP_NAMES, BASE_HTTP_IMPORTS)


def test_i629_e_http_py_names_no_escalation_and_the_property_is_read_only(
        monkeypatch: pytest.MonkeyPatch) -> None:
    text = HTTP_PY.read_text(encoding="utf-8")
    assert "escalat" not in text.lower()
    _, _, imports = _http_parts(text)
    assert not any(m.startswith(("bughunter.escalation", "bughunter.orchestrator"))
                   for m in imports)
    rig = Rig()
    feed_client(rig.client, "/slow", 8)
    with rig.client as client:
        pass
    assert client.availability_signals == (("h.test", 8, 8),)  # readable after close()
    with pytest.raises(AttributeError):
        client.availability_signals = ()  # type: ignore[misc]
    assert isinstance(HttpClient.__dict__["availability_signals"], property)
    assert HttpClient.__dict__["availability_signals"].fset is None


def feed_client(client: HttpClient, path: str, n: int) -> None:
    for _ in range(n):
        client.get(f"https://h.test{path}", SCAN)


# === I630 the LOCAL limiter is never a SERVER signal ==========================================

def _limited(status: int) -> tuple[HttpClient, int, list[float], int]:
    """A tiny REAL budget (rps=5) on a FROZEN guard clock, wait mode OFF: 5 sends, 25 local
    refusals, then the guard's time moves on and 5 more sends."""
    guard_now = [1000.0]
    client_now = [0.0]
    sleeps: list[float] = []

    def client_clock() -> float:  # the pacer's own window never fills
        client_now[0] += 1.0
        return client_now[0]

    guard = ScopeGuard([detect_scope_asset("h.test")],
                       ExecutionPolicy(required_user_agent="t", requests_per_second=5),
                       clock=lambda: guard_now[0])
    inner = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(status)),
                         follow_redirects=False)
    client = HttpClient(guard, client=inner, clock=client_clock, sleep=sleeps.append)
    refused = 0
    for _ in range(30):
        try:
            client.get(H, SCAN)
        except ScopeViolation as exc:
            assert exc.decision.reason == "RATE_LIMITED"
            refused += 1
    guard_now[0] += 2.0
    for _ in range(5):
        client.get(H, SCAN)
    return client, refused, sleeps, client.sent_count


def test_i630_a_raised_local_refusals_are_never_samples() -> None:
    client, refused, sleeps, sent = _limited(200)
    assert refused == 25 and sent == 10 and client.rate_limit_waits == 0
    assert client.availability_signals == ()
    server, s_refused, s_sleeps, s_sent = _limited(429)  # (d) CONTRAST
    assert (s_refused, s_sleeps, s_sent, server.rate_limit_waits) == (refused, sleeps, sent, 0)
    assert server.availability_signals == (("h.test", 8, 8),)


class TwoClocks:
    """Guard (wall) and client (monotonic) clocks drifting apart (as tests/test_http_pacing.py):
    ``sleep`` advances the client clock by ``dt`` and the guard's by ``dt / 2``."""

    def __init__(self) -> None:
        self.g, self.c = 1_700_000_000.0, 50.0
        self.sleeps: list[float] = []

    def sleep(self, dt: float) -> None:
        self.sleeps.append(dt)
        self.c += max(0.0, dt)
        self.g += max(0.0, dt) * 0.5


def _desync(status: int) -> tuple[HttpClient, list[float]]:
    clocks = TwoClocks()
    guard = ScopeGuard([detect_scope_asset("example.com")],
                       ExecutionPolicy(required_user_agent="t", requests_per_second=5),
                       clock=lambda: clocks.g)
    for _ in range(guard.limiter.max_events):  # another process filled the shared window
        assert guard.limiter.allow(clocks.g)
    inner = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(status)),
                         follow_redirects=False)
    client = HttpClient(guard, client=inner, clock=lambda: clocks.c, sleep=clocks.sleep)
    with client.rate_limit_waiting(3):
        for _ in range(32):
            assert client.get("https://example.com/", SCAN).status == status
    return client, clocks.sleeps


def test_i630_b_absorbed_s16_waits_are_never_samples() -> None:
    client, sleeps = _desync(200)
    assert client.rate_limit_waits > 0 and client.availability_signals == ()
    server, s_sleeps = _desync(429)  # (d) CONTRAST: no extra wait for a server 429
    assert (server.rate_limit_waits, s_sleeps) == (client.rate_limit_waits, sleeps)
    assert server.availability_signals == (("example.com", 8, 8),)


class SharedClock:
    def __init__(self) -> None:
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        self.sleeps.append(dt)
        self.t += max(0.0, dt)


def _paced(status: int, n: int = 12) -> tuple[HttpClient, list[float], int]:
    fc = SharedClock()
    guard = ScopeGuard([detect_scope_asset("example.com")],
                       ExecutionPolicy(required_user_agent="t", requests_per_second=5),
                       clock=fc.now)
    calls: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(status)

    inner = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False)
    client = HttpClient(guard, client=inner, clock=fc.now, sleep=fc.sleep)
    for _ in range(n):
        assert client.get("https://example.com/", SCAN).status == status
    return client, fc.sleeps, len(calls)


def test_i630_c_pacer_sleeps_are_never_samples() -> None:
    client, sleeps, sent = _paced(200)
    assert sleeps and sent == 12 and client.availability_signals == ()
    server, s_sleeps, s_sent = _paced(429)  # (d) CONTRAST
    assert (s_sleeps, s_sent) == (sleeps, sent)
    assert server.availability_signals == (("example.com", 8, 8),)


# === CLI rig (reproduced from tests/test_escalation_wiring.py, not imported) ==================

@dataclass
class Net:
    """Per-origin behaviour of the fake transport. ``status`` = the status of EVERY response
    (default 200); ``first`` = the status of the origin's FIRST response only (then 200)."""

    status: dict[str, int] = field(default_factory=dict)
    first: dict[str, int] = field(default_factory=dict)
    down: set[str] = field(default_factory=set)
    violation: dict[str, str] = field(default_factory=dict)
    halt: set[str] = field(default_factory=set)
    seeded: bool = False
    hits: list[str] = field(default_factory=list)

    def handle(self, req: httpx.Request) -> httpx.Response:
        origin = f"{req.url.host}:{req.url.port}"
        first = origin not in self.hits
        self.hits.append(origin)
        if origin in self.down:
            raise httpx.ConnectError("refused", request=req)
        if origin in self.violation:
            raise ScopeViolation(Decision(False, self.violation[origin], "x"))  # type: ignore[arg-type]
        if origin in self.halt:
            raise Halt("KILL_SWITCH", "test")
        status = self.status.get(origin, 200)
        if first and origin in self.first:
            status = self.first[origin]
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


def wire(monkeypatch: pytest.MonkeyPatch, net: Net, *,
         limiter: Callable[[], RateLimiter] | None = None) -> list[HttpClient]:
    """Every command's HttpClient is a REAL one on ``net`` (captured, in build order); its
    S16 wait sleeps are no-ops (the fast guard never makes the pacer sleep)."""
    clients: list[HttpClient] = []

    def fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        clients.append(HttpClient(guard, client=httpx.Client(
            transport=httpx.MockTransport(net.handle), follow_redirects=False),
            sleep=lambda dt: None))
        return clients[-1]

    def fast_guard(scope: Any, target: str) -> ScopeGuard:
        return ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                        requests_per_second=1000),
                          limiter=limiter() if limiter is not None else None)

    monkeypatch.setattr(cli, "make_provider", lambda card: _NoBrain())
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


def bl(host: str = HOST_B, path: str = "/cart", param: str | None = "price",
       confidence: object = "medium") -> dict[str, object]:
    return lead("business-logic", host, path, param, signal="bl-param", confidence=confidence)


SSTI_A = lead("ssti", HOST)
IDOR_A = lead("idor", HOST, "/api/users/12", None, signal="idor-objpath", confidence="medium")
NO_AUTO = [IDOR_A, bl(), lead("jwt")]  # idor + advisory + non-pilotable: NO auto-eligible lead
SSTI_CONFIG = {"identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
               "model_hunt_identities": {"alice": [TARGET, f"https://{HOST}"]},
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


_IDS = re.compile(r"\b(?:fd|ep|hy)_[0-9a-f]{24}\b")
_RAW = re.compile(r"[0-9]+_[0-9]+-[0-9a-f]{8}")


def _view(r: AutoResult) -> tuple[object, ...]:
    return (r.probed, [(f.title, f.status) for f in r.findings], dict(r.by_family),
            r.skipped_non_pilotable, r.skipped_out_of_scope, r.skipped_no_config_room,
            r.skipped_unreachable, tuple(r.unreachable), r.skipped_rate_limited,
            r.rate_limit_waits)


def tree() -> tuple[str, ...]:
    root = config.workspace_root()
    if not root.exists():
        return ()
    return tuple(sorted(_RAW.sub("<ev>", p.relative_to(root).as_posix())
                        for p in root.rglob("*")))


def run_cli(argv: list[str], capsys: pytest.CaptureFixture[str],
            autos: list[AutoResult]) -> Run:
    autos.clear()
    capsys.readouterr()  # discard what a build step printed
    code = cli.main(argv)
    cap = capsys.readouterr()
    path = ws() / ESCALATIONS_FILE
    return Run(code, _IDS.sub("<id>", cap.out), _IDS.sub("<id>", cap.err), tree(),
               tuple(_view(r) for r in autos), path.read_bytes() if path.exists() else None)


def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The REAL emitter, with a fixed injected clock."""
    real = emit_mod.emit_auto_escalations

    def wrapper(*a: Any, **k: Any) -> EmitResult | None:
        return real(*a, **k, now=lambda: FIXED_NOW)

    monkeypatch.setattr(esc_pkg, "emit_auto_escalations", wrapper)


def record_emissions(monkeypatch: pytest.MonkeyPatch) -> list[EmitResult | None]:
    results: list[EmitResult | None] = []
    real = emit_mod.emit_auto_escalations

    def recording(*a: Any, **k: Any) -> EmitResult | None:
        results.append(real(*a, **k))
        return results[-1]

    monkeypatch.setattr(emit_mod, "emit_auto_escalations", recording)
    return results


def cli_emitter_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Spy on ``cli._emit_auto_escalations`` (the real one still runs)."""
    calls: list[dict[str, Any]] = []
    real = cli._emit_auto_escalations

    def spy(target: str, **kw: Any) -> None:
        calls.append(kw)
        real(target, **kw)

    monkeypatch.setattr(cli, "_emit_auto_escalations", spy)
    return calls


def twin(build: Callable[[], object], argv: list[str], capsys: pytest.CaptureFixture[str],
         monkeypatch: pytest.MonkeyPatch, autos: list[AutoResult]) -> tuple[Run, Run]:
    """(wired, witness): the scene with the real emitter (fixed clock), then the SAME scene
    rebuilt from scratch with ``emit_auto_escalations`` replaced by ``lambda *a, **k: None``."""
    with monkeypatch.context() as m:
        fixed_clock(m)
        build()
        wired = run_cli(argv, capsys, autos)
    shutil.rmtree(config.workspace_root())
    with monkeypatch.context() as m:
        m.setattr(esc_pkg, "emit_auto_escalations", lambda *a, **k: None)
        build()
        witness = run_cli(argv, capsys, autos)
    return wired, witness


def assert_additive(wired: Run, witness: Run, *, out_line: str | None = None,
                    err_line: str | None = None) -> None:
    """Same code, same AutoResult, same existing lines; at most ONE escalation line, the LAST
    of its stream; same tree apart from escalations.jsonl / .ledger.lock."""
    assert wired.code == witness.code
    assert wired.autos == witness.autos
    assert wired.out == witness.out + (f"{out_line}\n" if out_line else "")
    assert wired.err == witness.err + (f"{err_line}\n" if err_line else "")
    extra = {ESCALATIONS_FILE, LEDGER_LOCK_NAME}
    strip = [p for p in wired.tree if p.rsplit("/", 1)[-1] not in extra]
    assert strip == [p for p in witness.tree if p.rsplit("/", 1)[-1] not in extra]
    assert sum("escalations" in ln for ln in (wired.out + wired.err).splitlines()) <= 1
    if out_line is None and err_line is None:  # no candidate: byte for byte, tree included
        assert wired == witness


def rows(data: bytes | None) -> list[dict[str, Any]]:
    assert data is not None
    return [json.loads(x) for x in data.splitlines()]


def avail_doc(origin: str, hits: int, samples: int, *, target: str = NAME) -> dict[str, Any]:
    subject: dict[str, str | None] = {k: None for k in ("host", "origin", "endpoint_id",
                                                         "lead_key", "finding_id", "identity")}
    subject["origin"] = origin
    key = f"avail:{target}:{origin}"
    return {"schema": "bughunter/escalation@1", "id": record_id(key), "ts": FIXED_TS,
            "reason_code": "RISK_AVAILABILITY_OR_RATE_LIMIT", "family": "RISK",
            "target": target, "subject": subject,
            "trigger": {"source": "http", "raw_ref": f"status-window/30s/{hits}-of-{samples}",
                        "seq": None},
            "ask": ASK[AVAIL], "pending_behavior": "QUARANTINE_ORIGIN", "state": "open",
            "resolution": None, "dedup_key": key}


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


class Fake:
    """A faked model-path function (config vertical, ``run_react``, ``run_validate_*``): ``n``
    GETs to each of ``origins`` through the COMMAND's captured client, then ``then()`` raised
    if given. No model call."""

    def __init__(self, clients: list[HttpClient], origins: tuple[str, ...], *, n: int = 8,
                 then: Callable[[], BaseException] | None = None) -> None:
        self.clients, self.origins, self.n, self.then = clients, origins, n, then

    def __call__(self, *a: object, **kw: object) -> list[Any]:
        http = self.clients[-1]
        for origin in self.origins:
            for i in range(self.n):
                http.get(f"http://{origin}/model/{i}", SCAN)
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
          origins: tuple[str, ...] = (ORIGIN_A,), then: str | None = None,
          ) -> tuple[Callable[[], object], list[str]]:
    """(build, argv) of ``site`` whose traffic gives >= 8 responses to each of ``origins``;
    ``then`` ("abort" / "halt") happens AFTER that traffic (pure passes: on ``ORIGIN_B``)."""
    hosts = [o.split(":")[0] for o in origins]
    fake = Fake(clients, origins, then=THEN[then] if then else None)
    accounts: dict[str, object] | None = None
    if then is not None and site in ("hunt_pure", "validate_pure"):
        assert ORIGIN_B not in origins
        if then == "abort":
            net.violation[ORIGIN_B] = "OUT_OF_SCOPE"
        else:
            net.halt.add(ORIGIN_B)
        hosts_then = [HOST_B]
    else:
        hosts_then = []
    if site == "hunt_pure":  # 6 + 6 requests per host (two ssti probes)
        # GUIDE1 (PLAN §GUIDE1.9): both A leads are ssti so that under the score-descending order
        # a host's two leads keep sorting before the other host's lead (host tie-break) — the
        # spike-on-A-THEN-abort/halt-on-B intent survives the reorder. Request count is unchanged.
        leads = [x for h in hosts for x in (lead("ssti", h), lead("ssti", h, "/search", "q"))]
        leads += [lead("ssti", h) for h in hosts_then]
        argv = ["hunt", TARGET]
    elif site == "validate_pure":  # 2 ssti drafts per host: 12 re-test requests per host
        leads = [x for h in hosts for x in (lead("ssti", h), lead("ssti", h, "/other"))]
        leads += [lead("ssti", h) for h in hosts_then]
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
        net.hits.clear()

    return build, argv


# === I632 CLI wiring: every site of §S18D.6 ====================================================

@pytest.mark.parametrize("site", SITES)
def test_i632_a_spike_records_one_availability_record(
        site: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients)
    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.code == 0 and wired.out.splitlines()[-1] == esc_line(1, 0)
    assert rows(wired.esc) == [avail_doc(ORIGIN_A, 8, 8)]
    assert ("mode=auto-" in wired.out) is (site in AUTO_SITES)
    assert {c.availability_signals for c in clients} == {((ORIGIN_A, 8, 8),)}


@pytest.mark.parametrize("site", SITES)
def test_i632_b_rerun_is_idempotent(site: str, monkeypatch: pytest.MonkeyPatch,
                                   capsys: pytest.CaptureFixture[str],
                                   autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    fixed_clock(monkeypatch)
    build, argv = scene(site, monkeypatch, net, clients)
    build()
    first = run_cli(argv, capsys, autos)
    if site == "validate_pure":  # the first re-test retracted the drafts: re-draft them
        _make_draft(monkeypatch)
    again = run_cli(argv, capsys, autos)
    assert first.out.splitlines()[-1] == esc_line(1, 0)
    assert again.out.splitlines()[-1] == esc_line(0, 1)
    assert again.esc == first.esc and rows(first.esc) == [avail_doc(ORIGIN_A, 8, 8)]


@pytest.mark.parametrize("site", SITES)
def test_i632_c_two_origins_in_spike_two_records(site: str, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str],
                                                autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429, ORIGIN_B: 503})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients, origins=(ORIGIN_A, ORIGIN_B))
    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(2, 0))
    assert rows(wired.esc) == [avail_doc(ORIGIN_A, 8, 8), avail_doc(ORIGIN_B, 8, 8)]


@pytest.mark.parametrize("site", SITES)
def test_i632_d_one_spike_one_healthy_origin(site: str, monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str],
                                            autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_B: 429})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients, origins=(ORIGIN_A, ORIGIN_B))
    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert rows(wired.esc) == [avail_doc(ORIGIN_B, 8, 8)]


@pytest.mark.parametrize("traffic", ["healthy", "below"])
@pytest.mark.parametrize("site", SITES)
def test_i632_e_without_a_signal_byte_for_byte(site: str, traffic: str,
                                              monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str],
                                              autos: list[AutoResult]) -> None:
    net = Net(first={ORIGIN_A: 429}) if traffic == "below" else Net()  # "below" = 1 of >= 8
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients)
    calls = cli_emitter_calls(monkeypatch)
    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness)  # byte for byte: code, lines, AutoResult, tree
    assert wired.esc is None and "escalations" not in wired.out + wired.err
    assert all(c.availability_signals == () for c in clients)
    assert ORIGIN_A in net.hits  # traffic did happen
    if site not in AUTO_SITES:
        assert calls == []  # outside the auto pass: never called without a signal
    else:
        assert all(kw.get("availability", ()) == () for kw in calls)


@pytest.mark.parametrize("site", SITES)
def test_i632_f_abort_after_the_spike_still_records(site: str, monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str],
                                                   autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients, then="abort")
    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.code == witness.code == 1
    assert "aborted: " in wired.err.splitlines()[0]
    assert rows(wired.esc) == [avail_doc(ORIGIN_A, 8, 8)]


def test_i632_f_mixed_abort_inside_the_auto_pass(monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str],
                                                autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429}, violation={ORIGIN_B: "EXCLUDED"})
    clients = wire(monkeypatch, net)
    monkeypatch.setattr(cli, "run_hunt_ssti", Fake(clients, (ORIGIN_A,)))
    leads = [lead("xss", HOST, "/search", "q"), lead("xss", HOST_B, "/search", "q")]
    wired, witness = twin(lambda: write_ws(leads, accounts=SSTI_CONFIG), MODEL_HUNT, capsys,
                          monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.code == 1 and "mode=auto-hunt" in wired.out
    assert rows(wired.esc) == [avail_doc(ORIGIN_A, 8, 8)]


@pytest.mark.parametrize("site", SITES)
def test_i632_g_halt_after_the_spike_records_nothing(site: str, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str],
                                                    autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients, then="halt")
    results = record_emissions(monkeypatch)
    calls = cli_emitter_calls(monkeypatch)
    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness)
    assert wired.code == 14 and wired.esc is None and results == []
    assert calls == [] or site == "validate_pure"  # (its drafting hunt ran the auto pass)
    assert {c.availability_signals for c in clients} == {((ORIGIN_A, 8, 8),)}  # observed


@pytest.mark.parametrize("site", ["vertical_alone", "react"])
def test_i632_h_outside_the_auto_pass_never_account_nor_logic(
        site: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients)
    calls = cli_emitter_calls(monkeypatch)
    wired, _ = twin(build, argv, capsys, monkeypatch, autos)
    assert {r["reason_code"] for r in rows(wired.esc)} == {AVAIL.value}  # idor + bl leads
    assert [set(kw) for kw in calls] == [{"origins", "availability"}] * 2
    assert all(kw["origins"] == () for kw in calls)


def test_i632_i_counts_are_summed_with_the_auto_pass_candidates(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429}, down={ORIGIN_B})
    wire(monkeypatch, net)
    leads = [lead("ssti", HOST), lead("xss", HOST, "/search", "q"), IDOR_A, lead("ssti", HOST_B)]
    wired, witness = twin(lambda: write_ws(leads), ["hunt", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(3, 0))
    assert [r["reason_code"] for r in rows(wired.esc)] == [
        "ACCESS_ENV_OR_SECRET_MISSING", "AUTH_SECOND_ACCOUNT_NEEDED", AVAIL.value]  # LAST
    assert rows(wired.esc)[-1] == avail_doc(ORIGIN_A, 8, 8)


@pytest.mark.parametrize("site", ["react", "validate_model"])
def test_i632_l_store_failure_keeps_code_and_bytes(site: str, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str],
                                                  autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients)

    def corrupt() -> None:
        build()
        (ws() / ESCALATIONS_FILE).write_bytes(b"not json\n")

    wired, witness = twin(corrupt, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness, err_line=NOTE_FAIL.format("StoreError"))
    assert wired.code == 0 and wired.esc == b"not json\n" == witness.esc


def _assert_note_after_the_error_lines(wired: Run, witness: Run, *, hinted: bool) -> None:
    """The abort's existing stderr lines (``error: … aborted: …``, then the LLM hint when
    ``hinted``) come FIRST, then EXACTLY one store-failure note, the LAST stderr line."""
    note = NOTE_FAIL.format("StoreError")
    assert_additive(wired, witness, err_line=note)
    assert wired.code == witness.code == 1
    assert wired.out == witness.out
    assert wired.esc == b"not json\n" == witness.esc
    lines = wired.err.splitlines()
    assert lines[:-1] == witness.err.splitlines() and lines.count(note) == 1
    assert lines[-1] == note and lines.index(note) == len(lines) - 1
    assert "aborted: " in lines[0]
    errors = [i for i, ln in enumerate(lines) if ln.startswith("error: ") and "aborted: " in ln]
    assert errors and max(errors) < lines.index(note)
    if hinted:
        hints = [i for i, ln in enumerate(lines) if "is the LLM endpoint reachable" in ln]
        assert hints and max(errors) < min(hints) and max(hints) < lines.index(note)


@pytest.mark.parametrize("site", SITES)
def test_i632_m_abort_error_lines_precede_the_escalation_note(
        site: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    build, argv = scene(site, monkeypatch, net, clients, then="abort")

    def corrupt() -> None:
        build()
        (ws() / ESCALATIONS_FILE).write_bytes(b"not json\n")

    wired, witness = twin(corrupt, argv, capsys, monkeypatch, autos)
    _assert_note_after_the_error_lines(
        wired, witness, hinted=site in ("mixed", "vertical_alone", "react", "react_goal"))


def test_i632_m_mixed_abort_inside_the_auto_pass_note_is_last(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net(status={ORIGIN_A: 429}, violation={ORIGIN_B: "EXCLUDED"})
    clients = wire(monkeypatch, net)
    monkeypatch.setattr(cli, "run_hunt_ssti", Fake(clients, (ORIGIN_A,)))
    leads = [lead("xss", HOST, "/search", "q"), lead("xss", HOST_B, "/search", "q")]

    def corrupt() -> None:
        write_ws(leads, accounts=SSTI_CONFIG)
        (ws() / ESCALATIONS_FILE).write_bytes(b"not json\n")

    wired, witness = twin(corrupt, MODEL_HUNT, capsys, monkeypatch, autos)
    assert "mode=auto-hunt" in wired.out  # the abort happened INSIDE the auto pass
    _assert_note_after_the_error_lines(wired, witness, hinted=True)


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}


def _is_emit_call(node: ast.AST) -> bool:
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "_emit_auto_escalations")


SIGNALS_EXPR = "http.availability_signals"


def test_i632_j_cli_shape_is_the_frozen_form() -> None:
    tree = ast.parse(CLI_PY.read_text(encoding="utf-8"))
    parents = _parents(tree)
    signals = _dump(_expr(SIGNALS_EXPR))
    per_function: dict[str, int] = {}
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        for node in ast.walk(fn):
            if not (isinstance(node, ast.Attribute) and node.attr == "availability_signals"):
                continue
            assert _dump(node) == signals, fn.name
            per_function[fn.name] = per_function.get(fn.name, 0) + 1
            parent = parents[node]
            if isinstance(parent, ast.keyword):
                assert parent.arg == "availability" and _is_emit_call(parents[parent])
                continue
            assert isinstance(parent, ast.If) and parent.test is node, fn.name
            assert not parent.orelse and len(parent.body) == 1
            body = parent.body[0]
            assert isinstance(body, ast.Expr) and _is_emit_call(body.value)
            assert isinstance(body.value, ast.Call)
            kws = {k.arg: _dump(k.value) for k in body.value.keywords}
            assert kws == {"origins": _dump(_expr("()")), "availability": signals}
    assert per_function == {"_run_pure_autohunt": 2, "_run_pure_autovalidate": 2,
                            "cmd_hunt": 10, "cmd_validate": 4}
    emit_calls = [n for n in ast.walk(tree) if _is_emit_call(n)]
    assert len(emit_calls) == 12
    for call in emit_calls:  # no site forgotten: every call passes the client's signals
        assert isinstance(call, ast.Call)
        found = [k for k in call.keywords if k.arg == "availability"]
        assert len(found) == 1 and _dump(found[0].value) == signals


# === I630 (CLI) a LOCAL RATE_LIMITED skip is never recorded ===================================

def test_i630_cli_local_rate_limited_skip_is_never_recorded(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    net = Net()
    clients = wire(monkeypatch, net, limiter=lambda: switch(left=4))  # 1 check + 3 S16 waits
    leads = [lead("ssti", HOST), lead("xss", HOST, "/search", "q")]
    wired, witness = twin(lambda: write_ws(leads), ["hunt", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness)
    assert wired.autos[0][8] == 1 and wired.autos[0][0] == 1  # skipped_rate_limited, probed
    assert wired.autos[0][9] == 3  # the S16 waits of the skipped lead
    assert net.hits and wired.esc is None and "escalations" not in wired.out + wired.err
    # the ledgers' shared lock exists in BOTH runs: nothing added by an emission
    assert not any(p.endswith(LEDGER_LOCK_NAME) for p in set(wired.tree) - set(witness.tree))
    assert all(c.availability_signals == () for c in clients)


# === I631 the emitter =========================================================================

def test_i631_a_frozen_vectors() -> None:
    (r,), refused = availability_records("demo.example", [("api.demo.example:8443", 8, 2)],
                                         FIXED_TS)
    assert refused == 0
    doc = to_json_dict(r)
    assert doc == avail_doc("api.demo.example:8443", 2, 8, target="demo.example")
    assert doc["dedup_key"] == "avail:demo.example:api.demo.example:8443"
    assert doc["id"] == "esc_d767536864dc7395a984111b"
    assert doc["trigger"] == {"source": "http", "raw_ref": "status-window/30s/2-of-8",
                              "seq": None}
    assert (doc["pending_behavior"], doc["family"]) == ("QUARANTINE_ORIGIN", "RISK")
    assert {k: v for k, v in doc["subject"].items() if v is not None} == {
        "origin": "api.demo.example:8443"}
    assert ASK[AVAIL] == "Autoriser la reprise ou un débit supérieur sur cette origine"
    assert from_json_dict(doc) == r
    for origin, rid in (("api.demo.example", "esc_b5e5de4e2224e7fbbda4b158"),
                        ("[::1]:8080", "esc_1fd0369d9f7f675a26005155")):
        (one,), refused = availability_records(
            "demo.example", [AvailabilitySignal(origin, 8, 2)], FIXED_TS)  # a NamedTuple
        assert (one.id, refused) == (rid, 0)
    for target in ("auth.example", "session.example", "my-token.io", "secret-santa.example"):
        records, refused = availability_records(target, [("api.demo.example", 8, 2)], FIXED_TS)
        assert len(records) == 1 and refused == 0, target


def test_i631_b_duplicates_merged_first_kept_sorted() -> None:
    records, refused = availability_records(
        NAME, [("b.test", 9, 3), ("a.test", 8, 2), ("b.test", 8, 8), ("a.test", 20, 20)],
        FIXED_TS)
    assert refused == 0
    assert [(r.subject.origin, r.trigger.raw_ref) for r in records] == [
        ("a.test", "status-window/30s/2-of-8"), ("b.test", "status-window/30s/3-of-9")]


REFUSED_ITEMS: list[object] = [
    "api.demo.example", ["x.test", 8, 2], None, ("x.test", 8), ("x.test", 8, 2, 0),
    (None, 8, 2), (7, 8, 2), ("a/b", 8, 2), ("u@h", 8, 2), ("h?x", 8, 2), ("", 8, 2),
    ("bücher.example", 8, 2), ("x.test", True, 1), ("x.test", 8, True), ("x.test", 8.0, 2),
    ("x.test", 8, 2.0), ("x.test", "8", 2), ("x.test", 8, 0), ("x.test", 8, 9),
    ("y.test", 10**300, 2), ("z.test", -8, -2)]


def test_i631_c_malformed_items_are_refused_and_counted() -> None:
    records, refused = availability_records(NAME, [*REFUSED_ITEMS, ("ok.test", 8, 2)], FIXED_TS)
    assert [r.subject.origin for r in records] == ["ok.test"]
    assert refused == len(REFUSED_ITEMS)
    assert NETLOC_RE.fullmatch("bücher.example") is None


def test_i631_c_the_emitter_never_rechecks_the_threshold() -> None:
    """§S18D.5 / hyp. 802: the emitter checks the FORM, never the threshold (the observer is
    its ONLY authority): "1 of 1" (under the 8-sample floor) and "1 of 100" (1 % <= 15 %) are
    well-formed, so both are recorded and nothing is refused."""
    records, refused = availability_records(NAME, [("x.test", 1, 1), ("y.test", 100, 1)],
                                            FIXED_TS)
    assert refused == 0 and len(records) == 2
    assert [r.subject.origin for r in records] == ["x.test", "y.test"]
    assert [r.trigger.raw_ref for r in records] == ["status-window/30s/1-of-1",
                                                    "status-window/30s/1-of-100"]
    assert {r.reason_code for r in records} == {AVAIL}


def test_i631_d_cap_is_50_after_sort() -> None:
    assert MAX_AUTO_RECORDS == 50
    origins = [f"h{i:02d}.host-a.test:8080" for i in range(51)]
    records, refused = availability_records(NAME, [(o, 8, 2) for o in reversed(origins)],
                                            FIXED_TS)
    assert [r.subject.origin for r in records] == origins[:50] and refused == 1


def _clock() -> tuple[Callable[[], float], list[float]]:
    calls: list[float] = []

    def clock() -> float:
        calls.append(FIXED_NOW)
        return FIXED_NOW
    return clock, calls


def test_i631_e_no_candidate_no_clock_no_file(tmp_path: Path) -> None:
    clock, calls = _clock()
    assert emit_auto_escalations(tmp_path, NAME, availability=(), now=clock) is None
    assert emit_auto_escalations(tmp_path, NAME, availability=iter(()), now=clock) is None
    assert calls == [] and list(tmp_path.iterdir()) == []


def test_i631_e_alone_and_the_batch_order(tmp_path: Path,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    batches: list[list[EscalationRecord]] = []
    real = emit_mod.upsert_many

    def spy(target_dir: Path, records: Iterable[EscalationRecord]) -> tuple[int, int]:
        batches.append(list(records))
        return real(target_dir, batches[-1])

    monkeypatch.setattr(emit_mod, "upsert_many", spy)
    clock, calls = _clock()
    alone = tmp_path / "alone"
    alone.mkdir()
    res = emit_auto_escalations(alone, NAME, availability=iter([(ORIGIN_A, 8, 2)]), now=clock)
    assert res == EmitResult(1, 0, 0, None) and calls == [FIXED_NOW] and len(batches) == 1
    assert rows((alone / ESCALATIONS_FILE).read_bytes()) == [avail_doc(ORIGIN_A, 2, 8)]
    every = tmp_path / "every"
    every.mkdir()
    res = emit_auto_escalations(every, NAME, origins=[ORIGIN_A], leads=[IDOR_A, bl()],
                                window=True, availability=[(ORIGIN_B, 9, 3)], now=clock)
    assert res == EmitResult(5, 0, 0, None) and len(calls) == 2
    assert [r.reason_code for r in batches[-1]] == [
        ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT, ReasonCode.ACCESS_ENV_OR_SECRET_MISSING,
        ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, AVAIL]
    path = alone / ESCALATIONS_FILE
    os.utime(path, ns=(10**18, 10**18))
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    res = emit_auto_escalations(alone, NAME, availability=[(ORIGIN_A, 8, 8)],
                                now=lambda: FIXED_NOW + 3600)
    assert res == EmitResult(0, 1, 0, None)
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before  # first observation kept


def test_i631_e_injected_failures_report_the_class_name_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    items = [(ORIGIN_A, 8, 2), ("x/y", 8, 2)]  # one refused: skipped == 1

    def boom(path: Path, record: object, *, repair: bool) -> str:
        raise OSError("no space left at /home/someone token=abc")

    with monkeypatch.context() as m:
        m.setattr(store_mod, "append_jsonl", boom)
        res = emit_auto_escalations(tmp_path, NAME, availability=items, now=lambda: FIXED_NOW)
    assert res == EmitResult(0, 0, 1, "OSError") and "token=abc" not in repr(res)
    corrupt = tmp_path / "corrupt"
    corrupt.mkdir()
    (corrupt / ESCALATIONS_FILE).write_bytes(b"not json\n")
    res = emit_auto_escalations(corrupt, NAME, availability=items, now=lambda: FIXED_NOW)
    assert res == EmitResult(0, 0, 1, "StoreError")
    assert (corrupt / ESCALATIONS_FILE).read_bytes() == b"not json\n"
    clean = tmp_path / "clean"
    clean.mkdir()
    res = emit_auto_escalations(clean, NAME, availability=items, now=lambda: math.nan)
    assert res == EmitResult(0, 0, 0, "ValueError") and list(clean.iterdir()) == []


def test_i631_f_the_only_shared_literal() -> None:
    assert f"status-window/{AVAIL_WINDOW_S}s" == AVAIL_RAW_REF_PREFIX


FORBIDDEN_NAMES = {"status_code", "headers", "HttpClient", "HttpResponse", "httpx", "socket",
                   "request", "response", "urlopen"}


def test_i631_g_notebook_never_emits_availability_and_no_server_signal_is_read() -> None:
    top = _top(EMIT_PY)
    assert "availability_records" not in _referenced(top["emit_notebook_escalations"])
    assert not _referenced(top["availability_records"]) & FORBIDDEN_NAMES
    assert "availability_records" in _referenced(top["emit_auto_escalations"])


# === I633 NO action ===========================================================================

def test_i633_a_signalled_origin_is_never_skipped_delayed_nor_refused(
        monkeypatch: pytest.MonkeyPatch) -> None:
    client, sleeps, sent = _paced(429, n=30)
    assert client.availability_signals == (("example.com", 8, 8),)
    with monkeypatch.context() as m:
        noop_observer(m)
        twin_client, twin_sleeps, twin_sent = _paced(429, n=30)
    assert (sent, client.sent_count, sleeps) == (twin_sent, twin_client.sent_count, twin_sleeps)
    assert sent == 30


def test_i633_b_the_auto_pass_is_unchanged_by_the_observer(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    # S18-E (PLAN §S18E.11(A)2): "the observer alone changes nothing" is now the OPT-OUT's
    # property (parity witness); the armed default is covered by tests/test_availability_breaker.
    monkeypatch.setenv("BUGHUNTER_AVAIL_BREAKER", "0")
    net = Net(status={ORIGIN_A: 429})
    clients = wire(monkeypatch, net)
    leads = [lead("ssti", HOST), lead("xss", HOST, "/search", "q"), lead("sqli", HOST, "/i", "id")]
    with monkeypatch.context() as m:
        fixed_clock(m)
        write_ws(leads)
        observed = run_cli(["hunt", TARGET], capsys, autos)
        observed_hits = list(net.hits)
    shutil.rmtree(config.workspace_root())
    net.hits.clear()
    with monkeypatch.context() as m:
        noop_observer(m)
        fixed_clock(m)
        write_ws(leads)
        blind = run_cli(["hunt", TARGET], capsys, autos)
    assert clients[0].availability_signals == ((ORIGIN_A, 8, 8),)
    assert clients[1].availability_signals == ()
    assert observed.autos == blind.autos and observed.code == blind.code == 0
    assert observed_hits == net.hits and len(net.hits) > 8
    assert observed.out == blind.out + f"{esc_line(1, 0)}\n" and observed.err == blind.err


OBSERVER_NAMES = re.compile(
    r"\b(?:availability_signals|AvailabilityObserver|AvailabilitySignal|_availability|"
    r"AVAIL_\w+)\b")


def test_i633_c_nothing_else_in_src_reads_the_signal() -> None:
    found: dict[str, set[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        names = set(OBSERVER_NAMES.findall(path.read_text(encoding="utf-8")))
        if names and rel != "tools/http.py":
            found[rel] = names
    assert found == {"cli.py": {"availability_signals"},
                     "escalation/emit.py": {"AVAIL_RAW_REF_PREFIX"},
                     "escalation/__init__.py": {"AVAIL_RAW_REF_PREFIX"}}
    loaders = []
    for fn in ast.parse(CLI_PY.read_text(encoding="utf-8")).body:
        if isinstance(fn, ast.FunctionDef) and any(
                isinstance(n, ast.Name) and n.id == "load" for n in ast.walk(fn)):
            loaders.append(fn.name)
    assert loaders == ["cmd_escalations"]


# === I634 benign ==============================================================================

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
SEEDS = ("u:pw", "pw@", "AKIAABCDEFGHIJKLMNOP", "hunter2", "password", "token", "eyJhbGciOi",
         "eyJzdWIiOiIxIn0", "c2lnbmF0dXJl", "frag", "s3cr3t", "PHPSESSID", "TOK-", "Bearer",
         "Retry-After", "retry-after", "alice", "corp.example", "/cart", "/orders")


def _segment_fixed_point(value: str) -> bool:
    return all(redact_observation_text(s) == s for s in re.split(r"[:/?#]", value) if s)


def test_i634_seeded_traffic_never_reaches_a_record_nor_a_line(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    # S18-E (PLAN §S18E.11(A)3): replayed under the opt-out (this fake ReAct does not catch the
    # breaker's refusal of its 9th request); the armed benign scene is I651.
    monkeypatch.setenv("BUGHUNTER_AVAIL_BREAKER", "0")
    net = Net(status={ORIGIN_A: 429}, seeded=True)
    clients = wire(monkeypatch, net)
    refusals: list[str] = []
    urls = [f"http://{ORIGIN_A}/cart?token=AKIAABCDEFGHIJKLMNOP&password=hunter2",
            f"http://{ORIGIN_A}/orders/{JWT}", f"http://{ORIGIN_A}/p#frag-s3cr3t"]

    def fake_react(*a: object, **kw: object) -> list[Any]:
        http = clients[-1]
        try:
            http.get(f"http://u:pw@{ORIGIN_A}/x", SCAN)
        except ScopeViolation as exc:
            refusals.append(exc.decision.reason)
        for i in range(9):
            assert http.get(urls[i % 3], SCAN).headers["retry-after"] == "120"
        return []

    monkeypatch.setattr(cli, "run_react", fake_react)
    fixed_clock(monkeypatch)
    write_ws(NO_AUTO)
    run = run_cli(MODEL_HUNT, capsys, autos)
    assert run.code == 0 and refusals and "RATE_LIMITED" not in refusals
    lines = [ln for ln in (run.out + run.err).splitlines() if "escalations" in ln]
    assert lines == [esc_line(1, 0)]
    data = run.esc
    assert data is not None
    for seed in SEEDS:
        assert seed.encode() not in data, seed
        assert all(seed not in ln for ln in lines), seed
    (record,) = load(ws()).values()
    assert to_json_dict(record) == avail_doc(ORIGIN_A, 8, 8)
    assert record.trigger.raw_ref is not None and RAW_REF_RE.fullmatch(record.trigger.raw_ref)
    idents = [record.target, record.dedup_key, record.trigger.raw_ref,
              *(v for v in vars(record.subject).values() if v)]
    assert all(_segment_fixed_point(v) for v in idents), idents
    assert [k for k, v in vars(record.subject).items() if v] == ["origin"]
    assert AvailabilitySignal._fields == ("origin", "samples", "hits")


# === I635 schema @1 unchanged, decoupling =====================================================

def _module_imports(path: Path, package: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                base = package.rsplit(".", node.level - 1)[0]
                module = f"{base}.{module}" if module else base
            found.add(module)
    return found


def test_i635_record_shape_and_decoupling() -> None:
    (r,), _ = availability_records(NAME, [(ORIGIN_A, 8, 2)], FIXED_TS)
    assert r.pending_behavior is DEFAULT_PENDING[AVAIL] is PendingBehavior.QUARANTINE_ORIGIN
    assert r.family is FAMILY_OF[AVAIL] is Family.RISK
    assert r.trigger.source is TriggerSource.http and r.trigger.seq is None
    found = _module_imports(EMIT_PY, "bughunter.escalation")
    assert "httpx" not in found
    assert not any(m.startswith("bughunter.tools.http") for m in found)


def test_i635_record_and_store_are_unchanged_since_the_base() -> None:
    if not _git_base():
        pytest.skip("git history unavailable: I596-I598 are the guard")
    diff = _git("diff", "--quiet", BASE, "--", "src/bughunter/escalation/record.py",
                "src/bughunter/escalation/store.py")
    assert diff is not None and diff.returncode == 0


# === I636 strict regression (TRANCHE pins S18-D, computed on `git show 73e4d50:…`) =============
# Amendment rule of I611 / hyp. 792: a later increment that changes one of these definitions
# AMENDS its pin explicitly (new value + a mention in its own PLAN section).

def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment."""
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


S18D_CLI_PINS = {
    "cmd_notebook": "ad531191dc9c46ffb8a06ce7b594be75505bc9b255577b69817388366d027be7",
    "cmd_escalations": "2591ff271767c10fb00ff1f903b794e7aae556eebd2521ef1f85d5712f78a907",
    # MH1 (PLAN §MH1.8): RECALCULATED LIVE, compensated by I715 (was
    # fdbbd86a85eb9dc4a8e7dd4bdcfbd380a6111a85273091c4955ddf19382582ef at 746662f).
    # BH24 (PLAN §BH24.9): RECALCULATED LIVE, compensated by I743 (was
    # bbf70a50d674a45ff6efe9be234ec88ccf8771b807f4f8a1b58f7089f7215fdc at f5463f8).
    "cmd_report": "65b1772807b97128be81d8011397bf746b7b343ce83d733067e53ed88bcdd406",
    # BH38 (PLAN §BH38.7): RECALCULATED LIVE, compensated by I1023 (was
    # 3f967d0adc24d7e1e3992fcd741f5c725f37857039c34d3db3fd978631f68bfa at e332c80).
    # BH31 (PLAN §BH31.5): RECALCULATED LIVE, compensated by I1033 (was
    # 363b3cf065af8d7d2b736db4f8d9950300d2c1bfe079da0206cad07a866fca5c at 318b596).
    "cmd_recon": "fe6961660731c495cf69b575cbdd12e410af7bde6916d0d29f3d46767f173ba4",
    "cmd_surface": "dc54df8a16e276343b859f153a3f5db6ea46f9d2cc4314be38cc3d6d78bea968",
    # BH73 (PLAN §BH73.13): RECALCULATED LIVE, compensated by I1075-I1085 (was
    # 8b5077fd12e45f688fee85115c118d85465b6f461484c6f40e95b2d4270b0b11 at 1dd6543).
    # BH75 (PLAN §BH75.6): RECALCULATED LIVE, compensated by I1092-I1097 (was
    # 97654957b36ca5b9305003f708954feb272048491d7cef0c64cde321f435111f at d4c20a0).
    "_shared_runtime": "b9bac2be3542141935a5dc615ed1d923e7ae0a207365cf0e9dccf48978384bcf",
    "_build_deps": "fc3301283cebd7fd8a590638f25f2d8dc774ffcb06b71ab1cc886e272113f441",
    # GUIDE1 (PLAN §GUIDE1.7): RECALCULATED LIVE (compensated by I824) — _card_deps now sets
    # operator_context=load_operator_context(config.target_dir(target)) on the RuntimeDeps.
    # BH77 (PLAN §BH77.6): RECALCULATED LIVE, compensated by I1107 — it hands the identity gate to
    # RuntimeDeps (was 0886109a2f2fb734846133ecdd4513551829fe576909896439fc03131e2fc8aa at 734c3b0).
    "_card_deps": "66bd0f87d2b4b1872457cf2ae3c78793797ca582fa7e108ed7d9a8c03d265a70",
    "_collecting_reporter": "a812981ef5d5622f050866db4360f2ea9e3e6a5ef03b7340194e65cf44f3f26f",
    "_outside_window": "c95a4efac5d51850e35f0a03c709da07f275fc4bef0d8bc1f5b4f277f7ab7e2b",
    "_unreachable_reporter": "12d925993c9af586b38f2f5163951a109f47bca30ea18a7172239fcb3ca26744",
    "_load_accounts": "2040d37f41913b5babbdaf7267204a95b13ea8e95fc4dc01dda1a1a9f2a44410",
    # S18-E (PLAN §S18E.11(A)4): RECALCULATED on the S18-E definition (third summary line).
    # MH1 (PLAN §MH1.8): RECALCULATED LIVE, compensated by I715 (was
    # d4a9c1f5cc5b7d37df54750ae3ed8186f73b78270ca9488933d908b09a46db0a at 746662f).
    "_print_auto_summary": "ea06a54e7968c4f2b6d97ec0fe2158a7a029f40555a5e9dd58c012aa15813bf9",
    "_print_auto_drafts": "3fb6b211fba421e901df9d9b6eba896584bd6b817a0dabf9059f4e5977109fe6",
    "_fail": "530ce14109348d77d2515d1b584c7038c82f6aa98a940714a62d77a1d0303464",
}
S18D_EMIT_PINS = {
    "MAX_SCOPE_RECORDS": "63fd84c755093e71818e3b0269f4ad1899a5b81ae5563b17f19161dd30dd3d28",
    "SCOPE_RAW_REF": "674a47ab4b22b7aa22bb18642a1c12cfb2e54511b9fdd1ae9ff134a2f0c76599",
    "MAX_AUTO_RECORDS": "187effa713f65af6159dc11ff9baf8dced44f523a992215b5b0bdc71ae647721",
    "ACCOUNT_CLASSES": "04e2ab2c2c524d3c318f25336966391d9f9ebd5ce320cbe4dc1421f2bff1cd52",
    "LOGIC_CLASSES": "11c03238bcdb9d6c02601c4c340f289ce4703c1c76e534378a51d5304117c995",
    "LOGIC_CONFIDENCES": "286659161fad81b00579b36f526f99848a4b1aa066dd2123ccee780f329758ee",
    "LEADS_RAW_REF": "8c0a6dcf5f2f94a7e09bc6a9bd815ef92350992e63e3376313cc6f41dcd49a8a",
    "POLICY_RAW_REF": "5b9d1c9cda6a2e16de9d753fe3ee6bdfd678eeff1d8374db4e477e17f4ceaa98",
    "HUMAN_ACTOR": "7d16aa876575d48948c925c22b2f0a0a9c21b294cedd7eab8b1270864b475eee",
    "NETLOC_RE": "80069d7a0749919881d7eb5ac49fce8ede325f9c7a1dad83e22bd468ce6122d1",
    "ENDPOINT_ID_RE": "28c9221cbd97f35bc1c742a197f25dd911ac561a2ebdd3e0d28e90ee1fd90d94",
    "ScopeEmit": "40c832767f090b99873676b2dd7bfa34f3597a9e329c70f885a8277d3983f5a9",
    "EmitResult": "a2a6cb46d002f33fadb9ef566a895325458846d036d20ffeb2671e5dd448c6ec",
    "LogicLead": "ca26a55a740247903584841dd9ccf29d7aa967b8eca5645df20d97e1060d5235",
    "_iso_utc": "269d21a29411af0005739b8d17a1f29fec84768996d35e2c54e2aa0de8498cb6",
    "scope_ambiguous_records": "a49e2b28570c13520fda36030fa43dcb9f9cd77e79099038e5cba602a8853a30",
    "emit_scope_ambiguous": "6c8e02d6e1f511ce2bd2246b0890b5849457ed1f239ae665d165e60e5e6b777d",
    "_nonempty": "e4de3ebd8aaa09e8fbc4c0c72a5e8450c3674a0ab1aa130cc9f43071fe90defa",
    "lead_key": "5ff226d7765a0d4afa3dba6b61836c7e9f58f4e86f7eef80b22209c600295b7a",
    "_endpoint_id": "41596d615a2e525afc92e2faf004c155228c438962ff42fd696fdca47a53b3ba",
    "_lead_class": "cc43db129491354387aa795cb49a3e0cfd306b84f4ec53031c8420a2dcb24a07",
    "second_identity_present": "6c353fec1b71ce682cdbf08d75c217052f2f64d629dcb7f9346f77e1ad4aa0c1",
    "account_hosts": "a8b759f0c4744745d50f18d2355b239c57766d0cfbae2d03e656eff3707a95b2",
    "logic_leads": "45cbe93fe0620e3c76c5caf321b91c9250797aceafe2f015afb94a41897c4da3",
    "_unique_strings": "432ff2b612bd37b0247dd0487cae5a0fca059a9a7901b26f4a0cd0db3fd47b00",
    "_capped": "c3e70d0bdf9365857632fcbf2f4a6372c81db84c336171054d686a41f1a954bf",
    "_netloc_records": "5d058581fa6bc87e6c13a4cf47565eda75ea165464ba0ab0f57d8fa5ee6df3ab",
    "policy_records": "7c66007e27acbc6b1541743c6e68b0b880901bf70905f601b8cf6d284c230bf2",
    "access_records": "02c6527a26eb4c9e6646ec22fd70394d5307fbc6bb9d81bd26f3a8bb2f24d1fc",
    "account_records": "c3bad1d2cd80fc9136bed35f644bc834dcf5ca12450af233be2eaba9dbf0c0b3",
    "logic_records": "e7b77d87b7f3c1759922e9c89e530e5021c06679055c7c01ef95d0b0d11bba8b",
    "emit_notebook_escalations":
        "0d1122da01d5fdae6a58458dd7c42cde3a4b9495ff230ffae17e74cb6bcccd9e",
    "human_resolution": "ceb745548ff8e2a347be095ff8c97a9c24fd2e6714798047f2cd38c9f502d0d2",
}
# S18-E (PLAN §S18E.11(A)4): the S18D_CLI_PINS amended since 73e4d50 (compared to the base by
# "differs", never by equality).
# MH1 (PLAN §MH1.8): + cmd_report, per-FILE, compensated by I715.
# GUIDE1 (PLAN §GUIDE1.7): + _card_deps (operator_context wiring) differs from the base now.
# BH38 (PLAN §BH38.7): + cmd_recon, per-FILE, compensated by I1023.
# BH73 (PLAN §BH73.13): + _shared_runtime (its store is the identity gate), compensated by I1075.
S18E_AMENDED = frozenset({"_print_auto_summary", "cmd_report", "_card_deps", "cmd_recon",
                          "_shared_runtime"})
# BH85 (PLAN §BH85.1/§BH85.2): cmd_hunt gains the guarded lanes BETA branch; cli.py gains the
# two module-level names below (the ONLY additions). CLI_NAMES_SHA is RECALCULATED LIVE to the
# set WITH them; the base provenance check adds exactly these two to the 73e4d50 name set.
BH85_CLI_NAMES = frozenset({"_lanes_beta_enabled", "_run_lanes_hunt"})
CLI_NAMES_SHA = "afdf39f97f7827d50de1f716a31283f5f70e1cfe6ad1af5c46e017adc6283886"
# S19 (PLAN §S19.13(1)): CLI_IMPORTS_SHA RECALCULATED on the live cli.py — the free-hunt wiring
# adds the HttpFetch / EmitFinding / hunter_tool_specs imports and drops the now-unused
# tool_specs import; no module-level NAME is added, so CLI_NAMES_SHA above is UNCHANGED (live).
# S19 is the FIRST tranche to diverge cli.py imports from the 73e4d50 base (identical through
# acc3c0d), so the base-provenance check keeps its own exact pin CLI_IMPORTS_SHA_BASE (the
# untouched base value); both remain exact pins — no guard weakened.
# S19-B-BENIGN-POST (PLAN §S19B.9, hyp. 856): RECALCULATED LIVE again — _all_imports does an
# ast.walk, so the SIX lazy escalation-emission imports added inside cmd_hunt (record.ReasonCode /
# Subject / Trigger / TriggerSource / make_record + store.upsert_many — the only names in the
# live↔084e7a9 delta) move the LIVE pin. CLI_IMPORTS_SHA_BASE (base cli.py untouched) + the
# CLI_NAMES_SHA above (no module-level name added) stay IMMOBILE. Was
# 1cf6d936155254baebea4c3fd9c78a3772b27405fb373283951c9f9a1de5ced6 (v1.78.1).
# BH24 (PLAN §BH24.9): RECALCULATED LIVE, compensated by I743 (was
# d86aabec1e47a03ee7a6da662df099045ac2de8054127ea36992b1984c8fb153) — the 2 lazy
# memory.views imports of cmd_report (ast.walk); CLI_NAMES_SHA / CLI_IMPORTS_SHA_BASE IMMOBILE.
# CC1 (PLAN §CC1.8): RECALCULATED LIVE, compensated by I798
# GUIDE1 (PLAN §GUIDE1.7): RECALCULATED LIVE, compensated by I824 — cli.py gains the imports
# load_operator_context (orchestrator.context) + synth_idor_inputs / _identity_labels
# (orchestrator.verticals). No module-level NAME added, so CLI_NAMES_SHA is UNCHANGED; the base
# imports are untouched, so CLI_IMPORTS_SHA_BASE stays its exact pin. Was
# 9a633d9aeacbadc2e068028a449184e8d0dcae870eb8f2d9a7df8806c0cc73ad (v1.89).
# BH73 (PLAN §BH73.7): RECALCULATED LIVE — cli.py gains the import of NO_IDENTITY /
# IdentityOptInError / model_hunt_eyes / resolve_identity_carrier (tools.identity_carrier) and
# drops the now-unused HttpFetch import (the free-hunt eyes are built by model_hunt_eyes). No
# module-level NAME added, so CLI_NAMES_SHA is UNCHANGED; CLI_IMPORTS_SHA_BASE (base untouched)
# stays its exact pin. Was 840613720598af0224ebe00d1de4b642e3967e02f83ed26ab3ad2f8734a95b72.
# BH73 (PLAN §BH73.13): RECALCULATED LIVE for identity_gate + stop_on_withheld (was
# ce3d1a25bab6ba4f5719c4d45e734cd6e8aef7f224b94e2800e04a57f7f61bc3 at 1dd6543); no new NAME.
# BH75 (PLAN §BH75.6): RECALCULATED LIVE for announce_identities + announce_idle_label +
# parse_identities, minus the now-unused Identity (was
# 895be42987ceb248048beb3c2b67032de0efc80694e8b80d36a3f097382f84f4 at d4c20a0); no new NAME,
# CLI_IMPORTS_SHA_BASE untouched.
# BH77 (PLAN §BH77.6): RECALCULATED LIVE for IdentityGate (tools.identity_carrier), compensated by
# I1107 (was 8d11369965f30b250ce920c6e95387099c5ce35a0685ec8747b92cba1bae88a0 at 734c3b0); no new
# NAME, CLI_IMPORTS_SHA_BASE untouched.
# BH85 (PLAN §BH85.2): RECALCULATED LIVE — _run_lanes_hunt adds three lazy imports inside the
# function (bughunter.orchestrator.lanes + autohunt.AUTO_FAMILIES/LEAD_FAMILY_MAP), counted by
# _all_imports' ast.walk. CLI_IMPORTS_SHA_BASE (base 73e4d50 untouched) stays its exact pin.
CLI_IMPORTS_SHA = "ba1016e29619a4455fbba3fb28e35b78609edf1ded81d1f9fe2c0d6bc12d61e9"
CLI_IMPORTS_SHA_BASE = "491f15b968c14a299bc18248f1e815a32add2b3696d0d38cc2b603d77e98dba3"
FROZEN_DIRS = [f"src/bughunter/{d}" for d in (
    "orchestrator", "notebook", "campaign", "runner", "memory", "security", "agents", "mcp",
    "llm", "skills", "eval", "integrations")]
# S18-E (PLAN §S18E.11(A)4): per-FILE exclusions of autohunt.py and scope_guard.py (compensated
# by the d78cf18 pins of I654 in tests/test_availability_breaker.py).
FROZEN_PATHS = [*FROZEN_DIRS, "src/bughunter/tools", ":(exclude)src/bughunter/tools/http.py",
                "src/bughunter/escalation/record.py", "src/bughunter/escalation/store.py",
                "src/bughunter/config.py", "tests/golden", "tests/fixtures",
                # BH85 (PLAN §BH85.2): the NEW lanes package (orchestrator) + lane skills (skills)
                ":(exclude)src/bughunter/orchestrator/lanes",
                ":(exclude)src/bughunter/skills/lanes",
                ":(exclude)src/bughunter/orchestrator/autohunt.py",
                ":(exclude)src/bughunter/security/scope_guard.py",
                # S18-E (PLAN §S18E.15.4): per-FILE exclusion of the csrf restore edit (I659).
                ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
                # S19 (PLAN §S19.13(2)): per-FILE excludes of the model-path toolbelt — the 3 new
                # tools files (under src/bughunter/tools) + tools_registry.py (under orchestrator).
                ":(exclude)src/bughunter/tools/recon/http_fetch.py",
                ":(exclude)src/bughunter/tools/finding_verifier.py",
                ":(exclude)src/bughunter/tools/emit_finding.py",
                ":(exclude)src/bughunter/orchestrator/tools_registry.py",
                # BH73 (PLAN §BH73.7): the NEW identity-carrier module (under src/bughunter/tools)
                ":(exclude)src/bughunter/tools/identity_carrier.py",
                # BH73 (PLAN §BH73.13): per-FILE, compensated by I1082
                ":(exclude)src/bughunter/eval/xbow_solver.py",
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


def _all_imports(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return sorted(out)


def _sha_lines(lines: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def test_i636_tranche_pins_and_no_new_cli_name() -> None:
    cli_src = CLI_PY.read_text(encoding="utf-8")
    cli_now = _definition_hashes(cli_src)
    assert {n: cli_now.get(n) for n in S18D_CLI_PINS} == S18D_CLI_PINS
    assert _sha_lines(sorted(cli_now)) == CLI_NAMES_SHA  # no module-level name added
    assert _sha_lines(_all_imports(cli_src)) == CLI_IMPORTS_SHA  # S19 toolbelt imports, re-pinned
    emit_now = _definition_hashes(EMIT_PY.read_text(encoding="utf-8"))
    assert {n: emit_now.get(n) for n in S18D_EMIT_PINS} == S18D_EMIT_PINS
    assert set(emit_now) - set(S18D_EMIT_PINS) == {
        "emit_auto_escalations", "AVAIL_RAW_REF_PREFIX", "availability_records"}


def test_i636_pins_match_git_show_of_the_base_and_frozen_paths() -> None:
    if not _git_base():
        pytest.skip("git history unavailable: the content pins above are the guard")
    cli_src = _show("src/bughunter/cli.py")
    cli_base = _definition_hashes(cli_src)
    # S18-E (PLAN §S18E.11(A)4): equality for the pins NOT amended; the amended ones DIFFER.
    kept = {n: v for n, v in S18D_CLI_PINS.items() if n not in S18E_AMENDED}
    assert {n: cli_base[n] for n in kept} == kept
    assert all(cli_base[n] != S18D_CLI_PINS[n] for n in S18E_AMENDED)  # never stale
    assert set(S18D_CLI_PINS) >= S18E_AMENDED
    # BH85 (PLAN §BH85.2): the live name set is the base set + exactly the two new names.
    assert set(cli_base).isdisjoint(BH85_CLI_NAMES)
    assert _sha_lines(sorted(set(cli_base) | BH85_CLI_NAMES)) == CLI_NAMES_SHA
    # S19 (PLAN §S19.13(1)): the base's imports are UNTOUCHED (491f15b…) — the live divergence is
    # exactly the toolbelt re-pin above; this provenance check keeps the base's own exact pin.
    assert _sha_lines(_all_imports(cli_src)) == CLI_IMPORTS_SHA_BASE
    emit_base = _definition_hashes(_show("src/bughunter/escalation/emit.py"))
    assert set(emit_base) == set(S18D_EMIT_PINS) | {"emit_auto_escalations"}
    assert {n: emit_base[n] for n in S18D_EMIT_PINS} == S18D_EMIT_PINS
    # S18-E (PLAN §S18E.11(A)4): autohunt.py is pinned by I611 (amended) and I654 instead.
    # S18-E (PLAN §S18E.15.4): csrf_probe.py excluded per FILE (pinned by I659 instead).
    # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
    for paths in (["src/bughunter/tools/vuln", ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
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
                   ],
                  FROZEN_PATHS):
        diff = _git("diff", "--quiet", BASE, "--", *paths)
        assert diff is not None and diff.returncode == 0, paths


# === I637 docs ================================================================================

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
# S18-E (PLAN §S18E.11(A)5): SHARED_2 carries the §S18E.10(1) replacement; SHARED_2_BASE undoes
# it FIRST, then the 3 replacements of §S18D.8(1).
S18E_SHARED_AFTER = ("(hunt/validate : pic de réponses 429/503 du serveur sur une origine ; "
                     "bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la "
                     "fin de la commande).")
S18E_SHARED_BEFORE = ("(hunt/validate : pic de réponses 429/503 du serveur sur une origine, "
                      "enregistré seulement, sans action automatique).")
# The §S18C.8 text it replaces: the 3 replacements of §S18D.8(1), reversed.
SHARED_2_BASE = (SHARED_2.replace(S18E_SHARED_AFTER, S18E_SHARED_BEFORE)
                 .replace("six situations", "cinq situations")
                 .replace("(notebook/hunt : lead business-logic advisory), "
                          "`SCOPE_AUTOMATION_POLICY_CONFLICT`",
                          "(notebook/hunt : lead business-logic advisory) et "
                          "`SCOPE_AUTOMATION_POLICY_CONFLICT`")
                 .replace("horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` "
                          "(hunt/validate : pic de réponses 429/503 du serveur sur une "
                          "origine, enregistré seulement, sans action automatique).",
                          "horaire de `scope.json`).")
                 .replace("pic de 403,", "pic de 429/403/503,"))
SEVEN = ("bh", "bh-recon", "bh-notebook", "bh-hunt", "bh-validate", "bh-report",
         "bh-escalations")
README_OLD = ("cinq situations dans `escalations.jsonl` avec un `reason_code`",
              "`SCOPE_AUTOMATION_POLICY_CONFLICT`) ;")
README_NEW = ("six situations dans `escalations.jsonl` avec un `reason_code`",
              "`SCOPE_AUTOMATION_POLICY_CONFLICT`, `RISK_AVAILABILITY_OR_RATE_LIMIT`) ;")
# S18-E (PLAN §S18E.11(A)5): the file-specific S18-E edits (§S18E.10(2)(3)(4)) as (after, before)
# couples, undone (each present EXACTLY once) before comparing to the base.
S18E_DOC_EDITS: dict[str, tuple[tuple[str, str], ...]] = {
    "bh-hunt": (
        ("- S'il y en a une : `auto-hunt: availability breaker skipped_quarantined=…`.\n", ""),
        ("Au-delà de 15 % de 429/503 sur au moins 8 réponses d'une même origine (fenêtre de "
         "30 s), bughunter met cette origine en quarantaine jusqu'à la fin de la commande et "
         "saute les leads restants vers elle (`skipped_quarantined`) ; sous ce seuil, bughunter "
         "ne réagit à aucun 429/503, et ce résumé n'en compte aucun.",
         "bughunter ne réagit à aucun 429/503, et ce résumé n'en compte aucun."),
    ),
    "bh-validate": (
        ("avec éventuellement `auto-validate: rate_limit waits=… skipped_rate_limited=…` puis "
         "`auto-validate: availability breaker skipped_quarantined=…`. Ces compteurs "
         "`rate_limit` mesurent le pacing **local** de bughunter, pas des 429/503 du serveur ; "
         "`skipped_quarantined` compte les findings non re-testés (laissés en brouillon) parce "
         "que leur origine a dépassé 15 % de 429/503 sur au moins 8 réponses (quarantaine "
         "jusqu'à la fin de la commande).",
         "avec éventuellement `auto-validate: rate_limit waits=… skipped_rate_limited=…`. Ces "
         "compteurs `rate_limit` mesurent le pacing **local** de bughunter, pas des 429/503 du "
         "serveur."),
    ),
}


def _escalation_paragraphs(name: str) -> list[str]:
    text = (COMMANDS / f"{name}.md").read_text(encoding="utf-8")
    block = text[text.index("## Escalade humaine\n"):]
    return [p.strip("\n") for p in block.split("\n\n")[1:] if p.strip()]


def test_i637_the_shared_paragraph_and_the_readme_bullet() -> None:
    first = {name: tuple(_escalation_paragraphs(name)[:2]) for name in SEVEN}
    assert len(set(first.values())) == 1
    assert first["bh"][1] == SHARED_2
    for path in (REPO / ".claude").rglob("*"):
        if path.is_file():
            assert "pic de 429/403/503" not in path.read_text(encoding="utf-8"), path
    readme = (REPO / ".claude" / "README.md").read_text(encoding="utf-8")
    (bullet,) = [ln for ln in readme.splitlines() if ln.startswith(
        "- **Escalades enregistrées, jamais décidées à la place de l'humain.**")]
    assert all(new in bullet for new in README_NEW)
    assert not any(old in readme for old in README_OLD)
    hunt = (COMMANDS / "bh-hunt.md").read_text(encoding="utf-8")
    assert "bughunter ne réagit à aucun 429/503" in hunt


def test_i637_only_the_frozen_doc_lines_changed_since_the_base() -> None:
    if not _git_base():
        pytest.skip("git history unavailable: the paragraph checks above are the guard")
    for name in SEVEN:
        rel = f".claude/commands/{name}.md"
        now = (REPO / rel).read_text(encoding="utf-8")
        # S18-E (PLAN §S18E.11(A)5): undo this file's own S18-E edits first (each exactly once).
        for after, before in S18E_DOC_EDITS.get(name, ()):
            assert now.count(after) == 1, (name, after)
            now = now.replace(after, before)
        assert now.count(SHARED_2) == 1, name
        assert now.replace(SHARED_2, SHARED_2_BASE) == _show(rel), name
    readme = (REPO / ".claude" / "README.md").read_text(encoding="utf-8")
    for old, new in zip(README_OLD, README_NEW, strict=True):
        assert readme.count(new) == 1
        readme = readme.replace(new, old)
    assert readme == _show(".claude/README.md")
    # T1.10 (PLAN §T1.10(E)): README.md compensated by I688 (exact block)
    diff = _git("diff", "--quiet", BASE, "--", "packaging",
                # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
                ":(exclude)packaging/systemd/README.md")
    assert diff is not None and diff.returncode == 0
