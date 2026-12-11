"""S4-2 — per-target hourly request cap (PLAN « Incrément S4 » §S4.4.2, §S4.4.5, I65).

* ``HourlyCap``: a SLIDING window persisted under ``state/.runner/reqcap/<t>.json``, shared by
  every process (two objects on one file = two processes; a new object = a restart), exact
  (the N+1-th request in 3600 s is refused, at +3600 s it is allowed again), all-or-nothing,
  atomic (a failed ``os.replace`` leaves the old state), fail closed (unreadable ⇒
  ``ValueError``), lock on the SIBLING ``.lock`` file, nothing created by a read.
* The guard consumes it LAST in ``check_url`` (after every refusal: a refusal never counts) ⇒
  ``HOURLY_CAP`` ⇒ ``HttpClient`` raises ``Halt(RATE_CAP)`` before sending/counting.
* Recon: no check BETWEEN two tools of one dispatch; ``ceil(rate × duration)`` charged after
  each tool (even a failing one); the asset's margin is checked once before its dispatch.
* End to end (``campaign resume --unattended``): the cap reached mid-subtask ⇒ exit 15
  ``paused``, the item untouched (no attempt lost), exactly ``limit`` requests sent; +3600 s ⇒
  the campaign goes on; attended commands never build a cap (no ``reqcap`` file).

Hermetic: frozen clocks, ``tmp_path`` only, placeholder hosts, sockets refused.
"""

from __future__ import annotations

import json
import math
import os
import threading
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from _unattended_rig import CARD, FROZEN, HOST, Clock, make_rig, no_network, runner_files
from bughunter import cli, config
from bughunter.campaign import WorkItem
from bughunter.campaign import engine as engine_mod
from bughunter.campaign.engine import next_pick_is_recon
from bughunter.orchestrator import recon_pipeline
from bughunter.security import (
    ExecutionPolicy,
    Halt,
    HaltSource,
    HourlyCap,
    KillSwitch,
    RateLimiter,
    ScopeGuard,
    capstore,
    detect_scope_asset,
    hourly_cap_path,
)
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from no_network(monkeypatch)


def cap(tmp_path: Path, clock: Clock, limit: int = 3, **kw: Any) -> HourlyCap:
    return HourlyCap(hourly_cap_path(tmp_path / "state", "t"), limit=limit, clock=clock, **kw)


def events(path: Path) -> list[float]:
    data = json.loads(path.read_text(encoding="utf-8"))
    assert sorted(data) == ["events", "v"] and data["v"] == 1
    return list(data["events"])


# --- the primitive -----------------------------------------------------------------------------

def test_path_layout_and_construction_touches_nothing(tmp_path: Path) -> None:
    path = hourly_cap_path(tmp_path / "state", "shop.example")
    assert path == tmp_path / "state" / ".runner" / "reqcap" / "shop.example.json"
    c = HourlyCap(path, limit=5, clock=Clock())
    assert c.headroom() == 5 and c.next_free_ts(5) == FROZEN
    assert not (tmp_path / "state").exists()               # reads create nothing


def test_two_processes_share_one_count_and_a_restart_sees_it(tmp_path: Path) -> None:
    clock = Clock()
    a, b = cap(tmp_path, clock), cap(tmp_path, clock)      # two processes, one file
    assert [a.try_consume(), b.try_consume(), a.try_consume()] == [True, True, True]
    assert b.try_consume() is False and a.headroom() == 0 == b.headroom()
    assert cap(tmp_path, clock).try_consume() is False      # a restart sees the events


def test_the_window_slides_exactly(tmp_path: Path) -> None:
    clock = Clock()
    c = cap(tmp_path, clock, limit=2)
    assert c.try_consume()
    clock.advance(1800)
    assert c.try_consume() and not c.try_consume()
    assert c.next_free_ts() == FROZEN + 3600
    clock.now = FROZEN + 3600 - 0.001
    assert c.try_consume() is False and c.headroom() == 0
    clock.now = FROZEN + 3600                               # the first event left the hour
    assert c.headroom() == 1 and c.try_consume() and not c.try_consume()
    assert c.next_free_ts() == FROZEN + 1800 + 3600


def test_a_refused_consumption_writes_nothing_and_is_all_or_nothing(tmp_path: Path) -> None:
    clock = Clock()
    c = cap(tmp_path, clock, limit=3)
    assert c.try_consume(2)
    before = c.path.read_bytes()
    assert c.try_consume(2) is False                        # 2 + 2 > 3: nothing taken
    assert c.path.read_bytes() == before and c.headroom() == 1
    assert c.try_consume(1) and c.headroom() == 0


def test_charge_is_never_refused_and_next_free_ts_accounts_for_it(tmp_path: Path) -> None:
    clock = Clock()
    c = cap(tmp_path, clock, limit=3)
    assert c.try_consume()
    clock.advance(10)
    c.charge(5)                                             # beyond the limit: still booked
    assert len(events(c.path)) == 6 and c.headroom() == 0
    assert c.next_free_ts(1) == FROZEN + 10 + 3600          # 4 of the 5 charged must leave
    c.charge(0)                                             # a no-op, no write
    with pytest.raises(ValueError):
        c.next_free_ts(4)                                   # more than the cap can ever give


@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "1"])
def test_bad_counts_are_refused(tmp_path: Path, bad: Any) -> None:
    c = cap(tmp_path, Clock())
    with pytest.raises(ValueError):
        c.try_consume(bad)
    with pytest.raises(ValueError):
        HourlyCap(c.path, limit=bad, clock=Clock())
    assert not c.path.exists()


@pytest.mark.parametrize("window", [0, -5, math.inf, math.nan, True])
def test_bad_windows_are_refused(tmp_path: Path, window: Any) -> None:
    with pytest.raises(ValueError):
        HourlyCap(tmp_path / "x.json", limit=1, window_s=window)


# Adversarial file contents: every one is UNREADABLE (fail closed), never "empty".
_BAD_FILES: list[bytes] = [
    b"", b"\x00\xff", b"not json", b"[]", b"null", b'{"v":1}', b'{"events":[]}',
    b'{"v":2,"events":[]}', b'{"v":1,"events":{}}', b'{"v":1,"events":["1"]}',
    b'{"v":1,"events":[true]}', b'{"v":1,"events":[NaN]}', b'{"v":1,"events":[Infinity]}',
    b'{"v":1,"events":[],"extra":1}', b'{"v":"1","events":[]}', b"[" * 5000,
]


@pytest.mark.parametrize("raw", _BAD_FILES)
def test_an_unreadable_file_fails_closed_on_every_operation(tmp_path: Path, raw: bytes) -> None:
    c = cap(tmp_path, Clock())
    c.path.parent.mkdir(parents=True)
    c.path.write_bytes(raw)
    for op in (c.headroom, c.try_consume, lambda: c.charge(1), c.next_free_ts):
        with pytest.raises(ValueError):
            op()
    assert c.path.read_bytes() == raw                       # never "repaired" to empty


def test_a_directory_in_place_of_the_file_fails_closed(tmp_path: Path) -> None:
    c = cap(tmp_path, Clock())
    c.path.mkdir(parents=True)
    with pytest.raises(ValueError):
        c.headroom()


def test_a_failed_replace_keeps_the_old_state(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    c = cap(tmp_path, Clock(), limit=5)
    assert c.try_consume(2)
    before = c.path.read_bytes()

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(os, "replace", boom)
        with pytest.raises(OSError):
            c.try_consume(1)
        with pytest.raises(OSError):
            c.charge(3)
    assert c.path.read_bytes() == before and c.headroom() == 3
    assert sorted(p.name for p in c.path.parent.iterdir()) == ["t.json", "t.lock"]  # no tmp


def test_writes_hold_the_sibling_lock_around_the_read(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    c = cap(tmp_path, Clock())
    log: list[str] = []
    real_locked, real_read = capstore.locked, capstore.read_json

    def locked(path: Path) -> Any:
        log.append(f"lock {path.name}")
        return real_locked(path)

    def read(path: Path) -> object | None:
        log.append(f"read {path.name}")
        return real_read(path)

    monkeypatch.setattr(capstore, "locked", locked)
    monkeypatch.setattr(capstore, "read_json", read)
    assert c.try_consume()
    c.charge(2)
    assert log == ["lock t.lock", "read t.json", "lock t.lock", "read t.json"]
    log.clear()
    assert c.headroom() == 0                                # a read takes no lock
    assert log == ["read t.json"]


def test_concurrent_writers_never_exceed_the_limit(tmp_path: Path) -> None:
    # flock is per open file description: threads with their own descriptor exclude each other
    clock = Clock()
    wins: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        c = cap(tmp_path, clock, limit=40)
        for _ in range(20):
            ok = c.try_consume()
            with lock:
                wins.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert wins.count(True) == 40 and len(events(cap(tmp_path, clock).path)) == 40


# --- the guard ---------------------------------------------------------------------------------

def guard(tmp_path: Path, hourly: HourlyCap | None, *, rate: int = 10**6) -> ScopeGuard:
    return ScopeGuard(
        [detect_scope_asset(HOST)],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=rate,
                        url_exclusions=["/admin"]),
        clock=Clock(), limiter=RateLimiter(max_events=rate, window_s=1.0),
        halts=HaltSource(kill=KillSwitch((tmp_path / "KILL",)), hourly=hourly))


@pytest.mark.parametrize("url", [
    "https://other.example/x", f"https://{HOST}/admin/x", f"https://{HOST}/logout",
    "not a url",
])
def test_a_refused_request_never_counts(tmp_path: Path, url: str) -> None:
    c = cap(tmp_path, Clock(), limit=1)
    d = guard(tmp_path, c).check_url(url, "AUTHENTICATED_TESTING")
    assert not d.allow and d.reason != "HOURLY_CAP"
    assert c.headroom() == 1 and not c.path.exists()


def test_the_cap_is_consumed_last_after_the_rate_limiter(tmp_path: Path) -> None:
    c = cap(tmp_path, Clock(), limit=5)
    g = guard(tmp_path, c, rate=1)
    assert g.check_url(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING").allow
    d = g.check_url(f"https://{HOST}/c/2", "AUTHENTICATED_TESTING")
    assert d.reason == "RATE_LIMITED" and c.headroom() == 4  # the limiter refused: not counted


def test_a_kill_consumes_nothing(tmp_path: Path) -> None:
    c = cap(tmp_path, Clock(), limit=5)
    (tmp_path / "KILL").write_text("", encoding="utf-8")
    assert guard(tmp_path, c).check_url(f"https://{HOST}/c/1",
                                        "AUTHENTICATED_TESTING").reason == "KILL_SWITCH"
    assert c.headroom() == 5


def test_the_n_plus_1th_request_is_a_halt_and_nothing_is_sent(tmp_path: Path) -> None:
    c = cap(tmp_path, Clock(), limit=2)
    g = guard(tmp_path, c)
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={})

    http = HttpClient(g, client=httpx.Client(transport=httpx.MockTransport(answer)))
    http.get(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING")
    http.get(f"https://{HOST}/c/2", "AUTHENTICATED_TESTING")
    d = g.check_url(f"https://{HOST}/c/3", "AUTHENTICATED_TESTING")
    assert (d.allow, d.reason) == (False, "HOURLY_CAP") and g.is_halt(d)
    with pytest.raises(Halt) as info:
        http.get(f"https://{HOST}/c/3", "AUTHENTICATED_TESTING")
    assert info.value.kind == "RATE_CAP"
    assert len(seen) == 2 and http.sent_count == 2


def test_an_unreadable_cap_is_a_halt_in_the_guard(tmp_path: Path) -> None:
    c = cap(tmp_path, Clock())
    c.path.parent.mkdir(parents=True)
    c.path.write_bytes(b"garbage")
    d = guard(tmp_path, c).check_url(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING")
    assert (d.allow, d.reason) == (False, "HOURLY_CAP") and "unreadable" in d.detail


def test_check_launch_and_membership_never_consume(tmp_path: Path) -> None:
    c = cap(tmp_path, Clock(), limit=1)
    g = guard(tmp_path, c)
    assert g.check_launch("ACTIVE_SCANNING").allow and g.check_halt().allow
    assert g.covers_url(f"https://{HOST}/c/1") and g.check_host(HOST).allow
    assert c.headroom() == 1 and not c.path.exists()


def test_the_attended_guard_has_no_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    scope_file = config.scope_path(HOST)
    scope_file.parent.mkdir(parents=True)
    scope_file.write_text(json.dumps({"assets": [HOST]}), encoding="utf-8")
    g = config.build_guard(config.resolve_scope(HOST, create=False), HOST)
    assert g.halts is not None and g.halts.hourly is None and g.halts.meter is None


# --- recon: no check between tools, charged after each -----------------------------------------

class TimedRunner:
    def __init__(self, clock: Clock, seconds: list[float], fail_on: int | None = None) -> None:
        self.clock, self.seconds, self.fail_on = clock, seconds, fail_on
        self.runs: list[str] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0) -> CommandResult:
        self.runs.append(argv[0])
        self.clock.advance(self.seconds[len(self.runs) - 1])
        if self.fail_on == len(self.runs):
            raise TimeoutError("tool timed out")
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


def test_recon_is_charged_after_each_tool_and_never_checked_between(tmp_path: Path) -> None:
    clock = Clock()
    c = cap(tmp_path, clock, limit=10)
    g = guard(tmp_path, c)
    runner = TimedRunner(clock, [1.5, 0.2, 3.0, 0.0])
    gated = recon_pipeline._GuardedRunner(runner, g, 5, monotonic=clock)
    for tool in ("subfinder", "httpx", "katana", "gau"):
        gated.run([tool])
    # ceil(5 × 1.5) + ceil(5 × 0.2) + ceil(5 × 3.0) + 0 = 8 + 1 + 15 = 24 > 10: every tool ran
    assert runner.runs == ["subfinder", "httpx", "katana", "gau"]
    assert len(events(c.path)) == 24 and c.headroom() == 0


def test_a_failing_tool_is_charged_too(tmp_path: Path) -> None:
    clock = Clock()
    c = cap(tmp_path, clock, limit=100)
    gated = recon_pipeline._GuardedRunner(TimedRunner(clock, [2.0], fail_on=1),
                                          guard(tmp_path, c), 3, monotonic=clock)
    with pytest.raises(TimeoutError):
        gated.run(["katana"])
    assert len(events(c.path)) == 6


def test_an_unreadable_cap_after_a_tool_halts_the_recon(tmp_path: Path) -> None:
    clock = Clock()
    c = cap(tmp_path, clock)
    c.path.parent.mkdir(parents=True)
    c.path.write_bytes(b"{")
    gated = recon_pipeline._GuardedRunner(TimedRunner(clock, [1.0]), guard(tmp_path, c), 3,
                                          monotonic=clock)
    with pytest.raises(Halt) as info:
        gated.run(["katana"])
    assert info.value.kind == "RATE_CAP"


class RaisingRunner:
    """Takes ``seconds`` (so the charge is NOT zero and really hits the cap), then raises."""

    def __init__(self, exc: BaseException, clock: Clock, seconds: float = 2.0) -> None:
        self.exc, self.clock, self.seconds = exc, clock, seconds

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0) -> CommandResult:
        self.clock.advance(self.seconds)
        raise self.exc


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), Halt("KILL_SWITCH", "x"),
                                 Halt("STOP_REQUESTED"), TimeoutError("slow")])
def test_a_failing_charge_never_masks_the_tools_exception(
    tmp_path: Path, exc: BaseException
) -> None:
    clock = Clock()
    c = cap(tmp_path, clock)
    c.path.parent.mkdir(parents=True)
    c.path.write_bytes(b"{")                                # the charge will fail
    gated = recon_pipeline._GuardedRunner(RaisingRunner(exc, clock), guard(tmp_path, c), 3,
                                          monotonic=clock)
    with pytest.raises(BaseException) as info:
        gated.run(["katana"])
    assert info.value is exc                                # the in-flight one, unchanged
    assert c.path.read_bytes() == b"{"                      # the (failed) charge was attempted


def test_a_keyboard_interrupt_mid_tool_is_still_charged(tmp_path: Path) -> None:
    clock = Clock()
    c = cap(tmp_path, clock, limit=100)
    runner = TimedRunner(clock, [2.0])

    def interrupted(argv: list[str], **kw: Any) -> CommandResult:
        TimedRunner.run(runner, argv, **kw)
        raise KeyboardInterrupt

    runner.run = interrupted  # type: ignore[method-assign]
    gated = recon_pipeline._GuardedRunner(runner, guard(tmp_path, c), 4, monotonic=clock)
    with pytest.raises(KeyboardInterrupt):
        gated.run(["katana"])
    assert len(events(c.path)) == 8


def test_duration_is_monotonic_timestamps_are_the_caps(tmp_path: Path) -> None:
    # small, distinct clocks: a duration taken on the wrong clock is a bounded, visible error
    cap_clock, mono = Clock(1000.0), Clock(50.0)
    c = cap(tmp_path, cap_clock, limit=100)
    runner = TimedRunner(mono, [2.5])                       # the tool lasts 2.5 s (monotonic)
    cap_clock.now = 900.0                                   # the wall clock jumps backwards
    recon_pipeline._GuardedRunner(runner, guard(tmp_path, c), 2, monotonic=mono).run(["gau"])
    assert events(c.path) == [900.0] * 5                    # ceil(2 × 2.5), cap-clock stamps


def test_the_default_duration_clock_is_time_monotonic(monkeypatch: pytest.MonkeyPatch) -> None:
    import time as time_mod
    monkeypatch.setattr(time_mod, "monotonic", lambda: 123.0)
    assert recon_pipeline._monotonic() == 123.0


def test_attended_recon_charges_nothing(tmp_path: Path) -> None:
    clock = Clock()
    g = guard(tmp_path, None)
    runner = TimedRunner(clock, [5.0])
    recon_pipeline._GuardedRunner(runner, g, 5).run(["katana"])
    assert runner.runs == ["katana"] and not (tmp_path / "state").exists()


# --- end to end: campaign resume --unattended ---------------------------------------------------

def test_the_cap_reached_mid_subtask_pauses_15_and_loses_no_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    cfg = rig.config(dispatch_reserve=1, recon_reserve=1, target={"requests_per_hour": 2})
    capsys.readouterr()
    assert rig.unattended(cfg=cfg) == 15
    out = capsys.readouterr().out
    assert "exit=15" in out and "hourly request cap" in out
    assert len(rig.target.seen) == 2                       # EXACT: the 3rd was never sent
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 15, 1)
    (item,) = rig.items()
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    reqcap = rig.state / ".runner" / "reqcap" / f"{HOST}.json"
    assert len(events(reqcap)) == 2
    assert cli.main(["campaign", "status", HOST]) == 0
    assert "last stop: hourly request cap" in capsys.readouterr().out
    # still inside the hour: the pre-flight refuses (15) and writes nothing
    before = rig.tree()
    assert rig.unattended(cfg=cfg) == 15 and rig.tree() == before
    rig.clock.advance(3600)                                # the hour slid: allowed again
    assert rig.unattended(cfg=cfg) == 15
    assert len(rig.target.seen) == 4                       # two more, then the cap again


def test_headroom_below_the_dispatch_reserve_halts_before_the_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    cfg = rig.config(dispatch_reserve=5, recon_reserve=5, target={"requests_per_hour": 5})
    # 1 place used by "another process" right after the pre-flight saw 5 free: the dispatch
    # check (before the iteration counter moves) halts, nothing is consumed.
    _charge_after_preflight(rig, monkeypatch, 1, 5)
    assert rig.unattended(cfg=cfg) == 15
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 15, 0)
    assert rig.target.seen == [] and rig.brain.requests == []


def _charge_after_preflight(rig: Any, monkeypatch: pytest.MonkeyPatch, n: int,
                            limit: int) -> None:
    real = cli._unattended_preflight

    def preflight(u: Any, scope: Any, target: str) -> None:
        real(u, scope, target)                             # sees enough headroom
        HourlyCap(hourly_cap_path(rig.state, HOST), limit=limit, clock=rig.clock).charge(n)

    monkeypatch.setattr(cli, "_unattended_preflight", preflight)


def test_preflight_requires_the_recon_reserve_when_a_recon_is_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # headroom between dispatch_reserve and recon_reserve, the next pick a recon: 15 in
    # pre-flight, NOTHING written (no lock, no CardUse) — no relaunch spam
    rig = make_rig(tmp_path, monkeypatch, rps="5")
    rig.ready_to_recon()
    cfg = rig.config(dispatch_reserve=5, recon_reserve=50, target={"requests_per_hour": 60})
    HourlyCap(hourly_cap_path(rig.state, HOST), limit=60, clock=rig.clock).charge(20)
    before = rig.tree()
    capsys.readouterr()
    for _ in range(3):
        assert rig.unattended(cfg=cfg) == 15
    assert rig.tree() == before                            # campaign_cards.jsonl included
    assert "unattended pre-flight; nothing written" in capsys.readouterr().err
    assert rig.recon.runs == [] and rig.signals == []


def test_preflight_uses_the_dispatch_reserve_when_a_hunt_is_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    cfg = rig.config(dispatch_reserve=5, recon_reserve=50, target={"requests_per_hour": 60})
    HourlyCap(hourly_cap_path(rig.state, HOST), limit=60, clock=rig.clock).charge(20)
    assert rig.unattended(cfg=cfg) in (0, 11) and rig.target.seen   # 40 >= 5: it runs


def test_recon_reserve_is_checked_before_the_assets_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch, rps="5")
    rig.ready_to_recon()
    cfg = rig.config(dispatch_reserve=5, recon_reserve=50, target={"requests_per_hour": 60})
    _charge_after_preflight(rig, monkeypatch, 20, 60)      # 40 free >= 5 but < 50
    assert rig.unattended(cfg=cfg) == 15
    meta = rig.meta()
    assert (meta.last_exit, meta.iterations) == (15, 0)    # halted BEFORE the counter moved
    assert rig.recon.runs == []
    (asset,) = rig.items()
    assert (asset.status, asset.attempts) == ("to_recon", 0)


def test_recon_reserve_fallback_in_the_recon_call_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without the dispatch-boundary peek, the asset's recon still checks its margin ONCE,
    # before any tool: no launch, no RECON_FAILED, the asset untouched.
    rig = make_rig(tmp_path, monkeypatch, rps="5")
    rig.ready_to_recon()
    monkeypatch.setattr(cli, "_unattended_halt_check", lambda g, u, s: lambda: None)
    cfg = rig.config(dispatch_reserve=5, recon_reserve=50, target={"requests_per_hour": 60})
    _charge_after_preflight(rig, monkeypatch, 20, 60)
    assert rig.unattended(cfg=cfg) == 15
    assert rig.recon.runs == []
    (asset,) = rig.items()
    assert (asset.status, asset.attempts, asset.feedback) == ("to_recon", 0, ())


def test_unattended_recon_charges_each_tool_and_runs_them_all(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch, rps="5", recon_seconds=3.0)
    rig.ready_to_recon()
    cfg = rig.config(dispatch_reserve=5, recon_reserve=10, target={"requests_per_hour": 20})
    assert rig.unattended(cfg=cfg) == 10                   # recon done, then before_hunt
    # S6-2 (hyp. 395): a DOMAIN asset feeds httpx only (no subfinder / gau)
    assert [r[0] for r in rig.recon.runs] == ["httpx", "katana"]
    # 2 tools × ceil(5 rps × 3 s) = 30 > 20: the overshoot is bounded by ONE asset's recon
    assert len(events(rig.state / ".runner" / "reqcap" / f"{HOST}.json")) == 30


def test_attended_campaign_creates_no_cap_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    assert cli.main(["--model", CARD, "campaign", "resume", HOST]) in (0, 11)
    assert rig.target.seen and runner_files(rig.state) == []
    assert all(h is None for _, h in rig.guards)


# --- the next-pick peek agrees with the engine's own selection -----------------------------

def _item(wid: str, kind: str, status: str, approved_by: str | None) -> WorkItem:
    if kind == "asset":
        return WorkItem(id=wid, ts="", campaign_id="cp_x", kind="asset", key=HOST,
                        ref_id=HOST, family=None, status=status,  # type: ignore[arg-type]
                        approved_by=approved_by, source="scope")
    return WorkItem(id=wid, ts="", campaign_id="cp_x", kind="endpoint",
                    key=f"idor|ep_{wid}", ref_id=f"ep_{wid}", family="idor",
                    status=status, approved_by=approved_by,  # type: ignore[arg-type]
                    source="config")


def _engine_select(items: list[WorkItem]) -> WorkItem | None:
    """``_Engine.select`` itself, on a stub carrying only what selection reads (no
    vertical: nothing is mutating)."""
    stub = types.SimpleNamespace(verticals={}, recon_ready=engine_mod._Engine.recon_ready)
    stub.mutating = lambda item: engine_mod._Engine.mutating(stub, item)  # type: ignore[arg-type]
    stub.validate_ready = lambda item: engine_mod._Engine.validate_ready(  # type: ignore[arg-type]
        stub, item)
    return engine_mod._Engine.select(stub, items)  # type: ignore[arg-type]


@pytest.mark.parametrize("items", [
    [_item("wi_1", "asset", "to_recon", "scope")],
    [_item("wi_1", "asset", "to_recon", None), _item("wi_2", "endpoint", "to_hunt", "human")],
    [_item("wi_1", "endpoint", "to_validate", None), _item("wi_2", "endpoint", "to_hunt", "ck_1")],
    [],
], ids=["approved-recon", "unapproved-recon-beside-approved-hunt", "validate-and-hunt", "empty"])
def test_next_pick_is_recon_agrees_with_the_engines_selection(items: list[WorkItem]) -> None:
    pick = _engine_select(items)
    expected = pick is not None and pick.kind == "asset" and pick.status == "to_recon"
    assert next_pick_is_recon(items) is expected
