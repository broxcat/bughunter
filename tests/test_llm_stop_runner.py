"""S4-9c — the LLM stop and the unattended runner (PLAN §S4.18.3 « Runner », I104).

* PURE plan: a stopped target is launched for an approved recon only; ``on_exit(19)`` =
  progress, ``locked_backoff_s``, ``llm_stopped``, no suspension; ``llm_resumed`` only once the
  stop is lifted;
* supervisor (scripted launcher): a global ``KILL_LLM`` never stops the runner, no relaunch
  loop, no ``HALT``, nothing about the target in a notification, ``runner.json`` format
  unchanged (a pre-S4-9 one is read as it is);
* ``runner status``: the ``llm_stop`` line and keys only while engaged; ``campaign status``;
* END TO END: the real supervisor, its real ``PopenSpawner`` and REAL child processes
  (``tests/_llm_stop_child.py``: the real CLI, a scripted model and target).

Hermetic: injected clock and sleep, ``tmp_path`` state, sockets refused (in the child too).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

from _campaign_fakes import SpyGuard
from _runner_rig import (
    FakeClock,
    Rig,
    SpyNotifier,
    make_campaign,
    no_network,
    no_popen,
    tree,
)
from _runner_rig import make_rig as make_runner_rig
from _unattended_rig import CARD, HOST, URig, make_rig
from bughunter import cli
from bughunter.campaign import DEFAULT_GATES, CampaignStore, admit_asset
from bughunter.runner import load_runner_config
from bughunter.runner.config import parse_runner_config
from bughunter.runner.events import EVENT_TYPES, SEVERITY, Event
from bughunter.runner.notify import PAYLOAD_KEYS
from bughunter.runner.plan import (
    SUSPENSIONS,
    CampaignView,
    Snapshot,
    TargetState,
    on_exit,
    plan_tick,
)
from bughunter.runner.state import load_runner_state
from bughunter.runner.supervisor import PopenSpawner, RunnerDeps, run_runner
from bughunter.runner.views import read_view
from bughunter.security import (
    CostMeter,
    StopFlag,
    TokenMeter,
    cost_meter_path,
    token_meter_path,
)
from bughunter.security import halt as halt_mod

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
NOW = 1_700_000_000.0
POLL = 10.0
K = 12


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    no_network(monkeypatch)
    if "child" not in request.fixturenames:
        no_popen(monkeypatch)


# === the pure plan ============================================================================

def cfg(targets: tuple[str, ...] = ("a.example",), **over: Any) -> Any:
    return parse_runner_config({
        "version": 1, "runner_label": "r", "dispatch_reserve": 6, "recon_reserve": 30,
        "locked_backoff_s": 77, "error_backoff_s": [10],
        "targets": [{"target": t, "model": "c.yaml"} for t in targets], **over},
        source=Path("/etc/runner.yaml"))


def view(target: str = "a.example", **over: Any) -> CampaignView:
    return replace(CampaignView(
        target=target, campaign_id="cp_1", state="paused", last_exit=None, iterations=3,
        max_iterations=200, gates=DEFAULT_GATES, pending=None, needs_human=0, confirmed=1,
        readable=True, fingerprint="fp-1"), **over)


def snap(names: tuple[str, ...] = ("a.example",), **over: Any) -> Snapshot:
    return replace(Snapshot(
        now=NOW, views={t: view(t) for t in names}, targets={t: TargetState() for t in names},
        running=frozenset(), kill=None, halted=None, stop=False,
        headroom={t: 1200 for t in names}, in_window={t: True for t in names},
        budget_ok=True), **over)


STOPPED = frozenset({"a.example"})


def test_a_stopped_target_without_recon_is_not_launched() -> None:
    plan = plan_tick(cfg(), snap(llm_stop=STOPPED))
    assert (plan.spawn, plan.events, plan.write_halt) == ((), (), False)
    assert plan.targets["a.example"] == TargetState()           # nothing remembered
    assert plan_tick(cfg(), snap()).spawn == ("a.example",)


def test_a_stopped_target_with_an_approved_recon_is_launched() -> None:
    views = {"a.example": view(recon_next=True)}
    plan = plan_tick(cfg(), snap(llm_stop=STOPPED, views=views))
    assert plan.spawn == ("a.example",) and plan.events == ()


def test_the_stop_is_per_target() -> None:
    names = ("a.example", "b.example")
    assert plan_tick(cfg(names), snap(names, llm_stop=STOPPED)).spawn == ("b.example",)


@pytest.mark.parametrize("over", [
    {"target_kill": STOPPED}, {"kill": "/s/KILL"}, {"halted": "/s/HALT"}, {"stop": True},
    {"headroom": {"a.example": 29}}, {"in_window": {"a.example": False}},
    {"targets": {"a.example": TargetState(suspended="errors")}},
    {"targets": {"a.example": TargetState(next_eligible_ts=NOW + 1)}}])
def test_the_stop_relaxes_no_other_rule(over: dict[str, Any]) -> None:
    base = {"views": {"a.example": view(recon_next=True)}, "llm_stop": STOPPED}
    assert plan_tick(cfg(), snap(**{**base, **over})).spawn == ()


@pytest.mark.parametrize("gating", ["campaign", "per_gate"])
def test_a_decided_checkpoint_relaunches_nothing_under_the_stop(gating: str) -> None:
    waiting = TargetState(last_exit=10, wait_fingerprint="fp-0")     # a human decided since
    views = {"a.example": view(gating=gating, dispatchable=True)}
    over: dict[str, Any] = {"targets": {"a.example": waiting}, "views": views}
    stopped = plan_tick(cfg(), snap(llm_stop=STOPPED, **over))
    assert stopped.spawn == () and stopped.targets["a.example"] == waiting
    lifted = plan_tick(cfg(), snap(**over))
    assert lifted.spawn == ("a.example",)
    assert [e.event for e in lifted.events] == ["checkpoint_decided"]


def test_a_per_gate_target_with_blocked_work_stays_resumable() -> None:
    """Documented residual: its pendings are not notified, and its fingerprint is NOT
    remembered (that would consume the human's action)."""
    views = {"a.example": view(pending=("ck_1", "after_recon", 2), gating="per_gate",
                               dispatchable=True)}
    stopped = plan_tick(cfg(), snap(llm_stop=STOPPED, views=views))
    assert (stopped.spawn, stopped.events) == ((), ())
    assert stopped.targets["a.example"].wait_fingerprint is None
    assert plan_tick(cfg(), snap(views=views)).spawn == ("a.example",)


def test_llm_resumed_is_said_once_and_only_off_the_stop() -> None:
    targets = {"a.example": TargetState(last_exit=19)}
    views = {"a.example": view(recon_next=True)}
    under = plan_tick(cfg(), snap(targets=targets, views=views, llm_stop=STOPPED))
    assert under.spawn == ("a.example",) and under.events == ()      # a recon, not a resumption
    off = plan_tick(cfg(), snap(targets=targets))
    assert off.spawn == ("a.example",)
    assert off.events == (Event("llm_resumed", NOW, target="a.example", campaign_id="cp_1"),)
    for code in (None, 14, 16, 20):
        plan = plan_tick(cfg(), snap(targets={"a.example": TargetState(last_exit=code)}))
        assert plan.events == ()
    for code, event in ((15, "rate_cap_resumed"), (17, "window_resumed")):   # unchanged
        plan = plan_tick(cfg(), snap(targets={"a.example": TargetState(last_exit=code)},
                                     views=views, llm_stop=STOPPED))
        assert [e.event for e in plan.events] == [event]


def test_on_exit_19_is_progress_with_a_backoff_and_one_event() -> None:
    st = TargetState(consecutive_errors=2, wait_fingerprint="fp-0", last_run_ts=5.0)
    new, events = on_exit(cfg(), "a.example", 19, view(), st, NOW)
    assert new == TargetState(last_exit=19, consecutive_errors=0, next_eligible_ts=NOW + 77,
                              wait_fingerprint="fp-0", last_run_ts=5.0)
    assert events == (Event("llm_stopped", NOW, target="a.example", campaign_id="cp_1", exit=19),)
    assert events[0].level == "warn" and SEVERITY["llm_resumed"] == "info"
    assert {"llm_stopped", "llm_resumed"} <= EVENT_TYPES


def test_a_19_never_waits_on_the_campaign_fingerprint() -> None:
    """Unlike 10/11/12: the lift alone resumes it (no campaign change is needed)."""
    targets = {"a.example": TargetState(last_exit=19, wait_fingerprint="fp-1")}
    assert plan_tick(cfg(), snap(targets=targets)).spawn == ("a.example",)


def test_the_backoff_ends_exactly() -> None:
    st, _ = on_exit(cfg(), "a.example", 19, view(), TargetState(), NOW)
    targets = {"a.example": st}
    assert plan_tick(cfg(), snap(now=NOW + 76.9, targets=targets)).spawn == ()
    assert plan_tick(cfg(), snap(now=NOW + 77, targets=targets)).spawn == ("a.example",)


def test_the_persisted_and_notified_formats_are_unchanged() -> None:
    assert sorted(asdict(TargetState())) == [
        "consecutive_errors", "kill_noted", "last_exit", "last_run_ts", "next_eligible_ts",
        "suspended", "wait_fingerprint"]
    assert PAYLOAD_KEYS == ("v", "event", "severity", "ts", "runner", "alias", "campaign_id",
                            "checkpoint_id", "gate", "counts", "exit")
    assert frozenset({"errors", "usage", "cap_state", "journal"}) == SUSPENSIONS


# === the supervisor, scripted launcher ==========================================================

@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return make_runner_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 11, {}))


def approve_recon(rig: Rig, target: str) -> None:
    """A human-approved asset waiting for its recon (the test plays the human)."""
    store = CampaignStore(rig.state / f"bughunter_{target}")
    meta = store.load_meta()
    assert meta is not None
    guard = SpyGuard((target, f"*.{target}"), [])
    with store.lock():
        admitted = admit_asset(store, guard, meta, target, source="scope",
                               approved_by="scope")
    assert admitted.item is not None, admitted
    assert read_view(target).recon_next


def test_a_global_llm_stop_keeps_the_runner_alive(rig: Rig) -> None:
    for name in ("a.example", "b.example"):
        make_campaign(rig.state, name)
    approve_recon(rig, "b.example")
    assert cli.main(["runner", "kill", "--llm"]) == 0
    rig.spawner.script = lambda t, n: (1.0, 10, {})
    rig.stop_after(K * POLL)
    assert run_runner(rig.config(["a.example", "b.example"]), rig.deps()) == 0   # never 14
    assert rig.views.count("a.example") >= K                    # it kept ticking
    assert rig.spawner.launches("a.example") == 0 < rig.spawner.launches("b.example")
    assert "kill_engaged" not in rig.event_names()
    assert not (rig.runner_dir() / "HALT").exists()
    assert (rig.runner_dir() / "KILL_LLM").is_file()             # never lifted by the runner
    assert rig.runner_json()["targets"]["a.example"] == asdict(TargetState())


def test_a_target_llm_stop_only_holds_that_target(rig: Rig) -> None:
    for name in ("a.example", "b.example"):
        make_campaign(rig.state, name)
    assert cli.main(["runner", "kill", "--llm", "--target", "a.example"]) == 0
    rig.stop_after(3 * POLL)
    assert run_runner(rig.config(["a.example", "b.example"]), rig.deps()) == 0
    assert rig.spawner.launches("a.example") == 0 and rig.spawner.launches("b.example") == 1


def test_the_environment_flag_is_seen_by_the_runner(rig: Rig, monkeypatch: pytest.MonkeyPatch
                                                    ) -> None:
    make_campaign(rig.state, "a.example")
    flag = rig.tmp / "ops" / "NO_LLM"
    monkeypatch.setenv(halt_mod.LLM_KILL_FILE_ENV, str(flag))
    flag.parent.mkdir()
    flag.write_text("", encoding="utf-8")
    rig.stop_after(3 * POLL)
    assert run_runner(rig.config(), rig.deps()) == 0 and rig.spawner.launches() == 0


def test_a_kill_still_stops_the_runner_under_the_llm_stop(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    assert cli.main(["runner", "kill", "--llm"]) == cli.main(["runner", "kill"]) == 0
    assert run_runner(rig.config(), rig.deps()) == 14 and rig.spawner.launches() == 0


def test_no_relaunch_after_a_19_until_the_lift_then_exactly_one(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    rig.spawner.script = lambda t, n: (1.0, 19 if n == 0 else 11, {})

    def hook(total: float) -> None:
        if total == 1.0:                                         # during the first child
            assert cli.main(["runner", "kill", "--llm"]) == 0
        if total == 40 * POLL:                                   # far past the backoff
            assert rig.spawner.launches() == 1
            assert cli.main(["runner", "unkill", "--llm"]) == 0
        if total >= 60 * POLL:
            rig.flags[-1].request_stop()

    rig.sleep.hook = hook
    sent: list[bool] = []
    rig.notifier.on_send = lambda p: sent.append(
        "llm_stopped" in rig.event_names()) if p["event"] == "llm_stopped" else None
    assert run_runner(rig.config(), rig.deps()) == 0
    assert rig.spawner.launches() == 2
    names = rig.event_names()
    assert names.count("llm_stopped") == names.count("llm_resumed") == 1
    assert names.index("llm_stopped") < names.index("llm_resumed")
    assert "child_error" not in names and "target_suspended" not in names
    assert sent == [True]                                        # journaled BEFORE the notice
    assert not (rig.runner_dir() / "HALT").exists()
    st = rig.runner_json()["targets"]["a.example"]
    assert (st["last_exit"], st["suspended"], st["consecutive_errors"]) == (11, None, 0)


def test_a_flag_only_the_child_sees_is_bounded_by_the_backoff(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    rig.spawner.script = lambda t, n: (1.0, 19, {})
    rig.stop_after(60 * POLL)                                    # 600 s
    assert run_runner(rig.config(locked_backoff_s=120), rig.deps()) == 0
    assert 2 <= rig.spawner.launches() <= 600 // 120 + 1
    starts = [c.end for c in rig.spawner.children]
    assert all(b is not None and a is not None and b - a >= 120
               for a, b in zip(starts, starts[1:], strict=False))
    st = rig.runner_json()["targets"]["a.example"]
    assert (st["suspended"], st["consecutive_errors"]) == (None, 0)
    assert not (rig.runner_dir() / "HALT").exists()


def test_the_notifications_carry_nothing_about_the_target_nor_the_flag(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    rig.spawner.script = lambda t, n: (1.0, 19, {})
    rig.stop_after(20 * POLL)
    assert run_runner(rig.config(), rig.deps()) == 0
    sent = [p for p in rig.notifier.payloads if str(p["event"]).startswith("llm_")]
    assert {p["event"] for p in sent} == {"llm_stopped", "llm_resumed"}
    for payload in sent:
        assert set(payload) == set(PAYLOAD_KEYS) and payload["alias"] == "t1"
        assert payload["counts"] is None
        assert "a.example" not in json.dumps(payload) and "KILL" not in json.dumps(payload)
    (stopped, *_), (resumed, *_) = ([p for p in sent if p["event"] == e]
                                    for e in ("llm_stopped", "llm_resumed"))
    assert (stopped["exit"], stopped["severity"], resumed["severity"]) == (19, "warn", "info")


def test_a_recon_launched_under_the_stop_is_not_a_resumption(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    approve_recon(rig, "a.example")
    assert cli.main(["runner", "kill", "--llm", "--target", "a.example"]) == 0
    rig.spawner.script = lambda t, n: (1.0, 19, {})
    rig.stop_after(30 * POLL)
    assert run_runner(rig.config(), rig.deps()) == 0
    assert rig.spawner.launches() >= 2                           # the recon is still pending here
    assert "llm_resumed" not in rig.event_names()


PRE_S4_9 = """{
 "heartbeat_ts": 1699999990.0, "label": "vps-test", "memory_halt": false,
 "notified": ["ck:ck_1"], "pid": 7, "running": [], "started_ts": 1699990000.0,
 "targets": {
  "a.example": {"consecutive_errors": 0, "kill_noted": false, "last_exit": 1,
   "last_run_ts": 1699999000.0, "next_eligible_ts": 0.0, "suspended": "errors",
   "wait_fingerprint": null},
  "b.example": {"consecutive_errors": 1, "kill_noted": true, "last_exit": 15,
   "last_run_ts": 1699999100.0, "next_eligible_ts": 1699999500.0, "suspended": null,
   "wait_fingerprint": "fp"}},
 "v": 1
}
"""


def test_a_pre_s4_9_runner_json_is_read_as_it_is(rig: Rig) -> None:
    for name in ("a.example", "b.example"):
        make_campaign(rig.state, name)
    rig.runner_dir().mkdir(parents=True)
    (rig.runner_dir() / "runner.json").write_text(PRE_S4_9, encoding="utf-8")
    loaded = load_runner_state(rig.state)
    assert loaded is not None and loaded.to_record() == json.loads(PRE_S4_9)
    assert loaded.targets["a.example"].suspended == "errors"
    assert cli.main(["runner", "kill", "--llm"]) == 0
    rig.stop_after(2 * POLL)
    assert run_runner(rig.config(["a.example", "b.example"]), rig.deps()) == 0
    after = rig.runner_json()
    assert after["targets"]["a.example"]["suspended"] == "errors"      # nothing forgotten
    assert "ck:ck_1" in after["notified"] and rig.spawner.launches() == 0
    assert set(after) == set(json.loads(PRE_S4_9))


def test_the_supervisor_only_lstats_the_llm_flags(rig: Rig, monkeypatch: pytest.MonkeyPatch
                                                  ) -> None:
    make_campaign(rig.state, "a.example")
    seen: list[str] = []
    real = os.lstat

    def lstat(path: Any, *a: Any, **k: Any) -> os.stat_result:
        if str(path).endswith("KILL_LLM"):
            seen.append(os.fspath(path))
        return real(path, *a, **k)

    monkeypatch.setattr(os, "lstat", lstat)
    rig.stop_after(3 * POLL)
    assert run_runner(rig.config(), rig.deps()) == 0
    # every tick, global then target, never cached
    each = [str(rig.state / ".runner" / "KILL_LLM"),
            str(rig.state / "bughunter_a.example" / "KILL_LLM")]
    assert seen == each * 3 and len(seen) == 6
    assert not any(p.name == "KILL_LLM" for p in rig.state.rglob("*"))


# === runner status / campaign status ==============================================================

def status(rig: Rig, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
           *extra: str) -> str:
    monkeypatch.setattr(cli, "_runner_now", rig.clock)
    path = rig.config(["a.example", "b.example"]).source
    capsys.readouterr()
    assert cli.main(["runner", "status", "--config", str(path), *extra]) == 0
    return capsys.readouterr().out


def test_status_shows_the_stop_only_while_engaged(
    rig: Rig, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("a.example", "b.example"):
        make_campaign(rig.state, name)
    plain, plain_json = (status(rig, capsys, monkeypatch, *x) for x in ((), ("--json",)))
    assert "LLM" not in plain and "llm" not in plain_json
    assert cli.main(["runner", "kill", "--llm", "--target", "b.example"]) == 0
    before = tree(rig.state)
    out = status(rig, capsys, monkeypatch)
    data = json.loads(status(rig, capsys, monkeypatch, "--json"))
    assert "target LLM stop engaged" in out and "  LLM stop:" not in out
    assert "llm_stop" not in data and "llm_stop" not in data["targets"][0]
    assert data["targets"][1]["llm_stop"] == str(rig.state / "bughunter_b.example" / "KILL_LLM")
    assert data["targets"][1]["kill"] is None
    assert tree(rig.state) == before                              # read-only
    assert cli.main(["runner", "kill", "--llm"]) == 0
    out = status(rig, capsys, monkeypatch)
    data = json.loads(status(rig, capsys, monkeypatch, "--json"))
    flag = rig.state / ".runner" / "KILL_LLM"
    assert (f"  LLM stop: {flag} (recon only; a human lifts it: `bughunter runner unkill --llm`)"
            "\n") in out
    assert data["llm_stop"] == str(flag) and data["kill"] is None
    assert "  kill-switch: not engaged\n" in out and "budget: not halted" in out
    assert "llm_stop" not in data["targets"][0]                   # its OWN flag only
    for argv in (["--llm"], ["--llm", "--target", "b.example"]):
        assert cli.main(["runner", "unkill", *argv]) == 0
    assert status(rig, capsys, monkeypatch) == plain              # byte-identical again
    assert status(rig, capsys, monkeypatch, "--json") == plain_json


def test_status_shows_the_environment_flag(rig: Rig, capsys: pytest.CaptureFixture[str],
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    make_campaign(rig.state, "a.example")
    flag = rig.tmp / "NO_LLM"
    flag.write_text("", encoding="utf-8")
    monkeypatch.setenv(halt_mod.LLM_KILL_FILE_ENV, str(flag))
    assert f"  LLM stop: {flag} (" in status(rig, capsys, monkeypatch)
    assert json.loads(status(rig, capsys, monkeypatch, "--json"))["llm_stop"] == str(flag)


def test_status_shows_the_last_exit_19(rig: Rig, capsys: pytest.CaptureFixture[str],
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    make_campaign(rig.state, "a.example")
    rig.spawner.script = lambda t, n: (1.0, 19, {})
    rig.stop_after(2 * POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    out = status(rig, capsys, monkeypatch)
    assert "last_exit=19" in out and "waiting on a human" not in out and "suspended" not in out
    (a, _) = json.loads(status(rig, capsys, monkeypatch, "--json"))["targets"]
    assert (a["runner_last_exit"], a["suspended"], a["waiting_on_human"]) == (19, None, False)
    assert cli.main(["runner", "review", "--config",
                     str(rig.config(["a.example"]).source)]) == 0
    assert "nothing waits for a human" in capsys.readouterr().out


# === end to end: real supervisor, real PopenSpawner, real children ==============================

@dataclass
class Children:
    """Starts the REAL argv of the runner with the test child's entry point; the fake sleep
    waits for every live child (so a tick always sees its exit), then advances the clock."""

    rig: URig
    out: Path
    env: dict[str, str] = field(default_factory=dict)
    procs: list[subprocess.Popen[bytes]] = field(default_factory=list)
    flags: list[StopFlag] = field(default_factory=list)
    hook: Callable[[float], None] | None = None
    total: float = 0.0
    clock: FakeClock = field(default_factory=FakeClock)
    notifier: SpyNotifier = field(default_factory=SpyNotifier)

    def popen(self, argv: Sequence[str], *, env: Mapping[str, str], stdin: int,
              close_fds: bool) -> subprocess.Popen[bytes]:
        assert list(argv[:3]) == [sys.executable, "-m", "bughunter"]
        log = (self.out.parent / "child.log").open("ab")
        with log:
            proc = subprocess.Popen(
                [sys.executable, "-B", str(TESTS / "_llm_stop_child.py"), *argv[3:]],
                env={**env, "PYTHONPATH": os.pathsep.join([str(SRC), str(TESTS)]),
                     "PYTHONDONTWRITEBYTECODE": "1", "LLM_STOP_OUT": str(self.out), **self.env},
                stdin=stdin, close_fds=close_fds, stdout=log, stderr=log)
        self.procs.append(proc)
        return proc

    def sleep(self, seconds: float) -> None:
        for proc in self.procs:
            proc.wait(timeout=120)
        self.total += seconds
        self.clock.now += seconds
        if self.hook is not None:
            self.hook(self.total)

    def deps(self) -> RunnerDeps:
        return RunnerDeps(clock=self.clock, sleep=self.sleep, spawn=PopenSpawner(self.popen),
                          notifier=self.notifier, install_signals=self.flags.append,
                          read_view=read_view)

    def run(self, cfg_path: Path, seconds: float,
            at: Mapping[float, Callable[[], object]] | None = None) -> int:
        def hook(total: float) -> None:
            for when, act in (at or {}).items():
                if total == when:
                    act()
            if total >= seconds:
                self.flags[-1].request_stop()

        self.hook = hook
        return run_runner(load_runner_config(cfg_path), self.deps())

    def runs(self) -> list[dict[str, int]]:
        if not self.out.exists():
            return []
        return [json.loads(line) for line in self.out.read_text(encoding="utf-8").splitlines()]

    def events(self) -> list[str]:
        path = self.rig.state / ".runner" / "events.jsonl"
        return [json.loads(x)["event"] for x in path.read_text(encoding="utf-8").splitlines()]

    def log(self) -> str:
        return (self.out.parent / "child.log").read_text(encoding="utf-8")


@pytest.fixture
def child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Children]:
    rig = make_rig(tmp_path, monkeypatch)
    out = tmp_path / "out" / "runs.jsonl"
    out.parent.mkdir()
    children = Children(rig, out)
    yield children
    for proc in children.procs:                                   # only the PIDs started here
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=30)


def e2e_config(child: Children, **over: Any) -> Path:
    return child.rig.config(poll_interval_s=10, locked_backoff_s=50, **over)


def test_e2e_a_flag_seen_by_the_runner_launches_nothing_until_lifted(child: Children) -> None:
    rig = child.rig
    rig.ready_to_hunt()
    assert cli.main(["runner", "kill", "--llm"]) == 0
    tdir = tree(rig.tdir)

    def lift() -> None:
        assert child.procs == [] and tree(rig.tdir) == tdir       # K ticks: nothing at all
        assert cli.main(["runner", "unkill", "--llm"]) == 0

    assert child.run(e2e_config(child), 200.0, {100.0: lift}) == 0
    (run,) = child.runs()                                          # one launch, to its end
    assert run["code"] in (0, 11) and run["calls"] and run["requests"], child.log()
    assert not (rig.state / ".runner" / "HALT").exists()
    assert "llm_stopped" not in child.events()                     # no child was ever stopped


def test_e2e_engaged_during_a_model_call_then_lifted(child: Children) -> None:
    """A human runs ``runner kill --llm`` while the child's first model call is in flight."""
    rig = child.rig
    rig.ready_to_hunt()
    card = rig.tmp / "priced.yaml"
    card.write_text(Path(CARD).read_text(encoding="utf-8")
                    + 'tariff:\n  currency: EUR\n  input_per_mtok: "0.25"\n'
                      '  output_per_mtok: "1.00"\n', encoding="utf-8")
    path = e2e_config(child, target={"model": str(card)}, budget={
        "tokens_per_24h": 10**8, "llm_calls_per_24h": 1000, "cost_per_24h": "10",
        "cost_currency": "EUR"})
    child.env["LLM_STOP_POSE"] = "1"
    stopped: dict[str, Any] = {}

    def check() -> None:
        (run,) = child.runs()
        assert run == {"code": 19, "calls": 1, "requests": 0, "recon": 0}, child.log()
        meta = rig.meta()
        assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 19, 1)
        (item,) = rig.items()
        assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
        assert item.approved_by is not None
        cost = CostMeter(cost_meter_path(rig.state), cap=10**15, currency="EUR",
                         clock=child.clock).usage()
        assert (cost.reserved, cost.calls) == (0, 1) and cost.used > 0   # settled
        tokens = TokenMeter(token_meter_path(rig.state), max_tokens=1, max_calls=1,
                            clock=child.clock).usage()
        assert tokens.calls == 1
        stopped.update(uses=len(rig.store().card_uses(meta.id)), tree=tree(rig.tdir))

    def lift() -> None:
        assert len(child.procs) == 1 and tree(rig.tdir) == stopped["tree"]   # no loop
        assert len(rig.store().card_uses(rig.meta().id)) == stopped["uses"]
        child.env.clear()
        assert cli.main(["runner", "unkill", "--llm"]) == 0

    assert child.run(path, 400.0, {20.0: check, 300.0: lift}) == 0
    codes = [r["code"] for r in child.runs()]
    assert len(codes) == 2 and codes[0] == 19 and codes[1] in (0, 11), child.log()
    assert child.runs()[1]["requests"] > 0                         # replayed in full
    names = child.events()
    assert names.count("llm_stopped") == names.count("llm_resumed") == 1
    assert "child_error" not in names and "budget_halted" not in names
    assert not (rig.state / ".runner" / "HALT").exists()
    assert "LLM stop engaged" in child.log() and "exit=19" in child.log()


def test_e2e_a_flag_only_the_child_sees_never_loops(child: Children) -> None:
    rig = child.rig
    rig.ready_to_hunt()
    flag = rig.tmp / "only-the-child"
    flag.write_text("", encoding="utf-8")
    child.env[halt_mod.LLM_KILL_FILE_ENV] = str(flag)
    before = tree(rig.tdir)
    assert child.run(e2e_config(child), 120.0) == 0                # 12 ticks, backoff 50 s
    assert 1 <= len(child.procs) <= 120 // 50 + 1
    assert [r["code"] for r in child.runs()] == [19] * len(child.procs), child.log()
    assert all(r == {"code": 19, "calls": 0, "requests": 0, "recon": 0} for r in child.runs())
    after = tree(rig.tdir)
    assert {k for k in after if after[k] != before.get(k)} <= {".campaign.lock"}
    assert rig.meta().iterations == 0                              # no CardUse, no iteration
    names = child.events()
    assert "child_error" not in names and "target_suspended" not in names
    assert not (rig.state / ".runner" / "HALT").exists()
    assert "unattended pre-flight; nothing written" in child.log()


def test_e2e_an_approved_recon_runs_under_the_stop_then_waits(child: Children) -> None:
    rig = child.rig
    rig.ready_to_recon()
    assert cli.main(["runner", "kill", "--llm", "--target", HOST]) == 0
    assert child.run(e2e_config(child), 120.0) == 0
    (run,) = child.runs()
    assert run["code"] == 10 and run["recon"] and run["calls"] == 0, child.log()
    assert "checkpoint_pending" in child.events()
    assert (rig.tdir / "KILL_LLM").is_file()                       # nobody lifted it
    # the human approves the hunt under the stop: still nothing is launched
    rig.approve_pending()
    launched = len(child.procs)
    assert child.run(e2e_config(child), child.total + 120.0) == 0
    assert len(child.procs) == launched and rig.meta().iterations == 1
