"""S4-3 — ``bughunter runner run|status|review|stop|release`` and the launcher plumbing (PLAN
« Incrément S4 » §S4.4.7, §S4.4.10, v1.20.3).

* exit codes 0/2/13/14 of ``runner run`` in the FROZEN start-up order: config (2, NOTHING
  written — not even ``state/.runner/``, also under a held lock or a kill) -> runner lock
  (13) -> global kill (14, zero launch);
* ``status``/``review`` are read-only and create nothing; ``review`` is the async queue and
  lists the EXISTING campaign commands; ``stop`` poses ``STOP`` (consumed by the runner);
  ``release --budget|--target`` under ``state.lock``, journaled, human only;
* ``python -m bughunter``; ``PopenSpawner`` with an injected fake ``popen`` (no process);
  child argv/env; the runner's signal handlers only flip flags (SIGHUP ignored);
* ``runner.json`` round-trips every ``TargetState`` field.

Hermetic: fake clock/sleep/launcher (``_runner_rig``), sockets refused, no real signal.
"""

from __future__ import annotations

import json
import runpy
import signal
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from _runner_rig import T0, Rig, make_campaign, make_rig, no_network, no_popen, tree, write_yaml
from bughunter import cli
from bughunter.runner.config import RunnerConfigError, load_runner_config
from bughunter.runner.plan import TargetState
from bughunter.runner.state import (
    RunnerLock,
    RunnerState,
    load_runner_state,
    parse_runner_state,
    save_runner_state,
)
from bughunter.runner.supervisor import (
    PopenSpawner,
    child_argv,
    child_env,
    install_runner_signals,
)
from bughunter.security import StopFlag


@pytest.fixture(autouse=True)
def _no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    no_network(monkeypatch)
    no_popen(monkeypatch)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    r = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    monkeypatch.setattr(cli, "_runner_deps", lambda cfg: r.deps())
    monkeypatch.setattr(cli, "_runner_now", r.clock)
    return r


def _cfg(rig: Rig, *targets: str, **over: Any) -> str:
    return str(rig.config(list(targets or ("a.example",)), **over).source)


# --- runner run: start-up order and exit codes ------------------------------------------------

def test_run_once_launches_and_exits_0(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    assert cli.main(["runner", "run", "--config", _cfg(rig), "--once"]) == 0
    assert rig.spawner.launches() == 1
    assert rig.event_names() == ["runner_started", "needs_human", "runner_stopped"]


def test_run_reads_the_config_from_the_environment(rig: Rig,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    make_campaign(rig.state, "a.example")
    monkeypatch.setenv("BUGHUNTER_RUNNER_CONFIG", _cfg(rig))
    assert cli.main(["runner", "run", "--once"]) == 0


@pytest.mark.parametrize("condition", ["plain", "locked", "killed"])
def test_an_invalid_config_exits_2_and_creates_nothing(rig: Rig, condition: str,
                                                       capsys: pytest.CaptureFixture[str],
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    bad = write_yaml(rig.tmp / "etc" / "bad.yaml", {"version": 1, "targets": [],
                                                    "on_breach": "wait"})
    held = None
    if condition == "locked":
        held = RunnerLock.acquire(rig.state)
    elif condition == "killed":
        flag = rig.tmp / "ops" / "PANIC"
        flag.parent.mkdir()
        flag.write_text("")
        monkeypatch.setenv("BUGHUNTER_KILL_FILE", str(flag))
    before = tree(rig.tmp)
    try:
        assert cli.main(["runner", "run", "--config", str(bad)]) == 2
        assert tree(rig.tmp) == before
        if condition != "locked":
            assert not (rig.state / ".runner").exists()
    finally:
        if held is not None:
            held.release()
    assert "nothing written" in capsys.readouterr().err
    assert cli.main(["runner", "run"]) == 2                  # no config at all: no default


def test_a_held_lock_exits_13_even_under_a_kill(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    cfg = _cfg(rig)
    assert cli.main(["runner", "kill"]) == 0
    held = RunnerLock.acquire(rig.state)
    assert held is not None
    try:
        before = tree(rig.state)
        assert cli.main(["runner", "run", "--config", cfg]) == 13
        assert tree(rig.state) == before                    # not even a journal line
    finally:
        held.release()


def test_a_global_kill_exits_14_with_zero_launch(rig: Rig) -> None:
    make_campaign(rig.state, "a.example")
    cfg = _cfg(rig)
    assert cli.main(["runner", "kill"]) == 0
    assert cli.main(["runner", "run", "--config", cfg]) == 14
    assert rig.spawner.launches() == 0 and rig.event_names() == ["kill_engaged"]


def test_stop_is_consumed_by_the_next_run(rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    make_campaign(rig.state, "a.example")
    cfg = _cfg(rig)
    assert cli.main(["runner", "stop", "--config", cfg]) == 0
    assert (rig.state / ".runner" / "STOP").is_file()
    assert "stops its children gracefully" in capsys.readouterr().out
    assert cli.main(["runner", "run", "--config", cfg]) == 0
    assert not (rig.state / ".runner" / "STOP").exists()
    assert rig.spawner.launches() == 0
    assert cli.main(["runner", "stop", "--config", str(rig.tmp / "nope.yaml")]) == 2


# --- status / review: read-only -----------------------------------------------------------------

def test_status_and_review_on_a_virgin_state_create_nothing(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = _cfg(rig, "a.example", "b.example")
    before = tree(rig.tmp)
    for argv in (["status"], ["status", "--json"], ["review"], ["review", "--json"]):
        assert cli.main(["runner", *argv, "--config", cfg]) == 0
    assert tree(rig.tmp) == before and not rig.state.exists()
    out = capsys.readouterr().out
    assert "no heartbeat (never ran here)" in out
    assert "review queue: nothing waits for a human" in out


def test_status_shows_heartbeat_kill_halt_meter_and_targets(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    make_campaign(rig.state, "a.example", pending=True)
    make_campaign(rig.state, "b.example")
    cfg = _cfg(rig, "a.example", "b.example")
    assert cli.main(["runner", "run", "--config", cfg, "--once"]) == 0
    assert cli.main(["runner", "kill", "--target", "b.example"]) == 0
    capsys.readouterr()
    before = tree(rig.state)
    assert cli.main(["runner", "status", "--config", cfg, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert tree(rig.state) == before
    assert data["heartbeat"]["status"] == "alive" and data["kill"] is None
    assert data["budget_halted"] is False and data["meter"]["calls"] == 0
    a, b = data["targets"]
    assert a["pending_checkpoint"][1] == "after_recon" and a["headroom"] == 1200
    assert b["kill"] is not None and b["runner_last_exit"] == 11 and b["waiting_on_human"]
    rig.clock.now += 3 * 10 + 1                           # > 3 x poll_interval_s
    assert cli.main(["runner", "status", "--config", cfg]) == 0
    out = capsys.readouterr().out
    assert "stale (heartbeat" in out and "pending=ck_" in out
    assert "target kill-switch engaged" in out and "waiting on a human" in out


def test_review_lists_the_queue_with_the_existing_commands(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    camp = make_campaign(rig.state, "a.example", pending=True)
    make_campaign(rig.state, "b.example")
    cfg = _cfg(rig, "a.example", "b.example")
    state = RunnerState(targets={"b.example": TargetState(last_exit=12, suspended="errors")})
    save_runner_state(rig.state, state)
    before = tree(rig.state)
    assert cli.main(["runner", "review", "--config", cfg, "--json"]) == 0
    queue = json.loads(capsys.readouterr().out)["queue"]
    assert tree(rig.state) == before
    assert [(e["alias"], e["kind"]) for e in queue] == [
        ("t1", "checkpoint"), ("t2", "capped"), ("t2", "suspended")]
    ck = camp.store.pending_checkpoint(camp.meta_id())
    assert ck is not None and queue[0]["checkpoint_id"] == ck.id
    assert queue[0]["items"] == 1 and queue[0]["age_s"] is not None
    assert any(c.startswith("bughunter campaign approve a.example ck_")
               for c in queue[0]["commands"])
    assert cli.main(["runner", "review", "--config", cfg]) == 0
    out = capsys.readouterr().out
    assert "review queue: 3 entries" in out and "bughunter campaign review a.example" in out
    assert "runner release --config <runner.yaml> --target b.example" in out
    assert camp.store.pending_checkpoint(camp.meta_id()) is not None   # decided nothing


# --- release ----------------------------------------------------------------------------------

def test_release_budget_removes_halt_and_journals(rig: Rig,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    cfg = _cfg(rig)
    before = tree(rig.tmp)
    assert cli.main(["runner", "release", "--config", cfg, "--budget"]) == 0
    assert tree(rig.tmp) == before                          # nothing halted: nothing created
    assert "budget not halted" in capsys.readouterr().out
    halt = rig.state / ".runner" / "HALT"
    halt.parent.mkdir(parents=True)
    halt.write_text("{}")
    assert cli.main(["runner", "release", "--config", cfg, "--budget"]) == 0
    assert not halt.exists() and rig.event_names() == ["budget_released"]


def test_release_target_clears_the_suspension_and_the_errors(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = _cfg(rig, "a.example", "b.example")
    before = tree(rig.tmp)
    assert cli.main(["runner", "release", "--config", cfg, "--target", "a.example"]) == 0
    assert tree(rig.tmp) == before                          # no runner state: nothing created
    save_runner_state(rig.state, RunnerState(targets={
        "a.example": TargetState(suspended="errors", consecutive_errors=5, last_exit=1)}))
    assert cli.main(["runner", "release", "--config", cfg, "--target", "a.example"]) == 0
    st = load_runner_state(rig.state)
    assert st is not None
    assert st.targets["a.example"] == TargetState(last_exit=1)
    events = rig.events()
    assert [(e["event"], e["target"], e["detail"]) for e in events] == [
        ("target_released", "a.example", "errors")]
    assert cli.main(["runner", "release", "--config", cfg, "--target", "b.example"]) == 0
    assert "not suspended" in capsys.readouterr().out
    assert cli.main(["runner", "release", "--config", cfg, "--target", "zz.example"]) == 2
    (rig.state / ".runner" / "runner.json").write_text("{torn")
    assert cli.main(["runner", "release", "--config", cfg, "--target", "a.example"]) == 1


def test_release_needs_exactly_one_of_budget_or_target(rig: Rig) -> None:
    cfg = _cfg(rig)
    for argv in ([], ["--budget", "--target", "a.example"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(["runner", "release", "--config", cfg, *argv])
        assert exc.value.code == 2


# --- plumbing ---------------------------------------------------------------------------------

def test_python_dash_m_bughunter_calls_main(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "main", lambda argv=None: 7)
    sys.modules.pop("bughunter.__main__", None)
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("bughunter", run_name="__main__")
    assert exc.value.code == 7


def test_child_argv_and_env(rig: Rig) -> None:
    cfg = rig.config(["a.example"])
    argv = child_argv(cfg, cfg.targets[0], executable="/venv/bin/python")
    assert argv == ["/venv/bin/python", "-m", "bughunter", "--model",
                    str(cfg.targets[0].model), "campaign", "resume", "a.example",
                    "--unattended", "--runner-config", str(cfg.source.absolute())]
    assert child_argv(cfg, cfg.targets[0])[0] == sys.executable
    routing = write_yaml(rig.tmp / "etc" / "r2.yaml", {
        "version": 1, "targets": [{"target": "a.example", "routing": "routing.yaml"}]})
    rcfg = load_runner_config(routing)
    assert child_argv(rcfg, rcfg.targets[0])[3:5] == [
        "--routing", str((rig.tmp / "etc" / "routing.yaml").absolute())]
    env = child_env({"PATH": "/bin", "BUGHUNTER_STATE_DIR": "rel/state"})
    assert env == {"PATH": "/bin", "BUGHUNTER_STATE_DIR": str(Path("rel/state").absolute())}
    assert child_env({"PATH": "/bin"}) == {"PATH": "/bin"}


def test_popen_spawner_with_a_fake_popen() -> None:
    calls: list[tuple[list[str], dict[str, Any]]] = []

    class Proc:
        pid = 31337

        def __init__(self) -> None:
            self.code: int | None = None
            self.sent: list[int] = []

        def poll(self) -> int | None:
            return self.code

        def send_signal(self, sig: int) -> None:
            self.sent.append(sig)
            if sig == signal.SIGKILL:
                raise ProcessLookupError

    proc = Proc()

    def popen(argv: list[str], **kw: Any) -> Proc:
        calls.append((argv, kw))
        return proc

    argv = [sys.executable, "-m", "bughunter", "--model", "/c.yaml", "campaign", "resume",
            "a.example",
            "--unattended", "--runner-config", "/r.yaml"]
    handle = PopenSpawner(popen).start(tuple(argv), {"A": "1"})
    assert calls == [(argv, {"env": {"A": "1"}, "stdin": subprocess.DEVNULL,
                             "close_fds": True})]
    assert handle.pid == 31337 and handle.poll() is None
    handle.signal(signal.SIGTERM)
    handle.signal(signal.SIGKILL)                           # already gone: no exception
    proc.code = -9
    assert handle.poll() == -9 and proc.sent == [signal.SIGTERM, signal.SIGKILL]


def test_runner_signal_handlers_only_flip_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    installed: dict[int, Any] = {}
    monkeypatch.setattr(signal, "signal", lambda sig, handler: installed.__setitem__(sig,
                                                                                  handler))
    stop = StopFlag()
    install_runner_signals(stop)
    assert installed[signal.SIGHUP] is signal.SIG_IGN
    installed[signal.SIGUSR1](signal.SIGUSR1, None)
    assert stop.drain and not stop.stop
    installed[signal.SIGTERM](signal.SIGTERM, None)
    assert stop.stop
    other = StopFlag()
    install_runner_signals(other)
    installed[signal.SIGINT](signal.SIGINT, None)
    assert other.stop


def test_runner_json_round_trips_every_target_field(tmp_path: Path) -> None:
    full = TargetState(last_exit=15, consecutive_errors=2, next_eligible_ts=T0 + 5,
                       suspended="cap_state", wait_fingerprint="fp", last_run_ts=T0,
                       kill_noted=True)
    assert all(v not in (None, 0, 0.0, False) for v in asdict(full).values())
    state = RunnerState(label="r", pid=3, started_ts=T0, heartbeat_ts=T0 + 1,
                        targets={"a.example": full}, notified=["ck:1"], running=["a.example"])
    save_runner_state(tmp_path, state)
    loaded = load_runner_state(tmp_path)
    assert loaded == state
    record = state.to_record()
    for bad in ({**record, "v": 2}, {**record, "targets": {"a": {**asdict(full), "x": 1}}},
                {**record, "targets": {"a": {**asdict(full), "suspended": "other"}}},
                {**record, "targets": {"a": {**asdict(full), "kill_noted": 1}}}):
        with pytest.raises(ValueError):
            parse_runner_state(bad)


def test_the_default_popen_is_resolved_at_start_so_the_backstop_holds(rig: Rig) -> None:
    # the autouse backstop replaced subprocess.Popen: a default PopenSpawner hits it
    argv = [sys.executable, "-m", "bughunter", "--model", "/c.yaml", "campaign", "resume",
            "a.example",
            "--unattended", "--runner-config", "/r.yaml"]
    with pytest.raises(AssertionError, match="real process"):
        PopenSpawner().start(argv, {})


def test_a_target_name_starting_with_a_dash_is_refused(rig: Rig) -> None:
    with pytest.raises(RunnerConfigError, match=r"targets\[0\]\.target must not start"):
        rig.config(["--extend"])


def test_an_unusable_runner_lock_exits_1_cleanly(rig: Rig, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    def refuse(cls: Any, root: Path) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(RunnerLock, "acquire", classmethod(refuse))
    assert cli.main(["runner", "run", "--config", _cfg(rig)]) == 1
    err = capsys.readouterr().err
    assert "cannot take" in err and "Permission denied" in err and "Traceback" not in err


def test_read_view_ignores_a_symlinked_campaign_json(rig: Rig) -> None:
    from bughunter.runner.views import read_view

    camp = make_campaign(rig.state, "a.example")
    meta = camp.store.meta_path
    real = meta.with_name("elsewhere.json")
    meta.rename(real)
    meta.symlink_to(real)
    assert read_view("a.example").readable is False
    meta.unlink()
    real.rename(meta)
    assert read_view("a.example").readable is True
    before = tree(rig.state)
    assert read_view("nothing.example").readable is False
    assert tree(rig.state) == before                       # no directory created
