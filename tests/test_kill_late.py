"""S4-10a — a kill (global, variable or target flag) engaged LATE (PLAN §S4.19.1, I109–I112).

A model answer received after the kill has no effect, EXCEPT ``final``; a failure that happens
after the kill is the kill (14), never an error (1), ``RECON_FAILED`` nor a « script order ».

* I109 — every non-exempt issue of ``run_react`` × {hunt, surface, approved mutating validation,
  standalone ``validate``} × {global, variable, target flag} ⇒ ``Halt(KILL_SWITCH)`` (14), item,
  approval, draft and priorities byte for byte intact, no completion / tool / prompt count after
  the kill, the call in flight settled;
* I110 — no failure masks the kill: engine ``fail``, recon, ranking, ``recon``, MCP, unattended;
* I111 — nothing else changes: stop, LLM stop, caps, precedence, unstopped tracebacks;
* I112 — the exemptions keep today's transitions AND codes; the next dispatch is 14.

The exit table is S4-9c's (``drive``/``Case`` of ``tests/test_llm_stop.py``, reused unmodified).
Hermetic: ``tmp_path`` state, scripted model, ``httpx.MockTransport`` target, fake recon runner,
frozen clocks, sockets and processes refused (the supervisor test's own children excepted).
"""

from __future__ import annotations

import ast
import inspect
import json
import os
import subprocess
import sys
import textwrap
import traceback
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

import pytest

import test_llm_stop as base
from _campaign_fakes import FakeVertical, World, add_draft, digest, verdict, world
from _runner_rig import no_network as no_sockets
from _runner_rig import no_popen
from _unattended_rig import CARD, HOST, URig, make_rig
from bughunter import cli, config
from bughunter.campaign import CampaignConfig, WorkItem
from bughunter.campaign import engine as engine_mod
from bughunter.cli import main
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.halting import HaltingProvider
from bughunter.mcp import InMemoryTransport, McpServer
from bughunter.memory import Memory
from bughunter.orchestrator import pipeline as pipeline_mod
from bughunter.orchestrator import recon_pipeline
from bughunter.orchestrator.pipeline import HuntOutcome, ValidateOutcome
from bughunter.security import (
    CostMeter,
    Halt,
    HaltKind,
    HaltSource,
    HourlyCap,
    KillSwitch,
    StopFlag,
    TokenMeter,
    cost_meter_path,
    hourly_cap_path,
    token_meter_path,
)
from bughunter.security import halt as halt_mod
from bughunter.tools.http import HttpClient
from test_campaign_per_gate import tree as world_tree
from test_halt_engine import FINAL, Brain, FakeRunner, Target, engage, idor_action, react
from test_halt_engine import _mcp_world as mcp_world
from test_llm_stop import (
    BROKEN,
    EXEMPT,
    ISSUES,
    KINDS,
    MODEL_TOOLS,
    TARIFF,
    Case,
    Dead,
    Outcome,
    _Counting,
    _Poser,
    add_endpoint,
    intact,
    last_of,
    logged,
    loop,
    mcp_call,
)
from test_llm_stop_runner import SRC as SRC_ROOT
from test_llm_stop_runner import TESTS, Children, e2e_config
from test_step_budget import GARBAGE, Script

SRC = SRC_ROOT / "bughunter"
FLAGS = ["global", "variable", "target"]
NEVER: dict[str, Any] = {"tool": "no_such_tool", "args": {}}


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    no_sockets(monkeypatch)
    if "child" not in request.fixturenames:
        no_popen(monkeypatch)
    monkeypatch.delenv(halt_mod.LLM_KILL_FILE_ENV, raising=False)
    monkeypatch.delenv(halt_mod.KILL_FILE_ENV, raising=False)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> URig:
    return make_rig(tmp_path, monkeypatch)


def kill_path(tmp_path: Path) -> Path:
    return tmp_path / "flags" / "KILL"                        # the flag of ``base.source``


def raised_by(call: Callable[[], object]) -> tuple[HaltKind, str] | None:
    try:
        call()
    except Halt as halt:
        return halt.kind, halt.detail
    return None


# === the primitive ===============================================================================

def test_check_kill_raises_the_kill_and_nothing_else(tmp_path: Path) -> None:
    stop, flag = StopFlag(), kill_path(tmp_path)
    halts = base.source(tmp_path, stop=stop, window_halts=True)
    stop.request_stop()
    base.raise_flag(base.llm_flag(tmp_path))
    halts.check_kill()                                        # stop + drain + LLM stop: NOTHING
    base.raise_flag(flag)
    for _ in range(2):
        assert raised_by(halts.check_kill) == ("KILL_SWITCH", str(flag))
    flag.unlink()
    halts.check_kill()                                        # nothing is cached
    assert list(inspect.signature(HaltSource.check_kill).parameters) == ["self"]
    assert [f.name for f in fields(HaltSource)] == [
        "kill", "stop", "window_halts", "hourly", "meter", "cost", "llm"]


@pytest.mark.parametrize("killed", [False, True])
@pytest.mark.parametrize("stopped", [False, True])
def test_check_is_check_kill_then_the_stop(tmp_path: Path, killed: bool, stopped: bool) -> None:
    stop, flag = StopFlag(), kill_path(tmp_path)
    halts = base.source(tmp_path, stop=stop)
    if killed:
        base.raise_flag(flag)
    if stopped:
        stop.request_stop()
    assert raised_by(halts.check) == (
        ("KILL_SWITCH", str(flag)) if killed else
        ("STOP_REQUESTED", "stop requested") if stopped else None)


def test_check_kill_consumes_no_cap_and_writes_nothing(tmp_path: Path) -> None:
    root = tmp_path / "s"
    halts = base.source(
        tmp_path, hourly=HourlyCap(hourly_cap_path(root, "t"), limit=1),
        meter=TokenMeter(token_meter_path(root), max_tokens=1, max_calls=1),
        cost=CostMeter(cost_meter_path(root), cap=1, currency="EUR"))
    halts.check_kill()
    assert not root.exists()


@pytest.mark.parametrize("which", [0, 1, 2], ids=FLAGS)
def test_each_kill_flag_engages_check_kill(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           which: int) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(tmp_path / "PANIC"))
    halts = config.default_halts("acme")
    halts.check_kill()
    base.raise_flag(halts.kill.paths[which])
    assert raised_by(halts.check_kill) == ("KILL_SWITCH", str(halts.kill.paths[which]))
    other = raised_by(config.default_halts("other").check_kill)
    assert (other is None) == (which == 2)                    # a target's flag is its own


# === I109: the exit table, through the REAL engine ===============================================

class LateCase(Case):
    """``Case`` + the counters at the instant of the pose."""

    at_pose: tuple[int, int, int] = (-1, -1, -1)

    def now(self) -> None:
        first = not self.posed
        super().now()
        if first:
            self.at_pose = (self.requests, self.tool_runs, self.counts)


def late(tmp_path: Path, mp: pytest.MonkeyPatch, kind: str, issue: str, *, at: int = 10**6,
         how: str = "none", flag: str = "global", halts: bool = True) -> Outcome:
    """``base.drive`` under the REAL flag paths (``config.default_halts``) and the campaign's
    dispatch check. ``how``: "none", or a "+"-list of "kill", "stop", "llm"."""
    with mp.context() as m:
        m.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
        m.setenv(halt_mod.KILL_FILE_ENV, str(tmp_path / "ops" / "PANIC"))
        source = replace(config.default_halts("t"), stop=StopFlag())

        def pose(_path: Path) -> None:
            if "kill" in how:
                base_raise(source.kill.paths[FLAGS.index(flag)])
            if "stop" in how:
                assert source.stop is not None
                source.stop.request_stop()
            if "llm" in how:
                assert source.llm is not None
                base_raise(source.llm.paths[0])

        def engine_world(*a: Any, **k: Any) -> Any:
            w = base_world(*a, **k)
            if not halts:
                w.guard.halts, w.env.llm_check = None, None
                return w
            w.env.halt_check = cli._campaign_halt_check(w.guard, "t")
            return w

        def deps(*a: Any, **k: Any) -> Any:
            return base_deps(*a, **{**k, "wrap": halts})

        base_raise, base_world, base_deps = base.raise_flag, base.engine_world, base.case_deps
        m.setattr(base, "raise_flag", pose)
        m.setattr(base, "source", lambda _root, **kw: replace(source, **kw))
        m.setattr(base, "engine_world", engine_world)
        m.setattr(base, "case_deps", deps)
        m.setattr(base, "Case", LateCase)
        return base.drive(tmp_path, kind, issue, at=at, how=how)


def summary(items: list[WorkItem]) -> list[Any]:
    return [(i.status, i.attempts, i.priority, i.feedback, i.last.event if i.last else None)
            for i in items]


# Prompt counts already STARTED at the kill finish (D.25(d)): they cannot be compared.
COUNTING = {"assemble_big", "repair_big"}


def assert_untouched(kind: str, out: Outcome) -> None:
    case = out.case
    assert isinstance(case, LateCase) and case.posed
    assert (case.requests, case.tool_runs) == case.at_pose[:2]   # no completion, no tool
    if case.issue not in COUNTING:
        assert case.counts == case.at_pose[2]                    # no prompt count
    if kind == "surface":
        assert [i.priority for i in out.items] == [None] and not out.surface_json
        assert out.iterations == 0
        return
    assert out.before and out.after == out.before                # byte for byte, approval too
    (item,) = out.items
    assert item.approved_by is not None
    assert item.status == ("to_hunt" if kind == "hunt" else "to_validate")
    assert (item.attempts, item.feedback) == (0, ())


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", ISSUES)
def test_no_issue_of_the_loop_has_an_effect_once_killed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, issue: str, flag: str
) -> None:
    ref = late(tmp_path / "ref", monkeypatch, kind, issue)
    n = last_of(issue, ref.case)
    out = late(tmp_path / "kill", monkeypatch, kind, issue, at=n, how="kill", flag=flag)
    assert out.code == 14, out
    assert_untouched(kind, out)
    assert out.outcomes == ref.outcomes[:len(out.outcomes)]
    assert "parse_failed" not in out.outcomes and "budget_exceeded" not in out.outcomes
    if issue in ("tool", "unknown"):
        assert len(out.outcomes) == n - 1                        # the decided one: not journaled
    assert ref.code != 14 and (ref.code == 1 or kind == "surface" or ref.after != ref.before)


@pytest.mark.parametrize("kind", ["hunt", "validate"])
def test_the_same_dispatch_is_replayed_after_the_lift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Killed, lifted, resumed: today's transition, the kill consumed nothing but one iteration."""
    worlds: list[World] = []
    real = base.engine_world

    def spy(*a: Any, **k: Any) -> Any:
        worlds.append(real(*a, **k))
        return worlds[-1]

    monkeypatch.setattr(base, "engine_world", spy)
    ref = late(tmp_path / "ref", monkeypatch, kind, "unknown")
    out = late(tmp_path / "kill", monkeypatch, kind, "unknown", at=last_of("unknown", ref.case),
               how="kill")
    assert out.code == 14
    w = worlds[-1]
    assert w.guard.halts is not None
    assert w.run().exit_code == 14                               # still engaged
    (engaged,) = [p for p in w.guard.halts.kill.paths if p.exists()]
    engaged.unlink()
    assert w.run().exit_code == ref.code
    assert summary(w.items()) == summary(ref.items)


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("issue", ["unknown", "repair", "last_repair", *sorted(BROKEN)])
def test_the_standalone_validate_leaves_the_draft_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, issue: str, flag: str
) -> None:
    """``run_validate`` persists an unprobed draft as retracted (S1a): never because of a kill."""
    from test_halt_engine import halted_guard

    def run(root: Path, at: int, kill: bool) -> tuple[LateCase, bytes, bytes, BaseException | None]:
        monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(root / "state"))
        monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(root / "PANIC"))
        guard = halted_guard(root)
        guard.halts = halts = config.default_halts("t")
        case = LateCase(lambda: base.raise_flag(halts.kill.paths[FLAGS.index(flag)])
                        if kill else None, issue, at)
        memory = Memory(root / "m")
        ep = memory.add_endpoint(base.Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=f"https://{HOST}/c/1", host=HOST,
            path="/c/{id}", params=[{"name": "id", "in": "path"}], auth=True, source="t",
            tested_for=[]))
        add_draft(memory, ep.id, "idor")
        deps = base.case_deps(root, case, "idor", guard, memory, FINAL)
        before, raised = memory.findings_path.read_bytes(), None
        try:
            pipeline_mod.run_validate(deps, attacker="alice", victim="bob",
                                      id_map={"/c/{id}": (1, 2)})
        except (Halt, Exception) as exc:
            raised = exc
        return case, before, memory.findings_path.read_bytes(), raised

    ref, before, after, raised = run(tmp_path / "ref", 10**6, False)
    assert not isinstance(raised, Halt) and ((raised is not None) == (
        issue in BROKEN - {"repair_big"})) and (raised is not None or after != before)
    case, before, after, raised = run(tmp_path / "kill", last_of(issue, ref), True)
    assert isinstance(raised, Halt) and raised.kind == "KILL_SWITCH" and case.posed
    assert after == before and (case.requests, case.tool_runs) == case.at_pose[:2]


# --- each point alone (no HaltingProvider: P2 cannot stand in for it) ----------------------------

def test_p1_no_step_no_tokenizer_no_model(tmp_path: Path) -> None:
    base.raise_flag(kill_path(tmp_path))
    provider, target = Script([idor_action(), FINAL]), Target()
    deps, http, counter = loop(tmp_path, provider, target)
    with pytest.raises(Halt) as info:
        react(deps)
    assert (info.value.kind, info.value.detail) == ("KILL_SWITCH", str(kill_path(tmp_path)))
    assert (counter.calls, provider.requests, target.seen) == (0, [], [])
    assert logged(tmp_path) == [] and http.sent_count == 0


def test_p1_is_checked_at_every_step(tmp_path: Path) -> None:
    """Engaged by the LAST of the four requests of the first step's tool (nothing is cut)."""
    marks: list[int] = []

    def on_request(n: int) -> None:
        if n == 4:
            base.raise_flag(kill_path(tmp_path))
            marks.append(counter.calls)

    provider = Script([idor_action(), idor_action(), FINAL])
    target = Target(on_request)
    deps, _, counter = loop(tmp_path, provider, target)
    with pytest.raises(Halt, match="KILL_SWITCH"):
        react(deps)
    assert len(target.seen) == 4 and len(provider.requests) == 1
    assert [r["outcome"] for r in logged(tmp_path)] == ["observed"]
    assert counter.calls == marks[0]                             # zero prompt count afterwards


def test_p1b_a_repairable_answer_counts_and_calls_nothing(tmp_path: Path) -> None:
    provider = _Poser([GARBAGE, FINAL], kill_path(tmp_path))
    marks: list[int] = []
    provider.on_pose = lambda: marks.append(counter.calls)
    deps, _, counter = loop(tmp_path, provider, Target())
    with pytest.raises(Halt, match="KILL_SWITCH"):
        react(deps)
    assert len(provider.requests) == 1 and counter.calls == marks[0]
    assert logged(tmp_path) == []


@pytest.mark.parametrize("action", [idor_action(), NEVER], ids=["known", "unknown"])
def test_p3_the_decided_action_is_neither_looked_up_nor_run(tmp_path: Path, action: dict[str, Any]
                                                            ) -> None:
    provider, target = _Poser([action], kill_path(tmp_path)), Target()
    deps, http, _ = loop(tmp_path, provider, target)
    looked_up: list[str] = []
    reads: list[int] = []

    class Tools(dict[str, Any]):
        def get(self, key: str, default: Any = None) -> Any:
            looked_up.append(key)
            return super().get(key, default)

    def sent() -> int:
        reads.append(1)
        return http.sent_count

    with pytest.raises(Halt, match="KILL_SWITCH"):
        react(replace(deps, tools=Tools(deps.tools), sent_count=sent), max_steps=1)
    assert (looked_up, reads, target.seen, logged(tmp_path)) == ([], [], [], [])


def test_p3b_the_last_repair_is_no_failed_step(tmp_path: Path) -> None:
    ref = Script([GARBAGE])
    deps, _, _ = loop(tmp_path / "ref", ref, Target())
    assert [s.outcome for s in react(deps, max_steps=1)] == ["parse_failed"]
    provider = _Poser([GARBAGE], kill_path(tmp_path), nth=len(ref.requests))
    marks: list[int] = []
    provider.on_pose = lambda: marks.append(counter.calls)
    deps, _, counter = loop(tmp_path, provider, Target())
    with pytest.raises(Halt) as info:
        react(deps, max_steps=1)
    assert info.value.kind == "KILL_SWITCH" and logged(tmp_path) == []
    assert counter.calls == marks[0]


@pytest.mark.parametrize("exc", [ConnectionError("down"), Dead("x"), RuntimeError("x"),
                                 KeyError("k"), AssertionError("a")])
def test_p8_a_failure_after_the_kill_is_the_kill(tmp_path: Path, exc: Exception) -> None:
    class Broken:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            base.raise_flag(kill_path(tmp_path))
            raise exc

    deps, _, _ = loop(tmp_path, Script([]), Target())
    with pytest.raises(Halt) as info:
        react(replace(deps, provider=Broken()))
    assert info.value.kind == "KILL_SWITCH" and info.value.__context__ is exc


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3), Halt("COST_BUDGET", "x"),
                                 Halt("TOKEN_BUDGET", "x"), Halt("RATE_CAP", "x")],
                         ids=repr)
def test_p8_leaves_base_exceptions_alone_under_the_kill(tmp_path: Path, exc: BaseException) -> None:
    class Broken:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            base.raise_flag(kill_path(tmp_path))
            raise exc

    deps, _, _ = loop(tmp_path, Script([]), Target())
    with pytest.raises(type(exc)) as info:
        react(replace(deps, provider=Broken()))
    assert info.value is exc


def test_a_guard_without_a_halt_source_checks_nothing(tmp_path: Path) -> None:
    base.raise_flag(kill_path(tmp_path))
    deps, _, _ = loop(tmp_path, Script([NEVER, GARBAGE, GARBAGE, GARBAGE, GARBAGE]), Target())
    deps.guard.halts = None
    assert [s.outcome for s in react(deps, max_steps=2)] == ["unknown_tool", "parse_failed"]
    with pytest.raises(AttributeError):
        react(replace(deps, provider=object()))


# === I112: the exemptions ========================================================================

@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", EXEMPT)
def test_a_final_answer_and_a_launched_tool_are_exempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, issue: str, flag: str
) -> None:
    ref = late(tmp_path / "ref", monkeypatch, kind, issue)
    out = late(tmp_path / "kill", monkeypatch, kind, issue, at=last_of(issue, ref.case),
               how="kill", flag=flag)
    assert out.case.posed and out.outcomes == ref.outcomes
    assert (out.case.requests, out.case.tool_runs, out.case.counts) == (
        ref.case.requests, ref.case.tool_runs, ref.case.counts)
    assert out.surface_json is (kind == "surface") is ref.surface_json
    if kind == "surface":                                        # ranked; its hunt is the next pick
        assert (out.code, out.iterations) == (14, 0)
        assert [i.priority for i in out.items] == [0] == [i.priority for i in ref.items]
        return
    assert summary(out.items) == summary(ref.items) and out.iterations == ref.iterations
    assert out.code == ref.code != 14                            # inactivity: 0/10/11 as today


def test_after_an_exempt_hunt_the_next_dispatch_is_14(tmp_path: Path) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"),
                     on_hunt=lambda _l: base.raise_flag(kill_path(tmp_path)))
    w = base.engine_world(tmp_path, v)
    w.env.halt_check = cli._campaign_halt_check(w.guard, "t")
    assert w.run().exit_code == 14 and w.meta().iterations == 1
    assert len(v.hunt_calls) == 1
    assert sorted(i.attempts for i in w.items()) == [0, 1]       # done kept, next one intact


def test_the_gate_opens_after_a_killed_last_recon_tool(tmp_path: Path) -> None:
    """The last recon tool was launched: ``RECON_DONE``, admissions, the human gate (10)."""

    def run(root: Path, kill: bool) -> Any:
        w = world(root, [FakeVertical("idor")], config=CampaignConfig(
            surface=False, gates=frozenset({"before_hunt"})))
        w.guard.halts = base.source(root)
        w.env.halt_check = cli._campaign_halt_check(w.guard, "t")
        assets = [a.normalized for a in w.env.scope.assets]
        w.recon.on_call = lambda a: (base.raise_flag(kill_path(root))
                                     if kill and len(w.recon.calls) == len(assets) else None)
        return w.run().exit_code, summary(w.items()), w.meta().iterations

    assert run(tmp_path / "kill", True) == run(tmp_path / "ref", False)
    assert run(tmp_path / "again", True)[0] == 10


def test_a_hunt_after_the_last_recon_is_14(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, gates=frozenset()))
    w.guard.halts = base.source(tmp_path)
    w.env.halt_check = cli._campaign_halt_check(w.guard, "t")
    w.recon.on_call = lambda a: (base.raise_flag(kill_path(tmp_path))
                                 if len(w.recon.calls) == len(w.env.scope.assets) else None)
    assert w.run().exit_code == 14 and v.hunt_calls == []
    assert {i.status for i in w.items() if i.kind == "asset"} == {"recon_done"} or all(
        i.last is not None and i.last.event == "RECON_DONE" for i in w.items()
        if i.kind == "asset")
    assert [(i.status, i.attempts) for i in w.items() if i.kind == "endpoint"] == [("to_hunt", 0)]


# === I111: nothing else changes ==================================================================

@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", ISSUES + EXEMPT)
def test_a_stop_request_during_the_last_call_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, issue: str
) -> None:
    """SIGTERM is not a kill: the result already obtained is written (F4); the next model call
    or the next dispatch is 130; the tokenizer is not gated."""
    ref = late(tmp_path / "ref", monkeypatch, kind, issue)
    out = late(tmp_path / "stop", monkeypatch, kind, issue, at=last_of(issue, ref.case),
               how="stop")
    assert out.case.posed
    if issue in ("repair", "next_step"):                         # P2 stops the NEXT call
        assert out.code == 130 and (kind == "surface" or out.after == out.before)
        assert isinstance(out.case, LateCase) and out.case.counts > out.case.at_pose[2]
        return
    assert out.outcomes == ref.outcomes
    assert (out.case.requests, out.case.tool_runs, out.case.counts) == (
        ref.case.requests, ref.case.tool_runs, ref.case.counts)
    if kind == "surface":                                        # ranked or script order, 130
        assert out.code == 130 and out.surface_json is ref.surface_json
        assert [i.priority for i in out.items] == [0] == [i.priority for i in ref.items]
        return
    assert summary(out.items) == summary(ref.items) and out.code == ref.code


@pytest.mark.parametrize("how,code", [("kill+llm", 14), ("kill+stop", 14), ("kill+stop+llm", 14),
                                      ("stop+llm", 130), ("llm", 19)])
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", ISSUES)
def test_precedence_at_every_issue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str,
                                   issue: str, how: str, code: int) -> None:
    ref = late(tmp_path / "ref", monkeypatch, kind, issue)
    out = late(tmp_path / "x", monkeypatch, kind, issue, at=last_of(issue, ref.case), how=how)
    assert out.code == code
    assert_untouched(kind, out)


class _Spy(HaltSource):
    """Records the order of the two checks of the loop."""

    seen: list[str]

    def check_kill(self) -> None:
        self.seen.append("kill")
        super().check_kill()

    def check_llm(self) -> None:
        self.seen.append("llm")
        super().check_llm()


def test_the_kill_is_checked_first_at_every_point(tmp_path: Path) -> None:
    spy = _Spy(kill=KillSwitch((kill_path(tmp_path),)))
    spy.seen = []
    deps, _, _ = loop(tmp_path, Script([NEVER, GARBAGE, FINAL]), Target(), halts=spy)
    react(deps)
    assert spy.seen == ["kill", "llm"] * (len(spy.seen) // 2) and len(spy.seen) >= 8


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", [i for i in ISSUES + EXEMPT if i != "repair_big"])
def test_without_a_kill_the_trajectories_are_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, issue: str
) -> None:
    """A lifted source and no source at all: same items, outcomes, counts and code."""
    with_source = late(tmp_path / "a", monkeypatch, kind, issue)
    without = late(tmp_path / "b", monkeypatch, kind, issue, halts=False)
    assert with_source.code == without.code
    assert summary(with_source.items) == summary(without.items)
    assert with_source.outcomes == without.outcomes
    assert (with_source.case.requests, with_source.case.tool_runs, with_source.case.counts) == (
        without.case.requests, without.case.tool_runs, without.case.counts)


def test_an_exception_without_a_kill_keeps_its_traceback(tmp_path: Path) -> None:
    exc = ConnectionError("down")

    class Broken:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            raise exc

    deps, _, _ = loop(tmp_path, Script([]), Target())
    with pytest.raises(ConnectionError) as info:
        react(replace(deps, provider=Broken()))
    assert info.value is exc and exc.__context__ is None and exc.__cause__ is None
    names = [f.name for f in traceback.extract_tb(exc.__traceback__)]
    assert names[-3:] == ["react", "run_react", "complete"]


@pytest.mark.parametrize("flag", [None, "kill", "stop"])
def test_the_call_in_flight_is_settled_and_returned(tmp_path: Path, flag: str | None) -> None:
    """No check between ``complete`` and ``settle``: the answer comes back, its tokens and its
    cost are booked as without a kill."""
    card = base.priced_card(tmp_path)
    meter, cost = base.meters(tmp_path)
    stop = StopFlag()
    halts = base.source(tmp_path, meter=meter, cost=cost, stop=stop)
    answer = CompletionResult(text="{}", prompt_tokens=10, completion_tokens=5,
                              finish_reason="stop", tool_calls=None, raw={"usage": {
                                  "prompt_tokens": 10, "completion_tokens": 5,
                                  "total_tokens": 15}})

    class InFlight:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            if flag == "kill":
                base.raise_flag(kill_path(tmp_path))
            elif flag == "stop":
                stop.request_stop()
            return answer

    assert HaltingProvider(InFlight(), halts, card=card).complete(base._req()) is answer
    used, money = meter.usage(), cost.usage()
    assert (used.tokens, used.calls, used.estimated_calls) == (15, 1, 0)
    assert (money.reserved, money.calls, money.estimated_calls) == (0, 1, 0) and money.used > 0


def test_ast_the_kill_check_points_are_exactly_these() -> None:
    assert base._callers({"check_kill"}) == {"check_kill": {
        "security/halt.py:check", "orchestrator/react.py:_check_llm_stop",
        "mcp/server.py:_tools_call", "campaign/engine.py:check_kill",
        "campaign/engine.py:fail", "campaign/engine.py:recon_asset",
        "campaign/engine.py:rank_surface", "cli.py:cmd_recon"}}
    for name, fn in base._functions():
        if name == "campaign/engine.py" and fn.name == "fail":
            body = [n for n in fn.body if not (isinstance(n, ast.Expr)
                                               and isinstance(n.value, ast.Constant))]
            assert ast.unparse(body[0]) == "self.check_kill()"
        if name == "campaign/engine.py" and fn.name in ("recon_asset", "rank_surface"):
            (handler,) = [h for h in ast.walk(fn) if isinstance(h, ast.ExceptHandler)
                          and isinstance(h.type, ast.Name) and h.type.id == "Exception"]
            assert ast.unparse(handler.body[0]) == "self.check_kill()"


# === I110: the engine, outside ``run_react`` =====================================================

class Poses:
    """Engages the kill (or the stop, the LLM stop, nothing) when called."""

    def __init__(self, root: Path, how: str, stop: StopFlag) -> None:
        self.root, self.how, self.stop, self.calls = root, how, stop, 0

    def __call__(self, *_a: Any, **_k: Any) -> None:
        self.calls += 1
        if "kill" in self.how:
            base.raise_flag(kill_path(self.root))
        if "stop" in self.how:
            self.stop.request_stop()
        if "llm" in self.how:
            base.raise_flag(base.llm_flag(self.root))


class Failing(FakeVertical):
    """A subtask that dies — or answers for another lead — outside the model loop."""

    issue: str = ""
    pose: Poses

    def hunt(self, deps: Any, lead: Any, feedback: Any, *, max_steps: int | None = None) -> Any:
        if self.issue in ("hunt_raises", "hunt_other", "hunt_draft_other"):
            self.pose()
        if self.issue == "hunt_raises":
            raise OSError("ledger full")
        if self.issue == "hunt_other":
            return HuntOutcome("ep_other", self.family, probed=False, positive=False,
                               hypothesis=None, finding=None,
                               digest=digest(self.family, probed=False))
        out = super().hunt(deps, lead, feedback, max_steps=max_steps)
        if self.issue == "hunt_draft_other":
            stray = add_draft(deps.memory, "ep_other", self.family)
            return HuntOutcome(lead.endpoint.id, self.family, probed=True, positive=True,
                               hypothesis=None, finding=stray,
                               digest=digest(self.family, probed=True, signal=True))
        return out

    def validate(self, deps: Any, lead: Any, finding: Any, *, persist_unprobed: bool,
                 max_steps: int | None = None) -> Any:
        self.pose()
        if self.issue == "validate_raises":
            raise ValueError("context")
        return ValidateOutcome("fd_other", self.family, probed=False, confirmed=False,
                               finding=None, digest=digest(self.family, probed=False))


FAILURES = ["hunt_raises", "hunt_other", "hunt_draft_other", "validate_raises", "validate_other",
            "validate_not_a_draft"]


def failing(tmp_path: Path, issue: str, how: str) -> tuple[Any, list[Any], list[Any], Poses]:
    stop = StopFlag()
    pose = Poses(tmp_path, how, stop)
    v = Failing("idor", hunts={"/a": ["positive" if issue.startswith("validate")
                                      else "negative"]})
    v.issue, v.pose = issue, pose
    w = base.engine_world(tmp_path, v)
    assert w.guard.halts is not None
    w.guard.halts.stop = stop
    checked = cli._campaign_halt_check(w.guard, "t")
    before: list[Any] = []

    def halt_check() -> None:
        checked()
        before[:] = intact(w.items())
        if issue == "validate_not_a_draft" and any(i.status == "to_validate" for i in w.items()):
            (draft,) = [f for f in w.memory.findings() if f.status == "draft"]
            verdict(w.memory, draft, confirmed=False)            # retracted behind its back
            pose()

    w.env.halt_check = halt_check
    w.run()
    return w, before, intact(w.items()), pose


@pytest.mark.parametrize("issue", FAILURES)
def test_a_failure_outside_the_loop_is_the_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, issue: str
) -> None:
    states: list[str] = []
    real = engine_mod._Engine.save

    def save(self: Any, meta: Any) -> None:
        states.append(meta.state)
        real(self, meta)

    monkeypatch.setattr(engine_mod._Engine, "save", save)
    w, before, after, pose = failing(tmp_path, issue, "kill")
    assert "error" not in states and "runtime error" not in caplog.text   # not even for a while
    meta = w.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == (
        "paused", 14, 2 if issue.startswith("validate") else 1)
    assert pose.calls == 1 and before and after == before


@pytest.mark.parametrize("how", ["none", "stop", "llm"])
@pytest.mark.parametrize("issue", FAILURES)
def test_the_same_failure_without_a_kill_is_unchanged(tmp_path: Path, issue: str, how: str) -> None:
    w, before, after, pose = failing(tmp_path, issue, how)
    meta = w.meta()
    assert (meta.state, meta.last_exit) == ("error", 1) and after == before and pose.calls == 1


def test_a_failure_without_a_halt_source_is_unchanged(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    v = FakeVertical("idor", hunts={"/a": ["raise"]})
    w = base.engine_world(tmp_path, v)
    w.guard.halts, w.env.llm_check = None, None
    assert w.run().exit_code == 1
    w2 = world(tmp_path / "recon", [FakeVertical("idor")], config=CampaignConfig(
        surface=False, gates=frozenset()))
    w2.recon.fail = LookupError
    w2.run()
    assert {i.last.event for i in w2.items() if i.kind == "asset"} == {"RECON_FAILED"}
    w3 = base.engine_world(tmp_path / "rank", FakeVertical("idor", paths=("/a", "/b")),
                           surface=True)
    w3.guard.halts, w3.env.llm_check = None, None

    def broken(_deps: Any) -> Any:
        raise RuntimeError("model down")

    monkeypatch.setattr(engine_mod, "run_surface", broken)
    assert w3.run().exit_code == 0 and [i.priority for i in w3.items()] == [0, 1]


def recon_world(root: Path, how: str, exc: type[BaseException] = LookupError) -> World:
    stop = StopFlag()
    w = world(root, [FakeVertical("idor")], config=CampaignConfig(
        surface=False, gates=frozenset({"before_hunt"}), max_attempts=1))
    w.guard.halts = base.source(root, stop=stop)
    w.env.llm_check = w.guard.halts.check_llm
    w.env.halt_check = cli._campaign_halt_check(w.guard, "t")
    w.recon.on_call = Poses(root, how, stop)
    w.recon.fail = exc
    return w


@pytest.mark.parametrize("exc", [LookupError, ValueError, OSError, RuntimeError])
def test_a_recon_that_raises_under_the_kill_keeps_its_item(tmp_path: Path,
                                                           exc: type[BaseException]) -> None:
    w = recon_world(tmp_path, "kill", exc)
    res = w.run()
    assert (res.exit_code, w.meta().state, w.meta().iterations) == (14, "paused", 1)
    assert len(w.recon.calls) == 1
    for item in w.items():
        assert (item.status, item.attempts, item.feedback) == ("to_recon", 0, ())
        assert item.last is not None and item.last.event == "CREATED"
    kill_path(tmp_path).unlink()
    w.recon.fail, w.recon.on_call = None, None
    assert w.run().exit_code == 10                               # replayed in full


def test_a_recon_that_raises_without_a_kill_is_recon_failed(tmp_path: Path) -> None:
    for how, code in (("none", 10), ("llm", 10), ("stop", 130)):
        w = recon_world(tmp_path / how, how)
        assert w.run().exit_code == code, how
        failed = [i for i in w.items() if i.last is not None and i.last.event == "RECON_FAILED"]
        assert len(failed) == (1 if how == "stop" else 2), how   # a stop: the next dispatch
        assert {i.status for i in failed} == {"needs_human"}


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), Halt("COST_BUDGET", "x"),
                                 Halt("RATE_CAP", "x")], ids=repr)
def test_a_base_exception_of_a_subtask_is_never_replaced(tmp_path: Path, exc: BaseException
                                                         ) -> None:
    def die(_lead: Any) -> None:
        base.raise_flag(kill_path(tmp_path))
        raise exc

    w = base.engine_world(tmp_path, FakeVertical("idor", on_hunt=die))
    assert w.run().exit_code == (130 if isinstance(exc, KeyboardInterrupt)
                                 else halt_mod.HALT_EXIT[exc.kind])  # type: ignore[attr-defined]
    assert [(i.status, i.attempts) for i in w.items()] == [("to_hunt", 0)]


# --- the surface ranking -------------------------------------------------------------------------

def ranked_world(root: Path, how: str) -> tuple[World, FakeVertical, Poses]:
    stop = StopFlag()
    v = FakeVertical("idor", paths=("/a", "/b"))
    w: World = base.engine_world(root, v, surface=True)
    assert w.guard.halts is not None
    w.guard.halts.stop = stop
    w.env.halt_check = cli._campaign_halt_check(w.guard, "t")
    return w, v, Poses(root, how, stop)


@pytest.mark.parametrize("exc", [RuntimeError("context"), OSError("surface.json"), KeyError("k")],
                         ids=repr)
def test_a_ranking_that_fails_under_the_kill_writes_no_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    w, v, pose = ranked_world(tmp_path, "kill")

    def broken(_deps: Any) -> Any:
        pose()
        raise exc

    monkeypatch.setattr(engine_mod, "run_surface", broken)
    res = w.run()
    assert (res.exit_code, w.meta().state, w.meta().iterations) == (14, "paused", 0)
    assert [i.priority for i in w.items()] == [None, None] and v.hunt_calls == []
    assert not (tmp_path / "bughunter_t" / "surface.json").exists()


def test_a_ranking_that_returns_garbage_under_the_kill_is_the_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, v, pose = ranked_world(tmp_path, "kill")

    def garbage(_deps: Any) -> Any:
        pose()
        return [None]                                            # AttributeError in the engine

    monkeypatch.setattr(engine_mod, "run_surface", garbage)
    assert w.run().exit_code == 14 and [i.priority for i in w.items()] == [None, None]


def test_the_real_ranking_whose_write_fails_under_the_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(root: Path, how: str) -> Outcome:
        def full(*_a: Any, **_k: Any) -> None:
            if how == "kill":
                engage(root / "state" / ".runner" / "KILL")
            raise OSError("disk full")

        with monkeypatch.context() as m:
            m.setattr(pipeline_mod, "atomic_write_text", full)
            return late(root, monkeypatch, "surface", "final")

    ref, out = run(tmp_path / "ref", "none"), run(tmp_path / "kill", "kill")
    assert [i.priority for i in ref.items] == [0] and ref.code != 14
    assert (out.code, out.iterations) == (14, 0) and [i.priority for i in out.items] == [None]
    assert out.outcomes == ref.outcomes                          # the ``final`` was journaled


@pytest.mark.parametrize("how,code", [("none", 0), ("stop", 130), ("llm", 19)])
def test_a_ranking_that_fails_without_a_kill_keeps_the_script_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str, code: int
) -> None:
    w, _, pose = ranked_world(tmp_path, how)

    def broken(_deps: Any) -> Any:
        pose()
        raise RuntimeError("model down")

    monkeypatch.setattr(engine_mod, "run_surface", broken)
    assert w.run().exit_code == code and [i.priority for i in w.items()] == [0, 1]


# === unattended ==================================================================================

def engage_flag(rig: URig, monkeypatch: pytest.MonkeyPatch, flag: str) -> Callable[[], None]:
    """What the human does: the command, or a ``touch`` of the variable's path."""
    if flag == "variable":
        panic = rig.tmp / "PANIC"
        monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(panic))
        return lambda: engage(panic)
    argv = ["runner", "kill", *(["--target", HOST] if flag == "target" else [])]

    def pose() -> None:
        assert main(argv) == 0

    return pose


def answers(rig: URig, act: Callable[[int], object], text: str | None) -> None:
    """The scripted model: ``act(n)`` during the n-th call, then always ``text`` (None: the
    brain's own action)."""
    real = rig.brain.complete

    def complete(req: CompletionRequest) -> CompletionResult:
        result = real(req)
        act(len(rig.brain.requests))
        return result if text is None else replace(result, text=text)

    rig.brain.complete = complete  # type: ignore[method-assign]


UNKNOWN = json.dumps({"thought": "t", "action": NEVER})


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("text", [UNKNOWN, GARBAGE], ids=["unknown", "garbage"])
def test_unattended_killed_during_the_last_call(rig: URig, monkeypatch: pytest.MonkeyPatch,
                                                text: str, flag: str) -> None:
    pose = engage_flag(rig, monkeypatch, flag)
    rig.ready_to_hunt()
    card = rig.tmp / "priced.yaml"
    card.write_text(Path(CARD).read_text(encoding="utf-8") + TARIFF, encoding="utf-8")
    cfg = rig.config(budget={"tokens_per_24h": 10**8, "llm_calls_per_24h": 1000,
                             "cost_per_24h": "10", "cost_currency": "EUR"})
    argv = ["--model", str(card), "campaign", "resume", HOST, "--unattended",
            "--runner-config", str(cfg)]
    last = 2 if text == UNKNOWN else 3                           # --max-steps 2 / 2 repairs
    answers(rig, lambda n: pose() if n == last else None, text)
    before = intact(rig.items())
    assert main(argv) == 14
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 14, 1)
    assert intact(rig.items()) == before and len(rig.brain.requests) == last
    assert rig.target.seen == []
    used = CostMeter(cost_meter_path(rig.state), cap=10**15, currency="EUR",
                     clock=rig.clock).usage()
    assert (used.reserved, used.calls) == (0, last) and used.used > 0      # settled
    assert TokenMeter(token_meter_path(rig.state), max_tokens=1, max_calls=1,
                      clock=rig.clock).usage().calls == last
    files = rig.tree()
    assert main(argv) == 14 and rig.tree() == files              # pre-flight: nothing written


@pytest.mark.parametrize("killed", [True, False])
@pytest.mark.parametrize("what", ["provider", "tokenizer"])
def test_a_dead_server_unattended(rig: URig, monkeypatch: pytest.MonkeyPatch, what: str,
                                  killed: bool) -> None:
    rig.ready_to_hunt()

    def die(*_a: Any) -> Any:
        if killed:
            assert main(["runner", "kill"]) == 0
        raise (ConnectionError if what == "provider" else Dead)("server stopped")

    if what == "provider":
        rig.brain.on_call = die
    else:
        monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: type(
            "C", (), {"source": "server", "count": staticmethod(die)})())
    before = intact(rig.items())
    assert rig.unattended() == (14 if killed else 1)
    assert (rig.meta().state, rig.meta().last_exit) == (
        ("paused", 14) if killed else ("error", 1))
    assert intact(rig.items()) == before and rig.target.seen == []


@pytest.mark.parametrize("flag", [*FLAGS, None])
def test_an_unattended_recon_tool_that_raises(rig: URig, monkeypatch: pytest.MonkeyPatch,
                                              flag: str | None) -> None:
    pose = engage_flag(rig, monkeypatch, flag) if flag else (lambda: None)
    rig.ready_to_recon()

    def crash(argv: list[str], **_k: Any) -> Any:
        pose()
        raise LookupError("a bug in the launcher")

    rig.recon.run = crash  # type: ignore[method-assign]
    before = intact(rig.items())
    code = rig.unattended()
    if flag is None:
        (item,) = [i for i in rig.items() if i.kind == "asset"]
        assert item.status == "needs_human" and item.last is not None
        assert item.last.event == "RECON_FAILED" and code == 10
        return
    assert (code, rig.meta().state, rig.meta().last_exit) == (14, "paused", 14)
    assert intact(rig.items()) == before and rig.brain.requests == []


def test_unattended_a_kill_during_the_last_recon_tool_is_exempt(rig: URig) -> None:
    rig.ready_to_recon()
    real = rig.recon.run

    def run(argv: list[str], **k: Any) -> Any:
        result = real(argv, **k)
        if argv[0] == "gau":                                     # the last one
            assert main(["runner", "kill"]) == 0
        return result

    rig.recon.run = run  # type: ignore[method-assign]
    assert rig.unattended() == 10 and rig.meta().iterations == 1
    assert "RECON_DONE" in {i.last.event for i in rig.items() if i.last is not None}


# --- the attended campaign -----------------------------------------------------------------------

def test_an_attended_campaign_killed_at_its_last_step(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    answers(rig, lambda n: main(["runner", "kill"]) if n == 2 else None, UNKNOWN)
    before = intact(rig.items())
    assert main(["--model", CARD, "campaign", "resume", HOST]) == 14
    assert "exit=14" in capsys.readouterr().out
    assert intact(rig.items()) == before and len(rig.brain.requests) == 2
    assert main(["runner", "unkill"]) == 0
    assert main(["--model", CARD, "campaign", "resume", HOST]) == 11   # replayed in full
    (item,) = rig.items()
    assert (item.status, item.attempts) == ("needs_human", 1)


def test_sigterm_during_the_last_answer_still_writes_the_result(rig: URig) -> None:
    """F4: today's 11 (``needs_human``, one attempt) is kept under a stop request."""
    rig.ready_to_hunt()
    answers(rig, lambda n: rig.signals[-1].request_stop() if n == 2 else None, UNKNOWN)
    assert rig.unattended() == 11
    (item,) = rig.items()
    assert (item.status, item.attempts) == ("needs_human", 1)


# === the standalone commands =====================================================================

MODEL_COMMANDS = [["hunt", HOST, "--goal", "g"], ["hunt", HOST], ["surface", HOST],
                  ["validate", HOST]]


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("argv", MODEL_COMMANDS, ids=" ".join)
def test_a_dead_server_under_the_kill_is_14_standalone(
    rig: URig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    argv: list[str], flag: str
) -> None:
    pose = engage_flag(rig, monkeypatch, flag)
    endpoint = add_endpoint(rig)
    add_draft(Memory(rig.tdir), endpoint.id, "idor")

    def die(_n: int) -> None:
        pose()
        raise ConnectionError("server stopped")

    rig.brain.on_call = die
    assert main(["--model", CARD, *argv]) == 14
    assert "halted: kill-switch engaged (" in capsys.readouterr().err
    assert not (rig.tdir / "surface.json").exists()
    assert [f.status for f in Memory(rig.tdir).findings()] == ["draft"]


@pytest.mark.parametrize("argv", MODEL_COMMANDS, ids=" ".join)
def test_an_unknown_last_answer_under_the_kill_is_14_standalone(rig: URig, argv: list[str]) -> None:
    endpoint = add_endpoint(rig)
    add_draft(Memory(rig.tdir), endpoint.id, "idor")
    answers(rig, lambda n: main(["runner", "kill"]) if n == 1 else None, UNKNOWN)
    assert main(["--model", CARD, *argv]) == 14
    assert len(rig.brain.requests) == 1 and rig.target.seen == []
    assert not (rig.tdir / "surface.json").exists()
    assert [f.status for f in Memory(rig.tdir).findings()] == ["draft"]


# --- ``bughunter recon`` ------------------------------------------------------------------------

def crashing(rig: URig, pose: Callable[[], object]) -> LookupError:
    exc = LookupError("a bug in the launcher")

    def crash(argv: list[str], **_k: Any) -> Any:
        pose()
        raise exc

    rig.recon.run = crash  # type: ignore[method-assign]
    return exc


@pytest.mark.parametrize("flag", FLAGS)
def test_recon_that_raises_under_the_kill_is_14(rig: URig, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str], flag: str
                                                ) -> None:
    crashing(rig, engage_flag(rig, monkeypatch, flag))
    assert main(["recon", HOST]) == 14
    out, err = capsys.readouterr()
    assert "halted: kill-switch engaged (" in err and "endpoints recorded" not in out
    assert Memory(rig.tdir).endpoints() == []


@pytest.mark.parametrize("what", ["nothing", "llm"])
def test_recon_that_raises_without_a_kill_is_the_same_exception(
    rig: URig, what: str
) -> None:
    exc = crashing(rig, lambda: main(["runner", "kill", "--llm"]) if what == "llm" else None)
    with pytest.raises(LookupError) as info:
        main(["recon", HOST])
    assert info.value is exc and exc.__context__ is None and exc.__cause__ is None
    names = [f.name for f in traceback.extract_tb(exc.__traceback__)]
    assert names.count("cmd_recon") == 1 and "check_kill" not in names
    assert names[names.index("cmd_recon") + 1] == "run_recon_pipeline"


def test_recon_that_raises_under_a_stop_request_is_the_same_exception(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    stop = StopFlag()
    stop.request_drain()
    real = config.default_halts
    monkeypatch.setattr(config, "default_halts", lambda t: replace(real(t), stop=stop))
    exc = crashing(rig, stop.request_stop)
    with pytest.raises(LookupError) as info:
        main(["recon", HOST])
    assert info.value is exc


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3)], ids=repr)
def test_recon_interrupted_under_the_kill_is_unchanged(rig: URig, exc: BaseException) -> None:
    def crash(argv: list[str], **_k: Any) -> Any:
        assert main(["runner", "kill"]) == 0
        raise exc

    rig.recon.run = crash  # type: ignore[method-assign]
    with pytest.raises(type(exc)) as info:
        main(["recon", HOST])
    assert info.value is exc


def test_recon_whose_ledger_write_fails_under_the_kill_is_14(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_a: Any, **_k: Any) -> Any:
        assert main(["runner", "kill"]) == 0
        raise OSError("disk full")

    monkeypatch.setattr(Memory, "add_endpoint", full)
    assert main(["recon", HOST]) == 14


def test_recon_with_a_bare_guard_gets_the_default_source(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from test_halt_engine import _bare_guard_seam

    (_bare_guard_seam(monkeypatch), crashing(rig, lambda: main(["runner", "kill"])))
    assert main(["recon", HOST]) == 14


def test_recon_killed_during_its_last_tool_is_persisted(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    real = rig.recon.run

    def run(argv: list[str], **k: Any) -> Any:
        result = real(argv, **k)
        if argv[0] == "gau":
            assert main(["runner", "kill"]) == 0
        return result

    rig.recon.run = run  # type: ignore[method-assign]
    assert main(["recon", HOST]) == 0
    assert "endpoints recorded: 1" in capsys.readouterr().out
    assert len(Memory(rig.tdir).endpoints()) == 1


# === P7: MCP =====================================================================================

BAD_CALLS: list[tuple[str, dict[str, Any]]] = [
    *MODEL_TOOLS, ("hunt", {"max_steps": "many"}), ("hunt", {"seeds": 3}), ("validate", {}),
    ("validate", {"attacker": "alice", "victim": "bob", "id_map": {"/c/{id}": [1]}})]


def mcp_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: str) -> Callable[[], None]:
    if flag == "variable":
        monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(tmp_path / "PANIC"))
        return lambda: engage(tmp_path / "PANIC")
    argv = ["runner", "kill", *(["--target", HOST] if flag == "target" else [])]

    def pose() -> None:
        assert main(argv) == 0

    return pose


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize(("name", "args"), BAD_CALLS)
def test_p7_a_kill_ends_the_server_before_anything_is_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any], flag: str
) -> None:
    pose = mcp_flag(tmp_path, monkeypatch, flag)
    brain, target = Brain(), Target()
    runtime, _ = mcp_world(tmp_path, monkeypatch, brain, target)
    for attr in ("provider_factory", "counter_factory", "http_factory"):
        setattr(runtime, attr, lambda *a, **k: pytest.fail("a dependency was built"))
    pose()
    root = tmp_path / "state"
    before = world_tree(root)
    with runtime, pytest.raises(Halt) as info:
        McpServer(runtime).handle(mcp_call(name, args))
    assert info.value.kind == "KILL_SWITCH"
    assert world_tree(root) == before and brain.requests == [] and target.seen == []


@pytest.mark.parametrize("name", ["surface", "validate"])
def test_p7_a_kill_ends_the_server_even_without_an_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    runtime, _ = mcp_world(tmp_path, monkeypatch, Brain(), Target())
    for path in config.target_dir(HOST).glob("*.jsonl"):
        path.unlink()
    assert main(["runner", "kill"]) == 0
    with runtime, pytest.raises(Halt, match="KILL_SWITCH"):
        McpServer(runtime).handle(mcp_call(name))


def test_p7_the_order_is_kill_then_llm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, guard = mcp_world(tmp_path, monkeypatch, Brain(), Target())
    spy = _Spy(kill=guard.halts.kill, llm=guard.halts.llm)
    spy.seen = []
    guard.halts = spy
    monkeypatch.setattr(runtime, "run_hunt", lambda a: pytest.fail("the handler ran"))
    assert main(["runner", "kill"]) == main(["runner", "kill", "--llm"]) == 0
    with runtime, pytest.raises(Halt, match="KILL_SWITCH"):
        McpServer(runtime).handle(mcp_call("hunt"))
    assert spy.seen == ["kill"]


def test_p7_a_stop_request_or_no_source_checks_nothing(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, guard = mcp_world(tmp_path, monkeypatch, Brain(), Target())
    stop = StopFlag()
    stop.request_stop()
    guard.halts.stop = stop
    bad = mcp_call("hunt", {"max_steps": "many"})
    with runtime:
        server = McpServer(runtime)
        for halts in (guard.halts, None):
            guard.halts = halts
            answer = server.handle(bad)                          # today's tool error, no Halt
            assert answer is not None and answer["result"]["isError"] is True
            assert "tool error" in answer["result"]["content"][0]["text"]


def test_p7_model_free_tools_are_not_checked_by_it(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, _ = mcp_world(tmp_path, monkeypatch, Brain(), Target())
    assert main(["runner", "kill"]) == 0
    with runtime:
        answer = McpServer(runtime).handle(mcp_call("status"))
    assert answer is not None and answer["result"]["isError"] is False


@pytest.mark.parametrize(("name", "args"), MODEL_TOOLS)
@pytest.mark.parametrize("what", ["dead", "unknown"])
def test_a_kill_during_an_mcp_call_ends_the_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any], what: str
) -> None:
    def act(_n: int) -> None:
        assert main(["runner", "kill"]) == 0
        if what == "dead":
            raise ConnectionError("secret-host:8080 refused")

    brain = Brain(act)
    if what == "unknown":
        real = brain.complete
        brain.complete = lambda req: replace(real(req), text=UNKNOWN)  # type: ignore[method-assign]
    runtime, _ = mcp_world(tmp_path, monkeypatch, brain, Target())
    with runtime, pytest.raises(Halt) as info:
        McpServer(runtime).handle(mcp_call(name, args))
    assert info.value.kind == "KILL_SWITCH" and len(brain.requests) == 1
    assert [f.status for f in Memory(config.target_dir(HOST)).findings()] == ["draft"]


@pytest.mark.parametrize(("name", "args"), [("surface", {}), ("hunt", {"max_steps": "many"})])
def test_mcp_serve_exits_14_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    name: str, args: dict[str, Any]
) -> None:
    from test_halt_engine import cli_rig

    target = Target()
    cli_rig(tmp_path, monkeypatch, Brain(), target)              # no endpoint at all
    real = cli._mcp_runtime

    def spy(*a: Any, **k: Any) -> Any:
        runtime = real(*a, **k)
        runtime.http_factory = lambda g: HttpClient(g, client=base.httpx.Client(
            transport=base.httpx.MockTransport(target)))
        return runtime

    monkeypatch.setattr(cli, "_mcp_runtime", spy)
    transport = InMemoryTransport([mcp_call(name, args), mcp_call("status")])
    monkeypatch.setattr(cli, "StdioTransport", lambda: transport)
    assert main(["runner", "kill"]) == 0
    capsys.readouterr()
    assert main(["--model", CARD, "mcp", "serve", HOST]) == 14
    assert "halted: kill-switch engaged" in capsys.readouterr().err and target.seen == []


# === I110, exemption (v1.27.2): outside the loop, no campaign item — the ORIGINAL error ===========
#
# Standalone ``hunt``/``surface``/``validate`` and the MCP handlers: an exception raised OUTSIDE
# ``run_react`` after the kill (or the LLM stop) keeps today's error. Nothing is sent, asked,
# counted nor launched after it; the next act is stopped.

STOPS = ["KILL", "KILL_LLM"]
ERRORS = [OSError, ValueError]


@dataclass
class Breaks:
    """Engages ``flag``, notes the counters, then fails (EVERY time it is called)."""

    flag: Path
    exc: type[Exception]
    counters: Callable[[], tuple[int, ...]]
    seen: list[tuple[int, ...]]

    def __call__(self, *_a: Any, **_k: Any) -> Any:
        engage(self.flag)
        self.seen.append(self.counters())
        raise self.exc("disk full")


def counting() -> tuple[_Counting, Callable[..., _Counting]]:
    counter = _Counting()
    return counter, lambda *_a, **_k: counter


SITES = ["hunt", "goal", "surface", "validate"]
ABORTED = {"hunt": "hunt", "goal": "hunt", "surface": "surface", "validate": "validate"}


@pytest.mark.parametrize("exc", ERRORS)
@pytest.mark.parametrize("stop", STOPS)
@pytest.mark.parametrize("site", SITES)
def test_outside_the_loop_a_standalone_command_keeps_its_error(
    rig: URig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], site: str,
    stop: str, exc: type[Exception]
) -> None:
    accounts = json.loads((rig.tdir / "accounts.json").read_text(encoding="utf-8"))
    accounts["id_map"] = {"/c/{id}": [1, 2], "/d/{id}": [1, 2]}   # two endpoints, two drafts
    (rig.tdir / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    memory = Memory(rig.tdir)
    if site in ("surface", "validate"):
        for path in ("/c/{id}", "/d/{id}"):
            ep = memory.add_endpoint(base.Endpoint(
                id=memory.new_id("ep"), ts="", method="GET", url=f"https://{HOST}{path}",
                host=HOST, path=path, params=[{"name": "id", "in": "path"}], auth=True,
                source="recon", tested_for=[]))
            add_draft(memory, ep.id, "idor")
        answers(rig, lambda n: None, json.dumps({"thought": "t", "action": FINAL}))
    counter, factory = counting()
    monkeypatch.setattr(cli, "make_counter", factory)

    def counters() -> tuple[int, ...]:
        return (len(rig.brain.requests), len(rig.target.seen), counter.calls, len(rig.recon.runs))

    broken = Breaks(rig.state / ".runner" / stop, exc, counters, [])
    owner, name = {"hunt": (Memory, "add_hypothesis"), "validate": (Memory, "add_finding"),
                   "surface": (pipeline_mod, "atomic_write_text"),
                   "goal": (cli, "load_agents_md")}[site]
    argv = ["--model", CARD, ABORTED[site], HOST, *(["--goal", "g"] if site == "goal" else [])]
    with monkeypatch.context() as m:
        m.setattr(owner, name, broken)
        assert main(argv) == 1
    error = f"error: {ABORTED[site]} aborted: {exc.__name__}: disk full\n"
    if ABORTED[site] == "hunt":
        endpoint = base.load_model_card(CARD).endpoint
        error += f"       (is the LLM endpoint reachable at {endpoint}?)\n"
    assert capsys.readouterr().err == error                      # today's text, nothing else
    assert broken.seen == [counters()]                           # ZERO act after, no next item
    assert (counters()[0] > 0) == (site != "goal")
    assert [f.status for f in Memory(rig.tdir).findings()] == (
        ["draft"] * 2 if site in ("surface", "validate") else [])
    assert not (rig.tdir / "surface.json").exists()
    if site == "hunt":                                           # one endpoint is still to test
        assert sorted(len(e.tested_for) for e in Memory(rig.tdir).endpoints()) == [0, 1]
    # the next act, once the disk is fine again
    before = counters()
    assert main(argv) == (14 if stop == "KILL" else 19)
    assert "halted: " in capsys.readouterr().err
    assert (counters()[0], counters()[1], counters()[3]) == (before[0], before[1], before[3])


MCP_SITES = ["surface", "validate", "recon-ledger", "recon-tool"]


@pytest.mark.parametrize("exc", ERRORS)
@pytest.mark.parametrize("stop", STOPS)
@pytest.mark.parametrize("site", MCP_SITES)
def test_outside_the_loop_an_mcp_handler_keeps_its_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, site: str, stop: str, exc: type[Exception]
) -> None:
    brain, target, runner = Brain(), Target(), FakeRunner()
    real = brain.complete
    text = json.dumps({"thought": "t", "action": FINAL})
    brain.complete = lambda req: replace(real(req), text=text)  # type: ignore[method-assign]
    runtime, _ = mcp_world(tmp_path, monkeypatch, brain, target)
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: runner)
    counter, factory = counting()
    runtime.counter_factory = factory
    memory = Memory(config.target_dir(HOST))
    # BH25 (PLAN §BH25.9): a distinct title = its own class, so it is not merged (a 2nd draft).
    add_draft(memory, memory.endpoints()[0].id, "idor", title="Fake idor finding [second]")

    def counters() -> tuple[int, ...]:
        return (len(brain.requests), len(target.seen), counter.calls, len(runner.runs))

    broken = Breaks(tmp_path / "state" / ".runner" / stop, exc, counters, [])
    owner, name = {"surface": (pipeline_mod, "atomic_write_text"),
                   "validate": (Memory, "add_finding"),
                   "recon-ledger": (Memory, "add_endpoint"),
                   "recon-tool": (runner, "run")}[site]
    tool = site.split("-")[0]
    args = {} if tool != "validate" else MODEL_TOOLS[2][1]
    with runtime:
        server = McpServer(runtime)
        with monkeypatch.context() as m:
            m.setattr(owner, name, broken)
            answer = server.handle(mcp_call(tool, args))
        assert answer is not None
        if exc is OSError:
            assert "result" not in answer
            assert answer["error"] == {"code": -32603, "message": "OSError: disk full"}
        else:
            assert "error" not in answer
            assert answer["result"] == {"isError": True, "content": [
                {"type": "text", "text": "tool error: ValueError: disk full"}]}
        assert broken.seen == [counters()]                       # ZERO act after, no next item
        assert (counters()[0] > 0) == (tool != "recon")
        assert [f.status for f in memory.findings()] == ["draft"] * 2
        assert not (config.target_dir(HOST) / "surface.json").exists()
        # the server is alive, and serves what emits nothing
        before = counters()
        for method in ("ping", "tools/list"):
            served = server.handle({"jsonrpc": "2.0", "id": 2, "method": method})
            assert served is not None and "result" in served
        alive = server.handle(mcp_call("status"))
        assert alive is not None and alive["result"]["isError"] is False
        assert counters() == before
        # the next act
        if stop == "KILL_LLM":
            for again, more in MODEL_TOOLS:
                refused = server.handle(mcp_call(again, more))
                assert refused is not None and refused["result"] == base.REFUSED
        else:
            for again, more in [*MODEL_TOOLS, ("recon", {}),
                                ("http_probe", {"url": f"https://{HOST}/"})]:
                with pytest.raises(Halt) as info:
                    server.handle(mcp_call(again, more))
                assert info.value.kind == "KILL_SWITCH"
        assert (counters()[0], counters()[1], counters()[3]) == (before[0], before[1], before[3])


# === review (v1.27.3) =============================================================================

def empty_view(root: Path, how: str, **cfg: Any) -> tuple[World, FakeVertical, Poses]:
    """A campaign whose ranking has NO candidate (every endpoint already tested for idor): the
    real ``run_surface`` returns before ``run_react``, hence before P1."""
    stop = StopFlag()
    v = FakeVertical("idor", paths=("/a", "/b"))
    w: World = base.engine_world(root, v, surface=True, retest=True, **cfg)
    assert w.guard.halts is not None
    w.guard.halts.stop = stop
    w.env.halt_check = cli._campaign_halt_check(w.guard, "t")
    v.seed(w.memory, w.env.scope)
    for ep in w.memory.endpoints():
        w.memory.add_endpoint(replace(ep, ts="", tested_for=["idor"]))
    return w, v, Poses(root, how, stop)


@pytest.mark.parametrize("gates", [(), ("before_hunt",)], ids=["no-gate", "gate"])
@pytest.mark.parametrize("how", ["kill", "kill+llm", "kill+stop"])
def test_an_empty_ranking_under_the_kill_writes_no_priority(
    tmp_path: Path, how: str, gates: tuple[Any, ...]
) -> None:
    """Already engaged: 14 before any ranking — no priority, no gate, no ``surface.json``."""
    w, v, pose = empty_view(tmp_path, how, gates=frozenset(gates))
    pose()
    for _ in range(2):
        res = w.run()
        assert (res.exit_code, w.meta().state, w.meta().iterations) == (14, "paused", 0)
        assert [i.priority for i in w.items()] == [None, None] and v.hunt_calls == []
        assert w.store.pending_checkpoint(w.meta().id) is None
        assert not (tmp_path / "bughunter_t" / "surface.json").exists()


def test_an_empty_ranking_killed_on_entry_writes_no_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Engaged while the run is already going, right before the ranking (during the seeding)."""
    w, v, pose = empty_view(tmp_path, "kill")
    real = engine_mod._Engine.seed_leads

    def seed(self: Any) -> None:
        real(self)
        pose()

    monkeypatch.setattr(engine_mod._Engine, "seed_leads", seed)
    assert w.run().exit_code == 14 and pose.calls == 1
    assert [i.priority for i in w.items()] == [None, None] and v.hunt_calls == []


def test_a_kill_before_the_ranking_calls_nothing(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the LLM check AND the ranking, whatever the view holds."""
    w, v, pose = ranked_world(tmp_path, "kill")
    monkeypatch.setattr(engine_mod, "run_surface", lambda _d: pytest.fail("ranked"))
    w.env.llm_check = lambda: pytest.fail("the LLM stop was checked first")
    pose()
    assert w.run().exit_code == 14 and [i.priority for i in w.items()] == [None, None]


@pytest.mark.parametrize(("how", "code", "priorities"), [
    ("none", 0, [0, 1]), ("stop", 130, [0, 1]), ("llm", 19, [None, None])])
def test_an_empty_ranking_without_a_kill_is_unchanged(tmp_path: Path, how: str, code: int,
                                                      priorities: list[int | None]) -> None:
    w, _, pose = empty_view(tmp_path, how)
    pose()
    assert w.run().exit_code == code and [i.priority for i in w.items()] == priorities


def test_nothing_to_rank_keeps_the_idle_path_under_the_kill(tmp_path: Path) -> None:
    """Everything ranked already: no ranking, hence no check — the gate still opens (10)."""
    w, v, pose = empty_view(tmp_path, "kill", gates=frozenset({"before_hunt"}))
    with w.store.lock():
        engine = engine_mod._Engine(w.env, w.meta())
        engine.preconditions()
        engine.seed_leads()
        engine.rank_surface()                                    # ranked, no kill
    ranked = [i.priority for i in w.items()]
    pose()
    assert ranked == [0, 1] and w.run().exit_code == 10
    assert [i.priority for i in w.items()] == ranked and v.hunt_calls == []


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("gates", ["none", "before_hunt"])
def test_cli_retest_with_an_empty_view_under_the_kill(
    rig: URig, monkeypatch: pytest.MonkeyPatch, gates: str, flag: str
) -> None:
    """The real ``campaign run --skip-recon --retest``: like the LLM stop, no priority."""
    memory, endpoint = Memory(rig.tdir), add_endpoint(rig)
    memory.add_endpoint(replace(endpoint, ts="", tested_for=["idor"]))
    argv = ["--skip-recon", "--retest", "--gates", gates, "--max-steps", "2",
            "--max-attempts", "1"]
    engage_flag(rig, monkeypatch, flag)()
    assert rig.run(*argv) == 14
    assert (rig.meta().state, rig.meta().last_exit, rig.meta().iterations) == ("paused", 14, 0)
    assert [(i.status, i.priority, i.attempts) for i in rig.items()] == [("to_hunt", None, 0)]
    assert rig.store().pending_checkpoint(rig.meta().id) is None
    assert not (rig.tdir / "surface.json").exists()
    assert rig.brain.requests == [] and rig.target.seen == []


@pytest.mark.parametrize(("gates", "code"), [("none", 19), ("before_hunt", 10)])
def test_cli_retest_with_an_empty_view_under_the_llm_stop_is_unchanged(
    rig: URig, gates: str, code: int
) -> None:
    memory, endpoint = Memory(rig.tdir), add_endpoint(rig)
    memory.add_endpoint(replace(endpoint, ts="", tested_for=["idor"]))
    assert main(["runner", "kill", "--llm"]) == 0
    assert rig.run("--skip-recon", "--retest", "--gates", gates, "--max-steps", "2",
                   "--max-attempts", "1") == code
    assert [i.priority for i in rig.items()] == [None]
    assert not (rig.tdir / "surface.json").exists() and rig.brain.requests == []


# --- behaviour of what only the AST pin caught ---------------------------------------------------

def test_final_under_the_kill_at_the_iteration_cap_is_12(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cap comes before ``halt_check`` (§S4.4.4): 12 and the written result, as without."""
    real = base.engine_world
    monkeypatch.setattr(base, "engine_world", lambda *a, **k: real(
        *a, **{**k, "max_attempts": 3, "max_iterations": 1}))
    ref = late(tmp_path / "ref", monkeypatch, "hunt", "final")
    out = late(tmp_path / "kill", monkeypatch, "hunt", "final",
               at=last_of("final", ref.case), how="kill")
    assert (ref.code, out.code, out.iterations) == (12, 12, 1) and out.case.posed
    assert summary(out.items) == summary(ref.items) and out.outcomes == ref.outcomes == ["done"]
    assert [(i.status, i.attempts) for i in out.items] == [("to_hunt", 1)]


@pytest.mark.parametrize("killed", [True, False])
@pytest.mark.parametrize("exc", [KeyboardInterrupt(), Halt("COST_BUDGET", "x"),
                                 Halt("RATE_CAP", "x"), Halt("JOURNAL_UNAVAILABLE", "x")],
                         ids=repr)
def test_a_base_exception_of_a_recon_is_never_replaced(
    tmp_path: Path, exc: BaseException, killed: bool
) -> None:
    def die(_asset: str) -> None:
        if killed:
            base.raise_flag(kill_path(tmp_path))
        raise exc

    w = recon_world(tmp_path, "none")
    w.recon.on_call, w.recon.fail = die, None
    assert w.run().exit_code == (130 if isinstance(exc, KeyboardInterrupt)
                                 else halt_mod.HALT_EXIT[exc.kind])  # type: ignore[attr-defined]
    assert {(i.status, i.attempts, i.last.event if i.last else None)
            for i in w.items()} == {("to_recon", 0, "CREATED")}


@pytest.mark.parametrize("killed", [True, False])
@pytest.mark.parametrize("exc", [KeyboardInterrupt(), Halt("COST_BUDGET", "x")], ids=repr)
def test_a_base_exception_of_a_ranking_is_never_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: BaseException, killed: bool
) -> None:
    w, _, pose = ranked_world(tmp_path, "kill" if killed else "none")

    def die(_deps: Any) -> Any:
        pose()
        raise exc

    monkeypatch.setattr(engine_mod, "run_surface", die)
    assert w.run().exit_code == (130 if isinstance(exc, KeyboardInterrupt) else 20)
    assert [i.priority for i in w.items()] == [None, None]


def test_a_killed_recon_ends_the_run_by_itself(tmp_path: Path) -> None:
    """``Halt``, not a mere ``return`` (no dispatch check stands in for it)."""
    w = recon_world(tmp_path, "kill")
    w.env.halt_check = None
    assert w.run().exit_code == 14 and len(w.recon.calls) == 1 and w.meta().iterations == 1


@pytest.mark.parametrize("gates", [(), ("before_hunt",)], ids=["no-gate", "gate"])
def test_a_ranking_that_fails_under_the_kill_ends_the_run_by_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gates: tuple[Any, ...]
) -> None:
    """``Halt``, not a mere ``return``: no gate opened, no dispatch, whoever checks next."""
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = base.engine_world(tmp_path, v, surface=True, gates=frozenset(gates))
    w.env.halt_check = None

    def broken(_deps: Any) -> Any:
        base.raise_flag(kill_path(tmp_path))
        raise RuntimeError("context")

    monkeypatch.setattr(engine_mod, "run_surface", broken)
    assert w.run().exit_code == 14 and v.hunt_calls == [] and w.meta().iterations == 0
    assert w.store.pending_checkpoint(w.meta().id) is None
    assert [i.priority for i in w.items()] == [None, None]


def test_ast_rank_surface_checks_the_kill_exactly_twice() -> None:
    calls: dict[str, int] = {}
    for rel, fn in base._functions():
        n = sum(1 for c in ast.walk(fn) if isinstance(c, ast.Call)
                and base._call_name(c) == "check_kill")
        if n:
            calls[f"{rel}:{fn.name}"] = n
        if (rel, fn.name) == ("campaign/engine.py", "rank_surface"):
            (block,) = [b for b in ast.walk(fn) if isinstance(b, ast.Try)]
            assert ast.unparse(block.body[0]) == "self.check_kill()"
            assert ast.unparse(block.handlers[-1].body[0]) == "self.check_kill()"
    assert calls.pop("campaign/engine.py:rank_surface") == 2
    assert calls and set(calls.values()) == {1}


# === end to end: real supervisor, real PopenSpawner, real children ===============================

_CHILD = """
import os, sys
from dataclasses import replace
import _llm_stop_child as child
from bughunter import cli

KILL = ["runner", "kill"] + (["--target", os.environ["LATE_TARGET"]]
                             if "LATE_TARGET" in os.environ else [])
POSE, TEXT = int(os.environ.get("LATE_POSE", "0")), os.environ.get("LATE_TEXT", "")
Real, Recon = child.Brain, child.FakeRecon

class Brain(Real):
    def complete(self, req):
        result = super().complete(req)
        if len(self.requests) == POSE:
            assert cli.main(KILL) == 0
        return replace(result, text=TEXT) if TEXT else result

class Crash(Recon):
    def run(self, argv, **k):
        super().run(argv, **k)
        if os.environ.get("LATE_RECON") == "kill":
            assert cli.main(KILL) == 0
        if "LATE_RECON" in os.environ:
            raise LookupError("a bug in the launcher")
        return child.external.CommandResult(present=True, returncode=0, stdout="", stderr="")

child.Brain, child.FakeRecon = (lambda on_call=None: Brain()), Crash
raise SystemExit(child.main(sys.argv[1:]))
"""


@dataclass
class LateChildren(Children):
    """The S4-9c children, with a model / a recon runner that can be killed late."""

    def popen(self, argv: Sequence[str], *, env: Mapping[str, str], stdin: int,
              close_fds: bool) -> subprocess.Popen[bytes]:
        assert list(argv[:3]) == [sys.executable, "-m", "bughunter"]
        with (self.out.parent / "child.log").open("ab") as log:
            proc = subprocess.Popen(
                [sys.executable, "-B", "-c", textwrap.dedent(_CHILD), *argv[3:]],
                env={**env, "PYTHONPATH": os.pathsep.join([str(SRC_ROOT), str(TESTS)]),
                     "PYTHONDONTWRITEBYTECODE": "1", "LLM_STOP_OUT": str(self.out), **self.env},
                stdin=stdin, close_fds=close_fds, stdout=log, stderr=log)
        self.procs.append(proc)
        return proc


@pytest.fixture
def child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[LateChildren]:
    rig = make_rig(tmp_path, monkeypatch)
    out = tmp_path / "out" / "runs.jsonl"
    out.parent.mkdir()
    children = LateChildren(rig, out)
    yield children
    for proc in children.procs:                                  # only the PIDs started here
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=30)


@pytest.mark.parametrize("flag", ["global", "target"])
@pytest.mark.parametrize("what", ["hunt", "recon"])
def test_e2e_the_runners_child_killed_late_is_14(child: LateChildren, what: str, flag: str) -> None:
    rig = child.rig
    if what == "hunt":
        rig.ready_to_hunt()
        child.env.update(LATE_POSE="2", LATE_TEXT=UNKNOWN)
    else:
        rig.ready_to_recon()
        child.env["LATE_RECON"] = "kill"
    if flag == "target":
        child.env["LATE_TARGET"] = HOST
    before = intact(rig.items())
    code = child.run(e2e_config(child), 60.0)
    (run,) = child.runs()                                        # one launch, never relaunched
    assert run == {"code": 14, "calls": 2 if what == "hunt" else 0, "requests": 0,
                   "recon": 0 if what == "hunt" else 1}, child.log()
    assert code == (14 if flag == "global" else 0)               # the runner itself
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 14, 1)
    assert intact(rig.items()) == before
    names = child.events()
    assert "child_error" not in names and "checkpoint_pending" not in names
    assert "needs_human" not in names and not (rig.state / ".runner" / "HALT").exists()
    assert "Traceback" not in child.log()
    # lifted: the same dispatch is replayed to its end
    child.env.clear()
    assert main(["runner", "unkill", *(["--target", HOST] if flag == "target" else [])]) == 0
    assert child.run(e2e_config(child), child.total + 400.0) == 0
    assert child.runs()[1]["code"] in (0, 10, 11), child.log()
