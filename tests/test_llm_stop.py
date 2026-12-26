"""S4-9c — the LLM stop: ``runner kill|unkill --llm`` (PLAN §S4.18.3, I100–I103).

* I100 — checked before EVERY step of the model-driven loop: P1 (each ReAct step, before the
  tokenizer), P1b (each repair turn, same), P2 (each ``complete``, before ``meter.admit`` and the
  cost reservation), P3 (each answer but ``final``, unknown tools included), P3b (a definitive
  parse failure), P8 (any exception leaving the loop), P4 (the engine, for a hunt/validate pick,
  before ``halt_check`` and the iteration counter), P5 (surface ranking deferred), P6 (unattended
  pre-flight), P7 (MCP, before the handler); a stop engaged DURING a call still settles what it
  spent;
* I101 — independent of the kill-switch, recon, gates, reports and model-free MCP tools;
* I102 — the item is intact, no attempt consumed, no checkpoint touched;
* I103 — engaged and lifted by a human command only (AST).

Hermetic: ``tmp_path`` state, scripted model, ``httpx.MockTransport`` target, fake recon
runner, frozen clocks, sockets and processes refused; placeholder hosts under ``*.example``.
"""

from __future__ import annotations

import ast
import errno
import inspect
import json
import os
import stat
import traceback
from collections.abc import Callable, Iterator
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from _campaign_fakes import FakeDeps, FakeVertical, add_draft, world
from _runner_rig import no_network as no_sockets
from _runner_rig import no_popen
from _unattended_rig import (
    CARD,
    CLOSED_WINDOW,
    HOST,
    RESERVE,
    RUN_FLAGS,
    URig,
    changed,
    make_rig,
    runner_files,
)
from bughunter import cli, config
from bughunter.campaign import CampaignConfig, WorkItem
from bughunter.campaign import engine as engine_mod
from bughunter.cli import main
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import Budget, CompletionRequest, CompletionResult, load_model_card
from bughunter.llm.budget import TokenizerUnavailable
from bughunter.llm.halting import HaltingProvider
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator import pipeline as pipeline_mod
from bughunter.orchestrator.pipeline import CsrfPoint, RuntimeDeps
from bughunter.orchestrator.react import _Regenerator
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.runner import plan as plan_mod
from bughunter.security import (
    HALT_EXIT,
    CostMeter,
    CostUsage,
    Decision,
    Halt,
    HaltKind,
    HaltSource,
    HourlyCap,
    KillSwitch,
    StopFlag,
    TokenMeter,
    cost_meter_path,
    env_llm_kill_path,
    flag_alias,
    global_kill_paths,
    global_llm_kill_paths,
    hourly_cap_path,
    target_llm_kill_path,
    token_meter_path,
)
from bughunter.security import halt as halt_mod
from bughunter.tools.base import RunCtx, ScopeViolation, ToolResult
from bughunter.tools.http import HttpClient
from test_campaign_per_gate import by_gate, human_decides, make_world, per_gate
from test_campaign_per_gate import tree as world_tree
from test_halt_engine import FINAL, Target, idor_action, logged, react, react_rig
from test_halt_engine import _mcp_world as mcp_world
from test_step_budget import GARBAGE, FakeProbe, Script, make_deps

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
ENV = halt_mod.LLM_KILL_FILE_ENV
TARIFF = 'tariff:\n  currency: EUR\n  input_per_mtok: "0.25"\n  output_per_mtok: "1.00"\n'


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    no_sockets(monkeypatch)
    no_popen(monkeypatch)
    monkeypatch.delenv(ENV, raising=False)
    monkeypatch.delenv(halt_mod.KILL_FILE_ENV, raising=False)
    yield


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(root))
    monkeypatch.chdir(tmp_path)
    return root


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> URig:
    return make_rig(tmp_path, monkeypatch)


def raise_flag(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")


def llm_flag(tmp_path: Path) -> Path:
    return tmp_path / "flags" / "KILL_LLM"


def source(tmp_path: Path, **kw: Any) -> HaltSource:
    return HaltSource(kill=KillSwitch((tmp_path / "flags" / "KILL",)),
                      llm=KillSwitch((llm_flag(tmp_path),)), **kw)


# === the primitives ===========================================================================

def test_the_frozen_constants_and_codes() -> None:
    assert (halt_mod.LLM_KILL_FILENAME, ENV) == ("KILL_LLM", "BUGHUNTER_LLM_KILL_FILE")
    assert halt_mod.HALT_KINDS[-1] == "LLM_STOP" and HALT_EXIT["LLM_STOP"] == 19
    assert engine_mod.EXIT_LLM_STOP == plan_mod.EXIT_LLM_STOP == 19
    assert "EXIT_LLM_STOP" in engine_mod.__all__ and "EXIT_LLM_STOP" in plan_mod.__all__
    assert [f.name for f in fields(HaltSource)][-2:] == ["cost", "llm"]
    assert [f.name for f in fields(engine_mod.CampaignEnv)][-1] == "llm_check"
    assert [f.name for f in fields(plan_mod.Snapshot)][-1] == "llm_stop"
    assert str(Halt("LLM_STOP", "/x/KILL_LLM")) == "LLM_STOP: /x/KILL_LLM"


def test_the_flag_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, default = tmp_path / "s", tmp_path / "s" / ".runner" / "KILL_LLM"
    assert (env_llm_kill_path(), global_llm_kill_paths(root)) == (None, (default,))
    monkeypatch.setenv(ENV, "")                              # empty = absent
    assert (env_llm_kill_path(), global_llm_kill_paths(root)) == (None, (default,))
    extra = tmp_path / "ops" / "NO_LLM"
    monkeypatch.setenv(ENV, str(extra))                      # ADDS, never replaces
    assert (env_llm_kill_path(), global_llm_kill_paths(root)) == (extra, (default, extra))
    assert global_kill_paths(root) == (root / ".runner" / "KILL",)
    monkeypatch.setenv(ENV, str(default))                    # the default itself: once
    assert global_llm_kill_paths(root) == (default,)
    assert target_llm_kill_path(root / "t") == root / "t" / "KILL_LLM"
    assert not root.exists()


def test_every_halt_source_carries_both_independent_sets(
    state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV, str(tmp_path / "NO_LLM"))
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(tmp_path / "PANIC"))
    kills = (state / ".runner" / "KILL", tmp_path / "PANIC", state / "bughunter_acme" / "KILL")
    stops = (state / ".runner" / "KILL_LLM", tmp_path / "NO_LLM",
             state / "bughunter_acme" / "KILL_LLM")

    def refuse(*_a: object, **_k: object) -> Any:
        raise AssertionError("disk access while building a halt source")

    with monkeypatch.context() as m:
        for name in ("lstat", "stat", "open", "mkdir"):
            m.setattr(os, name, refuse)
        attended = config.default_halts("acme")
        unattended = config.unattended_halts("acme", stop=StopFlag(), requests_per_hour=1,
                                             tokens_per_24h=1, llm_calls_per_24h=1)
    for halts in (attended, unattended):
        assert halts.llm is not None
        assert (halts.kill.paths, halts.llm.paths) == (kills, stops)
    assert not state.exists()


def test_both_sets_of_an_unattended_source_come_from_one_default(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built: list[HaltSource] = []
    real = config.default_halts

    def spy(target: str) -> HaltSource:
        built.append(real(target))
        return built[-1]

    monkeypatch.setattr(config, "default_halts", spy)
    halts = config.unattended_halts("acme", stop=StopFlag(), requests_per_hour=1,
                                    tokens_per_24h=1, llm_calls_per_24h=1)
    (base,) = built
    assert halts.kill is base.kill and halts.llm is base.llm


def test_check_llm_does_nothing_unless_engaged(tmp_path: Path) -> None:
    halts = source(tmp_path, stop=StopFlag())
    halts.check_llm()
    raise_flag(tmp_path / "flags" / "KILL")                   # not engaged => NOTHING at all
    assert halts.stop is not None
    halts.stop.request_stop()
    halts.check_llm()
    HaltSource(kill=halts.kill, stop=halts.stop).check_llm()  # no LLM stop configured


def test_kill_and_stop_win_over_the_llm_stop(tmp_path: Path) -> None:
    stop = StopFlag()
    halts = source(tmp_path, stop=stop)
    raise_flag(llm_flag(tmp_path))
    seen: list[tuple[HaltKind, str]] = []

    def record() -> None:
        with pytest.raises(Halt) as info:
            halts.check_llm()
        seen.append((info.value.kind, info.value.detail))

    record()
    stop.request_stop()
    record()
    raise_flag(tmp_path / "flags" / "KILL")
    record()
    assert seen == [("LLM_STOP", str(llm_flag(tmp_path))), ("STOP_REQUESTED", "stop requested"),
                    ("KILL_SWITCH", str(tmp_path / "flags" / "KILL"))]


def test_check_ignores_the_llm_stop(tmp_path: Path) -> None:
    raise_flag(llm_flag(tmp_path))
    source(tmp_path).check()                                  # HTTP, recon: nothing


@pytest.mark.parametrize("kind", ["file", "dir", "link", "dangling"])
def test_any_presence_engages_and_nothing_is_cached(tmp_path: Path, kind: str) -> None:
    halts, flag = source(tmp_path), llm_flag(tmp_path)
    flag.parent.mkdir(parents=True)
    for _ in range(2):
        halts.check_llm()
        if kind == "file":
            flag.write_text("x", encoding="utf-8")
        elif kind == "dir":
            flag.mkdir()
        else:
            real = tmp_path / "real"
            if kind == "link":
                real.write_text("x", encoding="utf-8")
            flag.symlink_to(real)
        for _ in range(2):
            with pytest.raises(Halt, match="LLM_STOP"):
                halts.check_llm()
        if kind == "dir":
            flag.rmdir()
        else:
            flag.unlink()


@pytest.mark.parametrize("exc", [PermissionError(errno.EACCES, "x"), OSError(errno.EIO, "x"),
                                 OSError(errno.ELOOP, "x"), ValueError("null byte")])
def test_any_error_but_absent_engages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                      exc: Exception) -> None:
    halts, real = source(tmp_path), os.lstat

    def lstat(path: Any, *a: Any, **k: Any) -> os.stat_result:
        if str(path) == str(llm_flag(tmp_path)):
            raise exc
        return real(path, *a, **k)

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(Halt) as info:
        halts.check_llm()
    assert info.value.kind == "LLM_STOP"


def test_a_file_where_a_directory_is_expected_is_absent(tmp_path: Path) -> None:
    (tmp_path / "flags").write_text("x", encoding="utf-8")    # ENOTDIR
    source(tmp_path).check_llm()


@pytest.mark.parametrize("which", [0, 1, 2], ids=["global", "variable", "target"])
def test_each_of_the_three_flags_engages(state: Path, tmp_path: Path, which: int,
                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV, str(tmp_path / "NO_LLM"))
    halts = config.default_halts("acme")
    assert halts.llm is not None and len(halts.llm.paths) == 3
    halts.check_llm()
    raise_flag(halts.llm.paths[which])
    with pytest.raises(Halt) as info:
        halts.check_llm()
    assert info.value.detail == str(halts.llm.paths[which])
    other = config.default_halts("other")                     # a target's flag is its own
    if which == 2:
        other.check_llm()
    else:
        with pytest.raises(Halt):
            other.check_llm()
    assert halts.kill.engaged() is None


# === P1 / P3: the ReAct loop =================================================================

class _Counting:
    """A tokenizer that counts its calls (``tokenizer: server`` would POST the prompt)."""

    source = "server"

    def __init__(self) -> None:
        self.calls = 0

    def count(self, text: str) -> int:
        self.calls += 1
        return len(text.split())


class _Poser(Script):
    """A scripted model that engages ``flag`` during its ``nth`` call."""

    def __init__(self, actions: list[Any], flag: Path, nth: int = 1) -> None:
        super().__init__(actions)
        self.flag, self.nth = flag, nth
        self.on_pose: Callable[[], None] | None = None

    def complete(self, req: CompletionRequest) -> CompletionResult:
        result = super().complete(req)
        if len(self.requests) == self.nth:
            raise_flag(self.flag)
            if self.on_pose is not None:
                self.on_pose()
        return result


def loop(tmp_path: Path, provider: Script, target: Target, *, halts: HaltSource | None = None,
         wrap: bool = False) -> tuple[Any, Any, _Counting]:
    """``run_react`` wiring with the LLM stop on the GUARD; ``wrap`` adds the provider's own
    check (P2) — off by default, so P1 and P3 are tested alone."""
    from test_halt_engine import halted_guard

    guard = halted_guard(tmp_path)
    guard.halts = halts if halts is not None else source(tmp_path)
    deps, http, _ = react_rig(tmp_path, [], target, guard)
    counter = _Counting()
    deps = replace(deps, provider=provider, budget=Budget(deps.card, counter))
    if wrap:
        deps = replace(deps, provider=HaltingProvider(provider, guard.halts, card=deps.card))
    return deps, http, counter


def test_p1_no_step_no_tokenizer_no_model(tmp_path: Path) -> None:
    raise_flag(llm_flag(tmp_path))
    provider, target = Script([idor_action(), FINAL]), Target()
    deps, http, counter = loop(tmp_path, provider, target)
    with pytest.raises(Halt) as info:
        react(deps)
    assert info.value.kind == "LLM_STOP" and info.value.detail == str(llm_flag(tmp_path))
    assert (counter.calls, provider.requests, target.seen) == (0, [], [])
    assert logged(tmp_path) == [] and http.sent_count == 0


def test_p1_is_checked_at_every_step(tmp_path: Path) -> None:
    """Engaged during the FIRST step's tool: the four requests of that call finish, the second
    step never reaches the tokenizer."""
    provider = Script([idor_action(), idor_action(), FINAL])
    marks: list[int] = []
    flag = llm_flag(tmp_path)

    def on_request(n: int) -> None:
        if n == 1:
            raise_flag(flag)
            marks.append(counter.calls)

    target = Target(on_request)
    deps, http, counter = loop(tmp_path, provider, target)
    with pytest.raises(Halt, match="LLM_STOP"):
        react(deps)
    assert len(target.seen) == 4 == http.sent_count and len(provider.requests) == 1
    assert [r["outcome"] for r in logged(tmp_path)] == ["observed"]
    assert counter.calls == marks[0]                          # no tokenizer call afterwards


def test_p1_lets_the_kill_win(tmp_path: Path) -> None:
    raise_flag(llm_flag(tmp_path))
    raise_flag(tmp_path / "flags" / "KILL")
    deps, _, _ = loop(tmp_path, Script([FINAL]), Target())
    with pytest.raises(Halt, match="KILL_SWITCH"):
        react(deps)


def test_p3_the_decided_tool_never_runs(tmp_path: Path) -> None:
    provider = _Poser([idor_action(), FINAL], llm_flag(tmp_path))
    target = Target()
    deps, http, _ = loop(tmp_path, provider, target)
    with pytest.raises(Halt) as info:                         # not turned into a tool error
        react(deps)
    assert info.value.kind == "LLM_STOP"
    assert len(provider.requests) == 1 and target.seen == [] and http.sent_count == 0
    assert logged(tmp_path) == []                             # the call is not in trajectories


def test_p3_comes_before_the_tool_is_even_looked_up(tmp_path: Path) -> None:
    provider = _Poser([idor_action()], llm_flag(tmp_path))
    deps, _, _ = loop(tmp_path, provider, Target())
    looked_up: list[str] = []

    class Tools(dict[str, Any]):
        def get(self, key: str, default: Any = None) -> Any:
            looked_up.append(key)
            return super().get(key, default)

    with pytest.raises(Halt, match="LLM_STOP"):
        react(replace(deps, tools=Tools(deps.tools)))
    assert looked_up == []


def test_p3_comes_before_the_emission_counter(tmp_path: Path) -> None:
    provider = _Poser([idor_action()], llm_flag(tmp_path))
    deps, _, _ = loop(tmp_path, provider, Target())
    reads: list[int] = []

    def counter() -> int:
        reads.append(1)
        return 0

    with pytest.raises(Halt, match="LLM_STOP"):
        react(replace(deps, sent_count=counter))
    assert reads == []


def test_a_final_answer_ends_the_subtask_under_the_stop(tmp_path: Path) -> None:
    provider = _Poser([FINAL], llm_flag(tmp_path))
    deps, _, _ = loop(tmp_path, provider, Target())
    (step,) = react(deps)
    assert step.done and step.outcome == "done"
    assert [r["outcome"] for r in logged(tmp_path)] == ["done"]


@pytest.mark.parametrize("wrap", [False, True], ids=["P1b-alone", "P1b+P2"])
def test_p1b_a_stop_during_a_repairable_answer_counts_and_calls_nothing(
    tmp_path: Path, wrap: bool
) -> None:
    provider = _Poser([GARBAGE, FINAL], llm_flag(tmp_path))
    deps, _, counter = loop(tmp_path, provider, Target(), wrap=wrap)
    provider.on_pose = lambda: marks.append(counter.calls)
    marks: list[int] = []
    with pytest.raises(Halt, match="LLM_STOP"):
        react(deps)
    assert len(provider.requests) == 1 and logged(tmp_path) == []
    assert marks == [counter.calls]                           # zero tokenizer afterwards


def test_p2_is_in_front_of_the_repair_call_too(tmp_path: Path) -> None:
    """Engaged while the repair prompt is being COUNTED (D.25(d)): P1b has passed, P2 stops."""
    provider = Script([GARBAGE, FINAL])
    deps, _, _ = loop(tmp_path, provider, Target(), wrap=True)

    class Posing(_Counting):
        def count(self, text: str) -> int:
            if provider.requests:
                raise_flag(llm_flag(tmp_path))
            return super().count(text)

    with pytest.raises(Halt, match="LLM_STOP"):
        react(replace(deps, budget=Budget(deps.card, Posing())))
    assert len(provider.requests) == 1 and logged(tmp_path) == []


def test_without_a_flag_or_a_source_the_loop_is_unchanged(tmp_path: Path) -> None:
    from test_halt_engine import halted_guard

    runs = []
    for name, halts in (("a", source(tmp_path / "a")), ("b", None)):
        provider, target = Script([idor_action(), FINAL]), Target()
        guard = halted_guard(tmp_path / name)
        guard.halts = halts
        deps, _, _ = react_rig(tmp_path / name, [], target, guard)
        steps = react(replace(deps, provider=provider))
        runs.append(([s.outcome for s in steps], target.seen,
                     [r.messages for r in provider.requests]))
    assert runs[0] == runs[1] and runs[0][0] == ["observed", "done"]


# === P2: every model call ====================================================================

class Inner:
    def __init__(self, on_call: Callable[[], None] | None = None, *,
                 usage: dict[str, Any] | None = None, exc: BaseException | None = None) -> None:
        self.calls, self.on_call, self.usage, self.exc = 0, on_call, usage, exc

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        if self.on_call is not None:
            self.on_call()
        if self.exc is not None:
            raise self.exc
        return CompletionResult(text="{}", prompt_tokens=0, completion_tokens=0,
                                finish_reason="stop", tool_calls=None,
                                raw={"usage": self.usage} if self.usage else {})


def _req() -> CompletionRequest:
    return CompletionRequest(messages=[], max_tokens=8, stop=[], temperature=0.0, top_p=1.0)


def priced_card(tmp_path: Path) -> Any:
    path = tmp_path / "priced.yaml"
    path.write_text(Path(CARD).read_text(encoding="utf-8") + TARIFF, encoding="utf-8")
    return load_model_card(path)


def meters(tmp_path: Path, *, tokens: int = 10**9, cap: int = 10**15
           ) -> tuple[TokenMeter, CostMeter]:
    root = tmp_path / "root"
    return (TokenMeter(token_meter_path(root), max_tokens=tokens, max_calls=100,
                       clock=lambda: 1_700_000_000.0),
            CostMeter(cost_meter_path(root), cap=cap, currency="EUR",
                      clock=lambda: 1_700_000_000.0))


@pytest.mark.parametrize("metered", [False, True])
def test_p2_no_call_no_admission_no_reservation_no_file(
    tmp_path: Path, metered: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    tokens, cost = meters(tmp_path)
    halts = source(tmp_path, meter=tokens, cost=cost) if metered else source(tmp_path)
    raise_flag(llm_flag(tmp_path))

    def refuse(*_a: object, **_k: object) -> Any:
        raise AssertionError("a meter was consulted under the LLM stop")

    for name in ("admit", "record", "usage"):
        monkeypatch.setattr(TokenMeter, name, refuse)
    for name in ("reserve", "settle", "admit", "usage"):
        monkeypatch.setattr(CostMeter, name, refuse)
    inner = Inner()
    with pytest.raises(Halt) as info:
        HaltingProvider(inner, halts, card=priced_card(tmp_path)).complete(_req())
    assert info.value.kind == "LLM_STOP" and inner.calls == 0
    assert not (tmp_path / "root").exists()


@pytest.mark.parametrize(("over", "engage_kill", "kind"), [
    ({"tokens": 1}, False, "LLM_STOP"), ({"cap": 1}, False, "LLM_STOP"),
    ({"tokens": 1, "cap": 1}, False, "LLM_STOP"), ({}, True, "KILL_SWITCH")])
def test_p2_precedence_kill_then_llm_then_tokens_then_cost(
    tmp_path: Path, over: dict[str, int], engage_kill: bool, kind: str
) -> None:
    tokens, cost = meters(tmp_path, **over)
    provider = HaltingProvider(Inner(), source(tmp_path, meter=tokens, cost=cost),
                               card=priced_card(tmp_path))
    if over:                                                  # the budget alone does refuse
        with pytest.raises(Halt, match="TOKEN_BUDGET" if "tokens" in over else "COST_BUDGET"):
            provider.complete(_req())
    raise_flag(llm_flag(tmp_path))
    if engage_kill:
        raise_flag(tmp_path / "flags" / "KILL")
    with pytest.raises(Halt) as info:
        provider.complete(_req())
    assert info.value.kind == kind and not tokens.path.exists() and not cost.path.exists()


def test_p2_a_stopped_call_leaves_the_meters_byte_identical(tmp_path: Path) -> None:
    tokens, cost = meters(tmp_path)
    inner = Inner(usage={"prompt_tokens": 10, "completion_tokens": 5})
    provider = HaltingProvider(inner, source(tmp_path, meter=tokens, cost=cost),
                               card=priced_card(tmp_path))
    provider.complete(_req())
    before = tokens.path.read_bytes(), cost.path.read_bytes()
    raise_flag(llm_flag(tmp_path))
    for _ in range(3):
        with pytest.raises(Halt, match="LLM_STOP"):
            provider.complete(_req())
    assert (tokens.path.read_bytes(), cost.path.read_bytes()) == before and inner.calls == 1
    llm_flag(tmp_path).unlink()                               # no cache: lifted => calls again
    provider.complete(_req())
    assert inner.calls == 2


@pytest.mark.parametrize("usage", [{"prompt_tokens": 10, "completion_tokens": 5}, None],
                         ids=["declared", "absent"])
@pytest.mark.parametrize("how", ["llm", "llm+kill"])
def test_a_stop_engaged_during_a_call_still_settles_tokens_and_cost(
    tmp_path: Path, usage: dict[str, Any] | None, how: str
) -> None:
    tokens, cost = meters(tmp_path)
    seen: list[CostUsage] = []

    def during() -> None:
        seen.append(cost.usage())                             # the reservation is open
        raise_flag(llm_flag(tmp_path))
        if how == "llm+kill":
            raise_flag(tmp_path / "flags" / "KILL")

    inner = Inner(during, usage=usage)
    provider = HaltingProvider(inner, source(tmp_path, meter=tokens, cost=cost),
                               card=priced_card(tmp_path))
    result = provider.complete(_req())                        # the answer is handed over
    assert result.text == "{}" and seen[0].reserved > 0
    used, booked = cost.usage(), tokens.usage()
    assert (used.reserved, used.calls) == (0, 1) and used.used > 0
    assert json.loads(cost.path.read_text(encoding="utf-8"))["open"] == {}
    assert (booked.calls, booked.estimated_calls) == (1, 0 if usage else 1)
    with pytest.raises(Halt, match="KILL_SWITCH" if how == "llm+kill" else "LLM_STOP"):
        provider.complete(_req())
    assert inner.calls == 1 and (cost.usage(), tokens.usage()) == (used, booked)


def test_a_call_that_dies_under_the_stop_is_settled_and_keeps_its_exception(
    tmp_path: Path
) -> None:
    tokens, cost = meters(tmp_path)
    inner = Inner(lambda: raise_flag(llm_flag(tmp_path)), exc=ConnectionError("down"))
    provider = HaltingProvider(inner, source(tmp_path, meter=tokens, cost=cost),
                               card=priced_card(tmp_path))
    with pytest.raises(ConnectionError):
        provider.complete(_req())
    used = cost.usage()
    assert (used.reserved, used.calls, used.estimated_calls) == (0, 1, 1)
    assert tokens.usage().calls == 1


# === P4 / P5: the engine =====================================================================

def engine_world(tmp_path: Path, *verticals: FakeVertical, **cfg: Any) -> Any:
    base: dict[str, Any] = {"surface": False, "gates": frozenset(), "skip_recon": True}
    w = world(tmp_path, list(verticals) or [FakeVertical("idor")],
              config=CampaignConfig(**{**base, **cfg}))
    w.guard.halts = source(tmp_path)
    w.env.llm_check = w.guard.halts.check_llm
    return w


def intact(items: list[WorkItem]) -> list[Any]:
    """Everything an item carries, the version timestamp excluded."""
    return sorted(json.dumps(i.to_record(), sort_keys=True) for i in items)


class Raises:
    def __init__(self, kind: HaltKind) -> None:
        self.kind, self.calls = kind, 0

    def __call__(self) -> None:
        self.calls += 1
        raise Halt(self.kind, "")


@pytest.mark.parametrize("kind", ["RATE_CAP", "TOKEN_BUDGET", "OUTSIDE_WINDOW", "COST_BUDGET"])
def test_p4_pauses_19_before_any_other_dispatch_check(tmp_path: Path, kind: HaltKind) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = engine_world(tmp_path, v)
    w.env.halt_check = check = Raises(kind)
    raise_flag(llm_flag(tmp_path))
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, res.state, meta.state, meta.last_exit, meta.iterations) == (
        19, "paused", "paused", 19, 0)
    assert check.calls == 0 and v.hunt_calls == []
    before = intact(w.items())
    assert all((i.status, i.attempts, i.feedback) == ("to_hunt", 0, ()) for i in w.items())
    assert w.run().exit_code == 19 and intact(w.items()) == before
    assert w.meta().iterations == 0
    llm_flag(tmp_path).unlink()
    assert w.run().exit_code == HALT_EXIT[kind] and check.calls == 1   # the next cause


def test_p4_comes_after_max_iterations(tmp_path: Path) -> None:
    w = engine_world(tmp_path, FakeVertical("idor", paths=("/a", "/b")), max_iterations=1)
    assert w.run().exit_code == 12
    raise_flag(llm_flag(tmp_path))
    res = w.run()
    assert (res.exit_code, w.meta().state) == (12, "capped")


def test_p4_lets_a_kill_win(tmp_path: Path) -> None:
    w = engine_world(tmp_path)
    raise_flag(llm_flag(tmp_path))
    raise_flag(tmp_path / "flags" / "KILL")
    assert w.run().exit_code == 14 and w.meta().iterations == 0


def test_p4_then_a_lift_runs_the_campaign_to_its_end(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]})
    w = engine_world(tmp_path, v)
    raise_flag(llm_flag(tmp_path))
    assert w.run().exit_code == 19
    llm_flag(tmp_path).unlink()
    assert w.run().exit_code == 0
    (item,) = w.items()
    assert item.status == "confirmed" and len(v.hunt_calls) == len(v.validate_calls) == 1


def test_p4_stops_a_validate_and_keeps_the_finding(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]},
                     on_hunt=lambda _lead: raise_flag(llm_flag(tmp_path)))
    w = engine_world(tmp_path, v)
    res = w.run()                                             # the hunt itself ends normally
    (item,) = w.items()
    assert (res.exit_code, item.status, item.attempts) == (19, "to_validate", 0)
    assert item.finding_id is not None and v.validate_calls == []
    assert w.meta().iterations == 1
    before = intact(w.items())
    assert w.run().exit_code == 19 and intact(w.items()) == before
    assert [f.status for f in w.memory.findings()] == ["draft"]


def test_recon_runs_to_its_end_under_the_stop(tmp_path: Path) -> None:
    """P4 spares an approved recon; then the gates open as usual (no hunt pick)."""
    v = FakeVertical("idor")
    w = engine_world(tmp_path, v, skip_recon=False,
                     gates=frozenset({"after_recon", "before_hunt", "before_report"}))
    raise_flag(llm_flag(tmp_path))
    res = w.run()
    assert w.recon.calls and res.exit_code == 10               # a gate, exactly as usual
    assert w.meta().iterations == len(w.recon.calls)
    assert v.hunt_calls == []
    ck = w.store.pending_checkpoint(w.meta().id)
    assert ck is not None and ck.state == "pending"


def test_the_engine_without_a_check_is_unchanged(tmp_path: Path) -> None:
    w = engine_world(tmp_path)
    w.env.llm_check = None
    raise_flag(llm_flag(tmp_path))
    assert w.run().exit_code == 0


def _ranking(w: Any) -> Callable[[Any], list[dict[str, Any]]]:
    return lambda _deps: [{"endpoint_id": i.ref_id, "reason": "r"}
                          for i in sorted(w.items(), key=lambda i: i.id, reverse=True)]


def test_p5_the_ranking_is_deferred_then_done_after_the_lift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = engine_world(tmp_path, v, surface=True)
    calls: list[int] = []

    def ranked(deps: Any) -> list[dict[str, Any]]:
        calls.append(1)
        return _ranking(w)(deps)

    monkeypatch.setattr(engine_mod, "run_surface", ranked)
    raise_flag(llm_flag(tmp_path))
    assert w.run().exit_code == 19
    assert calls == [] and [i.priority for i in w.items()] == [None, None]
    assert not (tmp_path / "bughunter_t" / "surface.json").exists()
    llm_flag(tmp_path).unlink()
    assert w.run().exit_code == 0 and calls == [1]
    order = sorted(w.items(), key=lambda i: i.id, reverse=True)
    assert [i.priority for i in order] == [0, 1]
    assert list(dict.fromkeys(p for p, _ in v.hunt_calls)) == ["/b", "/a"]   # the model's order


def test_p5_a_ranking_stopped_midway_writes_no_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = engine_world(tmp_path, surface=True)

    def stopped(_deps: Any) -> Any:
        raise_flag(llm_flag(tmp_path))
        w.env.llm_check()                                      # what P1/P2 do mid-ranking

    monkeypatch.setattr(engine_mod, "run_surface", stopped)
    assert w.run().exit_code == 19
    assert [i.priority for i in w.items()] == [None]


@pytest.mark.parametrize("kind", sorted(set(HALT_EXIT) - {"LLM_STOP"}))
def test_p5_never_swallows_another_halt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                        kind: HaltKind) -> None:
    v = FakeVertical("idor")
    w = engine_world(tmp_path, v, surface=True)
    monkeypatch.setattr(engine_mod, "run_surface", lambda _deps: Raises(kind)())
    assert w.run().exit_code == HALT_EXIT[kind]
    assert v.hunt_calls == [] and [i.priority for i in w.items()] == [None]


def test_p5_a_kill_wins_over_the_deferral(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                          ) -> None:
    w = engine_world(tmp_path, surface=True)
    monkeypatch.setattr(engine_mod, "run_surface", lambda _d: pytest.fail("ranked"))
    raise_flag(llm_flag(tmp_path))
    raise_flag(tmp_path / "flags" / "KILL")
    assert w.run().exit_code == 14 and [i.priority for i in w.items()] == [None]


def test_p5_an_ordinary_failure_still_keeps_the_script_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_deps: Any) -> Any:
        raise RuntimeError("model down")

    monkeypatch.setattr(engine_mod, "run_surface", broken)
    w = engine_world(tmp_path, FakeVertical("idor", paths=("/a", "/b")), surface=True)
    assert w.run().exit_code == 0 and [i.priority for i in w.items()] == [0, 1]


# --- I102: gates, checkpoints, approvals --------------------------------------------------------

GATES = frozenset({"after_recon", "before_hunt", "before_report"})


@pytest.mark.parametrize("gating", ["campaign", "per_gate"])
def test_gates_open_and_a_human_decision_stays_pending_work(tmp_path: Path, gating: str) -> None:
    v = FakeVertical("idor")
    w = engine_world(tmp_path, v, gates=GATES, gating=gating)
    raise_flag(llm_flag(tmp_path))
    assert w.run().exit_code == 10                            # before_hunt opened, as usual
    ck = w.store.pending_checkpoint(w.meta().id)
    assert ck is not None and ck.gate == "before_hunt"
    before = world_tree(tmp_path)
    assert w.run().exit_code == 10                             # pending: still 10, untouched
    assert {k for k in changed(before, world_tree(tmp_path)) if "checkpoints" in k} == set()
    human_decides(w, ck.id)                                    # decidable under the stop
    approved = intact(w.items())
    res = w.run()
    assert (res.exit_code, w.meta().last_exit) == (19, 19)
    assert intact(w.items()) == approved and v.hunt_calls == []
    (item,) = w.items()
    assert item.approved_by is not None and w.store.pending_checkpoint(w.meta().id) is None


def test_per_gate_pending_and_approved_hunt_is_19_and_the_pending_is_intact(
    tmp_path: Path
) -> None:
    v = FakeVertical("idor")
    w = make_world(tmp_path, [v], config_=per_gate(gates=GATES),
                   found={"shop.example": ["https://new.shop.example/x"]})
    w.guard.halts = source(tmp_path)
    w.env.llm_check = w.guard.halts.check_llm
    assert w.run().exit_code == 10
    gates = by_gate(w)
    assert set(gates) == {"after_recon", "before_hunt"}
    human_decides(w, gates["before_hunt"][0].id)
    raise_flag(llm_flag(tmp_path))
    pending = [json.dumps(c.to_record()) for c in by_gate(w)["after_recon"]]
    items, runs = intact(w.items()), w.meta().iterations
    for _ in range(2):
        assert w.run().exit_code == 19
        assert [json.dumps(c.to_record()) for c in by_gate(w)["after_recon"]] == pending
        assert intact(w.items()) == items and w.meta().iterations == runs
    # a recon approved meanwhile runs under the stop, then 19 again
    launched = len(w.recon.calls)
    human_decides(w, by_gate(w)["after_recon"][0].id)
    assert w.run().exit_code == 19
    assert len(w.recon.calls) == launched + 1 and v.hunt_calls == []


def test_an_approved_mutating_validation_waits_with_its_own_approval(tmp_path: Path) -> None:
    v = FakeVertical("csrf", mutating=True, hunts={"/a": ["positive"]},
                     on_hunt=lambda _lead: raise_flag(llm_flag(tmp_path)))
    w = engine_world(tmp_path, v, gates=frozenset({"before_hunt"}), enable_mutation=True)
    assert w.run().exit_code == 10
    ck = w.store.pending_checkpoint(w.meta().id)
    assert ck is not None
    human_decides(w, ck.id)
    assert w.run().exit_code == 19                             # stopped before the replay
    (item,) = w.items()
    assert item.status == "to_validate" and item.approved_by is not None
    before, checkpoints = intact(w.items()), len(w.store.checkpoints(w.meta().id))
    for _ in range(3):
        assert w.run().exit_code == 19
    assert intact(w.items()) == before and v.validate_calls == []
    llm_flag(tmp_path).unlink()
    assert w.run().exit_code == 0
    assert len(v.validate_calls) == 1                          # once, under the SAME approval
    assert len(w.store.checkpoints(w.meta().id)) == checkpoints


def test_an_approved_report_is_written_under_the_stop(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]})
    w = engine_world(tmp_path, v, gates=frozenset({"before_report"}))
    assert w.run().exit_code == 10
    ck = w.store.pending_checkpoint(w.meta().id)
    assert ck is not None and ck.gate == "before_report"
    raise_flag(llm_flag(tmp_path))
    human_decides(w, ck.id)
    res = w.run()
    assert res.exit_code == 0 and any(str(p).endswith(".md") for p in res.report_paths)


# === P6 and the campaign commands =============================================================

def test_p6_stops_in_preflight_and_writes_nothing(rig: URig,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    rig.ready_to_hunt()
    assert main(["runner", "kill", "--llm"]) == 0
    before, guards = rig.tree(), len(rig.guards)
    capsys.readouterr()
    for _ in range(3):
        assert rig.unattended() == 19
    err = capsys.readouterr().err
    flag = rig.state / ".runner" / "KILL_LLM"
    assert err.splitlines()[0] == (f"halted: LLM_STOP ({flag}) — unattended pre-flight; "
                                   "nothing written")
    assert rig.tree() == before and len(rig.guards) == guards     # no CardUse, no guard
    assert rig.brain.requests == [] and rig.target.seen == [] and rig.signals == []


@pytest.mark.parametrize(("causes", "code"), [
    (["window"], 19), (["tokens"], 19), (["cost"], 19), (["headroom"], 19),
    (["window", "tokens", "cost", "headroom"], 19), (["halt"], 16), (["kill"], 14),
    (["kill", "halt", "window"], 14)])
def test_p6_frozen_precedence(rig: URig, causes: list[str], code: int) -> None:
    rig.ready_to_hunt()
    assert main(["runner", "kill", "--llm"]) == 0
    budget: dict[str, Any] = {"tokens_per_24h": 10**9, "llm_calls_per_24h": 1000,
                              "cost_per_24h": "1", "cost_currency": "EUR"}
    target: dict[str, Any] = {}
    card = rig.tmp / "priced.yaml"
    card.write_text(Path(CARD).read_text(encoding="utf-8") + TARIFF, encoding="utf-8")
    if "window" in causes:
        rig.scope([CLOSED_WINDOW])
    if "tokens" in causes:
        budget["tokens_per_24h"] = 1
    if "cost" in causes:
        CostMeter(cost_meter_path(rig.state), cap=10**15, currency="EUR",
                  clock=rig.clock).settle("f" * 32, 10**13, estimated=False)
    if "headroom" in causes:
        target = {"requests_per_hour": 30}
        HourlyCap(hourly_cap_path(rig.state, HOST), limit=30, clock=rig.clock).charge(30)
    if "halt" in causes:
        raise_flag(rig.state / ".runner" / "HALT")
    if "kill" in causes:
        assert main(["runner", "kill"]) == 0
    cfg = rig.config(target=target, budget=budget)
    before = rig.tree()
    assert main(["--model", str(card), "campaign", "resume", HOST, "--unattended",
                 "--runner-config", str(cfg)]) == code
    assert rig.tree() == before


def test_p6_lets_an_approved_recon_through(rig: URig) -> None:
    rig.ready_to_recon()
    assert main(["runner", "kill", "--llm", "--target", HOST]) == 0
    code = rig.unattended()
    assert rig.recon.runs and rig.brain.requests == []
    assert code == 10 and rig.meta().last_exit == 10           # the usual gate
    assert rig.store().pending_checkpoint(rig.meta().id) is not None
    uses = len(rig.store().card_uses(rig.meta().id))
    assert uses == 2                                           # the run + this one resume


def test_p6_goes_before_a_pending_checkpoint(rig: URig) -> None:
    assert rig.run(*RUN_FLAGS) == 10                           # before_hunt pending
    assert main(["runner", "kill", "--llm"]) == 0
    before = rig.tree()
    assert rig.unattended() == 19 and rig.tree() == before     # 10 without the stop
    assert main(["runner", "unkill", "--llm"]) == 0
    assert rig.unattended() == 10


def after_preflight(monkeypatch: pytest.MonkeyPatch, act: Callable[[], None]) -> None:
    """``act`` once the pre-flight passed (the race the dispatch check must catch)."""
    real = cli._unattended_preflight

    def preflight(u: Any, scope: Any, target: str) -> None:
        real(u, scope, target)
        act()

    monkeypatch.setattr(cli, "_unattended_preflight", preflight)


@pytest.mark.parametrize(("cause", "alone"), [("tokens", 16), ("cost", 20), ("window", 17),
                                              ("headroom", 15), ("none", 0)])
@pytest.mark.parametrize("stop", [True, False])
def test_p4_at_the_real_dispatch_wins_over_every_budget(
    rig: URig, monkeypatch: pytest.MonkeyPatch, cause: str, alone: int, stop: bool
) -> None:
    rig.ready_to_hunt()
    card = rig.tmp / "priced.yaml"
    card.write_text(Path(CARD).read_text(encoding="utf-8") + TARIFF, encoding="utf-8")

    def act() -> None:
        if cause == "tokens":
            TokenMeter(token_meter_path(rig.state), max_tokens=1, max_calls=1,
                       clock=rig.clock).record(10**9, 0, estimated=False)
        elif cause == "cost":
            CostMeter(cost_meter_path(rig.state), cap=10**15, currency="EUR",
                      clock=rig.clock).settle("f" * 32, 10**13, estimated=False)
        elif cause == "headroom":
            HourlyCap(hourly_cap_path(rig.state, HOST), limit=1200, clock=rig.clock).charge(1200)
        elif cause == "window":
            rig.clock.advance(3600)
        if stop:
            assert main(["runner", "kill", "--llm"]) == 0

    after_preflight(monkeypatch, act)
    if cause == "window":
        rig.scope([{"start": "22:00", "end": "23:00", "tz": "UTC"}])
    cfg = rig.config(budget={"tokens_per_24h": 10**8, "llm_calls_per_24h": 1000,
                             "cost_per_24h": "1", "cost_currency": "EUR"})
    code = main(["--model", str(card), "campaign", "resume", HOST, "--unattended",
                 "--runner-config", str(cfg)])
    meta = rig.meta()
    if stop:
        assert (code, meta.last_exit, meta.iterations) == (19, 19, 0)
        assert rig.brain.requests == []
        (item,) = rig.items()
        assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    elif alone:
        assert (code, meta.last_exit, meta.iterations) == (alone, alone, 0)
    else:
        assert code in (0, 11) and rig.brain.requests
    assert not (rig.state / ".runner" / "HALT").exists()       # only the runner poses HALT


def test_the_unattended_kill_still_wins_at_dispatch(rig: URig, monkeypatch: pytest.MonkeyPatch
                                                    ) -> None:
    rig.ready_to_hunt()

    def act() -> None:
        assert main(["runner", "kill", "--llm"]) == main(["runner", "kill"]) == 0

    after_preflight(monkeypatch, act)
    assert rig.unattended() == 14 and rig.meta().iterations == 0


def test_engaged_during_a_call_of_an_unattended_campaign(rig: URig) -> None:
    rig.ready_to_hunt()
    card = rig.tmp / "priced.yaml"
    card.write_text(Path(CARD).read_text(encoding="utf-8") + TARIFF, encoding="utf-8")
    cfg = rig.config(budget={"tokens_per_24h": 10**8, "llm_calls_per_24h": 1000,
                             "cost_per_24h": "1", "cost_currency": "EUR"})
    argv = ["--model", str(card), "campaign", "resume", HOST, "--unattended",
            "--runner-config", str(cfg)]
    rig.brain.on_call = lambda n: main(["runner", "kill", "--llm"]) if n == 1 else None
    assert main(argv) == 19
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 19, 1)
    assert len(rig.brain.requests) == 1 and rig.target.seen == []
    (item,) = rig.items()
    assert (item.status, item.attempts, item.feedback, item.finding_id) == (
        "to_hunt", 0, (), None)
    assert item.approved_by is not None
    used = CostMeter(cost_meter_path(rig.state), cap=10**15, currency="EUR",
                     clock=rig.clock).usage()
    assert (used.reserved, used.calls) == (0, 1) and used.used > 0
    assert TokenMeter(token_meter_path(rig.state), max_tokens=1, max_calls=1,
                      clock=rig.clock).usage().calls == 1
    traj = config.trajectories_path(HOST)
    assert not traj.exists() or traj.read_text(encoding="utf-8") == ""
    # resumed under the stop: pre-flight, nothing written; then lifted: replayed in full
    before = rig.tree()
    assert main(argv) == 19 and rig.tree() == before
    rig.brain.on_call = None
    assert main(["runner", "unkill", "--llm"]) == 0
    assert main(argv) in (0, 11) and rig.target.seen


def test_engaged_during_a_tool_the_tool_finishes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                                 ) -> None:
    rig = make_rig(tmp_path, monkeypatch, on_request=lambda n: (
        main(["runner", "kill", "--llm", "--target", HOST]) if n == 1 else None))
    rig.ready_to_hunt()
    assert rig.unattended() == 19
    assert len(rig.target.seen) == 4 and len(rig.brain.requests) == 1
    (item,) = rig.items()
    assert (item.status, item.attempts, rig.meta().iterations) == ("to_hunt", 0, 1)


def test_an_attended_campaign_pauses_19_and_says_so(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    assert main(["runner", "kill", "--llm", "--target", HOST]) == 0
    capsys.readouterr()
    assert main(["--model", CARD, "campaign", "resume", HOST]) == 19
    out = capsys.readouterr().out
    assert "state=paused exit=19" in out
    assert (f"  LLM stop engaged: no further model call; recon, gates and reports continue, the "
            f"current item is untouched. A human lifts it (`bughunter runner unkill --llm "
            f"[--target {HOST}]`), then `campaign resume {HOST}`\n") in out
    assert "kill-switch" not in out and rig.brain.requests == []
    assert rig.meta().iterations == 0
    assert main(["campaign", "status", HOST]) == 0
    out = capsys.readouterr().out
    assert "last_exit=19" in out
    assert ("  last stop: LLM stop (LLM_STOP, exit 19) — a human lifts it: "
            "`bughunter runner unkill --llm`\n") in out
    assert main(["campaign", "status", HOST, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["last_exit"] == 19
    assert main(["runner", "unkill", "--llm", "--target", HOST]) == 0
    assert main(["--model", CARD, "campaign", "resume", HOST]) in (0, 11)
    assert rig.target.seen


def test_an_attended_run_does_its_recon_and_opens_its_gate(rig: URig) -> None:
    assert main(["runner", "kill", "--llm"]) == 0
    assert rig.run("--max-steps", "2", "--max-attempts", "1") == 10   # surface on, deferred
    assert rig.recon.runs and rig.brain.requests == []
    assert all(i.priority is None for i in rig.items())
    assert not (rig.tdir / "surface.json").exists()


def test_the_llm_check_is_the_guards_own_source(rig: URig,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    envs: list[Any] = []
    real = cli._campaign_env

    def spy(*a: Any, **k: Any) -> Any:
        built = real(*a, **k)
        envs.append(built[0])
        return built

    monkeypatch.setattr(cli, "_campaign_env", spy)
    rig.ready_to_hunt()                                        # attended
    rig.unattended()
    assert len(envs) == 2
    for env in envs:
        assert env.guard.halts is not None and env.llm_check == env.guard.halts.check_llm
    assert envs[1].guard.halts.meter is not None


# --- standalone commands -------------------------------------------------------------------------

def add_endpoint(rig: URig) -> Endpoint:
    mem = Memory(rig.tdir)
    return mem.add_endpoint(Endpoint(
        id=mem.new_id("ep"), ts="", method="GET", url=f"https://{HOST}/c/1", host=HOST,
        path="/c/{id}", params=[{"name": "id", "in": "path"}], auth=True, source="recon",
        tested_for=[]))


@pytest.mark.parametrize("argv", [["hunt", HOST, "--goal", "probe the object"], ["hunt", HOST],
                                  ["surface", HOST], ["validate", HOST]], ids=" ".join)
def test_standalone_model_commands_exit_19(rig: URig, capsys: pytest.CaptureFixture[str],
                                           argv: list[str]) -> None:
    endpoint = add_endpoint(rig)
    add_draft(Memory(rig.tdir), endpoint.id, "idor")
    assert main(["runner", "kill", "--llm"]) == 0
    flag = rig.state / ".runner" / "KILL_LLM"
    capsys.readouterr()
    assert main(["--model", CARD, *argv]) == 19
    assert f"halted: LLM_STOP ({flag})" in capsys.readouterr().err
    assert rig.brain.requests == [] and rig.target.seen == [] and flag.is_file()
    assert [f.status for f in Memory(rig.tdir).findings()] == ["draft"]


def test_recon_and_read_only_commands_ignore_the_stop(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    assert main(["runner", "kill", "--llm"]) == 0
    assert main(["recon", HOST]) == 0 and rig.recon.runs
    for argv in (["report", HOST], ["campaign", "status", HOST], ["campaign", "review", HOST]):
        assert main(argv) == 0
    assert rig.brain.requests == []


# === P7: MCP ===================================================================================

def mcp_call(name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args or {}}}


VALIDATE_ARGS = {"attacker": "alice", "victim": "bob", "id_map": {"/c/{id}": [1, 2]}}
MODEL_TOOLS = [("surface", {}), ("hunt", {"max_steps": 2}), ("validate", VALIDATE_ARGS)]
REFUSED = {"content": [{"type": "text", "text": "refused [LLM_STOP]"}], "isError": True}


@pytest.mark.parametrize(("name", "args"), MODEL_TOOLS)
def test_p7_refuses_before_anything_is_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any]
) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    brain, target = Brain(), Target()
    runtime, guard = mcp_world(tmp_path, monkeypatch, brain, target)
    for attr in ("provider_factory", "counter_factory", "http_factory"):
        setattr(runtime, attr, lambda *a, **k: pytest.fail("a dependency was built"))
    assert main(["runner", "kill", "--llm"]) == 0
    root = tmp_path / "state"
    before = world_tree(root)
    with runtime:
        server = McpServer(runtime)
        for _ in range(2):
            answer = server.handle(mcp_call(name, args))
            assert answer == {"jsonrpc": "2.0", "id": 1, "result": REFUSED}   # no path, no detail
    assert world_tree(root) == before                          # no trajectories.jsonl either
    assert brain.requests == [] and target.seen == []


@pytest.mark.parametrize(("name", "args"), MODEL_TOOLS)
def test_p7_the_same_server_works_again_after_the_lift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any]
) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    brain, target = Brain(), Target()
    runtime, _ = mcp_world(tmp_path, monkeypatch, brain, target)
    with runtime:
        server = McpServer(runtime)
        assert main(["runner", "kill", "--llm", "--target", HOST]) == 0
        refused = server.handle(mcp_call(name, args))
        assert refused is not None and refused["result"] == REFUSED
        assert main(["runner", "unkill", "--llm", "--target", HOST]) == 0
        ok = server.handle(mcp_call(name, args))
        assert ok is not None and ok["result"]["isError"] is False
    assert brain.requests


def test_p7_without_a_halt_source_checks_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                                 ) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    brain = Brain()
    runtime, guard = mcp_world(tmp_path, monkeypatch, brain, Target())
    runtime.provider_factory = lambda c: brain
    guard.halts = None
    with runtime:
        answer = McpServer(runtime).handle(mcp_call("hunt", {"max_steps": 1}))
    assert answer is not None and answer["result"]["isError"] is False and brain.requests


def test_model_free_mcp_tools_ignore_the_stop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                              ) -> None:
    from bughunter.mcp import McpServer
    from bughunter.orchestrator import recon_pipeline
    from test_halt_engine import Brain, FakeRunner

    brain, target, runner = Brain(), Target(), FakeRunner()
    runtime, _ = mcp_world(tmp_path, monkeypatch, brain, target)
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: runner)
    assert main(["runner", "kill", "--llm"]) == 0
    probe = {"url_template": f"https://{HOST}/c/{{id}}", "id_self": 1, "id_other": 2,
             "identity_self": "alice", "identity_other": "bob"}
    with runtime:
        server = McpServer(runtime)
        for name, args in (("status", {}), ("recon", {}),
                           ("http_probe", {"url": f"https://{HOST}/"}), ("idor_probe", probe)):
            answer = server.handle(mcp_call(name, args))
            assert answer is not None and answer["result"]["isError"] is False, name
    assert len(target.seen) == 5 and runner.runs and brain.requests == []


def test_a_stop_during_an_mcp_hunt_is_the_same_fixed_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    brain = Brain(lambda n: main(["runner", "kill", "--llm"]) if n == 1 else None)
    target = Target()
    runtime, _ = mcp_world(tmp_path, monkeypatch, brain, target)
    with runtime:
        server = McpServer(runtime)
        answer = server.handle(mcp_call("hunt", {"max_steps": 3}))
        assert answer is not None and answer["result"] == REFUSED
        assert len(brain.requests) == 1 and target.seen == []
        assert server.handle(mcp_call("http_probe", {"url": f"https://{HOST}/"})) is not None
    assert len(target.seen) == 1


def test_a_stop_during_an_mcp_validate_keeps_the_judged_drafts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    drafts = 2
    calls: list[int] = []
    runtime, _ = mcp_world(tmp_path, monkeypatch, Brain(), Target())
    mem = Memory(config.target_dir(HOST))
    # BH25 (PLAN §BH25.9): a distinct title = its own class, so it is not merged (a 2nd draft).
    add_draft(mem, mem.endpoints()[0].id, "idor", title="Fake idor finding [second]")
    assert len(mem.findings()) == drafts

    def on_call(n: int) -> None:
        calls.append(n)

    brain = Brain(on_call)
    runtime.provider_factory = lambda c: HaltingProvider(brain, runtime.guard.halts, card=c)
    real = pipeline_mod.validate_idor_one
    seen: list[str] = []

    def one(deps: Any, finding: Any, *a: Any, **k: Any) -> Any:
        if seen:                                               # the second draft: stopped
            assert main(["runner", "kill", "--llm"]) == 0
        seen.append(finding.id)
        return real(deps, finding, *a, **k)

    monkeypatch.setattr(pipeline_mod, "validate_idor_one", one)
    with runtime:
        server = McpServer(runtime)
        answer = server.handle(mcp_call("validate", VALIDATE_ARGS))
    assert answer is not None and answer["result"] == REFUSED
    status = {f.id: f.status for f in Memory(config.target_dir(HOST)).findings()}
    assert len(seen) == 2 and status[seen[0]] != "draft" and status[seen[1]] == "draft"


@pytest.mark.parametrize(("name", "args"), MODEL_TOOLS)
def test_a_kill_still_ends_the_server_under_the_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any]
) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    brain = Brain()
    runtime, _ = mcp_world(tmp_path, monkeypatch, brain, Target())
    assert main(["runner", "kill", "--llm"]) == main(["runner", "kill"]) == 0
    with runtime, pytest.raises(Halt) as info:
        McpServer(runtime).handle(mcp_call(name, args))
    assert info.value.kind == "KILL_SWITCH" and brain.requests == []


@pytest.mark.parametrize("kind", sorted(set(HALT_EXIT) - {"LLM_STOP"}))
def test_the_server_catches_no_other_halt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                          kind: HaltKind) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    runtime, _ = mcp_world(tmp_path, monkeypatch, Brain(), Target())
    runtime.run_hunt = lambda a: Raises(kind)()
    with runtime, pytest.raises(Halt) as info:
        McpServer(runtime).handle(mcp_call("hunt"))
    assert info.value.kind == kind


def test_mcp_serve_stays_up_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``bughunter mcp serve``: refused, a probe served, lifted, served — exit 0."""
    from bughunter.mcp import InMemoryTransport
    from test_halt_engine import Brain, _Tokens, cli_rig

    brain, target = Brain(), Target()
    cli_rig(tmp_path, monkeypatch, brain, target)
    real = cli._mcp_runtime

    def wired(*a: Any, **k: Any) -> Any:
        runtime = real(*a, **k)
        runtime.counter_factory = lambda c, p: _Tokens()
        runtime.http_factory = lambda g: HttpClient(
            g, client=httpx.Client(transport=httpx.MockTransport(target)))
        return runtime

    monkeypatch.setattr(cli, "_mcp_runtime", wired)
    sent: list[InMemoryTransport] = []

    class Transport(InMemoryTransport):
        def write_message(self, obj: dict[str, Any]) -> None:
            super().write_message(obj)
            if len(self.sent) == 2:                            # a human lifts it meanwhile
                assert main(["runner", "unkill", "--llm"]) == 0

    def transport() -> InMemoryTransport:
        sent.append(Transport([
            mcp_call("hunt", {"max_steps": 1}), mcp_call("http_probe", {"url": f"https://{HOST}/"}),
            mcp_call("hunt", {"max_steps": 1})]))
        return sent[-1]

    monkeypatch.setattr(cli, "StdioTransport", transport)
    assert main(["runner", "kill", "--llm"]) == 0
    assert main(["--model", CARD, "mcp", "serve", HOST]) == 0
    answers = [m["result"] for m in sent[0].sent]
    assert answers[0] == REFUSED
    assert [a["isError"] for a in answers] == [True, False, False] and len(brain.requests) == 1


# === I101: the commands =======================================================================

def test_kill_llm_engages_only_the_llm_stop(state: Path, capsys: pytest.CaptureFixture[str]
                                            ) -> None:
    assert main(["runner", "kill", "--llm"]) == 0
    flag = state / ".runner" / "KILL_LLM"
    assert sorted(p.name for p in state.rglob("*")) == [".runner", "KILL_LLM"]
    assert stat.S_ISREG(os.lstat(flag).st_mode)
    out = capsys.readouterr().out
    assert out == (f"LLM stop engaged: {flag}\n  every bughunter process stops before its next "
                   "model call (exit 19); recon, gates and reports continue; lift it with "
                   "`bughunter runner unkill --llm`\n")
    assert config.default_halts("acme").kill.engaged() is None
    before = flag.read_bytes()
    assert main(["runner", "kill", "--llm", "--reason", "again"]) == 0   # idempotent
    assert capsys.readouterr().out.startswith(f"LLM stop already engaged: {flag}\n")
    assert flag.read_bytes() == before
    assert main(["runner", "unkill"]) == 0                     # the OTHER switch
    assert capsys.readouterr().out == f"kill-switch not engaged: {state / '.runner' / 'KILL'}\n"
    assert flag.read_bytes() == before
    assert main(["runner", "unkill", "--llm"]) == 0
    assert capsys.readouterr().out == f"LLM stop lifted: {flag}\n" and not flag.exists()
    assert main(["runner", "unkill", "--llm"]) == 0
    assert capsys.readouterr().out == f"LLM stop not engaged: {flag}\n"


def test_kill_llm_on_one_target(state: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (state / "bughunter_acme.example").mkdir(parents=True)
    (state / "bughunter_acme.example" / "scope.json").write_text("{}", encoding="utf-8")
    assert main(["runner", "kill", "--llm", "--target", "acme.example"]) == 0
    flag = state / "bughunter_acme.example" / "KILL_LLM"
    captured = capsys.readouterr()
    assert captured.err == "" and flag.is_file() and not (state / ".runner").exists()
    assert captured.out.endswith("lift it with `bughunter runner unkill --llm --target "
                                 "acme.example`\n")
    assert main(["runner", "unkill", "--llm"]) == 0            # the global one: not engaged
    assert main(["runner", "unkill", "--target", "acme.example"]) == 0
    assert flag.is_file()
    assert main(["runner", "unkill", "--llm", "--target", "acme.example"]) == 0
    assert not flag.exists()


def test_the_two_switches_are_independent_both_ways(state: Path) -> None:
    kill, llm = state / ".runner" / "KILL", state / ".runner" / "KILL_LLM"
    assert main(["runner", "kill"]) == 0
    assert kill.exists() and not llm.exists()
    assert main(["runner", "unkill", "--llm"]) == 0 and kill.exists()
    assert main(["runner", "kill", "--llm"]) == 0
    assert main(["runner", "unkill"]) == 0
    assert llm.exists() and not kill.exists()


def test_the_texts_without_llm_are_unchanged(state: Path, capsys: pytest.CaptureFixture[str]
                                             ) -> None:
    flag = state / ".runner" / "KILL"
    assert main(["runner", "kill"]) == main(["runner", "kill"]) == 0
    tail = ("  every bughunter process stops before its next request, model call or recon launch "
            "(exit 14); lift it with `bughunter runner unkill`\n")
    assert capsys.readouterr().out == (f"kill-switch engaged: {flag}\n{tail}"
                                       f"kill-switch already engaged: {flag}\n{tail}")
    assert main(["runner", "unkill"]) == main(["runner", "unkill"]) == 0
    assert capsys.readouterr().out == (f"kill-switch lifted: {flag}\n"
                                       f"kill-switch not engaged: {flag}\n")


def test_the_reason_is_scrubbed_and_capped(state: Path) -> None:
    secret = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"
    assert main(["runner", "kill", "--llm", "--reason", f"model loops {secret} "
                 + "x" * 500]) == 0
    body = json.loads((state / ".runner" / "KILL_LLM").read_text(encoding="utf-8"))
    assert sorted(body) == ["reason", "ts"] and body["reason"].startswith("model loops")
    assert "eyJ" not in body["reason"] and len(body["reason"]) <= cli.KILL_REASON_MAX_CHARS
    assert main(["runner", "unkill", "--llm"]) == 0
    assert main(["runner", "kill", "--llm", "--reason", "y" * 500]) == 0
    body = json.loads((state / ".runner" / "KILL_LLM").read_text(encoding="utf-8"))
    assert body["reason"] == "y" * cli.KILL_REASON_MAX_CHARS


def test_the_variable_adds_a_flag_for_kill_and_unkill(
    state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default, extra = state / ".runner" / "KILL_LLM", tmp_path / "ops" / "NO_LLM"
    monkeypatch.setenv(ENV, str(extra))
    assert main(["runner", "kill", "--llm"]) == 0
    assert default.is_file() and extra.is_file()               # both, together
    monkeypatch.delenv(ENV)                                    # a process without it is stopped
    with pytest.raises(Halt, match="LLM_STOP"):
        config.default_halts("t").check_llm()
    assert main(["runner", "unkill", "--llm"]) == 0
    assert extra.is_file() and not default.exists()            # only ITS environment's flags
    monkeypatch.setenv(ENV, str(extra))
    with pytest.raises(Halt, match="LLM_STOP"):
        config.default_halts("t").check_llm()
    assert main(["runner", "unkill", "--llm"]) == 0 and not extra.exists()
    assert main(["runner", "kill"]) == 0 and not extra.exists()


def test_the_env_flag_is_engaged_when_the_default_one_fails(
    state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str]
) -> None:
    extra = tmp_path / "ops" / "NO_LLM"
    monkeypatch.setenv(ENV, str(extra))
    state.mkdir()
    (state / ".runner").write_text("a file", encoding="utf-8")
    assert main(["runner", "kill", "--llm"]) == 1
    captured = capsys.readouterr()
    assert f"cannot engage the LLM stop at {state / '.runner' / 'KILL_LLM'}" in captured.err
    assert f"LLM stop engaged: {extra}" in captured.out and extra.is_file()
    assert "every bughunter process" not in captured.out and "kill-switch" not in captured.err


def test_the_scope_warning_and_the_fsync_failure(
    state: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from bughunter.memory import durable

    assert main(["runner", "kill", "--llm", "--target", "typo.example"]) == 0
    err = capsys.readouterr().err
    assert "warning: no" in err and "scope.json" in err and "its LLM stop anyway" in err
    assert (state / "bughunter_typo.example" / "KILL_LLM").is_file()

    def broken(path: Path) -> None:
        raise OSError(errno.EIO, "fsync failed")

    monkeypatch.setattr(durable, "fsync_dir", broken)
    assert main(["runner", "kill", "--llm"]) == 1
    err = capsys.readouterr().err
    assert "LLM stop flag engaged at" in err and "directory fsync failed" in err
    assert (state / ".runner" / "KILL_LLM").is_file()


@pytest.mark.parametrize("kind", ["file", "dir", "link", "dangling"])
def test_unkill_llm_lifts_any_flag_kind(state: Path, kind: str) -> None:
    flag = state / ".runner" / "KILL_LLM"
    flag.parent.mkdir(parents=True)
    real = flag.parent / "real"
    if kind == "dir":
        flag.mkdir()
    elif kind == "file":
        flag.write_text("x", encoding="utf-8")
    else:
        if kind == "link":
            real.write_text("x", encoding="utf-8")
        flag.symlink_to(real)
    assert main(["runner", "kill", "--llm"]) == 0              # already engaged: left as is
    assert main(["runner", "unkill", "--llm"]) == 0 and not os.path.lexists(flag)
    assert real.exists() is (kind == "link")


def test_unkill_llm_reports_what_it_cannot_lift(
    state: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    flag = state / ".runner" / "KILL_LLM"
    flag.mkdir(parents=True)
    (flag / "note").write_text("human", encoding="utf-8")
    assert main(["runner", "unkill", "--llm"]) == 1
    err = capsys.readouterr().err
    assert f"cannot lift the LLM stop at {flag}" in err and "remove it by hand" in err
    assert (flag / "note").exists()


def test_unkill_llm_creates_nothing(state: Path) -> None:
    assert main(["runner", "unkill", "--llm"]) == 0
    assert main(["runner", "unkill", "--llm", "--target", "acme.example"]) == 0
    assert not state.exists()


def test_nothing_but_the_flag_is_written_by_a_stopped_campaign(rig: URig) -> None:
    rig.ready_to_hunt()
    assert main(["runner", "kill", "--llm"]) == 0
    before = rig.tree()
    assert main(["--model", CARD, "campaign", "resume", HOST]) == 19
    names = {k.rsplit("/", 1)[-1] for k in changed(before, rig.tree())}
    assert names <= {"campaign.json", "campaign_cards.jsonl", "trajectories.jsonl",
                     ".campaign.lock"}
    assert runner_files(rig.state) == [".runner/KILL_LLM"]
    assert RESERVE == 6000 + 1024                              # (the rig's card is unchanged)


def test_a_stop_is_a_base_exception_for_the_trajectory_logger(tmp_path: Path) -> None:
    path = tmp_path / "traj.jsonl"
    with pytest.raises(Halt), TrajectoryLogger(path, run_id="r", model_id="m"):
        raise Halt("LLM_STOP", "x")
    assert not path.exists() or path.read_text(encoding="utf-8") == ""


def test_the_real_tools_are_not_gated_themselves(tmp_path: Path) -> None:
    """An in-flight or directly driven tool is not cut: only what the MODEL drives is."""
    from test_halt_engine import halted_guard

    raise_flag(llm_flag(tmp_path))
    guard = halted_guard(tmp_path)
    guard.halts = source(tmp_path)
    target = Target()
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(target)))
    assert http.get(f"https://{HOST}/", "AUTHENTICATED_TESTING").status == 200
    from bughunter.tools.base import SessionStore

    tools, _ = build_runtime_tools(http, SessionStore())
    assert tools and target.seen == [f"https://{HOST}/"]


# === the exit table of run_react (v1.25.7), through the REAL engine ===============================
#
# Each issue: how the loop would leave, and where the human engages the stop. Every row is run
# without a stop first (the reference), then with it engaged at that point, for a hunt, a surface
# ranking and an approved MUTATING validation (real ``run_react`` + real ``*_one``), and for the
# standalone ``run_validate``.

class Dead(TokenizerUnavailable):
    pass


@dataclass
class Case:
    """One run: what the model answers, what breaks, and when the stop is engaged."""

    pose: Callable[[], None]
    issue: str
    at: int                        # the model call (or tool run) during which it is engaged
    requests: int = 0
    tool_runs: int = 0
    counts: int = 0
    posed_counts: int = -1
    posed: bool = False

    def now(self) -> None:
        if not self.posed:
            self.posed = True
            self.pose()
            self.posed_counts = self.counts


BROKEN = {"provider", "assemble_dead", "assemble_big", "observation_dead", "tool_crash",
          "journal", "repair_big"}
ISSUES = ["tool", "unknown", "repair", "last_repair", *sorted(BROKEN), "next_step"]
EXEMPT = ["final", "tool_last", "tool_error_last", "tool_scope_last"]
GARBLED = {"repair", "last_repair", "repair_big"}


class CaseProvider:
    def __init__(self, case: Case, family: str, final: dict[str, Any]) -> None:
        self.case, self.family, self.final = case, family, final

    def complete(self, req: CompletionRequest) -> CompletionResult:
        c = self.case
        c.requests += 1
        action: Any = {"tool": f"{self.family}_probe", "args": {}}
        if c.issue in GARBLED:
            action = GARBAGE
        elif c.issue == "unknown":
            action = {"tool": "no_such_tool", "args": {}}
        elif c.issue == "final":
            action = self.final
        if c.issue == "provider":
            c.now()
            raise ConnectionError("model server stopped")
        if c.issue in {"tool", "unknown", "repair", "last_repair", "final"} and c.requests == c.at:
            c.now()
        text = action if isinstance(action, str) else json.dumps({"thought": "t",
                                                                  "action": action})
        return CompletionResult(text=text, prompt_tokens=5, completion_tokens=5,
                                finish_reason="stop", tool_calls=None)


class CaseCounter:
    source = "server"

    def __init__(self, case: Case) -> None:
        self.case = case

    def count(self, text: str) -> int:
        c = self.case
        c.counts += 1
        if c.issue == "assemble_dead":
            c.now()
            raise Dead("tokenizer stopped")
        if c.issue == "assemble_big" or (c.issue == "repair_big" and c.requests):
            c.now()
            return 10**9
        return len(text.split())


class CaseTool(FakeProbe):
    def __init__(self, family: str, case: Case) -> None:
        super().__init__(family)
        self.case = case

    def run(self, args: dict[str, Any], guard: object, ctx: RunCtx) -> ToolResult:
        c = self.case
        c.tool_runs += 1
        if c.issue == "tool_crash":
            c.now()
            raise LookupError("a bug in the tool")
        if c.issue in ("next_step", "tool_last", "tool_error_last", "tool_scope_last") \
                and c.tool_runs == c.at:
            c.now()
        if c.issue == "tool_error_last":
            raise ValueError("bad args")
        if c.issue == "tool_scope_last":
            raise ScopeViolation(Decision(allow=False, reason="HOST_NOT_IN_SCOPE", detail="x"))
        return super().run(args, guard, ctx)


class CaseLogger(TrajectoryLogger):
    case: Case

    def log_step(self, **kw: Any) -> Any:
        if self.case.issue == "journal":
            self.case.now()
            raise OSError(errno.ENOSPC, "full")
        return super().log_step(**kw)


def case_deps(tmp_path: Path, case: Case, family: str, guard: Any, memory: Memory,
              final: dict[str, Any], *, wrap: bool = True) -> RuntimeDeps:
    base, _ = make_deps(tmp_path / "deps", family, Script([]))
    logger = CaseLogger(tmp_path / "deps" / "traj.jsonl", run_id="r", model_id=base.card.id)
    logger.case = case

    def count(text: str) -> int:                              # the observation's own counter
        if case.issue == "observation_dead" and case.requests:
            case.now()
            raise Dead("tokenizer stopped")
        return len(text.split())

    tool = CaseTool(family, case)
    provider: Any = CaseProvider(case, family, final)
    return replace(
        base, provider=HaltingProvider(provider, guard.halts, card=base.card) if wrap else provider,
        budget=Budget(base.card, CaseCounter(case)), guard=guard, memory=memory,
        ctx=replace(base.ctx, count_tokens=count), logger=logger,
        tools={tool.name: tool})


class RealVertical(FakeVertical):
    """Scripted seeds; the hunt and/or the validation is the REAL csrf ``*_one``."""

    real: str = ""

    def hunt(self, deps: RuntimeDeps, lead: Any, feedback: Any, *,
             max_steps: int | None = None) -> Any:
        if self.real != "hunt":
            return super().hunt(deps, lead, feedback, max_steps=max_steps)
        return pipeline_mod.hunt_csrf_one(deps, lead.endpoint, POINT, identity=None,
                                          max_steps=max_steps)

    def validate(self, deps: RuntimeDeps, lead: Any, finding: Any, *, persist_unprobed: bool,
                 max_steps: int | None = None) -> Any:
        if self.real != "validate":
            return super().validate(deps, lead, finding, persist_unprobed=persist_unprobed,
                                    max_steps=max_steps)
        return pipeline_mod.validate_csrf_one(deps, finding, lead.endpoint, POINT, identity=None,
                                              persist_unprobed=persist_unprobed,
                                              max_steps=max_steps)


POINT = CsrfPoint("/a", fields={"name": "a"}, success="Saved", restore={"name": "b"})


@dataclass
class Outcome:
    code: int
    items: list[WorkItem]
    before: list[str]              # the items (full records) when the subtask started
    after: list[str]
    findings: list[str]
    outcomes: list[str]            # what the trajectories say
    case: Case
    surface_json: bool
    iterations: int


def drive(tmp_path: Path, kind: str, issue: str, *, at: int, how: str) -> Outcome:
    """One engine run up to its exit. ``how``: "none" | "llm" | "llm+kill"."""

    def pose() -> None:
        if how != "none":
            raise_flag(llm_flag(tmp_path))
        if how == "llm+kill":
            raise_flag(tmp_path / "flags" / "KILL")

    case = Case(pose, issue, at)
    surface = kind == "surface"                                  # no gate: a hunt pick follows
    v = RealVertical("csrf", mutating=not surface, hunts={
        "/a": ["positive" if kind == "validate" else "negative"]})
    v.real = kind
    w = engine_world(tmp_path, v, gates=frozenset(() if surface else {"before_hunt"}),
                     enable_mutation=not surface, surface=surface, max_steps=2, max_attempts=1)
    ids: dict[str, list[str]] = {"before": []}
    # the human's approval of the (mutating) lead, then the dispatch under test
    if kind == "surface":
        final = {"tool": "final", "args": {"ranking": []}}
        w.env.deps_for = lambda phase: case_deps(tmp_path, case, "csrf", w.guard, w.memory, final)
        before = None
    else:
        w.env.deps_for = lambda phase: FakeDeps(w.guard, str(phase), w.memory)
        assert w.run().exit_code == 10
        ck = w.store.pending_checkpoint(w.meta().id)
        assert ck is not None
        human_decides(w, ck.id)
        w.env.deps_for = lambda phase: case_deps(tmp_path, case, "csrf", w.guard, w.memory, FINAL)
        if kind == "validate":                                  # stop right before the replay
            real = v.validate

            def replay(*a: Any, **k: Any) -> Any:
                ids["before"] = intact(w.items())
                return real(*a, **k)

            v.validate = replay  # type: ignore[method-assign]
        before = intact(w.items())
    res = w.run()
    traj = tmp_path / "deps" / "traj.jsonl"
    lines = traj.read_text(encoding="utf-8").splitlines() if traj.exists() else []
    return Outcome(
        code=res.exit_code, items=w.items(), before=ids["before"] or before or [],
        after=intact(w.items()), case=case,
        findings=[json.dumps(f.to_record(), sort_keys=True) if hasattr(f, "to_record") else repr(f)
                  for f in w.memory.findings()],
        outcomes=[json.loads(x)["outcome"] for x in lines],
        surface_json=(tmp_path / "bughunter_t" / "surface.json").exists(),
        iterations=w.meta().iterations)


KINDS = ["hunt", "validate", "surface"]


def last_of(issue: str, ref: Case) -> int:
    """Where to engage the stop for the LAST answer / the LAST tool run of the reference."""
    if issue in ("unknown", "last_repair", "final", "tool"):
        return ref.requests
    if issue.startswith("tool_"):
        return ref.tool_runs
    return 1


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", ISSUES)
def test_no_issue_of_the_loop_has_an_effect_once_stopped(tmp_path: Path, kind: str, issue: str
                                                         ) -> None:
    ref = drive(tmp_path / "ref", kind, issue, at=10**6, how="none")
    out = drive(tmp_path / "stop", kind, issue, at=last_of(issue, ref.case), how="llm")
    assert out.case.posed and out.code == 19, out
    if kind == "surface":
        assert [i.priority for i in out.items] == [None] and not out.surface_json
        assert out.after == intact(out.items) and out.iterations == 0
        assert ref.code != 19 and [i.priority for i in ref.items] == [0]   # today's outcome
    else:
        assert out.before and out.after == out.before            # byte for byte, approval too
        (item,) = out.items
        assert item.approved_by is not None and item.status in ("to_hunt", "to_validate")
        assert (item.attempts, item.feedback) == (0, ())
        assert ref.code != 19 and (ref.code == 1 or ref.after != ref.before)
        assert (ref.code == 1) == (issue in BROKEN - {"repair_big"})
    assert "parse_failed" not in out.outcomes and "budget_exceeded" not in out.outcomes
    assert "unknown_tool" not in out.outcomes[last_of(issue, ref.case) - 1:]
    if issue == "repair":                                       # P1b: zero tokenizer
        assert out.case.requests == 1 and out.case.counts == out.case.posed_counts
    if issue == "tool":
        assert out.case.tool_runs == ref.case.tool_runs - 1      # the decided one never ran
    if issue == "next_step":
        assert out.case.tool_runs == 1 and out.outcomes == ["observed"]
        assert out.case.counts == out.case.posed_counts          # P1: zero prompt tokenizer


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", ["unknown", "repair", "last_repair", "provider",
                                   "assemble_dead", "observation_dead"])
def test_a_kill_engaged_with_the_stop_wins_at_every_issue(tmp_path: Path, kind: str, issue: str
                                                          ) -> None:
    ref = drive(tmp_path / "ref", kind, issue, at=10**6, how="none")
    out = drive(tmp_path / "stop", kind, issue, at=last_of(issue, ref.case), how="llm+kill")
    assert out.code == 14


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("issue", EXEMPT)
def test_a_final_answer_and_a_launched_tool_are_exempt(tmp_path: Path, kind: str, issue: str
                                                       ) -> None:
    """The model asks for nothing more: the transition is today's, then P4."""
    ref = drive(tmp_path / "ref", kind, issue, at=10**6, how="none")
    out = drive(tmp_path / "stop", kind, issue, at=last_of(issue, ref.case), how="llm")
    assert out.case.posed and out.outcomes == ref.outcomes
    assert (out.case.requests, out.case.tool_runs) == (ref.case.requests, ref.case.tool_runs)
    assert out.surface_json is (kind == "surface") is ref.surface_json
    if kind == "surface":                                       # ranked; its hunt is the next pick
        assert (out.code, out.iterations) == (19, 0)
        assert [i.priority for i in out.items] == [0] == [i.priority for i in ref.items]
        return
    key = [(i.status, i.attempts, i.priority, i.last.event if i.last else None)
           for i in out.items]
    assert key == [(i.status, i.attempts, i.priority, i.last.event if i.last else None)
                   for i in ref.items]
    assert out.iterations == ref.iterations
    assert out.code == ref.code != 19                           # no hunt/validate pick remains


@pytest.mark.parametrize("issue", ["unknown", "repair", "last_repair", *sorted(BROKEN)])
@pytest.mark.parametrize("how", ["none", "llm"])
def test_the_standalone_validate_leaves_the_draft_alone(tmp_path: Path, issue: str, how: str
                                                        ) -> None:
    """``run_validate`` persists an unprobed draft as retracted (S1a): never because of a stop."""

    def run(root: Path, at: int, mode: str) -> tuple[Case, bytes, bytes, BaseException | None]:
        case = Case(lambda: raise_flag(llm_flag(root)) if mode == "llm" else None, issue, at)
        memory = Memory(root / "m")
        ep = memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=f"https://{HOST}/c/1", host=HOST,
            path="/c/{id}", params=[{"name": "id", "in": "path"}], auth=True, source="t",
            tested_for=[]))
        add_draft(memory, ep.id, "idor")
        from test_halt_engine import halted_guard

        guard = halted_guard(root)
        guard.halts = source(root)
        deps = case_deps(root, case, "idor", guard, memory, FINAL)
        before, raised = memory.findings_path.read_bytes(), None
        try:
            pipeline_mod.run_validate(deps, attacker="alice", victim="bob",
                                      id_map={"/c/{id}": (1, 2)})
        except (Halt, Exception) as exc:
            raised = exc
        return case, before, memory.findings_path.read_bytes(), raised

    ref, before, after, raised = run(tmp_path / "ref", 10**6, "none")
    if how == "none":                                           # today's outcomes, unchanged
        if issue in BROKEN - {"repair_big"}:
            assert raised is not None and not isinstance(raised, Halt) and after == before
        else:
            assert raised is None and after != before and b"retracted" in after
        return
    case, before, after, raised = run(tmp_path / "stop", last_of(issue, ref), "llm")
    assert isinstance(raised, Halt) and raised.kind == "LLM_STOP" and case.posed
    assert after == before


# --- P8 in detail ---------------------------------------------------------------------------------

@pytest.mark.parametrize("exc", [ConnectionError("down"), Dead("x"), RuntimeError("x"),
                                 KeyError("k"), AssertionError("a")])
def test_p8_without_a_stop_is_the_original_exception_and_traceback(tmp_path: Path,
                                                                  exc: Exception) -> None:
    class Broken:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            raise exc

    deps, _, _ = loop(tmp_path, Script([]), Target())
    with pytest.raises(type(exc)) as info:
        react(replace(deps, provider=Broken()))
    assert info.value is exc and exc.__context__ is None and exc.__cause__ is None
    frames = [f for f in traceback.extract_tb(exc.__traceback__) if f.name == "run_react"]
    (frame,) = frames                                           # no extra frame
    assert frame.line is not None and "provider.complete(" in frame.line


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3), Halt("RATE_CAP", "x")])
def test_p8_leaves_base_exceptions_alone(tmp_path: Path, exc: BaseException) -> None:
    class Broken:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            raise_flag(llm_flag(tmp_path))
            raise exc

    deps, _, _ = loop(tmp_path, Script([]), Target())
    with pytest.raises(type(exc)) as info:
        react(replace(deps, provider=Broken()))
    assert info.value is exc


def test_p8_without_a_halt_source_re_raises(tmp_path: Path) -> None:
    deps, _, _ = loop(tmp_path, Script([]), Target())
    deps.guard.halts = None
    with pytest.raises(AttributeError):
        react(replace(deps, provider=object()))


def test_the_repair_check_is_optional_and_comes_first() -> None:
    parameters = list(inspect.signature(_Regenerator).parameters.values())
    assert parameters[-1].name == "check" and parameters[-1].default is None

    def stop() -> None:
        raise Halt("LLM_STOP", "x")

    broken: Any = object()                                      # nothing else is touched
    with pytest.raises(Halt):
        _Regenerator(broken, broken, broken, broken, [], "text", stop)("prompt")


# --- dead model server / tokenizer, through the commands ------------------------------------

@pytest.mark.parametrize("stop", [True, False])
@pytest.mark.parametrize("what", ["provider", "tokenizer"])
def test_a_dead_server_under_the_stop_is_19_unattended(
    rig: URig, monkeypatch: pytest.MonkeyPatch, what: str, stop: bool
) -> None:
    rig.ready_to_hunt()

    def die(*_a: Any) -> Any:
        if stop:
            assert main(["runner", "kill", "--llm"]) == 0
        raise (ConnectionError if what == "provider" else Dead)("server stopped")

    if what == "provider":
        rig.brain.on_call = die
    else:
        monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: type(
            "C", (), {"source": "server", "count": staticmethod(die)})())
    before = intact(rig.items())
    assert rig.unattended() == (19 if stop else 1)
    meta = rig.meta()
    assert (meta.state, meta.last_exit) == (("paused", 19) if stop else ("error", 1))
    assert intact(rig.items()) == before and rig.target.seen == []
    if stop:
        assert main(["runner", "unkill", "--llm"]) == 0


@pytest.mark.parametrize("argv", [["hunt", HOST, "--goal", "g"], ["surface", HOST],
                                  ["validate", HOST]], ids=" ".join)
def test_a_dead_server_under_the_stop_is_19_standalone(rig: URig, argv: list[str],
                                                       capsys: pytest.CaptureFixture[str]
                                                       ) -> None:
    endpoint = add_endpoint(rig)
    add_draft(Memory(rig.tdir), endpoint.id, "idor")

    def die(_n: int) -> None:
        assert main(["runner", "kill", "--llm"]) == 0
        raise ConnectionError("server stopped")

    rig.brain.on_call = die
    assert main(["--model", CARD, *argv]) == 19
    assert "halted: LLM_STOP (" in capsys.readouterr().err
    assert not (rig.tdir / "surface.json").exists()
    assert [f.status for f in Memory(rig.tdir).findings()] == ["draft"]


@pytest.mark.parametrize(("name", "args"), MODEL_TOOLS)
def test_a_dead_server_under_the_stop_is_the_fixed_mcp_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any]
) -> None:
    from bughunter.mcp import McpServer
    from test_halt_engine import Brain

    def die(_n: int) -> None:
        assert main(["runner", "kill", "--llm"]) == 0
        raise ConnectionError("secret-host:8080 refused")

    runtime, _ = mcp_world(tmp_path, monkeypatch, Brain(die), Target())
    with runtime:
        answer = McpServer(runtime).handle(mcp_call(name, args))
    assert answer is not None and answer["result"] == REFUSED
    assert [f.status for f in Memory(config.target_dir(HOST)).findings()] == ["draft"]


# === path aliases (v1.25.7, N1) ===================================================================

KILL_ENV = halt_mod.KILL_FILE_ENV
#: (why, llm command?, value of ITS family's variable relative to the state root)
ALIASES: list[tuple[str, bool, str]] = [
    ("global other", True, ".runner/KILL"), ("global other", False, ".runner/KILL_LLM"),
    ("target other", True, "bughunter_acme/KILL"),
    ("target other", False, "bughunter_acme/KILL_LLM"),
    ("any directory", True, "bughunter_never-seen/KILL"),
    ("any directory", False, "bughunter_never-seen/KILL_LLM"),
    ("any directory, no prefix", True, "never-seen/KILL"),
    ("any directory, no prefix", False, "never-seen/KILL_LLM"),
    ("HALT", True, ".runner/HALT"), ("HALT", False, ".runner/HALT"),
    ("dot-dot", True, "bughunter_acme/../.runner/KILL"),
    ("dot-dot", False, "bughunter_acme/../.runner/KILL_LLM"),
    ("dot-dot HALT", True, "bughunter_acme/../.runner/HALT"),
    ("dot-dot HALT", False, "x/../.runner/HALT"),
    ("linked parent", True, "@link/KILL"), ("linked parent", False, "@link/KILL_LLM"),
    ("linked parent HALT", True, "@link/HALT"), ("linked parent HALT", False, "@link/HALT"),
    ("link to a target", True, "@tlink/KILL"), ("link to a target", False, "@tlink/KILL_LLM"),
    ("linked target", True, "bughunter_linked/KILL"),
    ("linked target", False, "bughunter_linked/KILL_LLM"),
    ("other variable", True, "@other"), ("other variable", False, "@other"),
    ("other variable, dot-dot", True, "@other-dots"),
    ("other variable, dot-dot", False, "@other-dots"),
    ("no name", True, "/"), ("no name", False, "/"),
    ("dots", True, "bughunter_acme/.."), ("dots", False, "bughunter_acme/.."),
]


@pytest.fixture
def planted(state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Both switches and HALT engaged, a target, a linked target, a link to ``.runner``."""
    for rel in (".runner/KILL", ".runner/KILL_LLM", ".runner/HALT", "bughunter_acme/KILL",
                "bughunter_acme/KILL_LLM", "bughunter_never-seen/KILL",
                "bughunter_never-seen/KILL_LLM", "never-seen/KILL", "never-seen/KILL_LLM"):
        raise_flag(state / rel)
    (state / "bughunter_acme" / "scope.json").write_text("{}", encoding="utf-8")
    raise_flag(tmp_path / "moved" / "KILL")
    raise_flag(tmp_path / "moved" / "KILL_LLM")
    (state / "bughunter_linked").symlink_to(tmp_path / "moved")
    (tmp_path / "link").symlink_to(state / ".runner")
    (tmp_path / "tlink").symlink_to(state / "bughunter_acme")
    (tmp_path / "ops").mkdir()
    return state


def set_variable(state: Path, monkeypatch: pytest.MonkeyPatch, llm: bool, value: str) -> str:
    own, other = (ENV, KILL_ENV) if llm else (KILL_ENV, ENV)
    top = state.parent
    if value.startswith("@other"):
        monkeypatch.setenv(other, str(top / "ops" / "EXTRA"))
        raise_flag(top / "ops" / "EXTRA")
        path = str(top / "ops" / ("../ops/EXTRA" if value == "@other-dots" else "EXTRA"))
    elif value.startswith(("@link", "@tlink")):
        path = str(top / value[1:])
    else:
        path = value if value == "/" else f"{state}/{value}"
    monkeypatch.setenv(own, path)
    return path


def everything(top: Path) -> dict[str, Any]:
    """Names, kinds, contents and link targets (links never followed)."""
    out: dict[str, Any] = {}
    for dirpath, dirs, names in os.walk(top):
        for name in [*dirs, *names]:
            path = Path(dirpath, name)
            out[str(path)] = (os.readlink(path) if path.is_symlink()
                              else None if path.is_dir() else path.read_bytes())
    return out


@pytest.mark.parametrize(("why", "llm", "value"), ALIASES)
def test_a_lift_through_an_alias_is_2_and_touches_nothing(
    planted: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    why: str, llm: bool, value: str
) -> None:
    path = set_variable(planted, monkeypatch, llm, value)
    before = everything(planted.parent)
    argv = ["runner", "unkill", *(["--llm"] if llm else [])]
    for _ in range(2):
        assert main(argv) == 2
        captured = capsys.readouterr()
        assert captured.out == "" and "nothing was lifted" in captured.err
        assert f" at ${ENV if llm else KILL_ENV}: " in captured.err
        assert str(Path(path)) not in captured.err
        assert "$BUGHUNTER_KILL_FILE" in captured.err and ENV in captured.err
    assert everything(planted.parent) == before                # not even the default path
    monkeypatch.delenv(ENV if llm else KILL_ENV)                # the human fixes the variable
    monkeypatch.delenv(KILL_ENV if llm else ENV, raising=False)
    assert main(argv) == 0
    gone = set(before) - set(everything(planted.parent))
    assert gone == {str(planted / ".runner" / ("KILL_LLM" if llm else "KILL"))}


@pytest.mark.parametrize(("why", "llm", "value"), ALIASES)
@pytest.mark.parametrize("target", [False, True])
def test_engaging_always_engages_the_default_and_skips_the_alias(
    planted: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    why: str, llm: bool, value: str, target: bool
) -> None:
    own = "KILL_LLM" if llm else "KILL"
    flag = planted / ("bughunter_acme" if target else ".runner") / own
    flag.unlink()
    path = set_variable(planted, monkeypatch, llm, value)
    before = everything(planted.parent)
    argv = ["runner", "kill", *(["--llm"] if llm else []), *(["--target", "acme"] if target
                                                             else [])]
    code = main(argv)
    captured = capsys.readouterr()
    after = everything(planted.parent)
    assert set(after) - set(before) == {str(flag)}              # engaged, nothing else created
    assert all(after[k] == before[k] for k in before)
    halts = config.default_halts("acme")
    assert (halts.llm if llm else halts.kill).engaged() is not None   # type: ignore[union-attr]
    if target:                                                  # --target: no extra path at all
        assert code == 0 and captured.err == ""
    else:
        assert code == 1 and f" at ${ENV if llm else KILL_ENV}: " in captured.err
        assert str(Path(path)) not in captured.err
        assert "it is another stop's flag" in captured.err
        assert "engaged: " + str(flag) in captured.out


@pytest.mark.parametrize("llm", [True, False])
def test_an_aliased_extra_flag_is_not_created(planted: Path, monkeypatch: pytest.MonkeyPatch,
                                              llm: bool) -> None:
    """The other family's flag is ABSENT: engaging one switch never engages the other."""
    other = planted / ".runner" / ("KILL" if llm else "KILL_LLM")
    halt = planted / ".runner" / "HALT"
    other.unlink()
    halt.unlink()
    for path in (other, halt):
        monkeypatch.setenv(ENV if llm else KILL_ENV, str(path))
        assert main(["runner", "kill", *(["--llm"] if llm else [])]) == 1
        assert not other.exists() and not halt.exists()


@pytest.mark.parametrize("llm", [True, False])
def test_a_target_lift_is_checked_too(planted: Path, monkeypatch: pytest.MonkeyPatch, llm: bool
                                      ) -> None:
    """``--target``'s own flag IS the other family's variable."""
    own = "KILL_LLM" if llm else "KILL"
    monkeypatch.setenv(KILL_ENV if llm else ENV, str(planted / "bughunter_acme" / own))
    before = everything(planted.parent)
    argv = ["runner", "unkill", *(["--llm"] if llm else []), "--target"]
    assert main([*argv, "acme"]) == 2 and everything(planted.parent) == before
    assert main([*argv, "never-seen"]) == 0                      # another target: not aliased
    assert not (planted / "bughunter_never-seen" / own).exists()


@pytest.mark.parametrize("llm", [True, False])
def test_the_default_is_engaged_even_when_the_other_variable_names_it(
    planted: Path, monkeypatch: pytest.MonkeyPatch, llm: bool
) -> None:
    flag = planted / ".runner" / ("KILL_LLM" if llm else "KILL")
    flag.unlink()
    monkeypatch.setenv(KILL_ENV if llm else ENV, str(flag))
    argv = ["runner", "kill", *(["--llm"] if llm else [])]
    assert main(argv) == 0 and flag.is_file()                   # engaging is never blocked


@pytest.mark.parametrize("llm", [True, False])
def test_both_variables_on_one_path(planted: Path, tmp_path: Path, llm: bool,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    shared = tmp_path / "ops" / "SHARED"
    monkeypatch.setenv(ENV, str(shared))
    monkeypatch.setenv(KILL_ENV, str(shared))
    flags = ["--llm"] if llm else []
    default = planted / ".runner" / ("KILL_LLM" if llm else "KILL")
    default.unlink()
    assert main(["runner", "kill", *flags]) == 1
    assert default.is_file() and not shared.exists()
    raise_flag(shared)                                           # posed by hand
    before = everything(planted.parent)
    assert main(["runner", "unkill", *flags]) == 2 and everything(planted.parent) == before


@pytest.mark.parametrize(("value", "llm"), [
    ("ops/NO_LLM", True), ("ops/PANIC", False), ("ops/KILL", True), ("ops/KILL_LLM", False),
    ("ops/HALT", True), ("state/acme/raw/KILL", True), ("state/acme/raw/KILL_LLM", False),
    ("state/.runner/OTHER", True), ("state/KILL", True), ("state/KILL_LLM", False)])
def test_an_ordinary_extra_path_is_no_alias(state: Path, tmp_path: Path, value: str, llm: bool,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    extra = tmp_path / value
    monkeypatch.setenv(ENV if llm else KILL_ENV, str(extra))
    flags = ["--llm"] if llm else []
    assert main(["runner", "kill", *flags]) == 0 and extra.is_file()
    assert main(["runner", "unkill", *flags]) == 0 and not extra.exists()


@pytest.mark.parametrize("llm", [True, False])
def test_the_last_component_is_never_resolved(state: Path, tmp_path: Path, llm: bool,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """A flag may BE a link: its location is the link's, and only the link is lifted."""
    other = state / ".runner" / ("KILL" if llm else "KILL_LLM")
    raise_flag(other)
    extra = tmp_path / "ops" / "FLAG"
    extra.parent.mkdir()
    extra.symlink_to(other)
    monkeypatch.setenv(ENV if llm else KILL_ENV, str(extra))
    flags = ["--llm"] if llm else []
    assert main(["runner", "kill", *flags]) == 0                # already engaged
    assert main(["runner", "unkill", *flags]) == 0
    assert not os.path.lexists(extra) and other.is_file()


def test_a_symlinked_runner_directory_is_resolved(tmp_path: Path) -> None:
    root, moved = tmp_path / "state", tmp_path / "elsewhere"
    moved.mkdir()
    root.mkdir()
    (root / ".runner").symlink_to(moved)
    for name, llm in (("KILL", True), ("KILL_LLM", False)):
        for path in (moved / name, root / ".runner" / name):
            assert flag_alias(path, state_root=root, llm=llm)
            assert not flag_alias(path, state_root=root, llm=not llm)
        assert flag_alias(moved / "HALT", state_root=root, llm=llm)
    linked_root = tmp_path / "linked-root"
    linked_root.symlink_to(root)
    (root / "acme").mkdir()
    assert flag_alias(root / "acme" / "KILL", state_root=linked_root, llm=True)
    assert flag_alias(linked_root / "acme" / "KILL", state_root=root, llm=True)


def test_flag_alias_writes_nothing_and_needs_nothing_to_exist(tmp_path: Path) -> None:
    root = tmp_path / "none"
    assert flag_alias(root / "t" / "KILL", state_root=root, llm=True)
    assert not flag_alias(root / "t" / "KILL_LLM", state_root=root, llm=True)
    assert list(tmp_path.iterdir()) == []


def test_without_a_variable_the_commands_never_meet_an_alias(
    planted: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for flags in ([], ["--llm"]):
        for target in ([], ["--target", "acme"], ["--target", "linked"]):
            assert main(["runner", "kill", *flags, *target]) == 0
            assert main(["runner", "unkill", *flags, *target]) == 0
    assert "another stop's flag" not in capsys.readouterr().err


# === I103: human-only (AST) ===================================================================

_LLM_FUNCS = {"env_llm_kill_path", "global_llm_kill_paths", "target_llm_kill_path"}
_LLM_NAMES = {"LLM_KILL_FILENAME", "LLM_KILL_FILE_ENV"}
_REMOVE = {"unlink", "remove", "rmdir", "rename", "replace", "truncate", "removedirs", "rmtree",
           "renames", "ftruncate"}
_CREATE = {"write_text", "write_bytes", "touch", "mkdir", "makedirs", "atomic_write_text",
           "symlink_to", "hardlink_to", "symlink", "link", "mkfifo", "mknod", "open",
           "write_json", "append_jsonl"}


def _call_name(node: ast.Call) -> str:
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _functions(root: Path = SRC) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    return [(path.relative_to(root).as_posix(), node) for path in sorted(root.rglob("*.py"))
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)]


def _callers(names: set[str]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for rel, fn in _functions():
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and _call_name(node) in names:
                out.setdefault(_call_name(node), set()).add(f"{rel}:{fn.name}")
    return out


def test_ast_the_callers_of_the_path_functions_are_pinned() -> None:
    assert _callers(_LLM_FUNCS | {"_kill_paths"}) == {
        "env_llm_kill_path": {"security/halt.py:global_llm_kill_paths"},
        "global_llm_kill_paths": {"config.py:default_halts", "cli.py:_kill_paths"},
        "target_llm_kill_path": {"config.py:default_halts", "cli.py:_kill_paths"},
        "_kill_paths": {"cli.py:cmd_runner_kill", "cli.py:cmd_runner_unkill"},
    }


def test_ast_the_path_functions_are_never_aliased_nor_handed_around() -> None:
    """A reference that is not a direct call (an alias, a callback, ``import … as``) would
    escape the caller pin."""
    hits = []
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom | ast.Import):
                hits += [(rel, a.name) for a in node.names
                         if a.name in _LLM_FUNCS and a.asname is not None]
            elif isinstance(node, ast.Name | ast.Attribute) and id(node) not in called:
                name = node.id if isinstance(node, ast.Name) else node.attr
                if name in _LLM_FUNCS:
                    hits.append((rel, name))
    assert hits == []


def test_ast_only_runner_kill_creates_and_only_runner_unkill_removes() -> None:
    """Every function that names an LLM flag (path function, constant, literal, the ``.llm``
    switch or ``check_llm``) and writes or removes anything."""
    seen: dict[str, tuple[set[str], set[str]]] = {}
    for rel, fn in _functions():
        mentions = False
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                mentions |= _call_name(node) in _LLM_FUNCS | {"_kill_paths"}
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                mentions |= node.value.endswith("KILL_LLM") or node.value == ENV
            elif isinstance(node, ast.Name | ast.Attribute):
                name = node.id if isinstance(node, ast.Name) else node.attr
                mentions |= name in _LLM_NAMES | {"llm", "check_llm", "llm_stop", "llm_check"}
        if not mentions:
            continue
        names = {_call_name(n) for n in ast.walk(fn) if isinstance(n, ast.Call)}
        removes, creates = names & _REMOVE, names & _CREATE
        if removes or creates:
            seen[f"{rel}:{fn.name}"] = (removes, creates)
    # dataclasses.replace / shlex text only: no filesystem call anywhere else
    assert {k for k, (rm, mk) in seen.items() if mk or rm - {"replace"}} == {
        "cli.py:cmd_runner_kill", "cli.py:cmd_runner_unkill"}, seen
    assert seen["cli.py:cmd_runner_kill"] == (set(), {"mkdir", "atomic_write_text"})
    assert seen["cli.py:cmd_runner_unkill"] == ({"rmdir", "unlink"}, set())


def test_ast_the_flag_names_live_in_halt_only() -> None:
    hits = set()
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            found = (node.value if isinstance(node, ast.Constant) else node.id
                     if isinstance(node, ast.Name) else node.attr
                     if isinstance(node, ast.Attribute) else None)
            if found in _LLM_NAMES | {"KILL_LLM", ENV}:
                hits.add(rel)
    assert hits == {"security/halt.py"}


def test_ast_the_runner_package_builds_no_llm_path() -> None:
    for path in sorted((SRC / "runner").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert not any(name in text for name in _LLM_FUNCS | _LLM_NAMES | {"KILL_LLM"}), path


def test_ast_the_llm_switch_is_only_ever_read() -> None:
    """``HaltSource.llm`` is set by the constructor only, and only ``engaged``/``paths`` are
    used on a switch; ``check_llm`` is never called with an argument (no bypass)."""
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    assert not (isinstance(t, ast.Attribute) and t.attr in (
                        "llm", "llm_check")), (rel, ast.unparse(node))
            if isinstance(node, ast.Call) and _call_name(node) == "check_llm":
                assert not node.args and not node.keywords, (rel, ast.unparse(node))
            if isinstance(node, ast.Call) and _call_name(node) in ("setattr", "__setattr__"):
                assert "llm" not in ast.unparse(node), (rel, ast.unparse(node))


def test_ast_the_check_points_are_exactly_these() -> None:
    assert _callers({"check_llm", "llm_check", "_check_llm_stop"}) == {
        "check_llm": {"orchestrator/react.py:_check_llm_stop", "llm/halting.py:complete",
                      "mcp/server.py:_tools_call", "cli.py:_unattended_preflight"},
        "_check_llm_stop": {"orchestrator/react.py:run_react"},
        "llm_check": {"campaign/engine.py:loop", "campaign/engine.py:rank_surface"},
    }
    (fn,) = [fn for rel, fn in _functions() if f"{rel}:{fn.name}"
             == "orchestrator/react.py:run_react"]
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)
             and _call_name(n) == "_check_llm_stop"]
    assert len(calls) == 5                                     # P1, P1b, P3, P3b, P8
    assert _callers({"flag_alias"}) == {"flag_alias": {"cli.py:cmd_runner_kill",
                                                       "cli.py:cmd_runner_unkill"}}


def test_ast_halt_module_still_only_lstats() -> None:
    tree = ast.parse((SRC / "security" / "halt.py").read_text(encoding="utf-8"))
    calls = {_call_name(n) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    caps = {"write_json"}                                     # capstore, S4-2: the two caps only
    assert not calls & ((_REMOVE | _CREATE | {"stat", "exists", "is_file", "is_symlink"})
                        - caps), calls
    os_calls = {ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)
                and ast.unparse(n.func).startswith("os.")}
    assert os_calls <= {"os.lstat", "os.environ.get", "os.path.realpath", "os.path.dirname"}
    resolving = {fn.name for rel, fn in _functions() if rel == "security/halt.py"
                 for n in ast.walk(fn) if isinstance(n, ast.Call)
                 and ast.unparse(n.func).startswith("os.path.")}
    assert resolving == {"flag_alias", "_flag_spot"}           # never in a check


def test_no_code_catches_a_halt_without_looking_at_its_kind() -> None:
    """Every ``except Halt`` in the paths of the stop re-raises, reports or suppresses a
    BOOKING failure only (pinned sites)."""
    sites = set()
    for rel, fn in _functions():
        for node in ast.walk(fn):
            if isinstance(node, ast.ExceptHandler) and node.type is not None and any(
                    isinstance(n, ast.Name) and n.id == "Halt" for n in ast.walk(node.type)):
                sites.add(f"{rel}:{fn.name}")
    assert {s for s in sites if not s.startswith(("cli.py", "security/"))} == {
        "campaign/engine.py:run", "campaign/engine.py:rank_surface",
        "mcp/server.py:_tools_call",
        # BH33 (PLAN §BH33.6): RATE_CAP alone, and only on request (skip_over_cap): I983
        "orchestrator/recon_pipeline.py:get"}
