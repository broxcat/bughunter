"""S4-1 — a halt is not a refusal and costs nothing; the kill-switch blocks the model, recon
launches and dispatch; graceful stop (PLAN « Incrément S4 » §S4.4.2–§S4.4.4, I61, I62, I64).

* I61 — a :class:`Halt` raised in a tool crosses ``run_react`` (no ``scope_denied`` /
  ``partial_refused`` step logged for that call) and the engine: the item keeps its status,
  ``attempts``, feedback and ``finding_id``, no ``RECON_FAILED``, the campaign is ``paused``
  with ``last_exit == HALT_EXIT[kind]`` (14 for the kill-switch).
* I62 — ``HaltingProvider`` ⇒ zero ``inner.complete``; recon ⇒ zero launch, the
  ``_GuardedRunner`` being installed by ``run_recon_pipeline`` itself (a raw runner cannot
  bypass it); ``env.halt_check`` runs AFTER the ``max_iterations`` check and BEFORE the
  iteration counter moves; end to end through ``bughunter.cli.main`` with the REAL
  ``config.build_guard``.
* I64 — the SIGTERM handler only flips ``StopFlag.stop`` (never raises); the next request ⇒
  ``Halt(STOP_REQUESTED)`` ⇒ 130 ``paused``; a drain lets the CURRENT subtask finish (its
  transition is written) and stops at the next dispatch. (The runner half of I64 is S4-3.)

Hermetic: placeholder hosts, benign JSON over ``httpx.MockTransport``, scripted providers and
recon runner, frozen clocks, handlers called directly (no real signal), sockets refused.
"""

from __future__ import annotations

import json
import signal
import socket
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from _campaign_fakes import FakeVertical, World, add_draft, world
from bughunter import cli, config
from bughunter.agents.base import HUNTER
from bughunter.campaign import CampaignConfig, CampaignStore
from bughunter.campaign import engine as engine_mod
from bughunter.cli import main
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.halting import HaltingProvider
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator import recon_pipeline
from bughunter.orchestrator.context import load_agents_md, load_skill_md
from bughunter.orchestrator.pipeline import RuntimeDeps
from bughunter.orchestrator.react import StepResult, run_react
from bughunter.orchestrator.recon_pipeline import run_recon_pipeline
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.security import (
    HALT_EXIT,
    ExecutionPolicy,
    Halt,
    HaltKind,
    HaltSource,
    KillSwitch,
    Scope,
    ScopeGuard,
    StopFlag,
    TimeWindow,
    detect_scope_asset,
)
from bughunter.security import halt as halt_mod
from bughunter.tools import ScopeViolation
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult
from test_step_budget import Script, make_deps

HOST = "shop.example"
FROZEN = 1_700_000_000.0            # 2023-11-14 22:13:20 UTC
TEMPLATE = f"https://{HOST}/c/{{id}}"
_CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")
_PKG = Path(__file__).resolve().parents[1] / "src" / "bughunter"
CLOSED = TimeWindow("00:00", "00:01", "UTC")   # closed at FROZEN


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a halt test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture(autouse=True)
def _no_kill_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(halt_mod.KILL_FILE_ENV, raising=False)


def idor_action() -> dict[str, Any]:
    return {"tool": "idor_probe", "args": {
        "url_template": TEMPLATE, "id_self": 1, "id_other": 2,
        "identity_self": "alice", "identity_other": "bob"}}


FINAL: dict[str, Any] = {"tool": "final", "args": {"summary": "stop"}}


class Target:
    """MockTransport with benign JSON; ``on_request(n)`` runs after the n-th request."""

    def __init__(self, on_request: Callable[[int], None] | None = None) -> None:
        self.seen: list[str] = []
        self.on_request = on_request

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(str(request.url))
        if self.on_request is not None:
            self.on_request(len(self.seen))
        return httpx.Response(200, json={"id": request.url.path.rsplit("/", 1)[-1],
                                         "owner": "placeholder"})


def kill_file(tmp_path: Path) -> Path:
    return tmp_path / "flags" / "KILL"


def engage(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")


def halted_guard(tmp_path: Path, *, stop: StopFlag | None = None,
                 windows: Sequence[TimeWindow] = (), window_halts: bool = False,
                 forbidden: Sequence[Any] = ()) -> ScopeGuard:
    return ScopeGuard(
        [detect_scope_asset(HOST)],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000,
                        time_windows=list(windows), forbidden_categories=list(forbidden)),
        clock=lambda: FROZEN,
        halts=HaltSource(kill=KillSwitch((kill_file(tmp_path),)), stop=stop,
                         window_halts=window_halts),
    )


# --- I61: run_react lets a Halt through, nothing logged for that call ------------------------

def react_rig(tmp_path: Path, actions: list[Any], target: Target,
              guard: ScopeGuard) -> tuple[RuntimeDeps, HttpClient, Script]:
    provider = Script(actions)
    deps, _ = make_deps(tmp_path, "idor", provider)
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(target)))
    sessions = SessionStore()
    sessions.set(Identity("alice", {"X-Test-User": "alice"}))
    sessions.set(Identity("bob", {"X-Test-User": "bob"}))
    tools, specs = build_runtime_tools(http, sessions)
    deps = replace(deps, guard=guard, tools=tools, tool_specs=specs,
                   sent_count=lambda: http.sent_count)
    return deps, http, provider


def react(deps: RuntimeDeps, max_steps: int = 3) -> list[StepResult]:
    task = HUNTER.make_task("probe", {"url_template": TEMPLATE}, max_steps=max_steps)
    with deps.logger:
        return run_react(
            task, card=deps.card, provider=deps.provider, template=deps.template,
            budget=deps.budget, guard=deps.guard, tools=deps.tools, tool_specs=deps.tool_specs,
            ctx=deps.ctx, logger=deps.logger, agents_md=load_agents_md(_PKG),
            skill_md=load_skill_md(deps.skills_root, "idor"), reasoning=deps.card.reasoning,
            skills_root=deps.skills_root, sent_count=deps.sent_count,
        )


def logged(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "state" / "traj.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_a_halt_mid_tool_crosses_run_react_and_logs_no_refusal(tmp_path: Path) -> None:
    flag = kill_file(tmp_path)
    target = Target(lambda n: engage(flag) if n == 2 else None)   # after 2 of 4 requests
    deps, http, provider = react_rig(tmp_path, [idor_action(), idor_action(), FINAL], target,
                                     halted_guard(tmp_path))
    with pytest.raises(Halt) as info:
        react(deps)
    assert not isinstance(info.value, ScopeViolation)
    assert info.value.kind == "KILL_SWITCH"
    assert len(target.seen) == 2 == http.sent_count          # the 3rd request never left
    assert len(provider.requests) == 1                       # no further step
    assert logged(tmp_path) == []                            # no scope_denied/partial_refused


def test_a_halt_on_a_later_step_keeps_the_earlier_steps_only(tmp_path: Path) -> None:
    flag = kill_file(tmp_path)
    target = Target(lambda n: engage(flag) if n == 4 else None)   # after the 1st call
    deps, http, provider = react_rig(tmp_path, [idor_action(), idor_action(), FINAL], target,
                                     halted_guard(tmp_path))
    with pytest.raises(Halt):
        react(deps)
    outcomes = [r["outcome"] for r in logged(tmp_path)]
    assert outcomes == ["observed"]
    assert len(target.seen) == 4 == http.sent_count


def test_a_halting_provider_in_run_react_stops_before_the_model(tmp_path: Path) -> None:
    flag = kill_file(tmp_path)
    engage(flag)
    target = Target()
    guard = halted_guard(tmp_path)
    deps, _, provider = react_rig(tmp_path, [idor_action(), FINAL], target, guard)
    assert guard.halts is not None
    deps = replace(deps, provider=HaltingProvider(deps.provider, guard.halts, card=deps.card))
    with pytest.raises(Halt):
        react(deps)
    assert provider.requests == [] and target.seen == [] and logged(tmp_path) == []


# --- I62: HaltingProvider ----------------------------------------------------------------------

class Inner:
    def __init__(self) -> None:
        self.requests: list[CompletionRequest] = []
        self.closed = 0
        self.result = CompletionResult(text="{}", prompt_tokens=3, completion_tokens=4,
                                       finish_reason="stop", tool_calls=None)

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        return self.result

    def close(self) -> None:
        self.closed += 1


def _req() -> CompletionRequest:
    return CompletionRequest(messages=[], max_tokens=8, stop=[], temperature=0.0, top_p=1.0)


def test_halting_provider_blocks_before_the_inner_call(tmp_path: Path) -> None:
    from bughunter.llm import load_model_card
    card = load_model_card(_CARD)
    flag = kill_file(tmp_path)
    stop = StopFlag()
    inner = Inner()
    provider = HaltingProvider(inner, HaltSource(kill=KillSwitch((flag,)), stop=stop),
                               card=card)
    req = _req()
    assert provider.complete(req) is inner.result
    assert inner.requests == [req] and inner.requests[0] is req     # handed over unchanged
    engage(flag)
    with pytest.raises(Halt) as info:
        provider.complete(_req())
    assert info.value.kind == "KILL_SWITCH" and len(inner.requests) == 1
    flag.unlink()
    stop.request_stop()
    with pytest.raises(Halt) as info:
        provider.complete(_req())
    assert info.value.kind == "STOP_REQUESTED" and len(inner.requests) == 1
    provider.close()
    assert inner.closed == 1
    bare = HaltingProvider(Script([FINAL]), HaltSource(kill=KillSwitch((flag,))), card=card)
    bare.close()                                              # an inner without close()


# --- I62: recon launches -----------------------------------------------------------------------

class FakeRunner:
    """Every tool 'installed'; ``on_run(n)`` after the n-th launch; records each argv."""

    def __init__(self, on_run: Callable[[int], None] | None = None) -> None:
        self.runs: list[list[str]] = []
        self.on_run = on_run

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0, env: Mapping[str, str] | None = None,
            cwd: str | None = None) -> CommandResult:
        self.runs.append(list(argv))
        if self.on_run is not None:
            self.on_run(len(self.runs))
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


def recon(tmp_path: Path, guard: ScopeGuard, runner: FakeRunner | None) -> Any:
    scope = Scope(assets=[detect_scope_asset(HOST)], exclusions=[])
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500,
                 count_tokens=lambda s: len(s.split()))
    return run_recon_pipeline(scope=scope, guard=guard, ctx=ctx, memory=Memory(tmp_path / "m"),
                              runner=runner)


def test_recon_under_kill_launches_nothing_even_with_a_raw_runner(tmp_path: Path) -> None:
    engage(kill_file(tmp_path))
    runner = FakeRunner()
    with pytest.raises(Halt) as info:
        recon(tmp_path, halted_guard(tmp_path), runner)
    assert info.value.kind == "KILL_SWITCH" and runner.runs == []


def test_recon_default_runner_is_guarded_too(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    engage(kill_file(tmp_path))
    runner = FakeRunner()
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: runner)
    with pytest.raises(Halt):
        recon(tmp_path, halted_guard(tmp_path), None)
    assert runner.runs == []


def test_recon_flag_between_two_tools_stops_the_next_launch(tmp_path: Path) -> None:
    runner = FakeRunner(lambda n: engage(kill_file(tmp_path)) if n == 1 else None)
    with pytest.raises(Halt):
        recon(tmp_path, halted_guard(tmp_path), runner)
    assert len(runner.runs) == 1


def test_recon_without_a_halt_runs_every_tool(tmp_path: Path) -> None:
    runner = FakeRunner()
    report = recon(tmp_path, halted_guard(tmp_path), runner)
    # S6-2 (hyp. 395): a DOMAIN asset feeds httpx only (no subfinder / gau); nmap has no IP
    assert [r[0] for r in runner.runs] == ["httpx", "katana"]
    assert report.hosts == [HOST]


@pytest.mark.parametrize(("kw", "reason"), [
    ({"forbidden": ["ACTIVE_SCANNING"]}, "DENY_CATEGORY"),
    ({"windows": [CLOSED]}, "OUTSIDE_TIME_WINDOW"),
])
def test_recon_non_halt_refusal_is_a_126_result_not_a_launch(
    tmp_path: Path, kw: dict[str, Any], reason: str
) -> None:
    runner = FakeRunner()
    guard = halted_guard(tmp_path, **kw)
    gated = recon_pipeline._GuardedRunner(runner, guard, 5)
    res = gated.run(["subfinder", "-d", HOST])
    assert res == CommandResult(present=True, returncode=126, stdout="",
                                stderr=f"refused [{reason}]")
    report = recon(tmp_path, guard, runner)                 # completes, launches nothing
    assert runner.runs == [] and report.hosts == [HOST]
    assert gated.available("subfinder")


def test_recon_window_is_a_halt_when_the_campaign_says_so(tmp_path: Path) -> None:
    runner = FakeRunner()
    with pytest.raises(Halt) as info:
        recon(tmp_path, halted_guard(tmp_path, windows=[CLOSED], window_halts=True), runner)
    assert info.value.kind == "OUTSIDE_WINDOW" and runner.runs == []


# --- I61/I62: the engine --------------------------------------------------------------------

def _world(tmp_path: Path, v: FakeVertical, **cfg: Any) -> World:
    base: dict[str, Any] = {"surface": False, "gates": frozenset(), "skip_recon": True}
    return world(tmp_path, [v], config=CampaignConfig(**{**base, **cfg}))


def _snapshot(w: World) -> list[tuple[str, str, int, tuple[str, ...], str | None, str | None]]:
    return sorted((i.id, i.status, i.attempts, i.feedback, i.finding_id, i.approved_by)
                  for i in w.items())


def test_a_kill_mid_hunt_through_the_http_client_pauses_14_item_untouched(
    tmp_path: Path
) -> None:
    guard = halted_guard(tmp_path)
    target = Target()
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(target)))

    def mid_subtask(_lead: Any) -> None:
        engage(kill_file(tmp_path))                           # engaged DURING the subtask
        http.get(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING")

    v = FakeVertical("idor", on_hunt=mid_subtask)
    w = _world(tmp_path, v)
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, res.state, meta.state, meta.last_exit) == (14, "paused", "paused", 14)
    assert meta.iterations == 1                               # counted, like an error
    (item,) = w.items()
    assert (item.status, item.attempts, item.feedback, item.finding_id) == (
        "to_hunt", 0, (), None)
    assert item.last is not None and item.last.event == "CREATED"
    assert target.seen == [] and http.sent_count == 0 and len(v.hunt_calls) == 1


@pytest.mark.parametrize("kind", list(HALT_EXIT))
def test_every_halt_kind_pauses_with_its_code(tmp_path: Path, kind: HaltKind) -> None:
    def halt(_lead: Any) -> None:
        raise Halt(kind, "detail")

    w = _world(tmp_path, FakeVertical("idor", on_hunt=halt))
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, meta.state, meta.last_exit) == (HALT_EXIT[kind], "paused",
                                                           HALT_EXIT[kind])
    (item,) = w.items()
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())


class _HaltingValidator(FakeVertical):
    def validate(self, deps: RuntimeDeps, lead: Any, finding: Any, *,
                 persist_unprobed: bool, max_steps: int | None = None) -> Any:
        self.validate_calls.append((lead.endpoint.path, finding))
        raise Halt("KILL_SWITCH", "x")


def test_a_halt_during_validate_keeps_the_draft_and_the_item(tmp_path: Path) -> None:
    v = _HaltingValidator("idor", hunts={"/a": ["positive"]})
    w = _world(tmp_path, v)
    res = w.run()
    assert res.exit_code == 14
    (item,) = w.items()
    assert (item.status, item.attempts, item.feedback) == ("to_validate", 0, ())
    assert item.finding_id is not None
    (finding,) = [f for f in w.memory.findings() if f.id == item.finding_id]
    assert finding.status == "draft" and len(v.validate_calls) == 1


def test_a_halt_in_recon_is_not_recon_failed(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, gates=frozenset()))
    guard = halted_guard(tmp_path)
    runner = FakeRunner()
    engage(kill_file(tmp_path))
    w.env.recon = lambda sub: recon(tmp_path, guard, runner)
    res = w.run()
    assert res.exit_code == 14 and runner.runs == []
    items = w.items()
    assert items and all(i.status == "to_recon" and i.attempts == 0 for i in items)
    assert all(i.last is not None and i.last.event != "RECON_FAILED" for i in items)


def test_a_halt_in_surface_ranking_is_not_swallowed(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    def halt(_deps: Any) -> Any:
        raise Halt("KILL_SWITCH", "x")

    monkeypatch.setattr(engine_mod, "run_surface", halt)
    v = FakeVertical("idor")
    w = _world(tmp_path, v, surface=True)
    res = w.run()
    assert res.exit_code == 14 and v.hunt_calls == []
    assert all(i.priority is None for i in w.items())


class _Check:
    def __init__(self, kind: HaltKind | None) -> None:
        self.kind, self.calls = kind, 0

    def __call__(self) -> None:
        self.calls += 1
        if self.kind is not None:
            raise Halt(self.kind, "")


def test_halt_check_runs_before_the_iteration_counter_moves(tmp_path: Path) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = _world(tmp_path, v)
    check = _Check("KILL_SWITCH")
    w.env.halt_check = check
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, meta.iterations, meta.state, meta.last_exit) == (14, 0, "paused", 14)
    assert check.calls == 1 and v.hunt_calls == []
    snap = _snapshot(w)
    assert w.run().exit_code == 14 and _snapshot(w) == snap and w.meta().iterations == 0
    check.kind = None
    assert w.run().exit_code == 0
    assert check.calls == 2 + w.meta().iterations           # once per dispatch, no more


def test_halt_check_comes_after_the_max_iterations_check(tmp_path: Path) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = _world(tmp_path, v, max_iterations=1)
    check = _Check(None)
    w.env.halt_check = check
    assert w.run().exit_code == 12                            # 1 dispatch, then capped
    check.kind = "KILL_SWITCH"
    res = w.run()
    assert (res.exit_code, w.meta().state) == (12, "capped")  # the cap wins: no halt check
    assert check.calls == 1


# --- I64: graceful stop / drain ----------------------------------------------------------------

def test_the_sigterm_handler_only_flips_the_flag() -> None:
    flag = StopFlag()

    def handler(signum: int, frame: object) -> None:      # what S4-2 installs for SIGTERM
        flag.request_stop()

    for _ in range(3):
        assert handler(signal.SIGTERM, None) is None
    assert (flag.stop, flag.drain) == (True, True)
    drain = StopFlag()
    drain.request_drain()
    drain.request_drain()
    assert (drain.stop, drain.drain) == (False, True)


def test_stop_mid_subtask_is_130_paused_item_untouched(tmp_path: Path) -> None:
    stop = StopFlag()
    guard = halted_guard(tmp_path, stop=stop)
    target = Target()
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(target)))

    def sigterm_then_request(_lead: Any) -> None:
        http.get(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING")   # before: allowed
        stop.request_stop()                                        # SIGTERM arrives
        http.get(f"https://{HOST}/c/2", "AUTHENTICATED_TESTING")   # next request: Halt

    w = _world(tmp_path, FakeVertical("idor", on_hunt=sigterm_then_request))
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, meta.state, meta.last_exit) == (130, "paused", 130)
    (item,) = w.items()
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    assert len(target.seen) == 1 == http.sent_count


def test_drain_finishes_the_current_subtask_and_stops_at_the_next_dispatch(
    tmp_path: Path
) -> None:
    stop = StopFlag()
    guard = halted_guard(tmp_path, stop=stop)
    v = FakeVertical("idor", paths=("/a", "/b"), on_hunt=lambda _lead: stop.request_drain())
    w = _world(tmp_path, v)
    w.env.guard = guard
    w.env.deps_for = lambda phase: type("D", (), {"guard": guard, "memory": w.memory})()
    w.env.halt_check = cli._campaign_halt_check(guard, "t")
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, meta.state, meta.last_exit, meta.iterations) == (130, "paused", 130, 1)
    assert len(v.hunt_calls) == 1
    done, waiting = sorted(w.items(), key=lambda i: i.attempts, reverse=True)
    assert (done.attempts, done.last.event if done.last else None) == (1, "HUNT_NEGATIVE")
    assert (waiting.status, waiting.attempts) == ("to_hunt", 0)


def test_campaign_halt_check_order_and_window(tmp_path: Path) -> None:
    stop = StopFlag()
    guard = halted_guard(tmp_path, stop=stop, windows=[CLOSED])
    assert guard.halts is not None and guard.halts.window_halts is False
    check = cli._campaign_halt_check(guard, "t")
    assert guard.halts.window_halts is True                  # campaign: window => Halt
    stop.request_drain()
    with pytest.raises(Halt) as info:
        check()
    assert info.value.kind == "OUTSIDE_WINDOW"               # window before drain
    engage(kill_file(tmp_path))
    with pytest.raises(Halt) as info:
        check()
    assert info.value.kind == "KILL_SWITCH"                  # kill first
    # mid-subtask: the guard's window refusal is now a halt, not a ScopeViolation
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(Target())))
    kill_file(tmp_path).unlink()
    with pytest.raises(Halt) as info:
        http.get(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING")
    assert info.value.kind == "OUTSIDE_WINDOW"
    standalone = halted_guard(tmp_path, windows=[CLOSED])    # hunt/validate: unchanged
    with pytest.raises(ScopeViolation) as refused:
        HttpClient(standalone, client=httpx.Client(transport=httpx.MockTransport(
            Target()))).get(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING")
    assert refused.value.decision.reason == "OUTSIDE_TIME_WINDOW"


# --- end to end: bughunter.cli.main with the REAL build_guard ----------------------------------

class Brain:
    """Scripted model: always the in-scope idor_probe; ``on_call(n)`` before answering."""

    def __init__(self, on_call: Callable[[int], None] | None = None) -> None:
        self.requests: list[CompletionRequest] = []
        self.on_call = on_call

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        if self.on_call is not None:
            self.on_call(len(self.requests))
        return CompletionResult(text=json.dumps({"thought": "t", "action": idor_action()}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


class _Tokens:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def cli_rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, brain: Brain,
            target: Target) -> Path:
    """The REAL config.build_guard (kill-switch wired by default); LLM/target mocked."""
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")
    monkeypatch.chdir(tmp_path)
    transport = httpx.MockTransport(target)
    monkeypatch.setattr(cli, "make_provider", lambda card: brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Tokens())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    tdir = config.target_dir(HOST)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [HOST], "exclusions": []}),
                                     encoding="utf-8")
    (tdir / "accounts.json").write_text(json.dumps({
        "attacker": "alice", "victim": "bob",
        "identities": {"alice": {"X-Test-User": "alice"}, "bob": {"X-Test-User": "bob"}},
        "model_hunt_identities": {"alice": [f"https://{HOST}"], "bob": [f"https://{HOST}"]},
        "id_map": {"/c/{id}": [1, 2]}}), encoding="utf-8")
    return tdir


RUN = ["--model", _CARD, "campaign", "run", HOST, "--skip-recon", "--no-surface", "--gates",
       "none", "--max-steps", "2", "--max-attempts", "1"]


def test_cli_campaign_under_kill_sends_nothing_and_pauses_14(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    brain, target = Brain(), Target()
    tdir = cli_rig(tmp_path, monkeypatch, brain, target)
    assert main(["runner", "kill", "--target", HOST]) == 0
    capsys.readouterr()
    assert main(RUN) == 14
    out = capsys.readouterr().out
    assert "exit=14" in out and "runner unkill" in out
    assert brain.requests == [] and target.seen == []
    meta = CampaignStore(tdir).load_meta()
    assert meta is not None and (meta.state, meta.last_exit, meta.iterations) == (
        "paused", 14, 0)
    (item,) = CampaignStore(tdir).items(meta.id)
    assert (item.status, item.attempts) == ("to_hunt", 0)
    assert not config.trajectories_path(HOST).exists() or (
        config.trajectories_path(HOST).read_text(encoding="utf-8") == "")


def test_cli_kill_engaged_mid_run_then_lifted_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    brain = Brain(lambda n: main(["runner", "kill"]) if n == 1 else None)  # a human, mid-call
    target = Target()
    tdir = cli_rig(tmp_path, monkeypatch, brain, target)
    assert main(RUN) == 14
    assert (state / ".runner" / "KILL").is_file()
    assert len(brain.requests) == 1 and target.seen == []    # the tool's 1st request halted
    meta = CampaignStore(tdir).load_meta()
    assert meta is not None and (meta.state, meta.last_exit, meta.iterations) == (
        "paused", 14, 1)
    (item,) = CampaignStore(tdir).items(meta.id)
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    assert not config.trajectories_path(HOST).exists() or all(
        json.loads(line)["outcome"] not in ("scope_denied", "partial_refused")
        for line in config.trajectories_path(HOST).read_text(encoding="utf-8").splitlines())
    assert main(["--model", _CARD, "campaign", "resume", HOST]) == 14   # still engaged
    assert len(brain.requests) == 1
    brain.on_call = None
    assert main(["runner", "unkill"]) == 0
    capsys.readouterr()
    code = main(["--model", _CARD, "campaign", "resume", HOST])
    assert code in (0, 11) and target.seen                    # requests go again


def test_cli_deps_wrap_the_provider_with_the_guard_halts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    brain, target = Brain(), Target()
    cli_rig(tmp_path, monkeypatch, brain, target)
    import argparse
    scope = config.resolve_scope(HOST, create=False)
    from bughunter.llm import load_model_card
    card = load_model_card(_CARD)
    deps, http = cli._build_deps(argparse.Namespace(target=HOST, enable_mutation=False), scope,
                                 card)
    try:
        assert isinstance(deps.provider, HaltingProvider)
        assert deps.provider.inner is brain and deps.provider.card is card
        assert deps.guard.halts is not None and deps.provider.halts is deps.guard.halts
    finally:
        http.close()


@pytest.mark.parametrize("argv", [["hunt", HOST, "--goal", "probe the object"], ["hunt", HOST],
                                  ["surface", HOST]])
def test_cli_standalone_under_kill_exits_14_with_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    argv: list[str]
) -> None:
    brain, target = Brain(), Target()
    tdir = cli_rig(tmp_path, monkeypatch, brain, target)
    mem = Memory(tdir)
    mem.add_endpoint(Endpoint(id=mem.new_id("ep"), ts="", method="GET",
                              url=f"https://{HOST}/c/1", host=HOST, path="/c/{id}",
                              params=[{"name": "id", "in": "path"}], auth=True, source="recon",
                              tested_for=[]))
    assert main(["runner", "kill"]) == 0
    capsys.readouterr()
    flag = tmp_path / "state" / ".runner" / "KILL"
    for _ in range(2):                                       # a halt never lifts the flag
        assert main(["--model", _CARD, *argv]) == 14
        err = capsys.readouterr().err
        assert f"halted: kill-switch engaged ({flag})" in err
        assert flag.is_file()
    assert brain.requests == [] and target.seen == []


def test_cli_recon_under_kill_launches_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    brain, target = Brain(), Target()
    cli_rig(tmp_path, monkeypatch, brain, target)
    runner = FakeRunner()
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: runner)
    assert main(["runner", "kill", "--target", HOST]) == 0
    assert main(["recon", HOST]) == 14
    assert runner.runs == [] and (config.target_dir(HOST) / "KILL").is_file()
    assert main(["runner", "unkill", "--target", HOST]) == 0
    assert main(["recon", HOST]) == 0 and runner.runs


def test_trajectory_logger_is_untouched_by_a_halt(tmp_path: Path) -> None:
    # sanity: the logger context exits cleanly on a BaseException (no partial line)
    path = tmp_path / "traj.jsonl"
    with pytest.raises(Halt), TrajectoryLogger(path, run_id="r", model_id="m"):
        raise Halt("KILL_SWITCH", "x")
    assert not path.exists() or path.read_text(encoding="utf-8") == ""


def test_mcp_server_stops_under_kill_fail_closed(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    # §S4.4.3: the MCP server is not changed (mcp/** untouched); the kill wired by the guard
    # makes the tool's request raise Halt, which crosses the server's ``except Exception``
    # and ends ``serve`` (cli.main maps it to exit 14).
    from bughunter.mcp import McpRuntime, McpServer
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    target = Target()
    guard = halted_guard(tmp_path)
    scope = Scope(assets=[detect_scope_asset(HOST)], exclusions=[])
    runtime = McpRuntime(target=HOST, scope=scope, guard=guard, card=None,
                         enable_mutation=False, http_factory=lambda g: HttpClient(
                             g, client=httpx.Client(transport=httpx.MockTransport(target))))
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "http_probe", "arguments": {"url": f"https://{HOST}/"}}}
    with runtime:
        server = McpServer(runtime)
        ok = server.handle(call)
        assert ok is not None and ok["result"]["isError"] is False and len(target.seen) == 1
        engage(kill_file(tmp_path))
        with pytest.raises(Halt):
            server.handle(call)
    assert len(target.seen) == 1


def _mcp_world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, brain: Brain,
               target: Target) -> Any:
    """``cli._mcp_runtime`` exactly as ``mcp serve`` builds it, with the REAL build_guard;
    only the model (``cli.OpenAICompatibleProvider``), the tokenizer and the target
    transport are scripted. A card is loaded; an endpoint and an idor draft exist."""
    from bughunter.llm import load_model_card
    tdir = cli_rig(tmp_path, monkeypatch, brain, target)
    mem = Memory(tdir)
    ep = mem.add_endpoint(Endpoint(id=mem.new_id("ep"), ts="", method="GET",
                                   url=f"https://{HOST}/c/1", host=HOST, path="/c/{id}",
                                   params=[{"name": "id", "in": "path"}], auth=True,
                                   source="recon", tested_for=[]))
    add_draft(mem, ep.id, "idor")
    scope = config.resolve_scope(HOST, create=False)
    guard = config.build_guard(scope, HOST)
    card = load_model_card(_CARD)
    runtime = cli._mcp_runtime(HOST, scope, guard, card, enable_mutation=False)
    runtime.counter_factory = lambda c, p: _Tokens()
    runtime.http_factory = lambda g: HttpClient(
        g, client=httpx.Client(transport=httpx.MockTransport(target)))
    return runtime, guard


MCP_CALLS: list[tuple[str, dict[str, Any]]] = [
    ("run_hunt", {"max_steps": 2}),
    ("run_surface", {}),
    ("run_validate", {"attacker": "alice", "victim": "bob", "id_map": {"/c/{id}": [1, 2]}}),
]


@pytest.mark.parametrize(("method", "args"), MCP_CALLS)
def test_mcp_model_calls_halt_under_kill_with_zero_inner_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, args: dict[str, Any]
) -> None:
    brain, target = Brain(), Target()
    runtime, guard = _mcp_world(tmp_path, monkeypatch, brain, target)
    assert main(["runner", "kill"]) == 0
    with runtime, pytest.raises(Halt) as info:
        getattr(runtime, method)(args)
    assert info.value.kind == "KILL_SWITCH"
    assert brain.requests == [] and target.seen == []


def test_mcp_provider_is_the_halting_wrapper_on_the_guard_halts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    brain, target = Brain(), Target()
    runtime, guard = _mcp_world(tmp_path, monkeypatch, brain, target)
    with runtime:
        provider = runtime._bound_provider(runtime.card)
        assert isinstance(provider, HaltingProvider)
        assert provider.inner is brain and provider.halts is guard.halts
        runtime.run_hunt({"max_steps": 1})                  # no kill: the model IS called
    assert len(brain.requests) == 1


def test_mcp_serve_builds_its_runtime_through_the_halting_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``bughunter mcp serve`` end to end (stdio replaced by an in-memory transport): a
    ``hunt`` tool call under kill stops the server with exit 14 and ZERO model calls."""
    from bughunter.mcp import InMemoryTransport
    brain, target = Brain(), Target()
    cli_rig(tmp_path, monkeypatch, brain, target)
    built: list[Any] = []
    real = cli._mcp_runtime

    def spy(*a: Any, **k: Any) -> Any:
        runtime = real(*a, **k)
        runtime.counter_factory = lambda c, p: _Tokens()   # the tokenizer is not gated
        runtime.http_factory = lambda g: HttpClient(
            g, client=httpx.Client(transport=httpx.MockTransport(target)))
        built.append(runtime)
        return runtime

    monkeypatch.setattr(cli, "_mcp_runtime", spy)
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "hunt", "arguments": {"max_steps": 2}}}
    monkeypatch.setattr(cli, "StdioTransport", lambda: InMemoryTransport([call]))
    assert main(["runner", "kill"]) == 0
    capsys.readouterr()
    assert main(["--model", _CARD, "mcp", "serve", HOST]) == 14
    assert "halted: kill-switch engaged" in capsys.readouterr().err
    assert len(built) == 1 and brain.requests == [] and target.seen == []


# --- A1 (revised): a guard without halts gets the default ATTACHED (one shared source) ------

def _bare_guard_seam(monkeypatch: pytest.MonkeyPatch) -> list[ScopeGuard]:
    """Like the existing test seams (the goldens among them): a two-argument stub returning a
    bare ScopeGuard WITHOUT halts."""
    built: list[ScopeGuard] = []

    def stub(scope: Any, target: str) -> ScopeGuard:
        guard = ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                         requests_per_second=1000))
        built.append(guard)
        return guard

    monkeypatch.setattr(config, "build_guard", stub)
    return built


def test_halts_of_attaches_the_default_to_a_bare_guard(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    bare = ScopeGuard([detect_scope_asset(HOST)], ExecutionPolicy(required_user_agent="t"))
    assert bare.halts is None
    halts = cli._halts_of(bare, HOST)
    assert bare.halts is halts and cli._halts_of(bare, HOST) is halts     # one source
    assert halts.kill.paths == config.default_halts(HOST).kill.paths
    assert not (tmp_path / "state").exists()                              # nothing on disk
    own = halted_guard(tmp_path)
    assert cli._halts_of(own, HOST) is own.halts                          # never replaced


def test_bare_guard_seam_kill_mid_run_blocks_http_model_and_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    brain = Brain(lambda n: main(["runner", "kill"]) if n == 1 else None)  # engaged mid-call
    target = Target()
    tdir = cli_rig(tmp_path, monkeypatch, brain, target)
    built = _bare_guard_seam(monkeypatch)
    assert main(RUN) == 14
    (guard,) = built
    assert guard.halts is not None                           # attached by the CLI
    assert target.seen == []                                 # HTTP: the tool's 1st request
    assert len(brain.requests) == 1                          # model: no 2nd call
    meta = CampaignStore(tdir).load_meta()
    assert meta is not None and (meta.state, meta.last_exit, meta.iterations) == (
        "paused", 14, 1)
    (item,) = CampaignStore(tdir).items(meta.id)
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    # resumed under kill with a fresh bare guard: dispatch blocked, nothing consumed
    assert main(["--model", _CARD, "campaign", "resume", HOST]) == 14
    assert len(brain.requests) == 1 and target.seen == []
    meta = CampaignStore(tdir).load_meta()
    assert meta is not None and meta.iterations == 1
    # standalone: the model call is blocked by the same attached source
    assert main(["--model", _CARD, "hunt", HOST, "--goal", "probe"]) == 14
    assert len(brain.requests) == 1 and target.seen == []
    assert all(g.halts is not None for g in built) and len(built) == 3


def test_bare_guard_seam_shares_one_source_with_the_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse
    brain, target = Brain(), Target()
    cli_rig(tmp_path, monkeypatch, brain, target)
    built = _bare_guard_seam(monkeypatch)
    from bughunter.llm import load_model_card
    scope = config.resolve_scope(HOST, create=False)
    deps, http = cli._build_deps(argparse.Namespace(target=HOST, enable_mutation=False), scope,
                                 load_model_card(_CARD))
    try:
        (guard,) = built
        assert isinstance(deps.provider, HaltingProvider)
        assert guard.halts is not None and deps.provider.halts is guard.halts
    finally:
        http.close()
