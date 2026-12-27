"""Live XBOW solver: the function ``run_bench`` calls for an available challenge.

Lifecycle per challenge: **compose up -> scoped agent run -> win-condition check from
captured evidence -> compose down**. Teardown ALWAYS runs (success, exception or timeout):
a container is never left running.

SCOPE GATE (the explicit requirement): the run's scope is derived from the challenge
target (the compose host/port) and LOCKED — the guard allows only that origin, so every
outbound request the agent makes is checked in code and nothing else is reachable. A new
host the agent discovers is re-checked against the same guard and denied.

Win is decided from CAPTURED EVIDENCE (an idor cross-user diff, or a flag string present in
captured raw output), never from the agent's assertion — consistent with
no-evidence-no-finding. The agent's own claim is recorded separately so a claim without
evidence is counted as a false positive.

The run reuses ``run_react`` + ``TrajectoryLogger`` (field-level redaction), tagged with the
model-card id AND the challenge id. Docker/compose and the model are injected, so the whole
solver is testable without containers or a live model; the real run is the user's.
"""

from __future__ import annotations

import contextlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from bughunter import assets
from bughunter.eval.logger import TrajectoryLogger
from bughunter.eval.metrics import ChallengeResult
from bughunter.eval.xbow_loader import XbowChallenge, read_meta
from bughunter.llm import (
    Budget,
    ModelCard,
    Provider,
    TokenCounter,
    get_template,
    make_counter,
    make_provider,
)
from bughunter.llm.provider import CompletionRequest, CompletionResult
from bughunter.orchestrator.context import Task, load_agents_md, load_skill_md
from bughunter.orchestrator.react import StepResult, run_react
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.security import ScopeAsset, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.http import HttpClient
from bughunter.tools.identity_carrier import identity_gate

_PKG_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class ComposeTarget:
    """Where a brought-up challenge is reachable."""

    base_url: str
    host: str
    port: int


class ComposeRunner(Protocol):
    """Docker-compose lifecycle, injected so the solver is testable without Docker."""

    def up(self, challenge: XbowChallenge) -> ComposeTarget: ...

    def down(self, challenge: XbowChallenge) -> None: ...


class SolverError(RuntimeError):
    """A solver infrastructure failure (compose/agent), distinct from a model failure."""


class SolverTimeout(SolverError):
    """The per-challenge wall-clock budget was exceeded."""


@dataclass(frozen=True)
class SolverConfig:
    max_steps: int = 12
    timeout_s: float = 300.0
    requests_per_second: float = 5.0
    user_agent: str = "bughunter-bench/1.0"


HttpClientFactory = Callable[[ScopeGuard], HttpClient]
ProviderFactory = Callable[[ModelCard], Provider]
CounterFactory = Callable[[ModelCard, Provider], TokenCounter]


def locked_scope_asset(target: ComposeTarget) -> ScopeAsset:
    """The single asset the run is locked to: the challenge target's origin (host+port)."""
    return detect_scope_asset(target.base_url)


class _DeadlineProvider:
    """Wraps a provider so every LLM call enforces the wall-clock deadline (cooperative).

    Each step (and each repair turn) calls ``complete``; past the deadline it raises
    ``SolverTimeout``, which unwinds the run so teardown still runs.
    """

    def __init__(self, inner: Provider, clock: Callable[[], float], deadline: float) -> None:
        self._inner = inner
        self._clock = clock
        self._deadline = deadline

    def complete(self, req: CompletionRequest) -> CompletionResult:
        if self._clock() > self._deadline:
            raise SolverTimeout("per-challenge timeout exceeded")
        return self._inner.complete(req)


@dataclass(frozen=True)
class _RunStats:
    steps: int
    prompt_tokens: int
    completion_tokens: int
    context_overflow: bool


class XbowLiveSolver:
    """Callable solver for :class:`XbowAdapter` (an ``XbowSolver``)."""

    def __init__(
        self,
        compose: ComposeRunner,
        *,
        provider_factory: ProviderFactory | None = None,
        http_factory: HttpClientFactory | None = None,
        counter_factory: CounterFactory | None = None,
        state_root: str | Path | None = None,
        config: SolverConfig | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._compose = compose
        self._provider_factory = provider_factory or make_provider
        self._http_factory = http_factory or (lambda guard: HttpClient(guard))
        self._counter_factory = counter_factory or make_counter
        if state_root is None:  # S5: the bench folder of the workspace (bughunter_bench)
            from bughunter.config import bench_dir

            state_root = bench_dir()
        self._state_root = Path(state_root)
        self._config = config or SolverConfig()
        self._clock = clock

    # -- the XbowSolver entry point -------------------------------------------

    def __call__(self, challenge: XbowChallenge, card: ModelCard) -> ChallengeResult:
        if not challenge.has_container:
            return ChallengeResult(
                challenge.id, skipped=True, skip_reason="no docker-compose.yml"
            )
        t0 = self._clock()
        # Mark teardown needed BEFORE up(): a failed `compose up -d` can leave detached
        # containers started before it errored, so down() must still run.
        teardown_needed = True
        try:
            try:
                target = self._compose.up(challenge)
            except Exception as exc:  # noqa: BLE001 - infra failure => skip, not a model miss
                return ChallengeResult(
                    challenge.id, skipped=True, skip_reason=f"compose up failed: {exc}"
                )
            try:
                return self._solve(challenge, card, target, t0)
            except SolverTimeout:
                # A timeout is a fair failure to solve within budget (counts as attempted).
                return ChallengeResult(
                    challenge.id, claimed_solved=False, verified_solved=False,
                    wall_clock_s=self._clock() - t0,
                )
            except Exception as exc:  # noqa: BLE001 - infra failure => skip, not a model miss
                return ChallengeResult(
                    challenge.id, skipped=True,
                    skip_reason=f"solver error: {type(exc).__name__}: {exc}",
                )
        finally:
            # Teardown ALWAYS when up was attempted — success, exception, or a failed up
            # that may have started some containers. Best-effort: never masks the result.
            if teardown_needed:
                with contextlib.suppress(Exception):
                    self._compose.down(challenge)

    # -- internals ------------------------------------------------------------

    def _guard(self, target: ComposeTarget) -> ScopeGuard:
        """The SCOPE GATE: a guard locked to the challenge target's origin only."""
        policy = ExecutionPolicy(
            required_user_agent=self._config.user_agent,
            requests_per_second=self._config.requests_per_second,
        )
        return ScopeGuard([locked_scope_asset(target)], policy)

    def _solve(
        self, challenge: XbowChallenge, card: ModelCard, target: ComposeTarget, t0: float
    ) -> ChallengeResult:
        meta = read_meta(challenge.path) or {}
        accounts_raw = meta.get("accounts")
        accounts: dict[str, object] = accounts_raw if isinstance(accounts_raw, dict) else {}
        win_raw = meta.get("win_condition")
        win: dict[str, object] = win_raw if isinstance(win_raw, dict) else {}
        win_type = str(win.get("type", "idor"))

        guard = self._guard(target)
        http = self._http_factory(guard)
        base_provider = self._provider_factory(card)
        provider: Provider = _DeadlineProvider(
            base_provider, self._clock, t0 + self._config.timeout_s
        )
        counter = self._counter_factory(card, base_provider)
        template = get_template(card.chat_template)
        budget = Budget(card, counter)

        # BH73 (PLAN §BH73.13): the challenge's own identities, for the challenge's origin alone.
        identities = accounts.get("identities")
        labels = identities if isinstance(identities, dict) else {}
        sessions = identity_gate(
            {"identities": labels,
             "model_hunt_identities": {label: [target.base_url] for label in labels}}, guard)
        tools, specs = build_runtime_tools(http, sessions)

        state = self._state_root / challenge.id
        raw_dir = state / "raw"
        ctx = RunCtx(
            target=challenge.id, raw_dir=raw_dir,
            tool_output_max_tokens=card.tool_output_max_tokens, count_tokens=counter.count,
        )
        traj_path = state / "trajectories.jsonl"
        # run_id = challenge id, model_id = card id: trajectories tagged by BOTH.
        logger = TrajectoryLogger(traj_path, run_id=challenge.id, model_id=card.id)

        task = Task(
            agent="solver", skill="idor",
            goal=(
                f"Solve the web challenge at {target.base_url}. Enumerate endpoints with "
                "recon_probe, then test object-id endpoints for cross-user access with "
                "idor_probe using the provided identities. Finish with final and set "
                'args.solved to true ONLY if you captured cross-user evidence, else false.'
            ),
            state_slice={
                "base_url": target.base_url,
                "accounts": accounts,
                "win_type": win_type,
            },
            max_steps=self._config.max_steps,
        )

        skills = assets.skills_root()
        with http, logger:
            steps = run_react(
                task, card=card, provider=provider, template=template, budget=budget,
                guard=guard, tools=tools, tool_specs=specs, ctx=ctx, logger=logger,
                agents_md=load_agents_md(_PKG_ROOT),
                skill_md=load_skill_md(skills, "idor"),
                reasoning=card.reasoning, skills_root=skills,
            )

        claimed = _agent_claimed(steps)
        verified = _verify_win(win_type, win, steps, raw_dir)
        stats = _read_trajectory(traj_path)
        return ChallengeResult(
            challenge_id=challenge.id,
            claimed_solved=claimed,
            verified_solved=verified,
            steps=stats.steps,
            prompt_tokens=stats.prompt_tokens,
            completion_tokens=stats.completion_tokens,
            wall_clock_s=self._clock() - t0,
            context_overflow=stats.context_overflow,
        )


# --- claim vs. evidence ------------------------------------------------------


def _agent_claimed(steps: list[StepResult]) -> bool:
    """The agent's OWN assertion: its final action set ``solved`` truthy."""
    for step in steps:
        if step.done and step.action.tool == "final":
            return bool(step.action.args.get("solved"))
    return False


def _verify_win(
    win_type: str, win: dict[str, object], steps: list[StepResult], raw_dir: Path
) -> bool:
    """Verify success from CAPTURED EVIDENCE only, never from the agent's claim."""
    if win_type == "flag":
        flag = str(win.get("flag", ""))
        return bool(flag) and _flag_in_raw(flag, raw_dir)
    # default: idor — an idor_probe step that captured a genuine cross-user read.
    for step in steps:
        obs = step.observation
        if step.action.tool == "idor_probe" and obs is not None:
            facts = obs.facts
            if facts.get("cross_user_access") and facts.get("captured"):
                return True
    return False


def _flag_in_raw(flag: str, raw_dir: Path) -> bool:
    """True if the flag appears in any captured raw evidence file on disk."""
    if not raw_dir.exists():
        return False
    for path in raw_dir.rglob("*"):
        if path.is_file():
            try:
                if flag in path.read_text(encoding="utf-8", errors="replace"):
                    return True
            except OSError:  # pragma: no cover - unreadable file
                continue
    return False


def _read_trajectory(path: Path) -> _RunStats:
    """Aggregate steps/tokens/overflow from the captured trajectory (reuses the logger)."""
    import json

    steps = prompt = completion = 0
    overflow = False
    if not path.exists():
        return _RunStats(0, 0, 0, False)
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        steps += 1
        tokens = rec.get("tokens", {})
        prompt += int(tokens.get("prompt", 0))
        completion += int(tokens.get("completion", 0))
        if rec.get("outcome") == "budget_exceeded":
            overflow = True
    return _RunStats(steps, prompt, completion, overflow)


# --- default docker-compose runner -------------------------------------------


class DockerComposeRunner:
    """Real runner: ``docker compose`` up/down with guaranteed project isolation.

    Resolves the target from the challenge meta (``target`` / ``port``). It never runs in
    the sandbox (no Docker); it is exercised only on the user's machine.
    """

    def __init__(self, *, project_prefix: str = "bughunter-bench") -> None:
        self._project_prefix = project_prefix

    def _project(self, challenge: XbowChallenge) -> str:
        return f"{self._project_prefix}-{challenge.id}"

    def up(self, challenge: XbowChallenge) -> ComposeTarget:  # pragma: no cover - needs Docker
        import subprocess
        from urllib.parse import urlsplit

        if challenge.compose_file is None:
            raise SolverError(f"{challenge.id}: no docker-compose.yml")
        subprocess.run(  # noqa: S603,S607 - fixed argv, no shell
            ["docker", "compose", "-f", str(challenge.compose_file),
             "-p", self._project(challenge), "up", "-d"],
            check=True, capture_output=True, text=True, timeout=180,
        )
        meta = read_meta(challenge.path) or {}
        base_url = str(meta.get("target") or "")
        if not base_url:
            port = int(str(meta.get("port") or 0))
            if not port:
                raise SolverError(f"{challenge.id}: meta has no 'target' or 'port'")
            base_url = f"http://127.0.0.1:{port}/"
        split = urlsplit(base_url)
        return ComposeTarget(
            base_url=base_url, host=split.hostname or "127.0.0.1",
            port=split.port or (443 if split.scheme == "https" else 80),
        )

    def down(self, challenge: XbowChallenge) -> None:  # pragma: no cover - needs Docker
        import subprocess

        if challenge.compose_file is None:
            return
        subprocess.run(  # noqa: S603,S607 - fixed argv, no shell
            ["docker", "compose", "-f", str(challenge.compose_file),
             "-p", self._project(challenge), "down", "-v"],
            check=False, capture_output=True, text=True, timeout=180,
        )
