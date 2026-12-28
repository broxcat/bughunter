"""The MCP runtime: binds a loaded scope + guard (+ optional model card) to the EXISTING
bughunter capabilities, so an external brain (Claude/ChatGPT) drives the same engine the
built-in `hunt` path (model card) drives.

Nothing here widens the attack surface: every capability wraps code that already exists
(recon pipeline, surface/hunt/validate agents, http_probe/idor_probe tools, auth login).
Every network egress still flows through the one scope-guarded :class:`HttpClient`, and
the :class:`~bughunter.mcp.gate.ScopeGate` re-checks scope in code BEFORE any handler runs.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bughunter import assets, config, doctor
from bughunter.agents.base import HUNTER
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import (
    Budget,
    ModelCard,
    Provider,
    TokenCounter,
    get_template,
    make_counter,
    make_provider,
)
from bughunter.memory import Memory
from bughunter.orchestrator.context import load_agents_md, load_skill_md
from bughunter.orchestrator.pipeline import RuntimeDeps, run_surface, run_validate
from bughunter.orchestrator.react import run_react
from bughunter.orchestrator.recon_pipeline import run_recon_pipeline
from bughunter.orchestrator.tools_registry import build_runtime_tools, tool_specs
from bughunter.security import Scope, ScopeGuard
from bughunter.tools.auth import AuthError, login_juiceshop
from bughunter.tools.base import Identity, RunCtx, whitespace_token_count
from bughunter.tools.http import HttpClient
from bughunter.tools.identity_carrier import (
    IdentityGate,
    IdentityNotDeclared,
    close_cookie_jars,
    identity_gate,
    stop_on_withheld,
    withhold_error_text,
)
from bughunter.tools.recon.http_probe import HttpProbe
from bughunter.tools.vuln.idor_probe import IdorProbe

_PKG_ROOT = Path(__file__).resolve().parents[1]
# Probe output cap when no model card is loaded (no model tokenizer to bind to).
_PROBE_CAP_NO_MODEL = 4000


@dataclass
class ToolOutcome:
    """A capability's result, rendered for an MCP ``tools/call`` response."""

    text: str
    is_error: bool = False
    structured: dict[str, Any] | None = None


ProviderFactory = Callable[[ModelCard], Provider]
CounterFactory = Callable[[ModelCard, Provider], TokenCounter]
HttpFactory = Callable[[ScopeGuard], HttpClient]


@dataclass
class McpRuntime:
    """Holds the per-serve state and exposes each existing capability as one method.

    Dependencies (http client, provider/counter builders) are injectable so the whole
    server is testable without a network, a live model or Docker.
    """

    target: str
    scope: Scope
    guard: ScopeGuard
    card: ModelCard | None = None
    enable_mutation: bool = False
    models_dir: Path = field(default_factory=config.models_dir)
    http_factory: HttpFactory = field(default=lambda guard: HttpClient(guard))
    provider_factory: ProviderFactory = make_provider
    counter_factory: CounterFactory = make_counter
    _http: HttpClient | None = field(default=None, init=False, repr=False)
    _sessions: IdentityGate = field(init=False, repr=False)
    _memory: Memory | None = field(default=None, init=False, repr=False)
    _provider: Provider | None = field(default=None, init=False, repr=False)
    _counter: TokenCounter | None = field(default=None, init=False, repr=False)

    # -- lifecycle ------------------------------------------------------------

    def __post_init__(self) -> None:
        # Preload any configured identities (gitignored accounts.json) as LABELS, each with the
        # origins it is declared for (BH73, PLAN §BH73.13).
        self._sessions = identity_gate(
            self._accounts(), self.guard, source=config.target_dir(self.target) / "accounts.json")

    @property
    def http(self) -> HttpClient:
        if self._http is None:
            self._http = self.http_factory(self.guard)
        return self._http

    @property
    def memory(self) -> Memory:
        if self._memory is None:
            self._memory = Memory(config.target_dir(self.target))
        return self._memory

    def _bound_provider(self, card: ModelCard) -> Provider:
        """One provider for the server's lifetime (not one per tool call)."""
        if self._provider is None:
            self._provider = self.provider_factory(card)
        return self._provider

    def _bound_counter(self, card: ModelCard) -> TokenCounter:
        """One model-bound token counter, cached (never a private heuristic)."""
        if self._counter is None:
            self._counter = self.counter_factory(card, self._bound_provider(card))
        return self._counter

    def close(self) -> None:
        if self._http is not None:
            self._http.close()
            self._http = None
        provider = self._provider
        if provider is not None and hasattr(provider, "close"):
            provider.close()
            self._provider = None

    def __enter__(self) -> McpRuntime:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- helpers --------------------------------------------------------------

    def _accounts(self) -> dict[str, Any]:
        path = config.target_dir(self.target) / "accounts.json"
        if not path.exists():
            return {}
        try:
            import json

            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {}
        return data if isinstance(data, dict) else {}

    def _probe_ctx(self) -> RunCtx:
        """RunCtx for a probe tool. Token cap is model-bound when a card is loaded."""
        if self.card is not None:
            counter = self._bound_counter(self.card)
            return RunCtx(
                target=self.target, raw_dir=config.raw_dir(self.target),
                tool_output_max_tokens=self.card.tool_output_max_tokens,
                count_tokens=counter.count,
            )
        return RunCtx(
            target=self.target, raw_dir=config.raw_dir(self.target),
            tool_output_max_tokens=_PROBE_CAP_NO_MODEL, count_tokens=whitespace_token_count,
        )

    def _deps(self, card: ModelCard) -> tuple[RuntimeDeps, Provider]:
        """Assemble RuntimeDeps for an LLM-driven capability (surface/hunt/validate)."""
        provider = self._bound_provider(card)
        template = get_template(card.chat_template)
        counter = self._bound_counter(card)
        budget = Budget(card, counter)
        tools, specs = build_runtime_tools(self.http, self._sessions)
        ctx = RunCtx(
            target=self.target, raw_dir=config.raw_dir(self.target),
            tool_output_max_tokens=card.tool_output_max_tokens, count_tokens=counter.count,
        )
        traj = config.trajectories_path(self.target)
        traj.parent.mkdir(parents=True, exist_ok=True)
        logger = TrajectoryLogger(traj, run_id=uuid.uuid4().hex, model_id=card.id)
        deps = RuntimeDeps(
            card=card, provider=provider, template=template, budget=budget, guard=self.guard,
            ctx=ctx, memory=self.memory, logger=logger, tools=tools, tool_specs=specs,
            pkg_root=_PKG_ROOT, skills_root=assets.skills_root(), identities=self._sessions,
        )
        return deps, provider

    # -- capabilities (each wraps an EXISTING feature) ------------------------

    def status(self) -> ToolOutcome:
        report = doctor.build_report(self.models_dir)
        lines = [
            f"target: {self.target}",
            f"scope assets: {len(self.scope.assets)}  exclusions: {len(self.scope.exclusions)}",
            f"mutating tools enabled: {self.enable_mutation}",
            f"model card: {self.card.id if self.card else '(none loaded)'}",
            "",
            report.render(),
        ]
        return ToolOutcome("\n".join(lines))

    def run_recon(self, args: dict[str, Any]) -> ToolOutcome:
        ctx = self._probe_ctx()
        report = run_recon_pipeline(
            scope=self.scope, guard=self.guard, ctx=ctx, memory=self.memory,
            light_nuclei=bool(args.get("nuclei", False)),
            crawl=bool(args.get("crawl", True)),
            http=self.http, views_dir=config.target_dir(self.target),
            max_seconds=config.recon_max_seconds(),
        )
        lines = list(report.tool_lines())
        lines.append(f"endpoints recorded: {len(report.endpoints)}")
        return ToolOutcome("\n".join(lines), structured={"endpoints": len(report.endpoints)})

    def probe_http(self, args: dict[str, Any]) -> ToolOutcome:
        probe = HttpProbe(self.http)
        result = probe.run(args, self.guard, self._probe_ctx())
        return ToolOutcome(result.summary, structured={"facts": result.facts})

    def probe_idor(self, args: dict[str, Any]) -> ToolOutcome:
        probe = self._sessions.confine(IdorProbe, self.http)
        result = probe.run(args, self.guard, self._probe_ctx())
        return ToolOutcome(result.summary, structured={"facts": result.facts})

    def run_surface(self, args: dict[str, Any]) -> ToolOutcome:
        if self.card is None:
            return ToolOutcome("surface needs a model card (start serve with --model)", True)
        deps, _ = self._deps(self.card)
        with deps.logger:
            ranking = run_surface(deps)
        if not ranking:
            return ToolOutcome("no untested endpoints to rank (run recon first).")
        lines = [f"{i}. {it['endpoint_id']}: {it['reason']}" for i, it in enumerate(ranking, 1)]
        return ToolOutcome("\n".join(lines), structured={"ranking": ranking})

    def run_hunt(self, args: dict[str, Any]) -> ToolOutcome:
        if self.card is None:
            return ToolOutcome("hunt needs a model card (start serve with --model)", True)
        card = self.card
        seeds = args.get("seeds")
        if not isinstance(seeds, list) or not seeds:
            seeds = config.seed_urls(self.scope)[:10]
        goal = str(args.get("goal") or (
            "Probe each in-scope seed URL with http_probe and report status, server and "
            "title. When you have probed them, finish with a short summary."
        ))
        # Passed RAW (S2-6 A1): make_task refuses bool/str/float/out-of-range as ValueError,
        # which the server turns into a clean isError result (no int() coercion).
        max_steps = args.get("max_steps", 6)
        task = HUNTER.make_task(goal, state_slice={"seeds": list(seeds)}, max_steps=max_steps)
        deps, _ = self._deps(card)
        skills = assets.skills_root()
        with deps.logger:
            steps = run_react(
                task, card=card, provider=deps.provider, template=deps.template,
                budget=deps.budget, guard=deps.guard,  # BH73: serve what is advertised, no more
                tools={s.name: deps.tools[s.name] for s in tool_specs()}, tool_specs=tool_specs(),
                ctx=deps.ctx, logger=deps.logger, agents_md=load_agents_md(_PKG_ROOT),
                skill_md=load_skill_md(skills, task.skill), reasoning=card.reasoning,
                skills_root=skills,
            )
        lines = [
            f"step {s.step}: {'final' if s.done and s.action.tool == 'final' else s.action.tool}"
            for s in steps
        ]
        return ToolOutcome("\n".join(lines) or "no steps taken")

    def run_validate(self, args: dict[str, Any]) -> ToolOutcome:
        if self.card is None:
            return ToolOutcome("validate needs a model card (start serve with --model)", True)
        accounts = {**self._accounts(), **args}
        attacker = accounts.get("attacker")
        victim = accounts.get("victim")
        raw_map = accounts.get("id_map")
        if not attacker or not victim or not isinstance(raw_map, dict):
            return ToolOutcome(
                "validate needs attacker, victim and id_map (args or accounts.json). "
                'id_map: {"/rest/basket/{id}": [id_self, id_other]}',
                True,
            )
        id_map: dict[str, tuple[int, int]] = {}
        for key, pair in raw_map.items():
            seq = list(pair) if isinstance(pair, (list, tuple)) else []
            if len(seq) != 2:
                return ToolOutcome(f"id_map['{key}'] must be [id_self, id_other]", True)
            id_map[str(key)] = (int(seq[0]), int(seq[1]))
        deps, _ = self._deps(self.card)
        deps.tools = stop_on_withheld(deps.tools)  # BH73: a refusal must not retract a draft
        with deps.logger:
            try:
                validated = run_validate(
                    deps, attacker=str(attacker), victim=str(victim), id_map=id_map
                )
            except IdentityNotDeclared as exc:
                return ToolOutcome(f"validate stopped: {exc}", True)
        lines = [
            f"{f.id}: {f.title} -> {f.validator.verdict if f.validator else '?'} "
            f"(status={f.status})"
            for f in validated
        ]
        return ToolOutcome("\n".join(lines) or "no draft findings to validate")

    def auth_login(self, args: dict[str, Any]) -> ToolOutcome:
        """MUTATING: log in against the in-scope test target; store identity by LABEL.

        The bearer NEVER leaves the server: it is kept in the identity gate under
        ``label``, for the origin of ``base`` alone (BH73), and only non-secret facts (label,
        basket id, status) are returned.
        """
        base = str(args.get("base", "")).rstrip("/")
        email = str(args.get("email", ""))
        password = str(args.get("password", ""))
        label = str(args.get("label") or email or "session")
        if not base or not email or not password:
            return ToolOutcome("auth_login requires base, email and password", True)
        close_cookie_jars(self.http)  # BEFORE the login: its answer may set a session cookie
        try:
            with withhold_error_text(lambda: True):  # it could quote the new session
                identity, basket_id = login_juiceshop(self.http, base, email, password)
        except AuthError as exc:
            return ToolOutcome(f"login failed: {exc}", True)
        # The origin of the login URL itself: the scope just accepted it, ``base`` alone may be out
        self._sessions.admit(Identity(label=label, headers=dict(identity.headers)),
                             [f"{base}/rest/user/login"])
        return ToolOutcome(
            f"logged in as label={label} (basket_id={basket_id}); credential kept server-side",
            structured={"label": label, "basket_id": basket_id},
        )
