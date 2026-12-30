"""bughunter CLI — status | recon | surface | hunt | validate | report | campaign.

Model selection is a SINGLE global lever placed BEFORE the command:
    bughunter --model models/<card>.yaml recon target.com
Swapping ``--model`` is the only change needed to run on a different model
(e.g. Claude Opus ↔ DeepSeek).
Optionally, one card per LLM phase (surface / hunt / validate), also BEFORE the command:
``--routing models/routing/<file>.yaml`` and/or ``--model-surface|--model-hunt|
--model-validate <card.yaml>`` (per phase: flag > routing phases > routing default >
``--model``). Without them, behaviour is byte-for-byte the single ``--model`` one.

`recon` is deterministic and NON-LLM (it burns no model tokens); `surface`/`hunt`/
`validate` drive the card's LLM through the model-agnostic ReAct loop. `campaign` chains
them semi-autonomously behind human checkpoints; it never submits anything anywhere.
`runner kill|unkill` engage / lift the kill-switch (human only): while engaged, every
command stops before its next request, model call or recon launch (exit 14). With `--llm`
they engage / lift the LLM stop instead (exit 19: only what the model drives stops).
Whatever ``.env`` holds, `kill` engages its flags (an unusable one is ignored, exit 1) and
`unkill` refuses (exit 2).
`runner run|status|review|stop|release` drive the unattended supervisor (S4-3): it resumes
human-created campaigns in child processes, never approves anything, and lists what waits
on a human (`runner review`); a human decides with the existing `campaign` commands.
On stderr, `runner` commands and `campaign resume --unattended` write fixed texts, types and
generated ids only (S4-10b): never a config value, a target, a host or a path of a target.
"""

from __future__ import annotations

import argparse
import getpass
import io
import ipaddress
import json
import logging
import os
import shlex
import signal
import stat
import sys
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, redirect_stderr
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal
from urllib.parse import urlsplit

import yaml

from bughunter import assets, config, doctor, provider_setup
from bughunter.agents.base import HUNTER, MAX_STEPS_CAP
from bughunter.campaign import (
    DEFAULT_GATES,
    EXIT_CAP,
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_LOCKED,
    EXIT_NEEDS_HUMAN,
    EXIT_USAGE,
    CampaignConfig,
    CampaignEnv,
    CampaignLocked,
    CampaignMeta,
    CampaignResult,
    CampaignStore,
    CardUse,
    CardUseEvent,
    Checkpoint,
    Phase,
    decide,
    discard,
    effective_routing,
    new_campaign,
    render_review,
    requeue,
    resolve_selector,
    run_campaign,
    write_report,
)
from bughunter.campaign.engine import (
    EXIT_BUDGET,
    EXIT_COST,
    EXIT_JOURNAL,
    EXIT_KILLED,
    EXIT_LLM_STOP,
    EXIT_OUTSIDE_WINDOW,
    EXIT_RATE_CAP,
    may_progress,
    next_pick_is_recon,
)
from bughunter.campaign.model import (
    GATINGS,
    PARTIAL_REFUSED_REASONS,
    SCOPE_REFUSED_REASONS,
    STEP_BUDGET_REASONS,
    _canonical_routing,
)
from bughunter.campaign.transitions import _APPROVABLE  # single source of truth
from bughunter.campaign.usage import read_token_usage
from bughunter.diagnostics import describe, error_kind, in_function
from bughunter.eval.harness import XbowAdapter, run_bench
from bughunter.eval.logger import TrajectoryLogger
from bughunter.eval.xbow_solver import DockerComposeRunner, SolverConfig, XbowLiveSolver
from bughunter.llm import (
    Budget,
    ModelCard,
    Provider,
    TokenizerUnavailable,
    ToolSpec,
    get_template,
    load_model_card,
    make_counter,
    make_provider,
    thinking_label,
)
from bughunter.llm.cost import reserve_cost
from bughunter.llm.halting import HaltingProvider, reserve_tokens
from bughunter.llm.routing import (
    ROUTABLE_PHASES,
    PhaseRouting,
    ResolvedRouting,
    RoutablePhase,
    RoutingError,
    load_phase_routing,
    phase_resolver,
    resolve_routing,
)
from bughunter.llm.templates import UnknownTemplateError
from bughunter.mcp import (
    McpRuntime,
    McpServer,
    McpTool,
    StdioTransport,
    build_mcp_report,
    build_registry,
)
from bughunter.mcp.tools import runner_status_tool
from bughunter.memory import Finding, Memory
from bughunter.memory.durable import atomic_write_text
from bughunter.orchestrator.autohunt import (
    DEFAULT_MAX_LEADS,
    DEFAULT_MAX_PER_CLASS,
    AutoResult,
    UnreachableSkip,
    eligible_leads,
    load_leads,
    run_autohunt,
    run_autovalidate,
)
from bughunter.orchestrator.context import (
    load_agents_md,
    load_operator_context,
    load_skill_md,
)
from bughunter.orchestrator.pipeline import (
    Family,
    RuntimeDeps,
    run_hunt,
    run_hunt_cmdi,
    run_hunt_cors,
    run_hunt_csrf,
    run_hunt_jwt,
    run_hunt_nosqli,
    run_hunt_open_redirect,
    run_hunt_path_traversal,
    run_hunt_sqli,
    run_hunt_ssti,
    run_hunt_xss,
    run_surface,
    run_validate,
    run_validate_cmdi,
    run_validate_cors,
    run_validate_csrf,
    run_validate_jwt,
    run_validate_nosqli,
    run_validate_open_redirect,
    run_validate_path_traversal,
    run_validate_sqli,
    run_validate_ssti,
    run_validate_xss,
)
from bughunter.orchestrator.react import run_react
from bughunter.orchestrator.recon_pipeline import (
    ReconReport,
    refresh_parameters_view,
    run_recon_pipeline,
)
from bughunter.orchestrator.run_control import (
    DEFAULT_STALL_CALLS,
    DEFAULT_STALL_COST,
    DEFAULT_STALL_SECONDS,
    RunControl,
)
from bughunter.orchestrator.tools_registry import build_runtime_tools, hunter_tool_specs
from bughunter.orchestrator.verticals import (
    Vertical,
    _cmdi_config,
    _cors_config,
    _csrf_config,
    _identity_labels,
    _idor_inputs,
    _jwt_config,
    _nosqli_config,
    _open_redirect_config,
    _path_traversal_config,
    _seed_cmdi_endpoints,
    _seed_cors_endpoints,
    _seed_csrf_endpoints,
    _seed_id_map_endpoints,
    _seed_jwt_endpoints,
    _seed_nosqli_endpoints,
    _seed_open_redirect_endpoints,
    _seed_path_traversal_endpoints,
    _seed_sqli_endpoints,
    _seed_ssti_endpoints,
    _seed_xss_endpoints,
    _sqli_config,
    _sqli_setter,  # noqa: F401  # re-exported for back-compat (tests import cli._sqli_setter)
    _ssti_config,
    _xss_config,
    build_verticals,
    synth_idor_inputs,
)
from bughunter.provider_setup import SetupError, SetupRequest
from bughunter.runner import egress
from bughunter.runner.channels import (
    ResolvedChannels,
    canonical_host,
    embedded_addresses,
    literal_ip,
    resolve_channels,
)
from bughunter.runner.config import (
    UNATTENDED_REQUIRED_GATES,
    CostCap,
    RunnerConfig,
    RunnerConfigError,
    RunnerConfigUnloadable,
    load_runner_config,
    resolve_runner_config_path,
)
from bughunter.runner.egress import EgressError, Endpoint
from bughunter.runner.events import Event, EventLog, events_path, generated_id
from bughunter.runner.notify import (
    Notifier,
    aliases,
    build_notifier,
    close_notifier,
    dispatch_safely,
    notification_payload,
)
from bughunter.runner.plan import TargetState
from bughunter.runner.public_status import PublicStatusSource, alias_names_target
from bughunter.runner.state import (
    RunnerState,
    load_runner_state,
    runner_dir,
    runner_state_path,
    save_runner_state,
    state_lock,
    write_stop,
)
from bughunter.runner.supervisor import RunnerDeps, default_deps, run_runner
from bughunter.runner.views import read_view, review_queue
from bughunter.security import (
    HALT_EXIT,
    CostMeter,
    Halt,
    HaltSource,
    HourlyCap,
    KillSwitch,
    Scope,
    ScopeError,
    ScopeGuard,
    StopFlag,
    TokenMeter,
    budget_halt_engaged,
    budget_halt_path,
    cost_meter_path,
    flag_alias,
    global_kill_paths,
    global_llm_kill_paths,
    hourly_cap_path,
    load_scope,
    target_kill_path,
    target_llm_kill_path,
    token_meter_path,
)
from bughunter.security.cost import MICRO_PER_UNIT, PICO_PER_MICRO, micro_ceil
from bughunter.security.halt import flag_label
from bughunter.security.policy import is_valid_user_agent
from bughunter.tools import Tool
from bughunter.tools.base import RunCtx, ScopeViolation, SessionStore
from bughunter.tools.emit_finding import EmitFinding
from bughunter.tools.http import HttpClient
from bughunter.tools.identity_carrier import (
    NO_IDENTITY,
    IdentityGate,
    IdentityOptInError,
    announce_identities,
    announce_idle_label,
    identity_gate,
    model_hunt_eyes,
    parse_identities,
    resolve_identity_carrier,
    stop_on_withheld,
)
from bughunter.tools.requestlog import (
    REQUEST_LAST_MAX,
    RequestJournal,
    read_request_log,
    request_log_path,
    validate_request_record,
)
from bughunter.tools.safety import redact_observation_text
from bughunter.training import export_dataset, load_expectations

if TYPE_CHECKING:  # Burp MCP client: typing only, imported LAZILY at run time (PLAN §S3.1)
    from bughunter.integrations.burp_mcp.client import BurpMcpClient
    from bughunter.integrations.burp_mcp.config import BurpMcpConfig
    from bughunter.integrations.burp_mcp.report import BurpImportReport

_PKG_ROOT = Path(__file__).resolve().parent
# Ledger rotation: compact a ledger once it passes this size (correctness-preserving).
_LEDGER_MAX_BYTES = 2_000_000


def _fail(msg: str, code: int = 2) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return code


def _resolve_scope(target: str, *, create: bool, view: bool = True) -> Scope | None:
    """Load (optionally derive) the target's scope, or print guidance and return None.
    ``view=False`` (unattended paths, S5.3(2)): a direct ``load_scope`` — no scope view."""
    path = config.scope_path(target)
    try:
        if not view:
            return load_scope(path)
        return config.resolve_scope(target, create=create)
    except ScopeError as exc:
        print(
            f"error: no usable scope for '{target}': {exc}\n"
            f"       create {path} : {{\"assets\": [\"example.com\"], \"exclusions\": []}}\n"
            f"       or pass a target that is itself an asset (domain, *.wildcard, URL, IP).",
            file=sys.stderr,
        )
        return None
    except (ValueError, OSError) as exc:
        print(f"error: invalid scope.json: {exc}", file=sys.stderr)
        return None


def _require_model(args: argparse.Namespace) -> ModelCard | None:
    if not getattr(args, "model", None):
        setup = ("\n       or run `bughunter setup` once: its config file sets a default card"
                 if _command_name(args) in CARD_DEFAULT_COMMANDS else "")
        print(
            "error: this command needs a model card. Put --model BEFORE the command:\n"
            f"       bughunter --model <name> {args.command} <target>   "
            f"(names: `bughunter status`){setup}",
            file=sys.stderr,
        )
        return None
    try:
        return load_model_card(args.model)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: cannot load model card {args.model}: {exc}", file=sys.stderr)
        return None


def _optional_model(args: argparse.Namespace) -> tuple[ModelCard | None, bool]:
    """Load a model card if --model was given. Returns (card_or_None, ok).

    ``ok`` is False only when a card path was given but could not be loaded. No card is a
    valid state for the MCP server (the probe/recon tools still run; LLM tools are gated).
    """
    if not getattr(args, "model", None):
        return None, True
    try:
        return load_model_card(args.model), True
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: cannot load model card {args.model}: {exc}", file=sys.stderr)
        return None, False


def _load_accounts(target: str) -> dict[str, object] | None:
    """Optional test-account config at bughunter_<target>/accounts.json (gitignored)."""
    path = config.target_dir(target) / "accounts.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    return data if isinstance(data, dict) else None


def _memory(target: str) -> Memory:
    return Memory(
        config.target_dir(target),
        rotate_max_bytes=_LEDGER_MAX_BYTES,
        rotate_backups=3,
    )


def _recon_ctx(target: str) -> RunCtx:
    """RunCtx of the deterministic recon: output is text written to disk, no tokenizer."""
    return RunCtx(
        target=target, raw_dir=config.raw_dir(target),
        tool_output_max_tokens=10_000, count_tokens=lambda s: len(s.split()),
    )


@dataclass
class _SharedRuntime:
    """Everything of a command that does NOT depend on the model card (PLAN §S2.4): built
    ONCE per command, shared by IDENTITY by every per-card RuntimeDeps (one scope
    authority, one rate limit, one ledger façade)."""

    guard: ScopeGuard
    http: HttpClient
    sessions: SessionStore
    tools: dict[str, Tool]
    tool_specs: list[ToolSpec]
    memory: Memory


def _shared_runtime(args: argparse.Namespace, scope: Scope) -> _SharedRuntime:
    """The card-independent half of a command's runtime: ONE ``config.build_guard`` call,
    ONE ``HttpClient`` (so one rate limit), one session store, one tool set, one Memory."""
    halts: HaltSource | None = getattr(args, "halts", None)  # unattended resume only (S4-2)
    guard = (config.build_guard(scope, args.target) if halts is None
             else config.build_guard(scope, args.target, halts=halts))
    http = HttpClient(guard)
    sessions = identity_gate(_load_accounts(args.target), guard,
                             source=config.target_dir(args.target) / "accounts.json",
                             used=getattr(args, "as_identity", None))
    # CSRF is a MUTATING family: only wire it when --enable-mutation was explicitly passed
    # (and it never reaches the MCP surface, which calls build_runtime_tools positionally).
    include_csrf = bool(getattr(args, "enable_mutation", False))
    # cmdi, xss, sqli, ssti, open_redirect, cors, path_traversal, nosqli and jwt are read-only
    # (active but no state change): always wired in the CLI. csrf is MUTATING and gated behind
    # --enable-mutation. The MCP runtime calls build_runtime_tools positionally, so none of
    # these ever reaches the MCP surface.
    tools, specs = build_runtime_tools(
        http, sessions, include_cmdi=True, include_xss=True, include_sqli=True,
        include_ssti=True, include_open_redirect=True, include_cors=True,
        include_path_traversal=True, include_nosqli=True, include_jwt=True,
        include_csrf=include_csrf,
    )
    return _SharedRuntime(guard=guard, http=http, sessions=sessions, tools=tools,
                          tool_specs=specs, memory=_memory(args.target))


def _close_provider(provider: object) -> None:
    """Close a provider that owns a client (the real one does; test fakes may not)."""
    close = getattr(provider, "close", None)
    if callable(close):
        close()


def _halts_of(guard: ScopeGuard, target: str) -> HaltSource:
    """The guard's own halt source: ONE kill-switch for requests, model calls and dispatch.
    A guard built without one (only a test seam: ``config.build_guard`` always sets it) gets
    the attended default ATTACHED to itself, so HTTP is checked by that same source too
    (coordinator decision A1, revised: fail closed without a second, detached source)."""
    if guard.halts is None:
        guard.halts = config.default_halts(target)
    return guard.halts


def _card_deps(shared: _SharedRuntime, card: ModelCard, target: str) -> RuntimeDeps:
    """The card-bound half: provider, template, counter, budget, RunCtx (its token budget
    and counter are the card's) and a TrajectoryLogger with ITS OWN run_id, tagged with the
    card id. guard / memory / tools / tool_specs are ``shared``'s, by identity, and
    ``sent_count`` reads the emission counter of the SAME HttpClient the tools use (S2.5-2).
    The provider is ALWAYS wrapped in a :class:`HaltingProvider` (S4-1: the kill-switch is
    checked before every model call; requests are handed over unchanged); the tokenizer
    gets the bare provider (it generates nothing)."""
    provider = make_provider(card)
    with ExitStack() as cleanup:
        cleanup.callback(_close_provider, provider)  # this card's counter/logger may fail
        template = get_template(card.chat_template)
        counter = make_counter(card, provider)
        budget = Budget(card, counter)
        ctx = RunCtx(
            target=target,
            raw_dir=config.raw_dir(target),
            tool_output_max_tokens=card.tool_output_max_tokens,
            count_tokens=counter.count,
        )
        traj = config.trajectories_path(target)
        traj.parent.mkdir(parents=True, exist_ok=True)
        logger = TrajectoryLogger(traj, run_id=uuid.uuid4().hex, model_id=card.id)
        cleanup.pop_all()
    halting = HaltingProvider(provider, _halts_of(shared.guard, target), card=card)
    return RuntimeDeps(
        card=card, provider=halting, template=template, budget=budget, guard=shared.guard,
        ctx=ctx, memory=shared.memory, logger=logger, tools=shared.tools,
        tool_specs=shared.tool_specs, pkg_root=_PKG_ROOT, skills_root=assets.skills_root(),
        identities=shared.sessions if isinstance(shared.sessions, IdentityGate) else None,
        sent_count=lambda: shared.http.sent_count,
        # GUIDE1 (PLAN §GUIDE1.3): the ONE wiring point — surface AND hunt (model path) get the
        # operator steering of ``context.md``; "" when absent/defective (fail-closed). The
        # independent validator (build_validator_context) is untouched (§9).
        operator_context=load_operator_context(config.target_dir(target)),
    )


def _build_deps(
    args: argparse.Namespace, scope: Scope, card: ModelCard
) -> tuple[RuntimeDeps, HttpClient]:
    """Assemble RuntimeDeps + the HttpClient (caller manages their lifecycles).

    The single-card path of every command (standalone surface/hunt/validate get the card
    routed to their phase): exactly one shared runtime and one card-bound half."""
    shared = _shared_runtime(args, scope)
    return _card_deps(shared, card, args.target), shared.http


def _routed_deps(
    args: argparse.Namespace, scope: Scope, resolved: ResolvedRouting
) -> tuple[Callable[[Phase], RuntimeDeps], HttpClient, tuple[TrajectoryLogger, ...]]:
    """One shared runtime + one ``_card_deps`` per DISTINCT routed card (eager, in
    ``resolved.distinct()`` order). Two phases on the same card get the SAME deps; the
    loggers (one per distinct card, each with its own run_id) come in that same order.

    All or nothing: if a later card's provider/counter/logger fails, the HTTP client and
    the providers already built are closed before the error propagates."""
    shared = _shared_runtime(args, scope)
    loggers: list[TrajectoryLogger] = []
    with ExitStack() as cleanup:
        cleanup.callback(shared.http.close)

        def make(card: ModelCard) -> RuntimeDeps:
            deps = _card_deps(shared, card, args.target)
            cleanup.callback(_close_provider, deps.provider)
            loggers.append(deps.logger)
            return deps

        deps_for = phase_resolver(resolved, make)
        cleanup.pop_all()  # success: the caller owns http (and the loggers) from here
    return deps_for, shared.http, tuple(loggers)


# --- phase -> card routing (PLAN §S2.3) ----------------------------------------------

# Global routing flags: (args attribute, spelling). ``--model`` is NOT one of them: it is
# the historic single lever and keeps its exact behaviour when no routing flag is given.
_PHASE_FLAG: dict[RoutablePhase, tuple[str, str]] = {
    "surface": ("model_surface", "--model-surface"),
    "hunt": ("model_hunt", "--model-hunt"),
    "validate": ("model_validate", "--model-validate"),
}
_ROUTING_FLAGS: tuple[tuple[str, str], ...] = (
    ("routing", "--routing"), *(_PHASE_FLAG[p] for p in ROUTABLE_PHASES),
)


# --- card references: NAMES and the user config file (PLAN §S5.10.2) --------------------------

# The commands whose cards may come from the user config file when NO card flag is given
# (hyp. 354): ``mcp serve`` stays card-less, ``bench`` reproducible, ``export-dataset``
# deterministic.
CARD_DEFAULT_COMMANDS: Final = frozenset(
    {"surface", "hunt", "validate", "campaign run", "campaign resume"})
_COMMAND_ALIASES: Final = {"h": "hunt", "v": "validate", "r": "recon"}
_SUBCOMMAND_DEST: Final = {"campaign": "campaign_command", "runner": "runner_command",
                           "mcp": "mcp_command", "burp": "burp_command"}
# Never a card, never the config file: a kill / unkill must not fail on either (§S5.10.3(4)).
_CARDLESS_COMMANDS: Final = frozenset({"runner kill", "runner unkill"})


def _command_name(args: argparse.Namespace) -> str:
    """The canonical command (``hunt`` for ``h``, ``campaign run``, ``runner kill``, …)."""
    name = _COMMAND_ALIASES.get(getattr(args, "command", ""), getattr(args, "command", ""))
    dest = _SUBCOMMAND_DEST.get(name)
    return f"{name} {getattr(args, dest, '')}" if dest else name


def _explicit_models_dir(args: argparse.Namespace) -> Path | None:
    """``--models-dir`` as typed (an empty value is no folder: never the CWD)."""
    value = getattr(args, "models_dir", None)
    return Path(value) if value else None


def _apply_card_refs(args: argparse.Namespace) -> int | None:
    """ONCE, right after parsing, before the command runs: ``None`` = go on; else ONE message
    and 2. No provider, guard, HTTP client or write exists yet.

    No card flag given (``None``; an empty value counts as given) and a
    :data:`CARD_DEFAULT_COMMANDS` command => the config file's ``model``/``routing`` enter
    ``args`` as written (any card flag => both ignored, the file not read here). Then every
    non-empty NAME (flag or file) becomes the ABSOLUTE path it resolves to; a path is left
    intact (an empty value too: refused later as today). A :class:`config.ConfigFileError`
    propagates to ``main``."""
    command = _command_name(args)
    if command in _CARDLESS_COMMANDS:
        return None
    attrs = (("model", "--model"), *_ROUTING_FLAGS)
    sources = dict(attrs)
    if command in CARD_DEFAULT_COMMANDS and all(getattr(args, a, None) is None for a, _ in attrs):
        user = config.load_user_config()
        for attr, value in (("model", user.model), ("routing", user.routing)):
            if value is not None:
                setattr(args, attr, value)
                sources[attr] = f"{attr} in {user.path}"
    explicit_dir: Path | None = None
    for attr, _flag in attrs:
        value = getattr(args, attr, None)
        if not value or not assets.is_bare_name(value):
            continue
        raw = getattr(args, "models_dir", None)
        if raw is not None and explicit_dir is None:
            explicit_dir = _explicit_models_dir(args)
            if explicit_dir is None or not explicit_dir.is_dir():
                return _fail(f"--models-dir {shlex.quote(raw)}: not a directory (it is "
                             "searched first for card and routing names)", EXIT_USAGE)
        resolve = assets.resolve_routing_ref if attr == "routing" else assets.resolve_card_ref
        try:
            path = resolve(value, explicit_dir=explicit_dir, what=sources[attr])
        except assets.CardRefError as exc:
            return _fail(str(exc), EXIT_USAGE)
        setattr(args, attr, str(path))
    return None


def _given_routing_flags(args: argparse.Namespace) -> list[str]:
    """Spellings of the routing flags present on the command line (``--model`` excluded),
    an EMPTY value included (it is refused, never read as "absent")."""
    return [flag for attr, flag in _ROUTING_FLAGS if getattr(args, attr, None) is not None]


def _empty_card_flags(args: argparse.Namespace) -> list[str]:
    """Card/routing flags given with an EMPTY value (``--routing ""``): fail closed."""
    attrs = (("model", "--model"), *_ROUTING_FLAGS)
    return [flag for attr, flag in attrs if getattr(args, attr, None) == ""]


def _refuse_routing(args: argparse.Namespace, command: str) -> int | None:
    """Single-card commands (bench, mcp, export-dataset) fail CLOSED on routing flags:
    exit 2, never silently ignored. ``None`` = no routing flag, proceed."""
    given = _given_routing_flags(args)
    if not given:
        return None
    return _fail(
        f"routing is not supported by {command} ({', '.join(given)} given): it runs on a "
        "single model card — use --model",
        EXIT_USAGE,
    )


def _load_card_flag(path: str, flag: str) -> ModelCard | None:
    try:
        return load_model_card(path)
    except Exception as exc:  # noqa: BLE001 - CLI boundary (RecursionError on nested YAML too)
        print(f"error: cannot load model card {path} ({flag}): {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return None


def _warn_shadowed_model(global_card: ModelCard, model_path: str,
                         resolved: ResolvedRouting) -> None:
    """``--model X`` unused because every required phase is routed elsewhere, and one of
    those cards carries X's id with a DIFFERENT content: the run is legal (the resolved set
    is consistent) but trajectories/findings will show an id the user associates with X."""
    if any(card == global_card for card in resolved.cards.values()):
        return
    phases = [p for p, card in resolved.cards.items()
              if card.id == global_card.id and card != global_card]
    if phases:
        print(
            f"warning: --model {model_path} (id {global_card.id!r}) is not used: the card "
            f"routed to {','.join(phases)} has the same id but a different content; "
            f"provenance (trajectories, findings) will name {global_card.id!r} for that card",
            file=sys.stderr,
        )


@dataclass(frozen=True)
class _Routed:
    """A command's resolved cards, plus the routing file they came from (if any)."""

    resolved: ResolvedRouting
    routing: PhaseRouting | None = None


def _resolve_cards(
    args: argparse.Namespace, required: tuple[RoutablePhase, ...], command: str
) -> _Routed | None:
    """Resolve the cards of ``required`` (§S2.3: ``--model-<phase>`` > routing ``phases`` >
    routing ``default`` > ``--model``). Every failure prints and returns ``None`` (exit 2)
    BEFORE any guard, provider, HTTP client or state write exists."""
    empty = _empty_card_flags(args)
    if empty:
        print(f"error: empty value for {', '.join(empty)} (a card or routing file path is "
              "required; omit the flag instead)", file=sys.stderr)
        return None
    unused = [flag for p, (attr, flag) in _PHASE_FLAG.items()
              if p not in required and getattr(args, attr, None) is not None]
    if unused:
        print(
            f"error: {', '.join(unused)} not used by `{command}` (it only runs the "
            f"{', '.join(required)} phase); drop it, or use --routing <file> to keep "
            "per-phase cards in one place",
            file=sys.stderr,
        )
        return None
    global_card: ModelCard | None = None
    if getattr(args, "model", None):
        global_card = _load_card_flag(args.model, "--model")
        if global_card is None:
            return None
    routing: PhaseRouting | None = None
    if getattr(args, "routing", None):
        try:
            routing = load_phase_routing(args.routing)
        except Exception as exc:  # noqa: BLE001 - CLI boundary (RecursionError on nested YAML)
            print(f"error: invalid routing file {args.routing}: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            return None
    overrides: dict[RoutablePhase, ModelCard] = {}
    for phase in required:
        attr, flag = _PHASE_FLAG[phase]
        path = getattr(args, attr, None)
        if not path:
            continue  # only flags actually given (never a None value)
        card = _load_card_flag(path, flag)
        if card is None:
            return None
        overrides[phase] = card
    try:
        resolved = resolve_routing(required=required, global_card=global_card,
                                   routing=routing, overrides=overrides)
    except RoutingError as exc:
        print(f"error: model routing: {exc}\n"
              "       per phase, the first given wins (BEFORE the command): "
              "--model-<phase> <card.yaml> > --routing <file> (phases, then default) > "
              "--model <card.yaml>", file=sys.stderr)
        return None
    if global_card is not None:
        _warn_shadowed_model(global_card, args.model, resolved)
    return _Routed(resolved, routing)


def _command_card(
    args: argparse.Namespace, phase: RoutablePhase
) -> tuple[ModelCard, PhaseRouting | None] | None:
    """The card of a standalone LLM command (one phase) and the routing file it may come
    from. Without any routing flag this is exactly the historic ``--model`` path (same
    messages)."""
    if not _given_routing_flags(args):
        card = _require_model(args)
        return None if card is None else (card, None)
    routed = _resolve_cards(args, (phase,), phase)
    if routed is None:
        return None
    return routed.resolved.card_for(phase), routed.routing


def _card_flags_for(args: argparse.Namespace, phase: RoutablePhase,
                    routing: PhaseRouting | None) -> str:
    """The global card flags to echo in a ``next:`` hint for a command running ``phase``:
    the given ``--model`` / ``--routing`` / ``--model-<phase>``, in that order (another
    phase's flag would be refused there), plus a ``--model-<phase> <card.yaml>`` placeholder
    when none of them gives ``phase`` a card."""
    attr, flag = _PHASE_FLAG[phase]
    model, own = getattr(args, "model", None), getattr(args, attr, None)
    parts: list[str] = []
    for value, spelling in ((model, "--model"), (getattr(args, "routing", None), "--routing"),
                            (own, flag)):
        if value:
            parts += [spelling, shlex.quote(str(value))]
    routed = routing is not None and (phase in routing.phases or routing.default is not None)
    if not (model or own or routed):
        parts += [flag, "<card.yaml>"]
    return " ".join(parts)


# --- commands ----------------------------------------------------------------


def _status_report(args: argparse.Namespace) -> doctor.DoctorReport:
    """The cards of EVERY search folder (names, first wins, with their origin) + the state of
    the user config file (an invalid one is a line, never a failure)."""
    return doctor.build_report(
        assets.asset_dirs("models", _explicit_models_dir(args)),
        config_line=f"config file: {config.user_config_path()}: {config.user_config_state()}")


def cmd_status(args: argparse.Namespace) -> int:
    """Doctor: list model cards (every search folder) + which external recon tools are
    present + the state of the user config file. Always exit 0."""
    config.load_dotenv()
    print(_status_report(args).render())
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Environment + Claude Code bootstrap checks (cards, recon tools, claude CLI,
    project .mcp.json, Burp Suite MCP reachability). Pure inspection, always exit 0."""
    config.load_dotenv()
    print(_status_report(args).render())
    burp_url = os.environ.get("BURP_MCP_URL") or doctor.DEFAULT_BURP_MCP_URL
    checks = doctor.bootstrap_checks(Path.cwd(), burp_url)
    print(doctor.render_bootstrap(checks))
    return 0


# --- setup (PLAN §S5.10.4, §S9-D.3): the provider configurator ----------------------------------


def _interactive() -> bool:
    """A terminal on stdout AND stdin (the wizard); any exception => ``False``."""
    try:
        return bool(sys.stdout.isatty() and sys.stdin.isatty())
    except Exception:  # noqa: BLE001 - no usable terminal: never the wizard
        return False


def _read_key_stdin() -> str:
    """The key piped on stdin: at most 1026 bytes of ``sys.stdin.buffer``, strict ASCII, ONE
    final ``\\n`` (and a ``\\r`` right before it) removed, then :data:`config.SECRET_RE`. A
    terminal would echo it: refused. :class:`SetupError` never carries the key, its length
    nor a prefix."""
    limit = 1026  # SECRET_RE's 1024 + "\r\n"
    stdin = sys.stdin
    try:
        tty = stdin is not None and stdin.isatty()
    except Exception:  # noqa: BLE001 - unusable: refused below
        tty = False
    if tty:
        raise SetupError("--key-stdin: standard input is a terminal (the key would be echoed); "
                         "pipe it from a file, or run `bughunter setup` without --provider")
    data = bytearray()
    try:
        if stdin is None:
            raise ValueError
        buffer = stdin.buffer
        while len(data) <= limit:
            chunk = buffer.read(limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except (OSError, ValueError, AttributeError):
        raise SetupError("--key-stdin: cannot read standard input") from None
    rule = f"--key-stdin: {provider_setup.KEY_RULE}, on one line"
    if len(data) > limit:
        raise SetupError(rule)
    try:
        key = bytes(data).decode("ascii")
    except UnicodeDecodeError:
        raise SetupError(rule) from None
    if key.endswith("\n"):
        key = key[:-1].removesuffix("\r")
    if config.SECRET_RE.fullmatch(key) is None:
        raise SetupError(rule)
    return key


def _setup_wizard() -> SetupRequest | None:
    """The terminal assistant (§S9-D.3(9)): :func:`provider_setup.preflight` BEFORE any
    question, every answer before any write, the key through ``getpass`` ONLY; ``None`` when
    « Write? » is declined. An invalid answer is asked again (3 tries, then
    :class:`SetupError`); ``EOFError``/``KeyboardInterrupt`` propagate (exit 130)."""
    ps = provider_setup
    ps.preflight()

    def ask(prompt: str, default: str, check: Callable[[str], object], *,
            secret: bool = False) -> str:
        for _ in range(3):
            answer = getpass.getpass(prompt) if secret else input(prompt).strip()
            answer = answer or default
            try:
                check(answer)
            except SetupError as exc:
                print(f"  {exc}")
                continue
            return answer
        raise SetupError("no valid answer after 3 tries; nothing written")

    def one_of(allowed: tuple[str, ...]) -> Callable[[str], None]:
        def check(answer: str) -> None:
            if answer.lower() not in allowed:
                raise SetupError(f"answer one of: {', '.join(allowed)}")
        return check

    def key_ok(answer: str) -> None:
        if answer and config.SECRET_RE.fullmatch(answer) is None:
            raise SetupError(f"{ps.KEY_RULE} (empty: not stored)")

    yes_no = one_of(("y", "yes", "n", "no"))
    hidden = "(hidden; empty: not stored, read from the environment at run time): "
    print("LLM provider:")
    print("  [1] Anthropic API (shipped Claude cards)")
    print("  [2] OpenAI-compatible endpoint (local or hosted)")
    if ask("Provider [1]: ", "1", one_of(("1", "2"))) == "1":
        names = ps.anthropic_card_names()
        if not names:
            raise SetupError("no shipped Anthropic card found")
        default = ps.default_card_name()
        default = default if default in names else names[0]
        name = ask(f"Card ({', '.join(names)}) [{default}]: ", default, one_of(tuple(names)))
        key = ask(f"Anthropic API key {hidden}", "", key_ok, secret=True)
        request = SetupRequest("anthropic", name, key=key or None)
        summary = [("provider", "anthropic"), ("card", name)]
    else:
        print("Endpoint: the base URL before /chat/completions, e.g. "
              "http://127.0.0.1:11434/v1 or http://127.0.0.1:8080/v1")
        endpoint = ps.validate_endpoint(
            ask("Endpoint: ", "", lambda a: ps.validate_endpoint(a, with_key=False)),
            with_key=False)

        def model_ok(answer: str) -> None:
            if ps.MODEL_ID_RE.fullmatch(answer) is None:
                raise SetupError("a model id is 1 to 128 printable ASCII characters, "
                                 "without spaces")

        def name_ok(answer: str) -> None:
            if assets.CARD_NAME_RE.fullmatch(answer) is None:
                raise SetupError("a card name is 1 to 64 of A-Z a-z 0-9 . _ -, starting "
                                 "with a letter or a digit")
            if answer in ps.shipped_card_names():
                raise SetupError(f"{answer} is a shipped card; choose another name")

        def window_ok(answer: str) -> None:
            low, high = ps.CONTEXT_WINDOW_RANGE
            if not answer.isdigit() or not low <= int(answer) <= high:
                raise SetupError(f"an integer from {low} to {high}")

        def env_ok(answer: str) -> None:
            if answer:
                if config.API_KEY_ENV_RE.fullmatch(answer) is None:
                    raise SetupError("a variable name of A-Z 0-9 _ ending in _KEY or _TOKEN")
                ps.validate_endpoint(endpoint, with_key=True)

        model_id = ask("Model id (as the server names it): ", "", model_ok)
        name = ask(f"Card name [{ps.DEFAULT_CUSTOM_CARD}]: ", ps.DEFAULT_CUSTOM_CARD, name_ok)
        window = int(ask(f"Context window in tokens [{ps.DEFAULT_CONTEXT_WINDOW}]: ",
                         str(ps.DEFAULT_CONTEXT_WINDOW), window_ok))
        key_env = ask("API key variable name, ending in _KEY or _TOKEN (empty: keyless "
                      "endpoint): ", "", env_ok) or None
        key = ask(f"{key_env} value {hidden}", "", key_ok, secret=True) if key_env else ""
        request = SetupRequest("openai-compatible", name, endpoint, model_id, key_env, window,
                               key=key or None)
        card_path = config.user_config_dir() / "models" / f"{name}.yaml"
        try:
            differs = (stat.S_ISREG(card_path.lstat().st_mode)
                       and card_path.read_bytes() != ps.render_card(request))
        except OSError:
            differs = False
        if differs:
            print(f"{card_path} exists and differs from the card for these answers.")
            if ask("Replace? [y/N]: ", "n", yes_no).lower() not in ("y", "yes"):
                raise SetupError(f"{card_path} exists and differs; nothing written")
            request = replace(request, force=True)
        summary = [("provider", "openai-compatible"), ("card", name),
                   ("endpoint", f"{endpoint}/chat/completions"), ("model id", model_id),
                   ("context window", str(window))]
        if request.force:
            summary.append(("existing card", "replaced"))
    if request.key is not None:
        summary.append(("key", "stored in credentials.env (mode 0600)"))
    elif request.provider == "anthropic" or request.api_key_env is not None:
        summary.append(("key", "not stored; read from the environment at run time"))
    else:
        summary.append(("key", "none (keyless endpoint)"))
    print("summary (the key is never shown):")
    for label, value in summary:
        print(f"  {label}: {value}")
    if ask("Write? [Y/n]: ", "y", yes_no).lower() in ("n", "no"):
        return None
    return request


def cmd_setup(args: argparse.Namespace) -> int:
    """§S9-D.3(2), in this order: ``--provider`` => the options, no prompt; another setup
    option without it => exit 2; a terminal => the wizard; else the S5 behaviour, byte for
    byte (the config file created from the template if absent, never rewritten; no card, no
    network, no ``.env``). Never a network call; never a ``.env`` read."""
    ps = provider_setup
    flags = (("card_name", "--card-name"), ("endpoint", "--endpoint"),
             ("model_id", "--model-id"), ("api_key_env", "--api-key-env"),
             ("context_window", "--context-window"), ("key_stdin", "--key-stdin"),
             ("force", "--force"))
    given = [flag for attr, flag in flags
             if (value := getattr(args, attr, None)) is not None and value is not False]
    if args.provider is None and given:
        return _fail(f"setup: {given[0]} requires --provider")
    if args.provider is None and not _interactive():
        folder, path = config.user_config_dir(), config.user_config_path()
        try:
            template = ps.config_template()
            ps.create_config_dir(folder)
        except OSError as exc:
            return _fail(f"cannot create {folder}: {exc.strerror or type(exc).__name__}", 1)
        try:
            created = ps.create_exclusive(path, template)
        except OSError as exc:
            return _fail(f"cannot create {path}: {exc.strerror or type(exc).__name__}", 1)
        print(f"config: {path} ({'created' if created else 'already present, left unchanged'})")
        print(f"config state: {config.user_config_state()}")
        print("next steps:")
        print("  1. export ANTHROPIC_API_KEY=...   (in your shell or a .env file; never in "
              "config.toml)")
        print("  2. bughunter doctor")
        print("  3. bughunter recon <target>   (workspace: ./workspaces/bughunter_<target>/)")
        print("  4. bughunter hunt <target>   (or /hunt <target> in Claude Code)")
        return 0
    request: SetupRequest | None
    try:
        if args.provider is None:
            try:
                request = _setup_wizard()
            except (EOFError, KeyboardInterrupt):
                print("setup: aborted, nothing written", file=sys.stderr)
                return 130
            if request is None:
                print("nothing written")
                return 0
        elif args.provider == "anthropic":
            refused = [flag for flag in given if flag not in ("--card-name", "--key-stdin")]
            if refused:
                return _fail(f"setup: {refused[0]} is not used with --provider anthropic "
                             "(a shipped card is used as is)")
            request = SetupRequest("anthropic", args.card_name if args.card_name is not None
                                   else ps.default_card_name())
        else:
            for attr, flag in (("endpoint", "--endpoint"), ("model_id", "--model-id")):
                if getattr(args, attr) is None:
                    return _fail(f"setup: --provider openai-compatible requires {flag}")
            if args.key_stdin and args.api_key_env is None:
                return _fail("setup: --key-stdin requires --api-key-env")
            request = SetupRequest(
                "openai-compatible",
                args.card_name if args.card_name is not None else ps.DEFAULT_CUSTOM_CARD,
                args.endpoint, args.model_id, args.api_key_env,
                (args.context_window if args.context_window is not None
                 else ps.DEFAULT_CONTEXT_WINDOW), args.force)
        if args.provider is not None and args.key_stdin:
            request = replace(request, key=_read_key_stdin())
        result = ps.apply_setup(request)
    except SetupError as exc:
        return _fail(f"setup: {exc}", exc.exit_code)
    except OSError as exc:
        return _fail(f"cannot write {exc.filename}: {exc.strerror or type(exc).__name__}", 1)
    print(f'config: {result.config_path} ({result.config_action}; model = "{result.model}")')
    if result.card_path is not None:
        print(f"card: {result.card_path} ({result.card_action})")
    if result.endpoint is not None:
        print(f"endpoint: {result.endpoint}/chat/completions")
    if result.credentials_path is not None:
        state = ("permissions fixed (0600)" if result.credentials_action == "permissions fixed"
                 else f"{result.key_env} {result.credentials_action}")
        print(f"credentials: {result.credentials_path} ({state})")
    elif result.key_env is not None:
        print(f"key: {result.key_env} not stored; read from the environment at run time")
    for note in result.notes:
        print(f"note: {note}")
    print("next steps:")
    print("  1. bughunter doctor")
    print("  2. bughunter recon <target>   (workspace: ./workspaces/bughunter_<target>/)")
    print("  3. bughunter hunt <target>   (or /hunt <target> in Claude Code)")
    return 0


def cmd_recon(args: argparse.Namespace) -> int:
    """Deterministic, NON-LLM recon pipeline → endpoints.jsonl (burns no model tokens)."""
    config.load_dotenv()
    max_seconds = config.recon_max_seconds()  # BH38: refused before anything is created
    scope = _resolve_scope(args.target, create=True)
    if scope is None:
        return 2
    guard = config.build_guard(scope, args.target)
    memory = _memory(args.target)
    # recon output is deterministic text written to disk; no model tokenizer involved.
    ctx = _recon_ctx(args.target)
    print(f"target: {args.target}  assets: {len(scope.assets)}")
    for line in config.dropped_notes(args.target, scope):  # BH31: display only
        print(line)
    # S6-2.8(2): the favicon goes through THIS guarded client only; the asset inventory and
    # its human view land in the target folder.
    http = HttpClient(guard)
    try:
        report = run_recon_pipeline(
            scope=scope, guard=guard, ctx=ctx, memory=memory,
            light_nuclei=args.nuclei, crawl=not args.no_crawl,
            http=http, views_dir=config.target_dir(args.target),
            jsluice=args.katana_jsluice, max_seconds=max_seconds,
        )
    except Exception:  # S4-10a: killed => Halt (14), never a failure; else the SAME exception
        _halts_of(guard, args.target).check_kill()
        raise
    finally:
        http.close()
    for line in report.tool_lines():
        print(line)
    print(f"endpoints recorded: {len(report.endpoints)} -> {memory.endpoints_path}")
    return 0


def cmd_surface(args: argparse.Namespace) -> int:
    """LLM ranks the script-generated attack surface to prioritise hunting."""
    config.load_dotenv()
    chosen = _command_card(args, "surface")
    if chosen is None:
        return 2
    card, _routing = chosen
    scope = _resolve_scope(args.target, create=False)
    if scope is None:
        return 2
    deps, http = _build_deps(args, scope, card)
    print(f"target={args.target} model={card.id} {thinking_label(card)}")
    try:
        with http, deps.logger:
            ranking = run_surface(deps)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        return _fail(f"surface aborted: {type(exc).__name__}: {exc}", 1)
    if not ranking:
        print("no untested endpoints to rank (run `recon` first).")
        return 0
    for i, item in enumerate(ranking, start=1):
        print(f"  {i}. {item['endpoint_id']}: {item['reason']}")
    print(f"ranking written: {deps.memory.endpoints_path.parent / 'surface.json'}")
    return 0


def _configured_families(accounts: dict[str, object] | None, *, mutation: bool) -> frozenset[
    Family
]:
    """The families carrying a non-empty ``accounts.json`` config (PLAN §S10-C3.6, hyp. 562).

    accounts.json keeps priority: auto-hunt SKIPS every family in this set (§I303). ``csrf``
    only counts when ``--enable-mutation`` is set (it is MUTATING, otherwise unusable). Built
    from the SAME per-family config helpers the model path uses, so the two agree exactly.
    """
    if accounts is None:
        return frozenset()
    present: set[Family] = set()
    if _idor_inputs(accounts) is not None:
        present.add("idor")
    checks: tuple[tuple[Family, object], ...] = (
        ("cmdi", _cmdi_config(accounts)),
        ("xss", _xss_config(accounts)),
        ("sqli", _sqli_config(accounts)),
        ("ssti", _ssti_config(accounts)),
        ("open_redirect", _open_redirect_config(accounts)),
        ("cors", _cors_config(accounts)),
        ("path_traversal", _path_traversal_config(accounts)),
        ("nosqli", _nosqli_config(accounts)),
        ("jwt", _jwt_config(accounts)),
    )
    for family, cfg in checks:
        if cfg is not None:
            present.add(family)
    if mutation and _csrf_config(accounts) is not None:
        present.add("csrf")
    return frozenset(present)


def _unreachable_reporter(mode: str) -> Callable[[UnreachableSkip], None]:
    """The ``on_unreachable`` callback: one stderr line per transport-skipped lead (PLAN
    §S15.5). Secret-free: family + netloc + exception class only (no path/query/``str(exc)``)."""
    def report(skip: UnreachableSkip) -> None:
        print(f"{mode}: skipped unreachable lead: family={skip.family} origin={skip.origin} "
              f"({skip.error})", file=sys.stderr)
    return report


def _outside_window(exc: BaseException) -> bool:
    """S18-B (§S18B.6): the auto pass stopped on the scope's time window (POLICY emitter)."""
    return isinstance(exc, ScopeViolation) and exc.decision.reason == "OUTSIDE_TIME_WINDOW"


def _collecting_reporter(mode: str, sink: list[str]) -> Callable[[UnreachableSkip], None]:
    """S18-B (hyp. 759): the UNCHANGED :func:`_unreachable_reporter` line (same bytes, same
    instant), THEN the skip's origin (netloc only) is collected for the ACCESS emitter."""
    report = _unreachable_reporter(mode)

    def collect(skip: UnreachableSkip) -> None:
        report(skip)
        sink.append(skip.origin)
    return collect


def _emit_auto_escalations(target: str, *, origins: Sequence[str],
                           leads: Sequence[Mapping[str, object]] = (),
                           accounts: object = None, window: bool = False,
                           availability: Sequence[tuple[str, int, int]] = ()) -> None:
    """S18-B (§S18B.6): record the candidates of ONE auto pass in ``escalations.jsonl``, AFTER
    the pass and its existing lines, outside any lock. No candidate => nothing at all; else ONE
    line, the LAST of its stream (formats of §S18.6). Recording only: it never changes the
    exit code nor any existing line. S18-D (§S18D.6): ``availability`` = the command client's
    ``availability_signals`` (a 429 / 503 spike per origin); outside the auto pass it is the
    ONLY candidate passed (never ``leads`` / ``accounts`` / ``window``)."""
    from bughunter.escalation import emit_auto_escalations

    tdir = config.target_dir(target)
    name = tdir.resolve().name.removeprefix(config.WORKSPACE_PREFIX)
    esc = emit_auto_escalations(tdir, name, origins=origins, leads=leads, accounts=accounts,
                                window=window, availability=availability)
    if esc is None:
        return
    if esc.error is None:
        line = (f"escalations: {esc.created} recorded, {esc.unchanged} already present "
                "-> escalations.jsonl")
        print(f"{line} ({esc.skipped} not recorded)" if esc.skipped > 0 else line)
    else:
        print(f"note: escalations: not recorded ({esc.error}); no existing "
              "escalations.jsonl line rewritten", file=sys.stderr)


def _print_auto_summary(mode: str, result: AutoResult) -> None:
    """The additive per-pass summary line on stdout (PLAN §S15.5)."""
    print(f"{mode}: probed={result.probed} findings={len(result.findings)} "
          f"skipped(non_pilotable={result.skipped_non_pilotable} "
          f"out_of_scope={result.skipped_out_of_scope} "
          f"no_config_room={result.skipped_no_config_room} "
          f"unreachable={result.skipped_unreachable})")
    # S16 (§S16.6): a SECOND line, only when the pass waited on / skipped for RATE_LIMITED.
    if result.rate_limit_waits + result.skipped_rate_limited > 0:
        print(f"{mode}: rate_limit waits={result.rate_limit_waits} "
              f"skipped_rate_limited={result.skipped_rate_limited}")
    # S18-E (§S18E.6): a THIRD line, only when leads were skipped for a quarantined origin.
    if result.skipped_quarantined > 0:
        print(f"{mode}: availability breaker skipped_quarantined={result.skipped_quarantined}")
    # MH1 (§MH1.5): a FOURTH line, only when a budget cap actually dropped leads.
    if result.skipped_no_config_room > 0:
        print(f"{mode}: cap truncation: {result.skipped_no_config_room} lead(s) on "
              f"{result.capped_hosts} host(s) not probed (--max-leads / --max-per-class)")


def _print_auto_drafts(result: AutoResult, memory: Memory) -> None:
    """Print auto-hunt draft findings in the same style as the model path."""
    for f in result.findings:
        print(f"  draft {f.id}: {f.title} (status={f.status})")
    print(f"draft findings: {len(result.findings)} -> {memory.findings_path}")


def _run_pure_autohunt(
    args: argparse.Namespace, scope: Scope, configured_families: frozenset[Family], *,
    leads: Sequence[Mapping[str, object]] = (), accounts: dict[str, object] | None = None,
) -> int:
    """PURE auto-hunt (PLAN §S10-C3.6): recon-style, NO ModelCard, NO Provider (I300).

    Builds the card-independent runtime directly (one ``build_guard``, one ``HttpClient`` so one
    rate limit, a deterministic recon ``RunCtx``, an empty identity-less ``SessionStore``) exactly
    like ``cmd_recon`` and drives ``run_autohunt`` over ``leads.json``. S18-B: AFTER the pass
    and its lines, its escalation candidates are recorded (:func:`_emit_auto_escalations`).
    """
    guard = config.build_guard(scope, args.target)
    http = HttpClient(guard)
    http.arm_availability_breaker()  # S18-E (§S18E.6): this command's client only
    memory = _memory(args.target)
    ctx = _recon_ctx(args.target)
    sessions = SessionStore()
    print(f"target={args.target} model=(auto, deterministic) mode=auto-hunt")
    origins: list[str] = []
    try:
        with http:
            result = run_autohunt(
                target=args.target, scope=scope, memory=memory, http=http, guard=guard,
                sessions=sessions, ctx=ctx, configured_families=configured_families,
                max_leads=args.max_leads, max_per_class=args.max_per_class,
                on_unreachable=_collecting_reporter("auto-hunt", origins),
            )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        code = _fail(f"hunt aborted: {type(exc).__name__}: {exc}", 1)
        _emit_auto_escalations(args.target, origins=origins, leads=leads, accounts=accounts,
                               window=_outside_window(exc),
                               availability=http.availability_signals)
        return code
    _print_auto_drafts(result, memory)
    _print_auto_summary("auto-hunt", result)
    print(f"next: bughunter validate {args.target}")
    _emit_auto_escalations(args.target, origins=origins, leads=leads, accounts=accounts,
                           availability=http.availability_signals)
    return 0


def _run_pure_autovalidate(args: argparse.Namespace, scope: Scope) -> int:
    """PURE auto-validate (PLAN §S10-C3.6): recon-style, NO ModelCard, NO Provider (I300).

    Re-tests the auto draft findings from ``leads.json`` with no accounts.json config present;
    builds the card-independent runtime directly like :func:`_run_pure_autohunt`. S18-B: only
    the ACCESS and POLICY candidates are recorded after the pass (hyp. 768).
    """
    guard = config.build_guard(scope, args.target)
    http = HttpClient(guard)
    http.arm_availability_breaker()  # S18-E (§S18E.6): this command's client only
    memory = _memory(args.target)
    ctx = _recon_ctx(args.target)
    sessions = SessionStore()
    print(f"target={args.target} model=(auto, deterministic) mode=auto-validate")
    origins: list[str] = []
    try:
        with http:
            result = run_autovalidate(
                target=args.target, scope=scope, memory=memory, http=http, guard=guard,
                sessions=sessions, ctx=ctx, configured_families=frozenset(),
                max_leads=args.max_leads, max_per_class=args.max_per_class,
                on_unreachable=_collecting_reporter("auto-validate", origins),
            )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        code = _fail(f"validate aborted: {type(exc).__name__}: {exc}", 1)
        _emit_auto_escalations(args.target, origins=origins, window=_outside_window(exc),
                               availability=http.availability_signals)
        return code
    for f in result.findings:
        verdict = f.validator.verdict if f.validator else "?"
        print(f"  {f.id}: {f.title} -> {verdict} (status={f.status})")
    print(f"findings: {memory.findings_path}")
    _print_auto_summary("auto-validate", result)
    _emit_auto_escalations(args.target, origins=origins, availability=http.availability_signals)
    return 0


def _lanes_beta_enabled() -> bool:
    """BH85 (§BH85.1): the WSTG-lanes BETA voie is armed iff ``BUGHUNTER_LANES_BETA`` is a
    truthy token ({"1","true","yes","on"}, case-insensitive). Absent or any other value
    (including ``"0"``) ⇒ ``False`` — OFF is the default and the existing hunt is unchanged."""
    return os.environ.get("BUGHUNTER_LANES_BETA", "").strip().lower() in {"1", "true", "yes", "on"}


def _run_lanes_hunt(
    args: argparse.Namespace,
    *,
    accounts: dict[str, object] | None,
    raw_leads: list[dict[str, object]],
    configured_families: frozenset[Family],
) -> int:
    """BH85 (§BH85.2): the WSTG-lanes BETA hunt (router → dispatcher → filtered specialists →
    coverage). It owns the WHOLE hunt when the flag is ON (hyp. 1495) and returns; the legacy
    path is never entered. Lazy imports keep cli.py's module-level surface untouched."""
    from bughunter.orchestrator import lanes as lanes_mod
    from bughunter.orchestrator.autohunt import AUTO_FAMILIES, LEAD_FAMILY_MAP

    def _env_int(name: str, default: int, *, minimum: int) -> int:
        raw = os.environ.get(name)
        if raw is None or raw.strip() == "":
            return default
        try:
            value = int(raw)
        except ValueError:
            raise ValueError(f"{name} must be an integer >= {minimum}, got {raw!r}") from None
        if value < minimum:
            raise ValueError(f"{name} must be an integer >= {minimum}, got {raw!r}")
        return value

    try:  # §BH85.3: any invalid env value is refused BEFORE any request (exit 2)
        concurrency = _env_int("BUGHUNTER_LANE_CONCURRENCY", 3, minimum=1)
        timeout_seconds = _env_int("BUGHUNTER_LANE_TIMEOUT_SECONDS", 180, minimum=1)
        max_retries = _env_int("BUGHUNTER_LANE_MAX_RETRIES", 1, minimum=0)
    except ValueError as exc:
        return _fail(str(exc))

    registry = lanes_mod.load_lane_registry(assets.skills_root() / "lanes")
    if not registry:
        return _fail("lanes BETA: no lane registry under skills/lanes", 1)

    idor = _idor_inputs(accounts) if accounts is not None else None
    configured = frozenset({"idor"}) if idor is not None else frozenset()
    inband = frozenset(AUTO_FAMILIES)
    provable = lanes_mod.build_provability(
        has_param_probe=lambda cls: cls in inband, configured=configured
    )

    leads = lanes_mod.normalize_leads(raw_leads)
    grouped: dict[str, list[lanes_mod.LaneLead]] = {}
    lane_of: dict[str, lanes_mod.Lane] = {}
    for lead in leads:
        for lane in lanes_mod.resolve(lead, registry, provable=provable):
            grouped.setdefault(lane.wstg_id, []).append(lead)
            lane_of[lane.wstg_id] = lane
    dispatches = [
        lanes_mod.LaneDispatch(lane=lane_of[wstg], leads=tuple(grouped[wstg]))
        for wstg in sorted(grouped)
    ]

    scope = _resolve_scope(args.target, create=False)
    if scope is None:
        return 2
    chosen = _command_card(args, "hunt")  # §BH85.6: the config-driven (model) lanes need a card
    if chosen is None:
        return 2
    card, routing = chosen

    # DRIFT C (§BH85.3, I1141): per-lane ISOLATION. Each specialist builds its OWN HttpClient and
    # Memory (+ SessionStore/RunCtx; the config-driven model lane its OWN full RuntimeDeps incl.
    # provider/logger), so two specialists — INCLUDING a timed-out orphan the dispatcher abandoned
    # (a daemon still alive after its semaphore slot was released) — NEVER touch the same client or
    # ledger façade at the same time. Correctness across these independent in-process runtimes is
    # preserved because every SHARED budget is FILE-locked already: the RPS budget via .ratelimit
    # (S-RATE-1), the hourly cap via its cap file (S4-2), findings/endpoints via .ledger.lock
    # (BH25), each trajectory via its own flock. The dispatcher stays GENERIC — its frozen contract
    # is untouched; the isolation lives entirely in how this closure builds per-call resources.
    def run_specialist(dispatch: lanes_mod.LaneDispatch) -> tuple[Finding, ...]:
        lane = dispatch.lane
        if lane.scope == "config-driven":
            if idor is None:
                return ()
            attacker, victim, id_map = idor
            deps, http = _build_deps(args, scope, card)  # fresh, isolated to THIS specialist
            try:
                with http, deps.logger:
                    _seed_id_map_endpoints(deps.memory, scope, id_map)
                    return tuple(run_hunt(deps, attacker=attacker, victim=victim, id_map=id_map))
            finally:
                _close_provider(deps.provider)
        family = LEAD_FAMILY_MAP.get(lane.lead_selector.vuln_classes[0])
        if family is None:  # not an auto-pilotable in-band class
            return ()
        guard = config.build_guard(scope, args.target)  # fresh guard (shared budgets file-locked)
        http = HttpClient(guard)
        with http:  # fresh client + fresh Memory, isolated to THIS specialist
            result = run_autohunt(
                target=args.target, scope=scope, memory=_memory(args.target), http=http,
                guard=guard, sessions=SessionStore(), ctx=_recon_ctx(args.target),
                configured_families=frozenset(AUTO_FAMILIES) - {family},
                max_leads=args.max_leads, max_per_class=args.max_per_class,
            )
        return tuple(result.findings)

    print(
        f"target={args.target} mode=lanes lanes={len(dispatches)} "
        f"concurrency={concurrency} timeout={timeout_seconds}s retries={max_retries}"
    )
    try:
        results = lanes_mod.dispatch_lanes(
            dispatches, run_specialist=run_specialist, concurrency=concurrency,
            timeout_seconds=float(timeout_seconds), max_retries=max_retries,
        )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        return _fail(f"lanes hunt aborted: {type(exc).__name__}: {exc}", 1)
    findings = 0
    for result in results:
        for finding in result.findings:
            findings += 1
            print(f"  draft {finding.id}: {finding.title} (status={finding.status})")
        print(f"  lane {result.lane}: {result.status} "
              f"(attempts={result.attempts} findings={len(result.findings)})")
    print(f"draft findings: {findings} -> {_memory(args.target).findings_path}")
    dispatched = [dispatch.lane.wstg_id for dispatch in dispatches]
    print(lanes_mod.render_coverage(lanes_mod.wstg_coverage(registry, dispatched)))
    if _given_routing_flags(args):
        print(f"next: bughunter {_card_flags_for(args, 'validate', routing)} "
              f"validate {args.target}")
    else:
        print(f"next: bughunter --model {args.model} validate {args.target}")
    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    """Hunt for IDOR via the model when accounts.json gives an id_map; else probe seeds.

    With ``bughunter_<target>/accounts.json`` providing attacker/victim/id_map (and unless
    ``--goal`` overrides), the real IDOR vertical runs: each id_map path is seeded as an
    endpoint, then the model-driven ``run_hunt`` persists draft findings for
    ``validate`` to re-test independently. Without an id_map (or behind ``--goal``) it
    falls back to the generic probe-and-summarise loop.
    """
    if not 1 <= args.max_steps <= MAX_STEPS_CAP:  # S2-5: before any card/provider/request
        return _fail(f"--max-steps must be in 1..{MAX_STEPS_CAP}, got {args.max_steps}")
    config.load_dotenv()
    accounts = None if args.goal else _load_accounts(args.target)
    idor = _idor_inputs(accounts) if accounts is not None else None
    # GUIDE1 (PLAN §GUIDE1.5): Volet 3 — with NO hand-written id_map but >= 2 operator identities,
    # synthesise a cross-account READ differential from the ledger's object-id endpoints. On
    # success it flows through the EXISTING model IDOR path (card required); < 2 identities OR no
    # object-id endpoint ⇒ None ⇒ NO cross-account test (no false signal). Never auto-piloted.
    if (idor is None and accounts is not None and not args.goal
            and len(_identity_labels(accounts)) >= 2):
        idor = synth_idor_inputs(accounts, _memory(args.target).endpoints())
    cmdi = _cmdi_config(accounts) if accounts is not None else None
    xss = _xss_config(accounts) if accounts is not None else None
    sqli = _sqli_config(accounts) if accounts is not None else None
    ssti = _ssti_config(accounts) if accounts is not None else None
    open_redirect = _open_redirect_config(accounts) if accounts is not None else None
    cors = _cors_config(accounts) if accounts is not None else None
    path_traversal = _path_traversal_config(accounts) if accounts is not None else None
    nosqli = _nosqli_config(accounts) if accounts is not None else None
    jwt = _jwt_config(accounts) if accounts is not None else None
    enable_timing = bool(getattr(args, "enable_timing", False))
    enable_second_order = bool(getattr(args, "enable_second_order", False))
    mutation = bool(getattr(args, "enable_mutation", False))
    csrf = _csrf_config(accounts) if (accounts is not None and mutation) else None
    configured_families = _configured_families(accounts, mutation=mutation)
    has_configured = (
        idor is not None or cmdi is not None or xss is not None
        or sqli is not None or ssti is not None or open_redirect is not None
        or cors is not None or path_traversal is not None or nosqli is not None
        or jwt is not None or csrf is not None
    )
    # Auto-hunt (ZERO model, hyp. 559) fills the classes accounts.json does NOT configure, from
    # leads.json, UNLESS the user drives the loop with --goal (hyp. 563). Computed once to decide
    # the path; the per-probe scope re-check happens inside run_autohunt (§.3).
    # S18-B (§S18B.6(4)): the ONE leads.json read is hoisted so the escalation emitter sees the
    # same raw entries (same value, same number of reads).
    raw_leads = load_leads(args.target) if args.goal is None else []
    auto_eligibles = (
        eligible_leads(raw_leads, configured_families=configured_families)
        if args.goal is None else []
    )
    # BH85 (§BH85.2): voie lanes BETA. OFF (défaut) ⇒ ce bloc est inerte, chemin existant intact.
    if _lanes_beta_enabled():
        return _run_lanes_hunt(args, accounts=accounts, raw_leads=raw_leads,
                               configured_families=configured_families)
    # PURE AUTO: no configured vertical, no --goal, and eligible leads exist => recon-style, NO
    # ModelCard and NO Provider (I300). This REPLACES the generic model fallback only here.
    if not has_configured and args.goal is None and auto_eligibles:
        scope = _resolve_scope(args.target, create=False)
        if scope is None:
            return 2
        label = getattr(args, "as_identity", None)
        announce_identities(accounts, source=config.target_dir(args.target) / "accounts.json",
                            used=label)
        announce_idle_label(accounts, label, verticals=False)
        return _run_pure_autohunt(args, scope, configured_families, leads=raw_leads,
                                  accounts=accounts)
    # MODEL PATH (card required): preserve today's card->scope order byte-for-byte.
    chosen = _command_card(args, "hunt")
    if chosen is None:
        return 2
    card, routing = chosen
    scope = _resolve_scope(args.target, create=False)
    if scope is None:
        return 2
    try:  # CC1 (§CC1.4): the flags are checked before the runtime exists
        control = RunControl.for_card(
            card, max_cost=getattr(args, "max_cost", None),
            stall_calls=getattr(args, "stall_calls", DEFAULT_STALL_CALLS),
            stall_cost=getattr(args, "stall_cost", None),
            stall_seconds=getattr(args, "stall_seconds", DEFAULT_STALL_SECONDS))
    except ValueError as exc:
        return _fail(str(exc), EXIT_USAGE)
    deps, http = _build_deps(args, scope, card)
    http.arm_availability_breaker()  # S18-E (§S18E.6): ONE client for every hunt path
    if control.cost is not None:
        if isinstance(deps.provider, HaltingProvider):
            deps.provider.count_run(control.cost, deps.budget.count_messages
                                    if card.tokenizer == "anthropic" else None)
        elif control.cost.cap is not None:  # never a cap that counts nothing
            http.close()
            deps.logger.close()
            return _fail("--max-cost cannot be enforced on this model provider", EXIT_USAGE)
        else:
            control.cost = None
    deps.control = control
    if (
        sqli is not None and not enable_second_order
        and any(p.setter is not None for p in sqli[1])
    ):
        print(
            "note: accounts.json has a second-order 'sqli' point (with a 'setter') but "
            "second-order is OFF by default (its setter WRITES server state); re-run with "
            "--enable-second-order to test it.",
            file=sys.stderr,
        )
    if accounts is not None and not mutation and _csrf_config(accounts) is not None:
        print(
            "note: accounts.json has a 'csrf' block but CSRF is MUTATING and off by "
            "default; re-run with --enable-mutation to test it.",
            file=sys.stderr,
        )
    if has_configured:
        announce_idle_label(accounts, getattr(args, "as_identity", None), verticals=True)
        findings = []
        auto: AutoResult | None = None
        origins: list[str] = []
        auto_entered = False  # S18-B (hyp. 763): only the AUTO pass's outcome is recorded
        try:
            with http, deps.logger:
                if idor is not None:
                    attacker, victim, id_map = idor
                    _seed_id_map_endpoints(deps.memory, scope, id_map)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} mode=idor "
                        f"endpoints={len(id_map)} attacker={attacker} victim={victim}"
                    )
                    findings += run_hunt(deps, attacker=attacker, victim=victim, id_map=id_map)
                if cmdi is not None:
                    identity, points = cmdi
                    _seed_cmdi_endpoints(deps.memory, scope, points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} mode=cmdi "
                        f"points={len(points)} identity={identity or '(anonymous)'}"
                    )
                    findings += run_hunt_cmdi(deps, identity=identity, points=points)
                if xss is not None:
                    xss_identity, xss_points = xss
                    _seed_xss_endpoints(deps.memory, scope, xss_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} mode=xss "
                        f"points={len(xss_points)} identity={xss_identity or '(anonymous)'}"
                    )
                    findings += run_hunt_xss(deps, identity=xss_identity, points=xss_points)
                if sqli is not None:
                    sqli_identity, sqli_points = sqli
                    _seed_sqli_endpoints(deps.memory, scope, sqli_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} mode=sqli "
                        f"points={len(sqli_points)} identity={sqli_identity or '(anonymous)'} "
                        f"timing={'on' if enable_timing else 'off'} "
                        f"second_order={'on' if enable_second_order else 'off'}"
                    )
                    findings += run_hunt_sqli(
                        deps, identity=sqli_identity, points=sqli_points,
                        enable_timing=enable_timing,
                        enable_second_order=enable_second_order,
                    )
                if ssti is not None:
                    ssti_identity, ssti_points = ssti
                    _seed_ssti_endpoints(deps.memory, scope, ssti_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} mode=ssti "
                        f"points={len(ssti_points)} identity={ssti_identity or '(anonymous)'}"
                    )
                    findings += run_hunt_ssti(deps, identity=ssti_identity, points=ssti_points)
                if open_redirect is not None:
                    open_redirect_identity, open_redirect_points = open_redirect
                    _seed_open_redirect_endpoints(deps.memory, scope, open_redirect_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} "
                        f"mode=open_redirect "
                        f"points={len(open_redirect_points)} "
                        f"identity={open_redirect_identity or '(anonymous)'}"
                    )
                    findings += run_hunt_open_redirect(
                        deps, identity=open_redirect_identity, points=open_redirect_points
                    )
                if cors is not None:
                    cors_identity, cors_points = cors
                    _seed_cors_endpoints(deps.memory, scope, cors_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} mode=cors "
                        f"points={len(cors_points)} identity={cors_identity or '(anonymous)'}"
                    )
                    findings += run_hunt_cors(deps, identity=cors_identity, points=cors_points)
                if path_traversal is not None:
                    path_traversal_identity, path_traversal_points = path_traversal
                    _seed_path_traversal_endpoints(deps.memory, scope, path_traversal_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} "
                        f"mode=path_traversal "
                        f"points={len(path_traversal_points)} "
                        f"identity={path_traversal_identity or '(anonymous)'}"
                    )
                    findings += run_hunt_path_traversal(
                        deps, identity=path_traversal_identity, points=path_traversal_points
                    )
                if nosqli is not None:
                    nosqli_identity, nosqli_points = nosqli
                    _seed_nosqli_endpoints(deps.memory, scope, nosqli_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} "
                        f"mode=nosqli "
                        f"points={len(nosqli_points)} "
                        f"identity={nosqli_identity or '(anonymous)'}"
                    )
                    findings += run_hunt_nosqli(
                        deps, identity=nosqli_identity, points=nosqli_points
                    )
                if jwt is not None:
                    _jwt_identity, jwt_points = jwt
                    _seed_jwt_endpoints(deps.memory, scope, jwt_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} mode=jwt "
                        f"points={len(jwt_points)} identity=(per-point)"
                    )
                    findings += run_hunt_jwt(deps, points=jwt_points)
                if csrf is not None:
                    csrf_identity, csrf_points = csrf
                    _seed_csrf_endpoints(deps.memory, scope, csrf_points)
                    print(
                        f"target={args.target} model={card.id} {thinking_label(card)} "
                        f"mode=csrf (mutating) "
                        f"points={len(csrf_points)} "
                        f"identity={csrf_identity or '(anonymous)'}"
                    )
                    findings += run_hunt_csrf(
                        deps, identity=csrf_identity, points=csrf_points
                    )
                if args.goal is None and auto_eligibles:
                    # Auto-hunt the unconfigured classes on the SAME guard/http/memory (one rate
                    # limit) with a fresh identity-less SessionStore (ZERO model, I300/I303/I307).
                    print(
                        f"target={args.target} model=(auto, deterministic) mode=auto-hunt"
                    )
                    # ctx = the tokenizer-free recon RunCtx (S15.4, I554): the deterministic
                    # pass never touches the card's counter, unlike the config verticals.
                    auto_entered = True
                    auto = run_autohunt(
                        target=args.target, scope=scope, memory=deps.memory, http=http,
                        guard=deps.guard, sessions=SessionStore(), ctx=_recon_ctx(args.target),
                        configured_families=configured_families,
                        max_leads=args.max_leads, max_per_class=args.max_per_class,
                        on_unreachable=_collecting_reporter("auto-hunt", origins),
                    )
                    findings += auto.findings
        except Exception as exc:  # noqa: BLE001 - CLI boundary
            print(f"error: hunt aborted: {type(exc).__name__}: {exc}", file=sys.stderr)
            print(f"       (is the LLM endpoint reachable at {card.endpoint}?)", file=sys.stderr)
            if auto_entered:
                _emit_auto_escalations(args.target, origins=origins, leads=raw_leads,
                                       accounts=accounts, window=_outside_window(exc),
                                       availability=http.availability_signals)
            elif http.availability_signals:
                _emit_auto_escalations(args.target, origins=(),
                                       availability=http.availability_signals)
            return 1
        for f in findings:
            print(f"  draft {f.id}: {f.title} (status={f.status})")
        print(f"draft findings: {len(findings)} -> {deps.memory.findings_path}")
        if auto is not None:
            _print_auto_summary("auto-hunt", auto)
        for line in control.summary():
            print(line)
        if _given_routing_flags(args):
            print(f"next: bughunter {_card_flags_for(args, 'validate', routing)} "
                  f"validate {args.target}")
        else:
            print(f"next: bughunter --model {args.model} validate {args.target}")
        if auto_entered:
            _emit_auto_escalations(args.target, origins=origins, leads=raw_leads,
                                   accounts=accounts, availability=http.availability_signals)
        elif http.availability_signals:
            _emit_auto_escalations(args.target, origins=(),
                                   availability=http.availability_signals)
        return HALT_EXIT["COST_BUDGET"] if control.capped else 0
    seeds = config.seed_urls(scope)[:10]
    goal = args.goal or (
        "Probe each in-scope seed URL with http_probe and report status, server and "
        "title. When you have probed them, finish with a short summary."
    )
    task = HUNTER.make_task(goal, state_slice={"seeds": seeds}, max_steps=args.max_steps)
    print(
        f"target={args.target} model={card.id} {thinking_label(card)} endpoint={card.endpoint} "
        f"tool_calling={card.tool_calling}"
    )
    # BH73 (PLAN §BH73.5): DOUBLE opt-in. Without --as the carrier is NO_IDENTITY and the eyes
    # are byte-identical to the pre-BH73 build. With --as, accounts.json is re-read FOR THE
    # IDENTITY ALONE (independent of ``accounts`` which drives the verticals; hyp. 1355): a fresh
    # SessionStore holds its labelled identities, and ``resolve_identity_carrier`` carries it ONLY
    # to the declared origins that are in scope (the scope always wins).
    label = getattr(args, "as_identity", None)
    carrier = NO_IDENTITY
    if label is not None:
        id_accounts = _load_accounts(args.target)
        id_sessions = SessionStore()
        for one in parse_identities(id_accounts)[0]:  # _shared_runtime said what was wrong
            id_sessions.set(one)
        try:
            carrier = resolve_identity_carrier(
                label, id_sessions, id_accounts, deps.guard.covers_url)
        except IdentityOptInError as exc:
            http.close()
            deps.logger.close()
            return _fail(str(exc))  # exit 2
    skills = assets.skills_root()
    try:
        with http, deps.logger:
            steps = run_react(
                task, card=card, provider=deps.provider, template=deps.template,
                budget=deps.budget, guard=deps.guard,
                tools={**model_hunt_eyes(http, deps.tools["http_probe"], carrier),
                       "emit_finding": EmitFinding(deps.memory)},
                tool_specs=hunter_tool_specs(),
                ctx=deps.ctx, logger=deps.logger, agents_md=load_agents_md(_PKG_ROOT),
                skill_md=load_skill_md(skills, task.skill), reasoning=card.reasoning,
                skills_root=skills, sent_count=deps.sent_count, control=control,
            )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: hunt aborted: {type(exc).__name__}: {exc}", file=sys.stderr)
        print(f"       (is the LLM endpoint reachable at {card.endpoint}?)", file=sys.stderr)
        if http.availability_signals:
            _emit_auto_escalations(args.target, origins=(), availability=http.availability_signals)
        return 1
    for step in steps:
        tag = "final" if step.done and step.action.tool == "final" else step.action.tool
        print(f"  step {step.step}: {tag}")
    print(f"trajectory: {config.trajectories_path(args.target)}")
    for line in control.summary():
        print(line)
    # S19B.7: a manifestly mutating POST the hunter REFUSED UNSENT (http_fetch flagged it in its
    # own facts, with no escalation coupling of its own) is recorded for human review HERE, via
    # the EXISTING escalation record API (lazy imports INSIDE the function: no new module-level
    # name; escalation/* byte-identical). Free-hunt path only; mirrors the availability emission.
    mutating: list[tuple[str, str]] = []
    for step in steps:
        obs = step.observation
        if obs is None:
            continue
        if obs.facts.get("mutating_refused") is True:
            origin, kind = obs.facts.get("origin"), obs.facts.get("mutating_kind")
            if (isinstance(origin, str) and isinstance(kind, str)
                    and (origin, kind) not in mutating):
                mutating.append((origin, kind))
    if mutating:
        from bughunter.escalation.record import (
            ReasonCode,
            Subject,
            Trigger,
            TriggerSource,
            make_record,
        )
        from bughunter.escalation.store import upsert_many

        tdir = config.target_dir(args.target)
        name = tdir.resolve().name.removeprefix(config.WORKSPACE_PREFIX)
        ts = (datetime.fromtimestamp(time.time(), tz=UTC)
              .isoformat(timespec="milliseconds").replace("+00:00", "Z"))
        records = [
            make_record(
                (ReasonCode.RISK_FINANCIAL_TRANSACTION if kind == "financial"
                 else ReasonCode.RISK_DESTRUCTIVE_OR_SHARED_WRITE),
                target=name,
                subject=Subject(origin=origin),
                trigger=Trigger(source=TriggerSource.probe),
                dedup_key=f"mutpost:{name}:{origin}:{kind}",
                ts=ts,
            )
            for origin, kind in mutating
        ]
        try:
            created, unchanged = upsert_many(tdir, records)
        except (ValueError, OSError):
            pass
        else:
            print(f"escalations: {created} recorded, {unchanged} already present "
                  "-> escalations.jsonl")
    if http.availability_signals:
        _emit_auto_escalations(args.target, origins=(), availability=http.availability_signals)
    return HALT_EXIT["COST_BUDGET"] if control.capped else 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Independent re-test of draft findings (IDOR, cmdi, xss, sqli, ssti, open_redirect, cors,
    path_traversal, nosqli, jwt and/or csrf, per accounts.json)."""
    config.load_dotenv()
    accounts = _load_accounts(args.target)
    idor = _idor_inputs(accounts)
    cmdi = _cmdi_config(accounts)
    xss = _xss_config(accounts)
    sqli = _sqli_config(accounts)
    ssti = _ssti_config(accounts)
    open_redirect = _open_redirect_config(accounts)
    cors = _cors_config(accounts)
    path_traversal = _path_traversal_config(accounts)
    nosqli = _nosqli_config(accounts)
    jwt = _jwt_config(accounts)
    enable_timing = bool(getattr(args, "enable_timing", False))
    enable_second_order = bool(getattr(args, "enable_second_order", False))
    mutation = bool(getattr(args, "enable_mutation", False))
    csrf = _csrf_config(accounts) if mutation else None
    has_config = not (
        idor is None and cmdi is None and xss is None and sqli is None
        and ssti is None and open_redirect is None and cors is None
        and path_traversal is None and nosqli is None and jwt is None and csrf is None
    )
    # PURE AUTO validate (I300): NO accounts.json but leads.json present => recon-style, NO card.
    if accounts is None and load_leads(args.target):
        scope = _resolve_scope(args.target, create=False)
        if scope is None:
            return 2
        announce_identities(None, source=config.target_dir(args.target) / "accounts.json")
        return _run_pure_autovalidate(args, scope)
    # MODEL PATH: preserve today's card->scope order byte-for-byte.
    chosen = _command_card(args, "validate")
    if chosen is None:
        return 2
    card, _routing = chosen
    scope = _resolve_scope(args.target, create=False)
    if scope is None:
        return 2
    if accounts is not None and not mutation and _csrf_config(accounts) is not None:
        print(
            "note: accounts.json has a 'csrf' block but CSRF is MUTATING and off by "
            "default; re-run validate with --enable-mutation to re-test it.",
            file=sys.stderr,
        )
    if not has_config:
        announce_identities(accounts, source=config.target_dir(args.target) / "accounts.json")
        print(
            "validate needs a test-account config. Create "
            f"{config.target_dir(args.target) / 'accounts.json'} with an IDOR, cmdi, xss, "
            "sqli, ssti, open_redirect, cors, path_traversal, nosqli, jwt and/or csrf "
            "vertical:\n"
            '  IDOR: {"attacker":"A","victim":"B","identities":{"A":{"Authorization":'
            '"Bearer .."},"B":{...}},"id_map":{"/rest/basket/{id}":[6,7]}}\n'
            '  every identity: + "model_hunt_identities":{"A":["https://target"]}, the origins it '
            'may be sent to\n'
            '  cmdi: {"identities":{"A":{"Cookie":"session=.."}},"cmdi":{"identity":"A",'
            '"points":[{"endpoint":"/api/ping","param":"host","method":"GET"}]}}\n'
            '  xss:  {"xss":{"identity":"A","points":[{"endpoint":"/search","param":"q",'
            '"method":"GET"}]}}\n'
            '  sqli: {"sqli":{"identity":"A","points":[{"endpoint":"/vulnerabilities/sqli/",'
            '"param":"id","method":"GET","extra_params":{"Submit":"Submit"}}]}}'
            " (time-based signal needs --enable-timing)\n"
            '  ssti: {"ssti":{"identity":"A","points":[{"endpoint":"/page","param":"name",'
            '"method":"GET"}]}}\n'
            '  open_redirect: {"open_redirect":{"identity":"A","points":[{"endpoint":'
            '"/redirect","param":"url","method":"GET"}]}}\n'
            '  cors: {"cors":{"identity":"A","points":[{"endpoint":"/api/data",'
            '"method":"GET"}]}}\n'
            '  path_traversal: {"path_traversal":{"identity":"A","points":[{"endpoint":'
            '"/download","param":"file","known_file":"/robots.txt","method":"GET"}]}}\n'
            '  nosqli: {"nosqli":{"identity":"A","points":[{"endpoint":"/search","param":"q",'
            '"method":"GET"}]}}\n'
            '  jwt: {"jwt":{"points":[{"endpoint":"/api/me","identity":"A","method":"GET"}]}}\n'
            '  csrf (needs --enable-mutation): {"identities":{"A":{"Cookie":"session=.."}},'
            '"csrf":{"identity":"A","points":[{"endpoint":"/account/password","method":'
            '"GET","fields":{"password_new":"bhx1","password_conf":"bhx1","Change":"Change"},'
            '"success":"Password Changed","restore":{"password_new":"orig","password_conf":'
            '"orig","Change":"Change"}}]}}',
            file=sys.stderr,
        )
        return 2
    deps, http = _build_deps(args, scope, card)
    http.arm_availability_breaker()  # S18-E (§S18E.6): this command's client only
    deps.tools = stop_on_withheld(deps.tools)
    print(f"target={args.target} model={card.id} {thinking_label(card)}")
    validated: list[Finding] = []
    try:
        with http, deps.logger:
            if idor is not None:
                attacker, victim, id_map = idor
                validated += run_validate(
                    deps, attacker=attacker, victim=victim, id_map=id_map
                )
            if cmdi is not None:
                identity, points = cmdi
                validated += run_validate_cmdi(deps, identity=identity, points=points)
            if xss is not None:
                xss_identity, xss_points = xss
                validated += run_validate_xss(
                    deps, identity=xss_identity, points=xss_points
                )
            if sqli is not None:
                sqli_identity, sqli_points = sqli
                validated += run_validate_sqli(
                    deps, identity=sqli_identity, points=sqli_points,
                    enable_timing=enable_timing,
                    enable_second_order=enable_second_order,
                )
            if ssti is not None:
                ssti_identity, ssti_points = ssti
                validated += run_validate_ssti(
                    deps, identity=ssti_identity, points=ssti_points
                )
            if open_redirect is not None:
                open_redirect_identity, open_redirect_points = open_redirect
                validated += run_validate_open_redirect(
                    deps, identity=open_redirect_identity, points=open_redirect_points
                )
            if cors is not None:
                cors_identity, cors_points = cors
                validated += run_validate_cors(
                    deps, identity=cors_identity, points=cors_points
                )
            if path_traversal is not None:
                path_traversal_identity, path_traversal_points = path_traversal
                validated += run_validate_path_traversal(
                    deps, identity=path_traversal_identity, points=path_traversal_points
                )
            if nosqli is not None:
                nosqli_identity, nosqli_points = nosqli
                validated += run_validate_nosqli(
                    deps, identity=nosqli_identity, points=nosqli_points
                )
            if jwt is not None:
                _jwt_identity, jwt_points = jwt
                validated += run_validate_jwt(deps, points=jwt_points)
            if csrf is not None:
                csrf_identity, csrf_points = csrf
                validated += run_validate_csrf(
                    deps, identity=csrf_identity, points=csrf_points
                )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        code = _fail(f"validate aborted: {type(exc).__name__}: {exc}", 1)
        if http.availability_signals:
            _emit_auto_escalations(args.target, origins=(), availability=http.availability_signals)
        return code
    for f in validated:
        verdict = f.validator.verdict if f.validator else "?"
        print(f"  {f.id}: {f.title} -> {verdict} (status={f.status})")
    print(f"findings: {deps.memory.findings_path}")
    if http.availability_signals:
        _emit_auto_escalations(args.target, origins=(), availability=http.availability_signals)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Print validated/draft findings sorted by severity (full triage is P3).

    BH24 (PLAN §BH24.7(a)): ONE entry per vulnerability class (``memory.views.group_findings``,
    shared with ``campaign report``): a class of 1 finding is the MH1 line byte for byte; a
    class of >= 2 findings is a block listing the affected hosts (severity = MAX) and one line
    per finding (id + evidence), plus ``clone_of`` mirror notes (annotation only)."""
    from bughunter.memory.views import group_findings, load_clone_map

    config.load_dotenv()
    memory = _memory(args.target)
    findings = memory.findings()
    if not findings:
        print("no findings yet.")
        return 0
    # MH1 (§MH1.6): the host is DERIVED at render time (Finding -> Hypothesis -> Endpoint.url);
    # BH24: the class key / origin are read from the record, or derived for a v1 record.
    hyps = {h.id: h for h in memory.hypotheses()}
    eps = {e.id: e for e in memory.endpoints()}
    groups = group_findings(findings, hyps, eps,
                            clone_map=load_clone_map(memory.findings_path.parent))
    for g in groups:
        if len(g.members) >= 2:
            rep = g.representative
            print(f"[{g.severity}] {rep.title} ({', '.join(rep.cwe)}) "
                  f"hosts={len(g.origins)}: {', '.join(g.origins)}")
            for m in g.members:
                f = m.finding
                verdict = f.validator.verdict if f.validator else "unvalidated"
                print(f"  - {m.origin} {f.id} [{f.severity}] status={f.status} "
                      f"validator={verdict} evidence={f.evidence.response_ref}")
            for note in g.mirrors:
                print(f"  mirrors: {', '.join(note.hosts)} = known mirrors "
                      f"(clone_of {note.clone_of})")
            continue
        f = g.representative
        verdict = f.validator.verdict if f.validator else "unvalidated"
        cwes = ", ".join(f.cwe)
        host = "?"
        hyp = hyps.get(f.hypothesis_id)
        ep = eps.get(hyp.endpoint_id) if hyp is not None else None
        if ep is not None:
            try:
                split = urlsplit(ep.url)
                name, port = split.hostname, split.port
            except ValueError:
                name, port = None, None
            if name:
                shown = f"[{name}]" if ":" in name else name
                host = shown if port is None else f"{shown}:{port}"
        print(f"[{f.severity}] {host} {f.title} ({cwes}) status={f.status} validator={verdict}")
    return 0


def cmd_notebook(args: argparse.Namespace) -> int:
    """OFFLINE (§S8-B.2): regenerate ``hunt.md`` and the ``findings/`` drafts from local files
    only — no card, no ScopeGuard, no HTTP client; nothing is created without a workspace.
    S18: the hosts the routing dropped as out of scope (minus the explicit exclusions) are
    RECORDED in ``escalations.jsonl`` (``SCOPE_AMBIGUOUS_ASSET``); S18-C: so are, in the SAME
    batch, the routed leads of ``leads.json`` that need a human (``AUTH_SECOND_ACCOUNT_NEEDED``
    / ``LOGIC_INTENDED_BEHAVIOR_UNCLEAR``), whether an auto pass runs later or not; the exit
    code never depends on that recording."""
    config.load_dotenv()
    tdir = config.target_dir(args.target)
    if not tdir.is_dir():
        print(f"error: no workspace for '{args.target}': run bughunter recon {args.target} first",
              file=sys.stderr)
        return EXIT_USAGE
    from bughunter.notebook import write_notebook

    result = write_notebook(tdir, hunt_root=assets.skills_root() / "hunt",
                            show_mutating=args.show_mutating)
    for name, status in result.statuses:
        print(f"{name}: {status}")
    for note in result.notes:
        print(f"note: {note}", file=sys.stderr)
    # S18 / S18-C: record only (one batch, or None without candidate); the exit code never
    # depends on it. leads.json is read AFTER write_notebook by hunt's own reader, unless the
    # writer REFUSED it (then the bytes on disk are not the product of this routing).
    from bughunter.escalation.emit import emit_notebook_escalations
    from bughunter.notebook.leads import LEADS_FILE

    leads = load_leads(args.target) if LEADS_FILE not in result.refused else []
    target = tdir.resolve().name.removeprefix(config.WORKSPACE_PREFIX)
    # hyp. 793 (fail-closed): a non-regular accounts.json (FIFO, device, dir) is never opened,
    # a too deeply nested one is unreadable; both => None (no second identity known).
    accounts: dict[str, object] | None = None
    if (tdir / "accounts.json").is_file():
        try:
            accounts = _load_accounts(args.target)
        except RecursionError:
            accounts = None
    esc = emit_notebook_escalations(tdir, target, hosts=result.ambiguous_hosts, leads=leads,
                                    accounts=accounts)
    if esc is not None:
        if esc.error is None:
            line = (f"escalations: {esc.created} recorded, {esc.unchanged} already present "
                    "-> escalations.jsonl")
            print(f"{line} ({esc.skipped} not recorded)" if esc.skipped > 0 else line)
        else:
            print(f"note: escalations: not recorded ({esc.error}); no existing "
                  "escalations.jsonl line rewritten", file=sys.stderr)
    return EXIT_USAGE if result.refused else 0


def cmd_escalations(args: argparse.Namespace) -> int:
    """OFFLINE (§S18B.9): list the recorded human escalations (``open`` ones, every state with
    ``--all``) or apply ONE human decision (``ack`` / ``resolve`` / ``dismiss``). No card, no
    ``scope.json``, no ScopeGuard, no HTTP client, no hunt; reads / writes the target's
    escalation store only, through ``load`` (list) or ``transition`` (decision), + ``.ledger.lock``
    for a transition on an existing store. Never prints a resolution, a trigger, the typed id
    of a refusal, the note nor a file content."""
    config.load_dotenv()
    tdir = config.target_dir(args.target)
    if not tdir.is_dir():
        print(f"error: no workspace for '{args.target}': run bughunter recon {args.target} first",
              file=sys.stderr)
        return EXIT_USAGE
    from bughunter.escalation import (
        SUBJECT_KEYS,
        State,
        StoreError,
        TransitionRefused,
        UnknownEscalation,
        human_resolution,
        load,
        transition,
    )

    action = getattr(args, "esc_action", None)
    try:
        if action is None:
            records = load(tdir)
            shown = sorted((r for r in records.values() if args.show_all or r.state is State.open),
                           key=lambda r: (r.ts, r.dedup_key))
            for r in shown:
                subj = " ".join(f"{k}={v}" for k in SUBJECT_KEYS
                                if (v := getattr(r.subject, k)) is not None) or "-"
                print(f"{r.id} {r.state.value} {r.reason_code.value} {r.family.value} {subj} "
                      f"dedup_key={r.dedup_key} ask={r.ask}")
            n_open = sum(1 for r in records.values() if r.state is State.open)
            print(f"escalations: {n_open} open, {len(records)} total -> escalations.jsonl")
            return 0
        state = {"ack": State.acked, "resolve": State.resolved,
                 "dismiss": State.dismissed}[action]
        note = getattr(args, "note", "")
        try:
            res = human_resolution(note)
        except ValueError:
            print("error: escalations: note refused (at most 500 printable characters on one "
                  "line, without '@' or '%'); nothing written", file=sys.stderr)
            return EXIT_USAGE
        previous, rec, written = transition(tdir, args.esc_id, state, res)
    except UnknownEscalation:
        print("error: escalations: no escalation with this id; nothing written", file=sys.stderr)
        return EXIT_USAGE
    except TransitionRefused as exc:
        print(f"error: escalations: a {exc.current.value} escalation cannot become "
              f"{exc.requested.value}; nothing written", file=sys.stderr)
        return EXIT_USAGE
    except StoreError:
        print("error: escalations: escalations.jsonl is not a valid bughunter/escalation@1 "
              "store; nothing written", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"error: escalations: {type(exc).__name__}; nothing written", file=sys.stderr)
        return 1
    if not written:
        print(f"escalations: {rec.id} already {rec.state.value}; nothing written")
        return 0
    print(f"escalations: {rec.id} {previous.value} -> {rec.state.value}")
    if res.note != note:
        print("note: escalations: the note was scrubbed before it was recorded", file=sys.stderr)
    return 0


_UA_CMD = "bughunter user-agent"


def cmd_user_agent(args: argparse.Namespace) -> int:
    """OFFLINE (§S9.4): show, set (``--set UA``) or remove (``--unset``) the workspace's
    User-Agent — the ``user_agent`` key of an EXISTING ``scope.json``, the ONE authority (no
    card, no ScopeGuard, no HTTP; nothing derived nor created). A refused value is never
    echoed; an invalid ``scope.json`` / candidate or config file => exit 2, nothing written."""
    config.load_dotenv()
    path = config.scope_path(args.target)
    try:
        regular = stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        regular = False
    if not regular:
        print(f"{_UA_CMD}: scope.json not found; create it first "
              f"(e.g. bughunter recon {args.target})", file=sys.stderr)
        return EXIT_USAGE
    if args.set_ua is not None and not is_valid_user_agent(args.set_ua):
        print(f"{_UA_CMD}: invalid User-Agent (1 to 256 printable ASCII characters)",
              file=sys.stderr)
        return EXIT_USAGE
    status: str | None = None
    try:
        scope = load_scope(path)
        if args.set_ua is None and not args.unset:
            shown = config.resolve_user_agent(scope)  # ConfigFileError => main: exit 2
        else:
            # Resolved on the CANDIDATE before any write: an invalid config file refuses here.
            config.resolve_user_agent(replace(scope, user_agent=args.set_ua))
            written = config.set_scope_user_agent(args.target, args.set_ua)
            status = "updated" if written else "unchanged"
            scope = config.resolve_scope(args.target, create=False)  # refreshes the view
            shown = config.resolve_user_agent(scope)
    except (ValueError, OSError) as exc:  # ScopeError included: never the refused UA
        print(f"{_UA_CMD}: invalid scope.json: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if status is not None:
        print(f"scope.json: {status}")
    print(f"user_agent: {json.dumps(shown[0])}")
    print(f"source: {shown[1]}")
    if status == "updated":
        print("note: running sessions (mcp serve, hunt) keep their User-Agent until restarted",
              file=sys.stderr)
    return 0


def _mcp_runtime(target: str, scope: Scope, guard: ScopeGuard, card: ModelCard | None, *,
                 enable_mutation: bool) -> McpRuntime:
    """The MCP runtime of ``mcp serve``: its model calls (surface / hunt / validate) go
    through a :class:`HaltingProvider` on the GUARD's own halt source, like every other
    command (S4-1 BLOCK-1; ``mcp/**`` unchanged — the runtime's ``provider_factory`` seam)."""
    halts = _halts_of(guard, target)

    def provider(c: ModelCard) -> Provider:
        return HaltingProvider(make_provider(c), halts, card=c)

    return McpRuntime(target=target, scope=scope, guard=guard, card=card,
                      enable_mutation=enable_mutation, models_dir=config.models_dir(),
                      provider_factory=provider)


_UNLOADABLE = "the runner config cannot be loaded"


def _mcp_runner_tools(args: argparse.Namespace) -> list[McpTool] | None:
    """The OPT-IN ``runner_status`` tool of ``mcp serve|doctor`` (S4-9b): ``[]`` unless
    ``--runner-config`` is given EXPLICITLY (``$BUGHUNTER_RUNNER_CONFIG`` alone enables nothing);
    ``None`` after a local message (exit 2) when that config is unusable, or when an alias
    names ANY configured target (the aliases are what the MCP client reads; the message gives
    positions only). ``RunnerConfigUnloadable`` (S4-10b) and any exception but
    ``RunnerConfigError`` give a FIXED text: YAML puts the offending VALUE in its own (v1.25.10)."""
    if args.runner_config is None:
        return []
    try:
        cfg = load_runner_config(resolve_runner_config_path(args.runner_config))
        bad = [f"targets[{index}].alias" for index, tc in enumerate(cfg.targets)
               if any(alias_names_target(tc.alias, other.target) for other in cfg.targets)]
        if bad:
            raise RunnerConfigError(
                f"{', '.join(bad[:10])}{'…' if len(bad) > 10 else ''}: an alias names a "
                "configured target (choose t1, t2… or a neutral word)")
        return [runner_status_tool(PublicStatusSource(cfg, _runner_now, time.monotonic))]
    except RunnerConfigUnloadable:
        _fail(f"--runner-config: {_UNLOADABLE}", EXIT_USAGE)
    except RunnerConfigError as exc:
        _fail(str(exc), EXIT_USAGE)
    except Exception:  # noqa: BLE001 - neither its text nor its type (it may carry a value)
        _fail(f"--runner-config: {_UNLOADABLE}", EXIT_USAGE)
    return None


MCP_TARGET_ENV: Final = "BUGHUNTER_TARGET"
MCP_TARGET_MISSING: Final = "error: mcp serve needs a target: pass <target> or set BUGHUNTER_TARGET"


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    """Serve the scope-gated bughunter tools over stdio MCP (the Claude/ChatGPT brain).

    The target (S9-B.4): the positional when given — even empty, the environment is then
    not read — else the :data:`MCP_TARGET_ENV` variable of the PROCESS, read first (before
    ``.env`` is loaded: a CWD ``.env`` never picks the workspace). Empty =>
    :data:`MCP_TARGET_MISSING`, exit 2, nothing loaded nor created. Kept AS IS (no strip).

    Requires an EXPLICITLY loaded scope (bughunter_<target>/scope.json). The model card is
    optional: without one, recon/http_probe/idor_probe still run and the LLM-backed tools
    report a clear error when called. stdout is the JSON-RPC channel — all human-facing
    messages go to stderr.
    """
    raw = args.target if args.target is not None else os.environ.get(MCP_TARGET_ENV, "")
    if raw == "":
        print(MCP_TARGET_MISSING, file=sys.stderr)
        return EXIT_USAGE
    args.target = raw
    refused = _refuse_routing(args, "mcp serve")
    if refused is not None:
        return refused
    config.load_dotenv()
    extra = _mcp_runner_tools(args)
    if extra is None:
        return EXIT_USAGE
    if not config.scope_path(args.target).exists():
        print(
            f"error: mcp serve refuses to start without a loaded scope.\n"
            f"       create {config.scope_path(args.target)} first, e.g. "
            f"`bughunter recon {args.target}` (derives it) or write it by hand.",
            file=sys.stderr,
        )
        return 2
    scope = _resolve_scope(args.target, create=False)
    if scope is None:
        return 2
    card, ok = _optional_model(args)
    if not ok:
        return 2
    guard = config.build_guard(scope, args.target)
    runtime = _mcp_runtime(args.target, scope, guard, card,
                           enable_mutation=args.enable_mutation)
    server = (McpServer(runtime, registry=[*build_registry(), *extra]) if extra
              else McpServer(runtime))
    print(
        f"bughunter mcp: target={args.target} assets={len(scope.assets)} "
        f"model={card.id if card else '(none)'} "
        f"{thinking_label(card) + ' ' if card else ''}mutation={args.enable_mutation} "
        f"— serving over stdio (ctrl-d to stop)",
        file=sys.stderr,
    )
    try:
        with runtime:
            server.serve(StdioTransport())
    except KeyboardInterrupt:  # pragma: no cover - interactive
        pass
    return 0


def cmd_mcp_doctor(args: argparse.Namespace) -> int:
    """List what the MCP server WOULD expose and run its preflight checks (no serving)."""
    refused = _refuse_routing(args, "mcp doctor")
    if refused is not None:
        return refused
    config.load_dotenv()
    extra = _mcp_runner_tools(args)
    if extra is None:
        return EXIT_USAGE
    scope = None
    if config.scope_path(args.target).exists():
        scope = _resolve_scope(args.target, create=False)
        if scope is None:
            return 2
    card, ok = _optional_model(args)
    if not ok:
        return 2
    report = build_mcp_report(
        target=args.target, scope=scope, card=card,
        enable_mutation=args.enable_mutation, models_dir=config.models_dir(), extra_tools=extra,
    )
    print(report.render())
    return 0


def _burp_client_factory(cfg: BurpMcpConfig, *, user_agent: str) -> BurpMcpClient:
    """The ONLY way the CLI builds a Burp MCP client (I46: tests spy on this module-global
    name, looked up at call time). Lazy import: no Burp code is loaded without a burp
    command or flag. ``user_agent``: the resolved User-Agent (PLAN §S9.7)."""
    from bughunter.integrations.burp_mcp.client import open_burp_client

    return open_burp_client(cfg, user_agent=user_agent)


def _burp_doctor_lines(cfg: BurpMcpConfig, client: BurpMcpClient,
                       item_shape: bool) -> tuple[list[str], str | None]:
    """(report lines, failure or None). Only bughunter's own text, sanitized server names
    and, with ``item_shape``, key NAMES and JSON TYPES — never a value."""
    from bughunter.integrations.burp_mcp.client import item_shape as shape_of

    info = client.connect()
    resolved = ", ".join(f"{op} -> {name}" for op, name in info.resolved.items())
    lines = [
        f"burp mcp: transport={cfg.transport} protocol={info.protocol_version} "
        f"server={info.server_name}",
        f"advertised tools ({len(info.advertised)}): {', '.join(info.advertised) or '(none)'}",
        f"resolved read operations: {resolved or '(none)'}",
        f"unavailable read operations: {', '.join(info.unavailable) or '(none)'}",
        "advertised but denied (never callable): "
        f"{', '.join(info.denied_advertised) or '(none)'}",
    ]
    if not item_shape:
        return lines, None
    if "proxy_history" not in info.resolved:
        return lines, ("cannot read the item shape: proxy_history is unavailable (tool not "
                       "advertised by the server, or denied)")
    page = client.read_page("proxy_history", offset=0, count=1)
    lines += ["proxy_history item shape (key names and JSON types only):",
              *(f"  {line}" for line in shape_of(page))]
    if page.is_error:
        return lines, "Burp refused the read (approval pending or denied in Burp?)"
    return lines, None


BURP_DOCTOR_NO_SCOPE: Final = ("burp doctor: no scope.json for '{target}'; create it first "
                               "(e.g. bughunter recon {target})")


def cmd_burp_doctor(args: argparse.Namespace) -> int:
    """Connect to the configured Burp MCP server (initialize + tools/list), print what is
    resolved/unavailable/denied; ``--item-shape`` reads ONE history item and prints its
    shape only. Writes nothing (no workspace). ``target`` (optional): connect with the
    User-Agent of that workspace's existing ``scope.json`` (read only). Config invalid,
    scope.json absent/invalid or Burp unavailable => exit 2."""
    from bughunter.integrations.burp_mcp import (
        BurpConfigError,
        BurpUnavailable,
        load_burp_config,
        resolve_burp_config_path,
    )

    config.load_dotenv()
    try:
        cfg = load_burp_config(resolve_burp_config_path(args.burp_config))
    except BurpConfigError as exc:
        return _fail(f"Burp MCP config: {exc}")
    scope: Scope | None = None
    if args.target is not None:  # read only (§S9-C.3): no derivation, no view, no workspace
        path = config.scope_path(args.target)
        try:
            regular = stat.S_ISREG(path.lstat().st_mode)
        except OSError:
            regular = False
        if not regular:  # never the global fallback: a typo must not go unnoticed
            return _fail(BURP_DOCTOR_NO_SCOPE.format(target=args.target))
        try:
            scope = load_scope(path)
        except (ValueError, OSError) as exc:  # ScopeError included
            return _fail(f"burp doctor: invalid scope.json: {exc}")
    try:  # resolved BEFORE connecting; no target => the global resolution (PLAN §S9.7(2))
        user_agent = (config.required_user_agent() if scope is None
                      else config.resolve_user_agent(scope)[0])
    except config.ConfigFileError as exc:  # fixed reason: never a value nor a key of the file
        return _fail(f"invalid config file {exc.path}: {exc.reason}")
    try:
        with _burp_client_factory(cfg, user_agent=user_agent) as client:
            lines, failure = _burp_doctor_lines(cfg, client, args.item_shape)
    except BurpUnavailable as exc:
        return _fail(f"Burp MCP unavailable: {type(exc).__name__}: {exc}")
    print("\n".join(lines))
    if failure is not None:
        return _fail(failure)
    return 0


BURP_IMPORT_NO_SCOPE: Final = ("burp import: no scope.json for '{target}'; create it first "
                               "(e.g. bughunter recon {target})")
BURP_IMPORT_HINT_NO_SCHEME: Final = ("hint: add a URL asset scheme://host[:port] to scope.json "
                                     "so origin-form items resolve")


def _burp_import_record(path: Path, report: BurpImportReport, ts: str) -> None:
    """Append the run's ``imports.jsonl`` record; a disk error is a stderr note (the
    command's outcome, decided by ``report.ran``, does not change)."""
    from bughunter.integrations.burp_mcp.report import append_import_record

    try:
        append_import_record(path, report, ts=ts)
    except OSError as exc:
        print(f"note: burp import record not written ({type(exc).__name__})", file=sys.stderr)


def _burp_import_lines(report: BurpImportReport, target: str) -> list[str]:
    """Counters only: never a URL, an out-of-scope origin nor any Burp text (§S11.5)."""
    from bughunter.integrations.burp_mcp.ingest import DROP_KINDS

    dropped = [f"{kind}={report.dropped[kind]}" for kind in DROP_KINDS
               if report.dropped.get(kind, 0) > 0]
    lines = [
        f"burp import: fetched={report.fetched} imported={report.imported} "
        f"updated={report.updated} duplicates={report.duplicates} "
        f"truncated={'yes' if report.truncated else 'no'}",
        f"dropped: {', '.join(dropped) if dropped else 'none'}",
    ]
    if report.dropped.get("NO_SCHEME", 0) > 0:
        lines.append(BURP_IMPORT_HINT_NO_SCHEME)
    lines.append(f"next: bughunter notebook {target}")
    return lines


def cmd_burp_import(args: argparse.Namespace) -> int:
    """Import the in-scope Burp proxy history (method, URL, parameter NAMES) into
    ``endpoints.jsonl`` (PLAN §S11.5): read-only, zero model, deterministic. Needs the
    workspace's EXISTING ``scope.json`` (nothing derived; absent/invalid => exit 2, nothing
    written). Every run appends one record to ``burp/imports.jsonl``; config invalid, Burp
    unavailable / refusing => exit 2 with ``endpoints.jsonl`` untouched; a run => exit 0, even
    with nothing imported. Does not regenerate ``leads.json`` (``bughunter notebook`` does)."""
    from bughunter.integrations.burp_mcp import (
        BurpConfigError,
        BurpError,
        BurpToolRefused,
        load_burp_config,
        resolve_burp_config_path,
    )
    from bughunter.integrations.burp_mcp.importer import MERGE_SOURCES, run_import
    from bughunter.integrations.burp_mcp.report import (
        IMPORTS_FILE,
        NOTE_CONFIG,
        NOTE_NOT_RESOLVED,
        NOTE_UNAVAILABLE,
        BurpImportReport,
    )

    config.load_dotenv()
    # (1) the EXISTING scope.json, read only (as `burp doctor`): no derivation, no view.
    path = config.scope_path(args.target)
    try:
        regular = stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        regular = False
    if not regular:
        return _fail(BURP_IMPORT_NO_SCOPE.format(target=args.target))
    try:
        scope = load_scope(path)
    except (ValueError, OSError) as exc:  # ScopeError included
        return _fail(f"burp import: invalid scope.json: {exc}")
    memory = _memory(args.target)  # the workspace exists (it holds scope.json): no write
    record_path = config.target_dir(args.target) / "burp" / IMPORTS_FILE
    # (2) the Burp MCP config: invalid or absent => a not-run record, exit 2.
    try:
        cfg = load_burp_config(resolve_burp_config_path(args.burp_config))
    except BurpConfigError as exc:
        _burp_import_record(record_path, BurpImportReport.not_run(NOTE_CONFIG), memory.now_iso())
        return _fail(f"burp import: {NOTE_CONFIG}: {exc}")
    # (3) the workspace User-Agent (resolved BEFORE connecting) and the scope guard.
    try:
        user_agent = config.resolve_user_agent(scope)[0]
    except config.ConfigFileError as exc:  # fixed reason: never a value nor a key of the file
        return _fail(f"invalid config file {exc.path}: {exc.reason}")
    guard = config.build_guard(scope, args.target)
    # (4) read all-or-nothing, filter by the scope, merge. Never a traceback for Burp.
    failure = ""
    try:
        with _burp_client_factory(cfg, user_agent=user_agent) as client:
            client.connect()
            report = run_import(client, guard, memory, config=cfg)
    except BurpToolRefused:
        report = BurpImportReport.not_run(NOTE_NOT_RESOLVED)
    except BurpError as exc:
        report = BurpImportReport.not_run(NOTE_UNAVAILABLE)
        failure = f" ({type(exc).__name__}: {exc})"
    _burp_import_record(record_path, report, memory.now_iso())
    if not report.ran:
        return _fail(f"burp import: {report.note}{failure}; endpoints.jsonl unchanged")
    # (5) the human view: its parameters and triage sections; the same bytes are not rewritten.
    endpoints = [ep for ep in memory.endpoints() if ep.source in MERGE_SOURCES]
    try:
        refresh_parameters_view(config.target_dir(args.target), endpoints, memory, guard)
    except OSError as exc:
        print(f"note: parameters view not refreshed ({type(exc).__name__})", file=sys.stderr)
    print("\n".join(_burp_import_lines(report, args.target)))
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    """Run a benchmark suite against a model card and print a metrics report."""
    refused = _refuse_routing(args, "bench")
    if refused is not None:
        return refused
    config.load_dotenv()
    card = _require_model(args)
    if card is None:
        return 2
    if args.suite != "xbow":
        return _fail(f"unknown suite '{args.suite}' (only 'xbow' is wired)")
    root = args.xbow_root or os.environ.get("BUGHUNTER_XBOW_ROOT") or "eval/datasets/xbow"
    if args.include_holdout:
        # stderr: must not corrupt --json stdout.
        print(
            "WARNING: --include-holdout unlocks the private hold-out split (final eval only).",
            file=sys.stderr,
        )

    # Live solver: compose up -> scoped agent run -> win-check -> compose down (teardown
    # always). With no Docker in scope, every available challenge is simply skipped.
    solver = XbowLiveSolver(
        DockerComposeRunner(),
        state_root=config.bench_dir(),
        config=SolverConfig(max_steps=args.max_steps, timeout_s=args.timeout),
    )
    adapter = XbowAdapter(root, solver, include_holdout=args.include_holdout)
    select = [s for s in args.select.split(",") if s] if args.select else None
    report = run_bench(adapter, card, select=select, limit=args.limit)
    if args.json:
        metrics = report.metrics.as_dict() if report.metrics else {}
        payload = {"suite": report.suite, "model_id": report.model_id, "metrics": metrics}
        print(json.dumps(payload, indent=2))
    else:
        print(report.render())
    return 0


def _export_model_id(args: argparse.Namespace) -> str | None:
    """``--model`` of export-dataset: a model_id, or a card YAML whose id is used.

    Falls back to the GLOBAL ``--model <card.yaml>`` when given, so the usual model
    lever also selects which model's trajectories are exported.
    """
    value = args.model_filter or args.model
    if not value:
        return None
    if value.endswith((".yaml", ".yml")):
        if not Path(value).is_file():
            raise ValueError(f"model card not found: {value}")
        return load_model_card(value).id
    return str(value)


def cmd_export_dataset(args: argparse.Namespace) -> int:
    """Offline: trajectories.jsonl (+ ledgers) -> SFT/KTO JSONL + manifest. Never trains."""
    refused = _refuse_routing(args, "export-dataset")
    if refused is not None:
        return refused
    try:
        model_id = _export_model_id(args)
        expectations = (
            load_expectations(Path(args.expectations)) if args.expectations else None
        )
        target_dir = config.target_dir(args.target)
        out = Path(args.out) if args.out else target_dir / "datasets" / args.fmt
        result = export_dataset(
            target=args.target, target_dir=target_dir, fmt=args.fmt, out_dir=out,
            model_id=model_id, expectations=expectations, split=args.split,
            heldout_fraction=args.heldout_fraction, strict=args.strict_labels,
        )
    except (OSError, ValueError) as exc:
        return _fail(f"export-dataset: {exc}", 2)
    counts = result.manifest["counts"]["total"]
    inputs = result.manifest["inputs"]
    print(
        f"target={args.target} format={args.fmt} model={model_id or 'all'} "
        f"episodes={inputs['episodes']} duplicates_removed={inputs['duplicates_removed']}"
    )
    print(f"labels: good={counts['good']} bad={counts['bad']} unlabeled={counts['unlabeled']}")
    for rel, n in sorted(result.files.items()):
        print(f"  {out / rel}: {n} rows")
    print(f"manifest: {out / 'manifest.json'}")
    return 0


# --- campaign (S1b, PLAN §S1.12) ---------------------------------------------------
#
# Semi-autonomous mode: the engine (campaign/engine.py) proposes, the human decides at
# checkpoints. Every command that WRITES campaign state takes the campaign lock first
# (held elsewhere => exit 13, nothing written); status/review are read-only: no lock, no
# model, no network. There is no submit/send verb: a report is a local file.

_CAMPAIGN_LOGGER = "bughunter.campaign"  # engine notes (bughunter.campaign.engine) -> stderr
_GATES_DEFAULT = ",".join(sorted(DEFAULT_GATES))
# Config flags shared by `run` (build the config) and `resume` (must EQUAL the frozen one).
_CONFIG_FLAGS: tuple[str, ...] = (
    "gates", "max_attempts", "max_iterations", "max_items", "families", "surface",
    "skip_recon", "retest", "max_steps", "enable_mutation", "enable_timing",
    "enable_second_order", "gating",
)
_FLAG_NAMES = {"surface": "--no-surface"}


def _flag_name(field: str) -> str:
    return _FLAG_NAMES.get(field, "--" + field.replace("_", "-"))


def _split_csv(raw: str, what: str) -> list[str]:
    tokens = list(dict.fromkeys(t.strip() for t in raw.split(",") if t.strip()))
    if not tokens:
        raise ValueError(f"{what} needs at least one value")
    return tokens


def _config_overrides(args: argparse.Namespace) -> dict[str, Any]:
    """The config flags actually GIVEN on the command line, in config-record form."""
    out: dict[str, Any] = {}
    for name in _CONFIG_FLAGS:
        value = getattr(args, name, None)
        if value is None:
            continue
        if name == "gates":
            value = [] if value.strip() == "none" else sorted(_split_csv(value, "--gates"))
        elif name == "families":
            value = _split_csv(value, "--families")
        out[name] = value
    return out


def _campaign_config(args: argparse.Namespace) -> CampaignConfig | None:
    """Build the config of a NEW campaign; ``from_record`` replays ``validate_config`` (the
    single rule: mutation/second-order need before_hunt, bounds, max_attempts cap…)."""
    try:
        return CampaignConfig.from_record(_config_overrides(args))
    except (ValueError, TypeError) as exc:
        print(f"error: invalid campaign config: {exc}", file=sys.stderr)
        return None


def _config_drift(frozen: CampaignConfig, given: dict[str, Any]) -> list[str]:
    """Flags given to ``resume`` that differ from the frozen config (none allowed). S4-8:
    compared with ``full_record`` (``gating`` is present even at its default)."""
    record = frozen.full_record()
    drift: list[str] = []
    for name, value in given.items():
        current = record[name]
        if name in ("gates", "families"):
            same = sorted(set(value)) == sorted(set(current))
        else:
            same = type(value) is type(current) and value == current
        if not same:
            drift.append(f"{_flag_name(name)}={value!r} (frozen: {current!r})")
    return drift


def _campaign_card(args: argparse.Namespace) -> ModelCard | None:
    if not getattr(args, "model", None):
        print(
            "error: campaign run/resume need a model card. Put --model BEFORE the command:\n"
            f"       bughunter --model <name> campaign {args.campaign_command} <target>   "
            "(names: `bughunter status`)\n"
            "       or run `bughunter setup` once: its config file sets a default card",
            file=sys.stderr,
        )
        return None
    try:
        return load_model_card(args.model)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: cannot load model card {args.model}: {exc}", file=sys.stderr)
        return None


def _campaign_routing(args: argparse.Namespace) -> _Routed | None:
    """The cards of ``campaign run|resume`` (the three phases: the engine is eager).
    Without routing flags: the historic ``--model`` path (same messages), as a single-card
    routing. With them: resolved per phase (§S2.3); any failure => ``None`` (exit 2) before
    any guard, provider or state write."""
    if not _given_routing_flags(args):
        card = _campaign_card(args)
        if card is None:
            return None
        return _Routed(resolve_routing(required=ROUTABLE_PHASES, global_card=card))
    return _resolve_cards(args, ROUTABLE_PHASES, f"campaign {args.campaign_command}")


def _routing_label(resolved: ResolvedRouting) -> str:
    """``surface:<id>(thinking=…),hunt:<id>(…),validate:<id>(…)`` (multi-card header)."""
    return ",".join(f"{phase}:{card.id}({thinking_label(card)})"
                    for phase, card in resolved.cards.items())


def _ids_label(routing: dict[RoutablePhase, str]) -> str:
    return ",".join(f"{phase}:{routing[phase]}" for phase in ROUTABLE_PHASES)


def _routing_file_card_paths(routing: PhaseRouting | None) -> dict[RoutablePhase, Path]:
    """Per phase, the card path the (already validated) routing file gives it — for the
    card-use ``sources`` hint ONLY. Best effort: any problem => no path (never an error)."""
    if routing is None:
        return {}
    try:
        data = yaml.safe_load(routing.source.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - a display hint must never fail the command
        return {}
    if not isinstance(data, dict):
        return {}
    tiers, phases = data.get("tiers") or {}, data.get("phases") or {}
    if not isinstance(tiers, dict) or not isinstance(phases, dict):
        return {}
    out: dict[RoutablePhase, Path] = {}
    for phase in ROUTABLE_PHASES:
        value = phases.get(phase, data.get("default"))
        if isinstance(value, str) and not value.endswith((".yaml", ".yml")):
            value = tiers.get(value)
        if isinstance(value, str) and value:
            path = Path(value)
            out[phase] = path if path.is_absolute() else routing.source.parent / path
    return out


def _card_sources(args: argparse.Namespace, routed: _Routed) -> tuple[tuple[str, str], ...]:
    """``(card_id, resolved card path)`` per distinct card, in ``distinct()`` order: where
    each card came from (flag, --model or routing file). Display/hint only (§S2.5)."""
    resolved = routed.resolved
    from_file = _routing_file_card_paths(routed.routing)
    out: dict[str, str] = {}
    for phase, card in resolved.cards.items():
        if card.id in out:
            continue
        origin = resolved.origin[phase]
        raw: str | Path | None
        if origin == "flag":
            raw = getattr(args, _PHASE_FLAG[phase][0], None)
        elif origin == "model":
            raw = getattr(args, "model", None)
        else:
            raw = from_file.get(phase)
        if raw:
            try:
                out[card.id] = str(Path(raw).resolve())
            except (OSError, ValueError):
                continue
    return tuple(out.items())


def _given_card_flags(args: argparse.Namespace) -> str:
    """The global card flags actually given, quoted, in a stable order (for hints)."""
    parts: list[str] = []
    for attr, flag in (("model", "--model"), *_ROUTING_FLAGS):
        value = getattr(args, attr, None)
        if value:
            parts += [flag, shlex.quote(str(value))]
    return " ".join(parts)


_RESUME_FLAGS_SINGLE = "--model <card.yaml>"  # historic hint (single card: unchanged)


def _resume_flags(args: argparse.Namespace, resolved: ResolvedRouting) -> str:
    """Card flags of the ``campaign resume`` hints of a run/resume: unchanged for a single
    card; for per-phase cards, the flags given (a plain --model would be refused)."""
    return _RESUME_FLAGS_SINGLE if resolved.single else _given_card_flags(args)


def _flags_from_sources(frozen: dict[RoutablePhase, str], uses: list[CardUse]) -> str | None:
    """Card flags that rebuild ``frozen`` from the LAST card use's ``sources`` (hint only):
    ``--model P`` for one card, ``--model-<phase> P`` per phase otherwise; ``None`` if a
    path is unknown."""
    if not uses:
        return None
    sources = dict(uses[-1].sources)
    if any(card not in sources for card in frozen.values()):
        return None
    if len(set(frozen.values())) == 1:
        return f"--model {shlex.quote(sources[frozen['hunt']])}"
    return " ".join(f"{_PHASE_FLAG[phase][1]} {shlex.quote(sources[frozen[phase]])}"
                    for phase in ROUTABLE_PHASES)


def _stored_resume_flags(store: CampaignStore, meta: CampaignMeta) -> str:
    """Card flags of a ``campaign resume`` hint printed by a command without card flags
    (approve/requeue): unchanged for a single-card campaign; for per-phase cards, the paths
    of the last card use (or a ``--routing`` placeholder)."""
    frozen = effective_routing(meta)
    if frozen is None or len(set(frozen.values())) == 1:
        return _RESUME_FLAGS_SINGLE
    try:
        uses = store.card_uses(meta.id)
    except (ValueError, TypeError, KeyError):
        uses = []
    return _flags_from_sources(frozen, uses) or "--routing <routing.yaml>"


def _campaign_scope(target: str, *, view: bool = True) -> Scope | None:
    """A campaign needs an EXPLICIT scope.json (never derived on the fly). ``view=False``
    (``campaign resume --unattended``): loaded directly, the scope view is not written."""
    if not config.scope_path(target).is_file():
        print(
            f"error: a campaign needs an explicit scope: create {config.scope_path(target)}\n"
            f"       (e.g. `bughunter recon {shlex.quote(target)}` derives it, or write it).",
            file=sys.stderr,
        )
        return None
    return _resolve_scope(target, create=False, view=view)


def _campaign_store(target: str) -> CampaignStore | None:
    """The store of an EXISTING campaign (creates nothing: status/review are read-only)."""
    if not (config.target_dir(target) / "campaign.json").is_file():
        print(
            f"error: no campaign for '{target}'. Start one with:\n"
            f"       bughunter --model <card.yaml> campaign run {shlex.quote(target)}",
            file=sys.stderr,
        )
        return None
    return CampaignStore(config.target_dir(target))


_BACKUP_CANDIDATES = 100  # `.bak`, `.bak.1` … `.bak.99` (S2.5-3, §H.3, hyp. 110)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _free_backup_suffix(meta_path: Path, *, now: Callable[[], datetime]) -> str | None:
    """First suffix ``s`` such that NOTHING exists at ``<meta_path>s`` (S2.5-3, §H.3).

    Candidates in order: ``.bak``, ``.bak.1`` … ``.bak.99``, then ``.bak.<UTC
    %Y%m%dT%H%M%SZ>`` (``now`` is read only then); ``None`` when that one exists too.
    ``os.path.lexists``: a dangling symlink counts as existing (``mv`` would replace it).
    Pure query — nothing is ever written, created or renamed. Every suffix is made of
    shell-safe characters only, so it can be appended to an already-quoted path."""
    base = str(meta_path)
    for i in range(_BACKUP_CANDIDATES):
        suffix = ".bak" if i == 0 else f".bak.{i}"
        if not os.path.lexists(base + suffix):
            return suffix
    suffix = ".bak." + now().astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return None if os.path.lexists(base + suffix) else suffix


def _load_campaign(store: CampaignStore, *, writable: bool = False) -> CampaignMeta | None:
    try:
        meta = store.load_meta()
    except (ValueError, TypeError, KeyError) as exc:
        print(f"error: unreadable {store.meta_path}: {exc}", file=sys.stderr)
        # One-line remedy (S2-5): nothing ever overwrites or abandons an unreadable meta.
        # S2.5-3 (§H.3): the suggested target is the first FREE backup name, never an
        # existing one; the suffix is appended to the quoted path (plain `.bak` case is
        # byte-identical to S2-5).
        path = shlex.quote(str(store.meta_path))
        suffix = _free_backup_suffix(store.meta_path, now=_utc_now)
        if suffix is None:
            print("       remedy: move it aside to an unused name, then `campaign run`",
                  file=sys.stderr)
        else:
            print(f"       remedy: move it aside, e.g. `mv {path} {path}{suffix}`, then "
                  "`campaign run`", file=sys.stderr)
        return None
    if meta is None:
        print(f"error: no campaign in {store.meta_path.parent}", file=sys.stderr)
        return None
    if writable and meta.state == "abandoned":
        print(f"error: campaign {meta.id} was abandoned", file=sys.stderr)
        return None
    return meta


def _with_campaign_lock(store: CampaignStore, body: Callable[[], int], *,
                        unattended: bool = False) -> int:
    """Run ``body`` holding ``.campaign.lock``; held elsewhere => exit 13, nothing written.
    ``unattended``: the texts name neither the target nor its directory (S4-10b)."""
    with ExitStack() as stack:
        try:
            stack.enter_context(store.lock())
        except CampaignLocked:
            lock = "the target's campaign lock" if unattended else store.lock_path
            print(
                f"error: another campaign command holds {lock} (exit "
                f"{EXIT_LOCKED}); nothing was written",
                file=sys.stderr,
            )
            return EXIT_LOCKED
        except RuntimeError as exc:  # no POSIX flock on this platform (hyp. 22)
            why = f" ({type(exc).__name__})" if unattended else f": {exc}"
            return _fail(f"campaign mode unavailable{why}", EXIT_USAGE)
        return body()
    raise AssertionError("unreachable")  # pragma: no cover - ExitStack never swallows


@contextmanager
def _quiet_stderr() -> Iterator[None]:
    """Discard what a helper shared with the attended commands prints on stderr (targets, paths,
    card values): the unattended resume says its OWN fixed text instead (S4-10b). Around a
    helper that only reads, never around the engine nor a write; exceptions pass through."""
    with redirect_stderr(io.StringIO()):
        yield


def _shown_id(campaign_id: str) -> str:
    """A campaign id for stderr, unattended: a GENERATED one only (``campaign.json`` is a file
    anyone with a shell can edit)."""
    return generated_id(campaign_id, "cp") or "<unknown>"


class _UnattendedNotes(logging.Formatter):
    """The engine's notes, its campaign id shown as :func:`_shown_id` does."""

    def __init__(self, campaign_id: str) -> None:
        super().__init__("note: %(message)s")
        self._id = campaign_id

    def format(self, record: logging.LogRecord) -> str:
        shown = _shown_id(self._id)
        if shown != self._id and isinstance(record.args, tuple):
            record = logging.makeLogRecord(record.__dict__)
            record.args = tuple(shown if a == self._id else a for a in record.args or ())
        return super().format(record)


@contextmanager
def _engine_notes(formatter: logging.Formatter | None = None) -> Iterator[None]:
    """Surface the engine's log notes (surface failure, torn line, runtime error…) on
    stderr for the duration of a run; stdout keeps only the result summary."""
    logger = logging.getLogger(_CAMPAIGN_LOGGER)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter or logging.Formatter("note: %(message)s"))
    previous = logger.level
    logger.addHandler(handler)
    if logger.getEffectiveLevel() > logging.INFO:
        logger.setLevel(logging.INFO)
    try:
        yield
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous)


def _campaign_verticals(target: str, cfg: CampaignConfig) -> list[Vertical]:
    """Verticals from accounts.json under the FROZEN config flags (csrf only with
    enable_mutation, second-order sqli points only with enable_second_order)."""
    return build_verticals(
        _load_accounts(target), enable_mutation=cfg.enable_mutation,
        enable_timing=cfg.enable_timing, enable_second_order=cfg.enable_second_order,
        families=cfg.families or None,
    )


class _RuntimeBuildError(RuntimeError):
    """A card's provider / token counter / logger could not be built (nothing written)."""


# The EXPECTED ways a card-bound runtime fails to build: the card's token counter is
# unavailable, its chat template unknown, a value refused (card / logger / routing errors are
# ValueErrors), the state dir unwritable. Anything else is a programming error: it propagates
# with its traceback (``_routed_deps`` still closes what it built).
_BUILD_ERRORS: tuple[type[Exception], ...] = (
    TokenizerUnavailable, UnknownTemplateError, ValueError, OSError,
)


def _close_runtime(env: CampaignEnv, http: HttpClient) -> None:
    """Close the HTTP client and every distinct provider of ``env`` (failure path only:
    nothing reached ``_drive_campaign``, which owns them otherwise)."""
    http.close()
    providers = {id(d.provider): d.provider for d in map(env.deps_for, ROUTABLE_PHASES)}
    for provider in providers.values():
        _close_provider(provider)


def _campaign_env(
    target: str, scope: Scope, resolved: ResolvedRouting, cfg: CampaignConfig,
    store: CampaignStore, *, unattended: _Unattended | None = None,
) -> tuple[CampaignEnv, HttpClient, tuple[TrajectoryLogger, ...]]:
    """Assemble the CampaignEnv: one shared runtime (csrf tools only with the frozen
    enable_mutation; ONE guard for admission, recon and every LLM phase; one Memory) and
    one card-bound RuntimeDeps per DISTINCT routed card (§S2.4). A single card builds
    exactly today's objects. Builds everything BEFORE the caller writes anything.
    ``unattended`` (S4-2): the guard gets ITS halt source (stop, windows, hourly cap, token
    meter) and the dispatch check adds the hourly margin and the token budget."""
    max_seconds = config.recon_max_seconds()  # BH38: refused here, not once per asset
    ns = argparse.Namespace(target=target, enable_mutation=cfg.enable_mutation)
    if unattended is not None:
        ns.halts = unattended.halts
    try:
        deps_for, http, loggers = _routed_deps(ns, scope, resolved)
    except _BUILD_ERRORS as exc:  # reported as a usage error, nothing written
        raise _RuntimeBuildError(f"{type(exc).__name__}: {exc}") from exc
    shared = deps_for("hunt")
    guard, memory, recon_ctx = shared.guard, shared.memory, _recon_ctx(target)
    whole = {a.normalized for a in scope.assets}

    def recon(sub: Scope) -> ReconReport:
        if unattended is not None:  # the asset's recon margin: ONCE, never between tools
            unattended.require_headroom(unattended.recon_reserve)
        # The SAME guard instance as env.guard (never rebuilt): one scope authority. BH33 (PLAN
        # §BH33.3): the client and the views of `bughunter recon`.
        own = HttpClient(guard)
        try:
            with own.rate_limit_waiting(1):
                report = run_recon_pipeline(
                    scope=sub, guard=guard, ctx=recon_ctx, memory=memory, http=own,
                    views_dir=config.target_dir(target),
                    merge_views={a.normalized for a in sub.assets} != whole,
                    skip_over_cap=True, max_seconds=max_seconds)
            if report.truncated:  # BH38: names neither the asset nor a host (S4-10b)
                logging.getLogger(_CAMPAIGN_LOGGER).warning(
                    "the recon of an asset was truncated at its time cap: the recon view lists "
                    "what was not reached")
            return report
        finally:
            own.close()
            if own.sent_count:  # even after a failure: the hunt starts on an empty window
                time.sleep(guard.limiter.window_s)

    with ExitStack() as cleanup:
        cleanup.callback(http.close)  # e.g. an accounts.json error below
        verticals = _campaign_verticals(target, cfg)
        cleanup.pop_all()
    if not verticals:
        print(
            "note: no vertical configured in accounts.json (or none selected by --families): "
            "the campaign only runs recon.",
            file=sys.stderr,
        )
    env = CampaignEnv(
        scope=scope, guard=guard, memory=memory, store=store, verticals=verticals,
        deps_for=deps_for, recon=recon, report_dir=store.meta_path.parent / "reports",
        halt_check=(_campaign_halt_check(guard, target) if unattended is None
                    else _unattended_halt_check(guard, unattended, store)),
        llm_check=_halts_of(guard, target).check_llm,   # S4-9c: attended and unattended
    )
    return env, http, loggers


def _campaign_halt_check(guard: ScopeGuard, target: str) -> Callable[[], None]:
    """``CampaignEnv.halt_check`` of ``campaign run|resume`` (S4-1, §S4.4.4): in a campaign
    an out-of-window instant is a HALT (``window_halts``: paused 17, never a burnt attempt,
    also mid-subtask through ``guard.is_halt``); before each dispatch: kill / stop, the time
    window, then a drain request (§S4.4.6 order). The guard is built by
    ``config.build_guard(scope, t)`` unchanged (attended: kill-switch only, no keyword: the
    test seams keep their two-argument signature); only its halt source learns windows."""
    halts = _halts_of(guard, target)
    halts.window_halts = True

    def halt_check() -> None:
        halts.check()
        if not guard.within_window():
            raise Halt("OUTSIDE_WINDOW", "outside authorised hours")
        if halts.stop is not None and halts.stop.drain:
            raise Halt("STOP_REQUESTED", "drain requested")

    return halt_check


@dataclass
class _Unattended:
    """What ``campaign resume --unattended`` adds (S4-2, §S4.4.5/§S4.4.6): its OWN halt source
    (kill-switch, stop flag, windows as halts, the target's hourly cap, the global token
    meter — the same objects as ``halts.hourly``/``halts.meter``) and the runner's reserves."""

    halts: HaltSource
    stop: StopFlag
    hourly: HourlyCap
    meter: TokenMeter
    dispatch_reserve: int      # requests of headroom before a hunt/validate dispatch
    recon_reserve: int         # requests of headroom before an asset's recon dispatch
    reserve_tokens: int        # worst case of ONE call of the campaign's costliest card
    campaign_id: str = ""      # set under the campaign lock
    cost: CostMeter | None = None   # S4-9a: ``halts.cost`` (only under a cost cap)
    reserve_cost: int = 0      # pico-units: worst case of ONE call of the costliest card

    def require_headroom(self, need: int) -> None:
        """``Halt(RATE_CAP)`` unless ``need`` requests fit in the sliding hour (fail closed
        on an unreadable cap)."""
        try:
            room = self.hourly.headroom()
        except (OSError, ValueError):
            raise Halt("RATE_CAP", "hourly cap state unreadable (fail closed)") from None
        if room < need:
            raise Halt("RATE_CAP", "not enough hourly headroom for a dispatch")

    def require_budget(self) -> None:
        """``Halt(TOKEN_BUDGET)`` unless one more worst-case call fits in the global budget."""
        try:
            admitted = self.meter.admit(self.reserve_tokens)
        except (OSError, ValueError):
            raise Halt("TOKEN_BUDGET", "token meter state unreadable (fail closed)") from None
        if not admitted:
            raise Halt("TOKEN_BUDGET", "global token budget reached")

    def require_cost(self) -> None:
        """``Halt(COST_BUDGET)`` unless one more worst-case call fits in the cost cap (S4-9a;
        nothing without one). Reads only: the reservation belongs to each call."""
        if self.cost is None:
            return
        try:
            admitted = self.cost.admit(self.reserve_cost)
        except (OSError, ValueError):
            raise Halt("COST_BUDGET", "cost meter state unreadable (fail closed)") from None
        if not admitted:
            raise Halt("COST_BUDGET", "cost cap reached")


def _untariffed(cap: CostCap, resolved: ResolvedRouting) -> list[str]:
    """Phases whose routed card's calls cannot be counted under ``cap`` (S4-9a): no tariff, or
    one in another currency. A missing tariff is never 0: the resume is refused."""
    bad: list[str] = []
    for phase, card in resolved.cards.items():
        try:
            reserve_cost(card)
        except ValueError:
            bad.append(phase)
            continue
        if card.tariff is None or card.tariff.currency != cap.currency:
            bad.append(phase)
    return bad


def _unattended_clock() -> float:
    """The clock of the unattended caps (a seam: tests freeze it)."""
    return time.time()


def _unattended_halt_check(guard: ScopeGuard, u: _Unattended,
                           store: CampaignStore) -> Callable[[], None]:
    """``CampaignEnv.halt_check`` of an UNATTENDED resume (§S4.4.6 step 5), FROZEN order:
    kill → stop → window → hourly margin (``recon_reserve`` when the engine's next pick is an
    asset's recon — it picks recon first — else ``dispatch_reserve``) → token budget → cost
    cap (S4-9a, when configured) → drain. Runs before the iteration counter moves: a halt here
    consumes nothing."""
    halts = u.halts

    def halt_check() -> None:
        halts.check()
        if not guard.within_window():
            raise Halt("OUTSIDE_WINDOW", "outside authorised hours")
        recon_next = next_pick_is_recon(store.items(u.campaign_id))
        u.require_headroom(u.recon_reserve if recon_next else u.dispatch_reserve)
        u.require_budget()
        u.require_cost()
        if u.stop.drain:
            raise Halt("STOP_REQUESTED", "drain requested")

    return halt_check


def _preflight_recon_next(target: str) -> bool:
    """Read-only peek (no lock, no write): the campaign's next pick is an asset's recon.
    Anything unreadable => ``False`` (step 3 then refuses it under the lock, exit 2)."""
    if not (config.target_dir(target) / "campaign.json").is_file():
        return False
    store = CampaignStore(config.target_dir(target))  # the directory exists: creates nothing
    try:
        meta = store.load_meta()
        return meta is not None and next_pick_is_recon(store.items(meta.id))
    except (ValueError, TypeError, KeyError, OSError):
        return False


def _unattended_preflight(u: _Unattended, scope: Scope, target: str) -> None:
    """§S4.4.6 step 2 — WITHOUT the campaign lock and without writing anything anywhere
    (reads only): kill (14), the runner's budget ``HALT`` (16, S4-3: ``lstat`` only, fail
    closed), LLM stop (19, S4-9c, unless the next pick is an asset's
    recon), window (17), token budget (16), cost cap (20, S4-9a, when
    configured), hourly margin (15) — the ``recon_reserve`` when the next pick is an asset's
    recon (a relaunch that could only halt at its first dispatch never appends a ``CardUse``),
    else ``dispatch_reserve``."""
    u.halts.check()
    if budget_halt_engaged(config.runner_state_root()):  # S4-3 (hyp. 147): right after the kill
        raise Halt("TOKEN_BUDGET", "budget halted: a human releases it with "
                                   "`bughunter runner release --budget`")
    if not _preflight_recon_next(target):   # S4-9c: recon goes on under the LLM stop
        u.halts.check_llm()
    if not ScopeGuard(scope.assets, config.build_policy(scope)).within_window():
        raise Halt("OUTSIDE_WINDOW", "outside authorised hours")
    u.require_budget()
    u.require_cost()
    u.require_headroom(u.recon_reserve if _preflight_recon_next(target)
                       else u.dispatch_reserve)


def _install_unattended_signals(stop: StopFlag) -> Callable[[], None]:
    """SIGTERM => ``stop.request_stop()``, SIGUSR1 => ``stop.request_drain()``: the handlers
    only flip a flag, never raise (hyp. 126); SIGINT is unchanged (KeyboardInterrupt, 130).
    Returns the restorer of the previous handlers."""

    def on_sigterm(signum: int, frame: object) -> None:
        stop.request_stop()

    def on_sigusr1(signum: int, frame: object) -> None:
        stop.request_drain()

    previous = [(signal.SIGTERM, signal.signal(signal.SIGTERM, on_sigterm)),
                (signal.SIGUSR1, signal.signal(signal.SIGUSR1, on_sigusr1))]

    def restore() -> None:
        for sig, handler in reversed(previous):
            signal.signal(sig, signal.SIG_DFL if handler is None else handler)

    return restore


def _card_use(
    meta: CampaignMeta, event: CardUseEvent, resolved: ResolvedRouting,
    loggers: tuple[TrajectoryLogger, ...], sources: tuple[tuple[str, str], ...],
) -> CardUse:
    """The card-use line of THIS execution: routing, the run id of each card's logger."""
    return CardUse(
        campaign_id=meta.id, ts="", event=event, iteration=meta.iterations,
        routing=tuple(resolved.ids().items()),
        run_ids=tuple((lg.model_id, lg.run_id) for lg in loggers), sources=sources,
    )


def _print_campaign_result(target: str, store: CampaignStore, result: CampaignResult,
                           card_flags: str = _RESUME_FLAGS_SINGLE, *,
                           unattended: bool = False) -> None:
    """The result summary (stdout). ``unattended``: that of an ERROR (1) names no target
    (S4-10b); the others are what the operator asked for, unchanged."""
    meta = store.load_meta()
    cid = meta.id if meta is not None else "?"
    cap = meta.config.max_iterations if meta is not None else "?"
    hidden = unattended and result.exit_code == EXIT_ERROR
    t = "<target>" if hidden else shlex.quote(target)
    print(f"campaign {cid} state={result.state} exit={result.exit_code} "
          f"iterations={result.iterations}/{cap}")
    counts = " ".join(f"{k}={v}" for k, v in result.counts.items() if v)
    print(f"  items: {counts or '(none)'}")
    for path in result.report_paths:
        shown = f"<target>/{path.parent.name}/{path.name}" if hidden else path
        print(f"  report (local file, NOT submitted): {shown}")
    code = result.exit_code
    pendings = store.pending_checkpoints(cid) if code == EXIT_CHECKPOINT else []
    if code == EXIT_CHECKPOINT and result.pending_checkpoint and len(pendings) > 1:
        # S4-8 (per_gate): one line per pending checkpoint; each is decided by its own id
        for each in pendings:
            print(f"  checkpoint {each.id} ({each.gate}, {len(each.item_ids)} item(s)) is "
                  "pending")
        print(f"  next: bughunter campaign review {t} <ck_id>")
        print(f"        bughunter campaign approve {t} <ck_id> "
              "--all | --only #1[,#2…] | --reject #n[,…]")
        print(f"        bughunter {card_flags} campaign resume {t}")
    elif code == EXIT_CHECKPOINT and result.pending_checkpoint:
        ck = pendings[0] if pendings else None
        gate = ck.gate if ck is not None else "?"
        n = len(ck.item_ids) if ck is not None else 0
        print(f"  checkpoint {result.pending_checkpoint} ({gate}, {n} item(s)) is pending")
        print(f"  next: bughunter campaign review {t}")
        print(f"        bughunter campaign approve {t} {result.pending_checkpoint} "
              "--all | --only #1[,#2…] | --reject #n[,…]")
        print(f"        bughunter {card_flags} campaign resume {t}")
    elif code == EXIT_NEEDS_HUMAN:
        print(f"  needs_human items wait for you: bughunter campaign status {t}, then "
              f"`campaign requeue {t} <wi_id>` or `campaign discard {t} <wi_id>`")
    elif code == EXIT_CAP:
        print(f"  max_iterations reached: bughunter {card_flags} campaign resume {t} "
              "--extend N")
    elif code == EXIT_ERROR:
        print(f"  runtime error (state is consistent): fix it (LLM endpoint?) then "
              f"`campaign resume {t}`")
    elif code == EXIT_DONE:
        print("  campaign done")
    elif code == EXIT_KILLED:
        print(f"  kill-switch engaged: no further request, model call or recon launch; the "
              f"current item is untouched. "
              f"A human lifts it (`bughunter runner unkill [--target {t}]`), then "
              f"`campaign resume {t}`")
    elif code == EXIT_RATE_CAP:
        print(f"  hourly request cap of this target reached: no attempt lost, the current item "
              f"is untouched; the runner resumes it automatically once the sliding hour frees "
              f"room (or `campaign resume {t}` later)")
    elif code == EXIT_BUDGET:
        print(f"  global token budget reached: no further model call; a human releases it "
              f"(`bughunter runner release --budget`), then `campaign resume {t}`")
    elif code == EXIT_COST:
        print(f"  cost cap reached (or its meter unusable): no further model call; a human "
              f"releases it (`bughunter runner release --budget`), then `campaign resume {t}`")
    elif code == EXIT_LLM_STOP:
        print(f"  LLM stop engaged: no further model call; recon, gates and reports continue, "
              f"the current item is untouched. A human lifts it (`bughunter runner unkill "
              f"--llm [--target {t}]`), then `campaign resume {t}`")
    elif code == EXIT_OUTSIDE_WINDOW:
        print(f"  outside the authorised time window (scope.json time_windows): no attempt "
              f"lost; `campaign resume {t}` at the next opening (the runner waits for it)")
    elif code == EXIT_JOURNAL:
        print(f"  request journal unwritable: no request was sent without its record; fix the "
              f"disk/permissions of the state directory, then `bughunter runner release "
              f"--target {t}` (runner) or `campaign resume {t}`")
    elif code == EXIT_INTERRUPTED:
        print(f"  stopped (stop request, drain or interruption): the state is on disk, the "
              f"current item is untouched; `campaign resume {t}` continues")


def _drive_campaign(
    target: str, env: CampaignEnv, meta: CampaignMeta, http: HttpClient,
    loggers: tuple[TrajectoryLogger, ...], card_flags: str = _RESUME_FLAGS_SINGLE, *,
    unattended: bool = False,
) -> int:
    """run_campaign under the caller's lock, with the HTTP client and EVERY per-card logger
    open (all closed on the way out, exception included). Runtime errors are the engine's
    EXIT_ERROR; an escaping exception (e.g. an admission ValueError) is a programming
    error: it propagates. The engine is never muted."""
    try:
        with ExitStack() as stack:
            stack.enter_context(http)
            for logger in loggers:
                stack.enter_context(logger)
            stack.enter_context(_engine_notes(_UnattendedNotes(meta.id) if unattended else None))
            result = run_campaign(env, meta)
    except KeyboardInterrupt:
        print("interrupted: campaign state is on disk; `campaign resume` continues",
              file=sys.stderr)
        return EXIT_INTERRUPTED
    _print_campaign_result(target, env.store, result, card_flags, unattended=unattended)
    return result.exit_code


def cmd_campaign_run(args: argparse.Namespace) -> int:
    """Start a campaign (config FROZEN here). An unfinished one needs --new (abandons it)."""
    config.load_dotenv()
    cfg = _campaign_config(args)
    if cfg is None:
        return EXIT_USAGE
    routed = _campaign_routing(args)
    if routed is None:
        return EXIT_USAGE
    resolved = routed.resolved
    scope = _campaign_scope(args.target)
    if scope is None:
        return EXIT_USAGE
    store = CampaignStore(config.target_dir(args.target))

    def body() -> int:
        previous = _load_campaign(store) if store.meta_path.exists() else None
        if store.meta_path.exists() and previous is None:
            return EXIT_USAGE
        unfinished = previous is not None and previous.state not in ("done", "abandoned")
        if previous is not None and unfinished and not args.new:
            return _fail(
                f"campaign {previous.id} on '{args.target}' is {previous.state}: "
                f"`campaign resume {shlex.quote(args.target)}` continues it, "
                "`campaign run --new` abandons it and starts over",
                EXIT_USAGE,
            )
        # Every card is built BEFORE the first write: a failure leaves the workspace untouched.
        try:
            env, http, loggers = _campaign_env(args.target, scope, resolved, cfg, store)
        except _RuntimeBuildError as exc:
            return _fail(f"cannot build the model runtime: {exc}", EXIT_USAGE)
        with ExitStack() as cleanup:  # an error before _drive_campaign closes the runtime
            cleanup.callback(_close_runtime, env, http)
            if previous is not None and unfinished:
                store.save_meta(replace(previous, state="abandoned"))
                print(f"campaign {previous.id} abandoned (its items are kept for audit)",
                      file=sys.stderr)
            if resolved.single:
                card = resolved.distinct()[0]
                meta = new_campaign(store, args.target, cfg, card_id=card.id)  # unchanged
                cards = f"model={card.id} {thinking_label(card)}"
            else:
                # card_id = the hunt card (legacy display field); meta.routing is authoritative
                meta = new_campaign(store, args.target, cfg,
                                    card_id=resolved.card_for("hunt").id,
                                    routing=resolved.ids())
                cards = f"routing={_routing_label(resolved)}"
            store.append_card_use(_card_use(meta, "run", resolved, loggers,
                                            _card_sources(args, routed)))
            print(f"campaign {meta.id} target={args.target} {cards} "
                  f"gates={','.join(sorted(cfg.gates)) or 'none'}")
            cleanup.pop_all()
        return _drive_campaign(args.target, env, meta, http, loggers,
                               _resume_flags(args, resolved))

    return _with_campaign_lock(store, body)


def cmd_campaign_resume(args: argparse.Namespace) -> int:
    """Resume the campaign with its FROZEN config; only --extend N may change it."""
    if getattr(args, "unattended", False):
        return _cmd_campaign_resume_unattended(args)
    if getattr(args, "runner_config", None) is not None:
        return _fail("--runner-config is only for `campaign resume --unattended`", EXIT_USAGE)
    config.load_dotenv()
    if args.extend is not None and args.extend < 1:
        return _fail("--extend needs a positive number of iterations", EXIT_USAGE)
    try:
        given = _config_overrides(args)
    except ValueError as exc:
        return _fail(f"resume: {exc}", EXIT_USAGE)
    routed = _campaign_routing(args)
    if routed is None:
        return EXIT_USAGE
    resolved = routed.resolved
    scope = _campaign_scope(args.target)
    if scope is None:
        return EXIT_USAGE
    store = _campaign_store(args.target)
    if store is None:
        return EXIT_USAGE

    def body() -> int:
        meta = _load_campaign(store, writable=True)
        if meta is None:
            return EXIT_USAGE
        drift = _config_drift(meta.config, given)
        if drift:
            return _fail(
                "resume never changes a frozen campaign config (only --extend N): "
                + "; ".join(drift) + ". Start a new campaign with `campaign run --new`.",
                EXIT_USAGE,
            )
        # Frozen routing (§S2.5, replaces hyp. 52): a CHECK, never a source of cards.
        routed_ids = resolved.ids()
        frozen = effective_routing(meta)
        event: CardUseEvent = "resume"
        if frozen is None:
            print(f"note: campaign {meta.id} has no recorded model card; resuming with "
                  f"routing={_ids_label(routed_ids)}", file=sys.stderr)
            if args.reroute:
                event = "reroute"
        elif routed_ids != frozen:
            if not args.reroute:
                return _routing_mismatch(args, store, meta, frozen, routed_ids)
            event = "reroute"
        elif args.reroute:
            print(f"note: routing unchanged ({_ids_label(routed_ids)}); --reroute ignored",
                  file=sys.stderr)
        try:
            env, http, loggers = _campaign_env(args.target, scope, resolved, meta.config, store)
        except _RuntimeBuildError as exc:
            return _fail(f"cannot build the model runtime: {exc}", EXIT_USAGE)
        with ExitStack() as cleanup:  # an error before _drive_campaign closes the runtime
            cleanup.callback(_close_runtime, env, http)
            updated = meta
            if event == "reroute":
                # The ONE admitted routing change (human decision): card_id, config and
                # lead_key_version untouched.
                updated = replace(updated,
                                  routing=_canonical_routing(meta.card_id, routed_ids))
            if args.extend:
                updated = replace(updated, config=replace(
                    meta.config, max_iterations=meta.config.max_iterations + args.extend))
            # Fail-safe order: the card use (a reroute is always COUNTED) before the ONE
            # campaign.json rewrite carrying the reroute and/or the extension.
            store.append_card_use(_card_use(meta, event, resolved, loggers,
                                            _card_sources(args, routed)))
            if updated != meta:
                store.save_meta(updated)
            if event == "reroute":
                print(f"campaign {meta.id} rerouted: routing={_ids_label(routed_ids)} "
                      f"(was {_ids_label(frozen) if frozen else 'none'})", file=sys.stderr)
            if args.extend:
                print(f"max_iterations extended to {updated.config.max_iterations}",
                      file=sys.stderr)
            meta = updated
            cleanup.pop_all()
        return _drive_campaign(args.target, env, meta, http, loggers,
                               _resume_flags(args, resolved))

    return _with_campaign_lock(store, body)


def _cmd_campaign_resume_unattended(args: argparse.Namespace) -> int:
    """``campaign resume <t> --unattended --runner-config <f>`` (S4-2, §S4.4.6, FROZEN order).

    Launched by the runner (usable by hand). It NEVER takes a human decision: no --extend,
    no --reroute, no config flag; the campaign must carry every gate of
    ``UNATTENDED_REQUIRED_GATES``; a pending checkpoint is left to the human (10, nothing
    written). Every refusal and every pre-flight halt writes nothing at all.

    Its stderr goes to journald (S4-10b): fixed texts, closed vocabulary, types, generated ids —
    never a target, a path of a target, a card, a value. The helpers shared with the attended
    commands are muted (:func:`_quiet_stderr`), each followed by ITS fixed text; the detail is
    given by the same command run by hand without ``--unattended``."""
    config.load_dotenv()
    t = shlex.quote(args.target)
    # 1. flags: a human decision is never taken unattended; the target must be configured
    if args.extend is not None or args.reroute:
        return _fail("--unattended never extends nor reroutes a campaign (human decisions: "
                     "`campaign resume <target>` without --unattended); nothing written",
                     EXIT_USAGE)
    try:
        given = _config_overrides(args)
    except ValueError:
        return _fail("--unattended takes no campaign config flag (the config is frozen); nothing "
                     "written", EXIT_USAGE)
    if given:
        return _fail("--unattended takes no campaign config flag (the config is frozen): "
                     + ", ".join(_flag_name(k) for k in sorted(given)) + "; nothing written",
                     EXIT_USAGE)
    try:
        runner_cfg = load_runner_config(resolve_runner_config_path(args.runner_config))
    except RunnerConfigError as exc:
        return _fail(f"{exc}; nothing written", EXIT_USAGE)
    target_cfg = runner_cfg.target(args.target)
    if target_cfg is None:
        return _fail("the given target is not a target of the runner config; nothing written",
                     EXIT_USAGE)
    with _quiet_stderr():
        routed = _campaign_routing(args)
    if routed is None:
        return _fail("the model card(s) or the routing file given are missing or cannot be used; "
                     "nothing written", EXIT_USAGE)
    resolved = routed.resolved
    cap = runner_cfg.budget.cost
    if cap is not None:   # S4-9a: every routed card must be countable, before the pre-flight
        bad = _untariffed(cap, resolved)
        if bad:
            return _fail(
                f"budget.cost_per_24h is set: the model card(s) of {', '.join(bad)} need a "
                "`tariff` in budget.cost_currency (a free model declares an explicit "
                "\"0\"); nothing written", EXIT_USAGE)
    with _quiet_stderr():
        scope = _campaign_scope(args.target, view=False)
    if scope is None:
        return _fail("the target has no usable scope.json (a campaign needs an explicit one); "
                     "nothing written", EXIT_USAGE)
    stop = StopFlag()
    halts = config.unattended_halts(
        args.target, stop=stop, requests_per_hour=target_cfg.requests_per_hour,
        tokens_per_24h=runner_cfg.budget.tokens_per_24h,
        llm_calls_per_24h=runner_cfg.budget.llm_calls_per_24h, clock=_unattended_clock,
        cost=None if cap is None else (cap.cap, cap.currency))
    assert halts.hourly is not None and halts.meter is not None
    unattended = _Unattended(
        halts=halts, stop=stop, hourly=halts.hourly, meter=halts.meter,
        dispatch_reserve=runner_cfg.dispatch_reserve, recon_reserve=runner_cfg.recon_reserve,
        reserve_tokens=max(reserve_tokens(card) for card in resolved.distinct()),
        cost=halts.cost,
        reserve_cost=(0 if cap is None
                      else max(reserve_cost(card) for card in resolved.distinct())))
    # 2. pre-flight: no campaign lock, nothing written anywhere
    try:
        _unattended_preflight(unattended, scope, args.target)
    except Halt as halt:
        print(f"{_halt_message(halt, fixed=True)} — unattended pre-flight; nothing written",
              file=sys.stderr)
        return HALT_EXIT[halt.kind]
    with _quiet_stderr():
        store = _campaign_store(args.target)
    if store is None:
        return _fail("the target has no campaign (a human starts one); nothing written",
                     EXIT_USAGE)

    def body() -> int:
        # 3. under the lock, BEFORE the card-use append
        with _quiet_stderr():
            meta = _load_campaign(store, writable=True)
        if meta is None:
            return _fail("the target's campaign.json is unreadable, or its campaign was "
                         "abandoned; nothing written", EXIT_USAGE)
        missing = sorted(UNATTENDED_REQUIRED_GATES - meta.config.gates)
        if missing:
            return _fail(
                f"campaign {_shown_id(meta.id)} lacks the gate(s) {','.join(missing)}: an "
                "unattended resume needs every human gate "
                f"({','.join(sorted(UNATTENDED_REQUIRED_GATES))}); resume it by hand "
                "(`campaign resume <target>`); nothing written", EXIT_USAGE)
        routed_ids = resolved.ids()
        frozen = effective_routing(meta)
        if frozen is not None and routed_ids != frozen:
            differ = [p for p in ROUTABLE_PHASES if frozen[p] != routed_ids[p]]
            return _fail(
                f"campaign {_shown_id(meta.id)} runs a FROZEN model routing; the card(s) given "
                f"differ for {', '.join(differ)}: resume it by hand (`campaign resume "
                "<target>`); nothing written", EXIT_USAGE)
        if meta.config.gating == "per_gate":
            # S4-8: wait only when nothing outside the pending checkpoints may progress
            # (over-approximation: the engine decides exactly, hyp. 245)
            pendings = store.pending_checkpoints(meta.id)
            waiting = bool(pendings) and not may_progress(store.items(meta.id), pendings)
            pending = pendings[0] if waiting else None
        else:
            pendings = []
            pending = store.pending_checkpoint(meta.id)
        if pending is not None:
            print(f"campaign {meta.id}: checkpoint {pending.id} ({pending.gate}, "
                  f"{len(pending.item_ids)} item(s)) waits for a human; nothing written")
            # S4-8: several pending (per_gate) => review needs an id (like the run summary)
            print(f"  next: bughunter campaign review {t}"
                  + (" <ck_id>" if len(pendings) > 1 else ""))
            return EXIT_CHECKPOINT
        if frozen is None:
            print(f"note: campaign {_shown_id(meta.id)} has no recorded model card; resuming "
                  "with the card(s) given", file=sys.stderr)
        unattended.campaign_id = meta.id
        # 4. signals: SIGTERM => stop, SIGUSR1 => drain (flags only); SIGINT unchanged
        restore = _install_unattended_signals(stop)
        try:
            # 5. the guard, the provider and the dispatch check share the unattended source
            try:
                env, http, loggers = _campaign_env(args.target, scope, resolved, meta.config,
                                                   store, unattended=unattended)
            except _RuntimeBuildError as exc:
                return _fail("cannot build the model runtime "
                             f"({error_kind(exc.__cause__ or exc)})", EXIT_USAGE)
            # 5b. S4-6: the per-request journal (unattended only), opened BEFORE anything is
            # written under bughunter_<t>/ and before any request; unwritable => 18
            journal = RequestJournal(
                request_log_path(config.runner_state_root(), config.safe_target_name(args.target)),
                session=uuid.uuid4().hex, campaign_id=meta.id,
                max_bytes=runner_cfg.logs.requests_max_bytes,
                keep=runner_cfg.logs.requests_keep, clock=_unattended_clock)
            try:
                journal.open(tuple(lg.run_id for lg in loggers))
            except Halt as halt:
                _close_runtime(env, http)
                print(f"{_halt_message(halt, fixed=True)} — the request journal cannot be "
                      "written; nothing written under the target's directory", file=sys.stderr)
                return HALT_EXIT[halt.kind]
            env.guard.audit = journal
            # 6. today's resume path: the card use, then the engine (codes + 14..18)
            with ExitStack() as cleanup:
                cleanup.callback(_close_runtime, env, http)
                store.append_card_use(_card_use(meta, "resume", resolved, loggers,
                                                _card_sources(args, routed)))
                cleanup.pop_all()
            return _drive_campaign(args.target, env, meta, http, loggers, unattended=True)
        finally:
            restore()

    return _with_campaign_lock(store, body, unattended=True)


def _routing_mismatch(
    args: argparse.Namespace, store: CampaignStore, meta: CampaignMeta,
    frozen: dict[RoutablePhase, str], given: dict[RoutablePhase, str],
) -> int:
    """``resume`` with another routing than the frozen one, without ``--reroute``: exit 2,
    nothing written, no provider built; frozen vs given per phase + a command hint."""
    lines = [f"error: campaign {meta.id} runs a FROZEN model routing; the cards given differ "
             "(resume never changes it silently):"]
    for phase in ROUTABLE_PHASES:
        mark = "" if frozen[phase] == given[phase] else "   <- differs"
        lines.append(f"       {phase}: frozen {frozen[phase]}, given {given[phase]}{mark}")
    try:
        uses = store.card_uses(meta.id)
    except (ValueError, TypeError, KeyError):
        uses = []
    flags = _flags_from_sources(frozen, uses)
    t = shlex.quote(args.target)
    if flags is not None:
        lines.append(f"       resume with the frozen cards: bughunter {flags} campaign resume {t}")
    else:
        lines.append("       resume with the cards whose ids are frozen above")
    lines.append("       or accept the new routing (human decision, recorded): add --reroute")
    print("\n".join(lines), file=sys.stderr)
    return EXIT_USAGE


def _status_payload(store: CampaignStore, meta: CampaignMeta,
                    uses: list[CardUse]) -> dict[str, Any]:
    items = store.items(meta.id)
    counts: dict[str, int] = {}
    for item in items:
        counts[item.status] = counts.get(item.status, 0) + 1
    pendings = store.pending_checkpoints(meta.id)
    pending = pendings[0] if pendings else None   # S4-8: the smallest id (unchanged otherwise)
    payload: dict[str, Any] = {
        "campaign_id": meta.id, "target": redact_observation_text(meta.target),
        "state": meta.state,
        "last_exit": meta.last_exit, "iterations": meta.iterations,
        "max_iterations": meta.config.max_iterations, "card_id": meta.card_id,
        "config": meta.config.to_record(), "counts": dict(sorted(counts.items())),
        "needs_human": [i.id for i in items if i.status == "needs_human"],
        # v1.13 (§S1.5.3): why each needs_human item stopped, and every item (any status)
        # whose LAST attempt ran out of ReAct steps.
        "needs_human_reasons": {i.id: (i.last.reason if i.last is not None else None)
                                for i in items if i.status == "needs_human"},
        "step_budget": [i.id for i in items
                        if i.last is not None and i.last.reason in STEP_BUDGET_REASONS],
        # S2-6 (§S2.7): every item whose LAST attempt had all its tool calls scope-refused.
        "scope_refused": [i.id for i in items
                          if i.last is not None and i.last.reason in SCOPE_REFUSED_REASONS],
        # S2.5-2 (§H.2(e)): every item whose LAST attempt was refused after requests were sent.
        "partial_refused": [i.id for i in items
                            if i.last is not None and i.last.reason in PARTIAL_REFUSED_REASONS],
        "dropped": len(store.dropped(meta.id)),
        "pending_checkpoint": None if pending is None else {
            "id": pending.id, "gate": pending.gate, "items": len(pending.item_ids),
        },
        "reports": list(meta.reports), "lead_key_version": meta.lead_key_version,
        # S2-3 (§S2.5): the EFFECTIVE routing (null: no card recorded) + card-use history
        "routing": effective_routing(meta), "card_uses": len(uses),
        "reroutes": sum(1 for u in uses if u.event == "reroute"),
    }
    if meta.config.gating == "per_gate":  # S4-8: the key exists only for a per_gate campaign
        payload["pending_checkpoints"] = [
            {"id": c.id, "gate": c.gate, "items": len(c.item_ids)} for c in pendings]
    return payload


def _print_tokens(totals: dict[str, dict[str, int]], malformed: int) -> None:
    """``status --tokens`` text: one line per card, then what the numbers are."""
    for card_id, t in totals.items():
        print(f"  tokens: {card_id} prompt={t['prompt']} completion={t['completion']} "
              f"steps={t['steps']}")
    if not totals:
        print("  tokens: (no card use recorded)")
    print("  tokens: server-reported usage (0 when the server omits it)")
    if malformed:
        print(f"  tokens: {malformed} malformed trajectory line(s) not counted")


# `campaign status`: why the last run stopped, from `last_exit` (S4-2, §S4.4.10; the
# campaign state stays `paused`, hyp. 125).
_HALT_MOTIVES: dict[int, str] = {
    EXIT_KILLED: "kill-switch (KILL_SWITCH, exit 14) — a human lifts it: "
                 "`bughunter runner unkill`",
    EXIT_RATE_CAP: "hourly request cap (RATE_CAP, exit 15) — resumes once the sliding hour "
                   "frees room",
    EXIT_BUDGET: "global token budget (TOKEN_BUDGET, exit 16) — a human releases it: "
                 "`bughunter runner release --budget`",
    EXIT_COST: "cost cap (COST_BUDGET, exit 20) — a human releases it: "
               "`bughunter runner release --budget`",
    EXIT_LLM_STOP: "LLM stop (LLM_STOP, exit 19) — a human lifts it: "
                   "`bughunter runner unkill --llm`",
    EXIT_OUTSIDE_WINDOW: "outside the authorised time window (OUTSIDE_WINDOW, exit 17) — "
                         "resumes at the next opening",
    EXIT_JOURNAL: "request journal unwritable (JOURNAL_UNAVAILABLE, exit 18) — fix the state "
                  "directory, then `bughunter runner release --target <t>`",
    EXIT_INTERRUPTED: "stop request or interruption (STOP_REQUESTED, exit 130)",
}


def cmd_campaign_status(args: argparse.Namespace) -> int:
    """Read-only summary (no lock, no model, no network): works during a running campaign.
    ``--tokens`` (S2-4, §S2.6) adds the per-card server-reported usage of THIS campaign's
    trajectory run ids; without it nothing more is read and the output is unchanged."""
    store = _campaign_store(args.target)
    if store is None:
        return EXIT_USAGE
    meta = _load_campaign(store)
    if meta is None:
        return EXIT_USAGE
    try:
        uses = store.card_uses(meta.id)
    except (ValueError, TypeError, KeyError) as exc:
        return _fail(f"unreadable {store.cards_path}: {exc}", EXIT_USAGE)
    payload = _status_payload(store, meta, uses)
    if args.tokens:
        traj = config.trajectories_path(args.target)
        try:
            usage = read_token_usage(uses, traj)
        except OSError as exc:
            return _fail(f"unreadable {traj}: {exc}", EXIT_USAGE)
        payload["tokens"] = {cid: t.to_record() for cid, t in usage.totals.items()}
        payload["tokens_malformed"] = usage.malformed
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2))
        return EXIT_DONE
    cfg = meta.config
    routing = payload["routing"]
    if routing is not None and len(set(routing.values())) > 1:
        cards = f"routing={_ids_label(routing)}"
    else:  # single card: the historic line (the effective id)
        cards = f"model={(next(iter(routing.values())) if routing else '') or '-'}"
    print(f"campaign {meta.id} target={redact_observation_text(meta.target)} "
          f"state={meta.state} last_exit={meta.last_exit} "
          f"iterations={meta.iterations}/{cfg.max_iterations} {cards}")
    if payload["reroutes"]:
        print(f"  reroutes: {payload['reroutes']}")
    motive = _HALT_MOTIVES.get(meta.last_exit) if meta.last_exit is not None else None
    if motive is not None:
        print(f"  last stop: {motive}")
    print(f"  gates={','.join(sorted(cfg.gates)) or 'none'} "
          f"families={','.join(cfg.families) or 'all configured'} "
          f"max_attempts={cfg.max_attempts} mutation={'on' if cfg.enable_mutation else 'off'} "
          f"timing={'on' if cfg.enable_timing else 'off'} "
          f"second_order={'on' if cfg.enable_second_order else 'off'} "
          f"lead_keys=v{meta.lead_key_version}")
    counts = " ".join(f"{k}={v}" for k, v in payload["counts"].items())
    print(f"  items: {counts or '(none)'}  dropped: {payload['dropped']}")
    for item_id in payload["needs_human"]:
        reason = payload["needs_human_reasons"].get(item_id)
        suffix = f" ({reason})" if reason else ""
        if reason in STEP_BUDGET_REASONS:
            suffix += f" — step budget reached (max_steps={cfg.max_steps})"
        if reason in SCOPE_REFUSED_REASONS:
            suffix += " — scope refused (every tool call was denied by the scope guard)"
        if reason in PARTIAL_REFUSED_REASONS:
            suffix += " — partial: requests sent before a refusal"
        print(f"  needs_human: {item_id}{suffix}")
    if payload["step_budget"]:
        print(f"  step budget reached: {len(payload['step_budget'])} item(s)")
    pending = payload["pending_checkpoint"]
    for entry in payload.get("pending_checkpoints", [pending] if pending is not None else []):
        review = shlex.quote(args.target) + (
            f" {entry['id']}" if len(payload.get("pending_checkpoints", ())) > 1 else "")
        print(f"  pending checkpoint: {entry['id']} ({entry['gate']}, "
              f"{entry['items']} item(s)) — bughunter campaign review {review}")
    for rel in meta.reports:
        print(f"  report: {store.meta_path.parent / rel}")
    if args.tokens:
        _print_tokens(payload["tokens"], payload["tokens_malformed"])
    return EXIT_DONE


def _find_checkpoint(store: CampaignStore, meta: CampaignMeta, ck_id: str) -> Checkpoint | None:
    return next((c for c in store.checkpoints(meta.id) if c.id == ck_id), None)


def cmd_campaign_review(args: argparse.Namespace) -> int:
    """Render a checkpoint for human review (read-only; scrubbed; never raw evidence)."""
    store = _campaign_store(args.target)
    if store is None:
        return EXIT_USAGE
    meta = _load_campaign(store)
    if meta is None:
        return EXIT_USAGE
    if args.checkpoint:
        ck = _find_checkpoint(store, meta, args.checkpoint)
        if ck is None:
            return _fail(f"unknown checkpoint {args.checkpoint} for campaign {meta.id}",
                         EXIT_USAGE)
    else:
        pendings = store.pending_checkpoints(meta.id)
        if len(pendings) > 1:  # S4-8 (per_gate): never pick one silently
            return _fail(
                f"several checkpoints are pending ({', '.join(c.id for c in pendings)}): "
                f"pass one — bughunter campaign review {shlex.quote(args.target)} <ck_id>",
                EXIT_USAGE)
        ck = pendings[0] if pendings else None
        if ck is None:
            if args.json:
                print(json.dumps({"checkpoint": None}))
            else:
                print(f"no pending checkpoint (campaign {meta.id} state={meta.state})")
            return EXIT_DONE
    print(render_review(ck, store.items(meta.id), _memory(args.target), as_json=args.json))
    if not args.json and ck.state == "pending":
        t = shlex.quote(args.target)
        print(f"decide: bughunter campaign approve {t} {ck.id} --all | --only #1[,#2…] | "
              f"--reject #n[,…]   (or: bughunter campaign reject {t} {ck.id})")
    return EXIT_DONE



def _not_approvable(
    store: CampaignStore, meta: CampaignMeta, ck: Checkpoint, *, mode: str,
    chosen: list[str] | Literal["all"],
) -> list[str]:
    """Items this decision would APPROVE that are no longer approvable (status outside
    to_recon/to_hunt/to_validate, or already approved), described for the user. A
    before_report decision transitions nothing, so it has none."""
    if ck.gate == "before_report":
        return []
    picked = list(ck.item_ids) if chosen == "all" else chosen
    approved = picked if mode == "approve" else [i for i in ck.item_ids if i not in picked]
    current = {i.id: i for i in store.items(meta.id)}
    out: list[str] = []
    for item_id in approved:
        item = current.get(item_id)
        if item is None:
            out.append(f"{item_id} (unknown)")
        elif item.status not in _APPROVABLE or item.approved_by is not None:
            out.append(f"{item_id} ({item.status}"
                       f"{', approved' if item.approved_by is not None else ''})")
    return out


def _campaign_decide(
    args: argparse.Namespace, *, mode: str, tokens: list[str] | None
) -> int:
    """approve/reject: decide ONE pending checkpoint under the lock (all-or-nothing)."""
    store = _campaign_store(args.target)
    if store is None:
        return EXIT_USAGE

    def body() -> int:
        meta = _load_campaign(store, writable=True)
        if meta is None:
            return EXIT_USAGE
        ck = _find_checkpoint(store, meta, args.checkpoint)
        if ck is None:
            return _fail(f"unknown checkpoint {args.checkpoint} for campaign {meta.id}",
                         EXIT_USAGE)
        if ck.state != "pending":
            return _fail(f"checkpoint {ck.id} is already decided", EXIT_USAGE)
        chosen: list[str] | Literal["all"] = "all"
        if tokens is not None:
            try:
                chosen = resolve_selector(ck, tokens)
            except ValueError as exc:  # unknown / out-of-range selector: nothing decided
                return _fail(f"{exc}", EXIT_USAGE)
        ineligible = _not_approvable(store, meta, ck, mode=mode, chosen=chosen)
        if ineligible:
            return _fail(
                f"checkpoint {ck.id}: cannot approve {', '.join(ineligible)} (no longer "
                "awaiting approval, e.g. discarded meanwhile); nothing was decided — "
                "use --only/--reject to leave them out, or `campaign reject`",
                EXIT_USAGE,
            )
        # Past a valid selection, an error inside decide (illegal transition, store refusal)
        # is NOT a usage error: it propagates (decide computes every update before its
        # first write, so such a failure normally leaves the files untouched).
        if mode == "approve":
            decided = decide(store, meta, ck.id, approve=chosen, note=args.note)
        else:
            decided = decide(store, meta, ck.id, reject=chosen, note=args.note)
        print(f"checkpoint {decided.id} ({decided.gate}) decided: "
              f"approved={len(decided.approved_ids)} rejected={len(decided.rejected_ids)}")
        print(f"next: bughunter {_stored_resume_flags(store, meta)} campaign resume "
              f"{shlex.quote(args.target)}")
        return EXIT_DONE

    return _with_campaign_lock(store, body)


def cmd_campaign_approve(args: argparse.Namespace) -> int:
    """Approve the selection (--all | --only SEL | --reject SEL: the complement is approved)."""
    tokens: list[str] | None = None
    if not args.all:
        flag, raw = ("--only", args.only) if args.only is not None else ("--reject", args.reject)
        try:
            tokens = _split_csv(raw, flag)
        except ValueError as exc:  # empty selection list
            return _fail(str(exc), EXIT_USAGE)
    return _campaign_decide(args, mode="reject" if args.reject is not None else "approve",
                            tokens=tokens)


def cmd_campaign_reject(args: argparse.Namespace) -> int:
    """Reject every item of a pending checkpoint."""
    return _campaign_decide(args, mode="reject", tokens=None)


def cmd_campaign_requeue(args: argparse.Namespace) -> int:
    """HUMAN_REQUEUE a needs_human item (its scope is re-checked first)."""
    store = _campaign_store(args.target)
    if store is None:
        return EXIT_USAGE
    scope = _campaign_scope(args.target)
    if scope is None:
        return EXIT_USAGE

    def body() -> int:
        meta = _load_campaign(store, writable=True)
        if meta is None:
            return EXIT_USAGE
        guard = config.build_guard(scope, args.target)
        memory = _memory(args.target)
        verticals = _campaign_verticals(args.target, meta.config)
        try:
            item = requeue(store, meta, guard, memory, verticals, args.item, note=args.note)
        except ValueError as exc:
            return _fail(f"requeue refused: {exc}", EXIT_USAGE)
        print(f"{item.id} requeued -> {item.status} (attempts reset)")
        print(f"next: bughunter {_stored_resume_flags(store, meta)} campaign resume "
              f"{shlex.quote(args.target)}")
        return EXIT_DONE

    return _with_campaign_lock(store, body)


def cmd_campaign_discard(args: argparse.Namespace) -> int:
    """HUMAN_DISCARD one or more items (all validated before any write)."""
    try:
        ids = _split_csv(args.items, "discard")
    except ValueError as exc:
        return _fail(str(exc), EXIT_USAGE)
    store = _campaign_store(args.target)
    if store is None:
        return EXIT_USAGE

    def body() -> int:
        meta = _load_campaign(store, writable=True)
        if meta is None:
            return EXIT_USAGE
        try:
            items = discard(store, meta, ids, note=args.note)
        except ValueError as exc:
            return _fail(f"discard refused: {exc}", EXIT_USAGE)
        for item in items:
            print(f"{item.id} -> {item.status}")
        return EXIT_DONE

    return _with_campaign_lock(store, body)


def _report_requested(path: Path) -> list[str]:
    """Ordered ``requested_ids`` of a written JSON report ([] if missing/unreadable)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    ids = data.get("requested_ids") if isinstance(data, dict) else None
    return [i for i in ids if isinstance(i, str)] if isinstance(ids, list) else []


def cmd_campaign_report(args: argparse.Namespace) -> int:
    """(Re)write the latest approved local report under bughunter_<t>/reports. Sends nothing."""
    store = _campaign_store(args.target)
    if store is None:
        return EXIT_USAGE

    def body() -> int:
        meta = _load_campaign(store, writable=True)
        if meta is None:
            return EXIT_USAGE
        base = store.meta_path.parent
        written = [r for r in meta.reports if r.endswith(".md")]
        reported = {i for r in meta.reports if r.endswith(".json")
                    for i in _report_requested(base / r)}
        approved = [c for c in store.checkpoints(meta.id)
                    if c.gate == "before_report" and c.state == "decided" and c.approved_ids]
        if approved and not set(approved[-1].approved_ids) <= reported:
            seq, ids = len(written) + 1, list(approved[-1].approved_ids)   # not written yet
        elif written:
            seq = len(written)                                             # rewrite in place
            ids = _report_requested(base / (written[-1][: -len(".md")] + ".json"))
            if not ids and approved:
                ids = list(approved[-1].approved_ids)
        else:
            ids = []
        if not ids:
            return _fail(
                f"no approved report for campaign {meta.id} yet (approve a before_report "
                "checkpoint, or resume a campaign without that gate)", EXIT_USAGE)
        md, js = write_report(_memory(args.target), store, meta, ids,
                              out_dir=base / "reports", seq=seq)
        rels = tuple(p.resolve().relative_to(base.resolve()).as_posix() for p in (md, js))
        added = tuple(r for r in rels if r not in meta.reports)
        if added:
            store.save_meta(replace(meta, reports=(*meta.reports, *added)))
        print(f"report (local files, NOT submitted — review and submit manually): {md}")
        print(f"                                                                  {js}")
        return EXIT_DONE

    return _with_campaign_lock(store, body)


def _add_campaign_parser(sub: Any, add_target: Callable[[argparse.ArgumentParser], None]) -> None:
    p_campaign = sub.add_parser(
        "campaign",
        help="semi-autonomous campaign behind human checkpoints (never submits anything)",
        description="Semi-autonomous campaign: recon -> leads -> hunt/validate with feedback, "
        "paused at human checkpoints. Reports are LOCAL files; nothing is ever submitted.",
    )
    csub = p_campaign.add_subparsers(dest="campaign_command", required=True)

    def add_config_flags(p: argparse.ArgumentParser, *, hidden: bool) -> None:
        def h(text: str) -> str:
            return argparse.SUPPRESS if hidden else text

        p.add_argument("--gates", default=None, help=h(
            f"human checkpoints, comma list or 'none' (default: {_GATES_DEFAULT})"))
        p.add_argument("--max-attempts", type=int, default=None, dest="max_attempts",
                       help=h("failed attempts per lead before it is exhausted "
                              "(default 2, at most 10)"))
        p.add_argument("--max-iterations", type=int, default=None, dest="max_iterations",
                       help=h("dispatches over the campaign's life (default 200)"))
        p.add_argument("--max-items", type=int, default=None, dest="max_items",
                       help=h("work items admitted at most (default 500)"))
        p.add_argument("--families", default=None,
                       help=h("comma list (idor,cmdi,xss,sqli,ssti,open_redirect,cors,"
                              "path_traversal,nosqli,jwt,csrf); default: all configured"))
        p.add_argument("--no-surface", action="store_const", const=False, default=None,
                       dest="surface", help=h("skip the LLM surface ranking"))
        p.add_argument("--skip-recon", action="store_const", const=True, default=None,
                       dest="skip_recon", help=h("no recon: leads from accounts.json only"))
        p.add_argument("--retest", action="store_const", const=True, default=None,
                       help=h("also re-enqueue leads already tested"))
        p.add_argument("--max-steps", type=int, default=None, dest="max_steps",
                       help=h(f"ReAct steps per hunt/validate subtask (default 6, at most "
                              f"{MAX_STEPS_CAP}); running out without a probe result counts "
                              "as a failed attempt (reason STEP_BUDGET)"))
        p.add_argument("--enable-mutation", action="store_const", const=True, default=None,
                       dest="enable_mutation",
                       help=h("enable MUTATING verticals (csrf); requires the before_hunt gate"))
        p.add_argument("--enable-timing", action="store_const", const=True, default=None,
                       dest="enable_timing", help=h("enable the SQLi time-based signal"))
        p.add_argument("--enable-second-order", action="store_const", const=True, default=None,
                       dest="enable_second_order",
                       help=h("enable SQLi second-order points (setter WRITES server state); "
                              "requires the before_hunt gate"))
        p.add_argument("--gating", choices=GATINGS, default=None,
                       help=h("checkpoint scope: 'campaign' (default: one pending checkpoint "
                              "pauses the whole campaign) or 'per_gate' (at most one pending "
                              "per gate; approved work keeps running meanwhile)"))

    p_run = csub.add_parser("run", help="start a campaign (config frozen here; needs --model)")
    add_target(p_run)
    add_config_flags(p_run, hidden=False)
    p_run.add_argument("--new", action="store_true",
                       help="abandon an unfinished campaign on this target and start over")
    p_run.set_defaults(func=cmd_campaign_run)

    p_resume = csub.add_parser(
        "resume", help="resume with the frozen config (needs --model); only --extend N",
        description="Resume the campaign with its FROZEN config and model routing. Any config "
        "flag that differs from it is refused (exit 2); --extend N adds N to max_iterations; "
        "other model cards than the frozen ones need --reroute (exit 2 otherwise).",
    )
    add_target(p_resume)
    p_resume.add_argument("--extend", type=int, default=None,
                          help="add N iterations to max_iterations (human decision)")
    p_resume.add_argument("--reroute", action="store_true",
                          help="accept model cards that differ from the campaign's frozen "
                               "routing (human decision, recorded in campaign_cards.jsonl)")
    p_resume.add_argument(
        "--unattended", action="store_true",
        help="unattended mode (launched by the runner): never extends, reroutes or approves; "
             "needs every human gate; per-target hourly cap, global token budget and time "
             "windows halt it (exit 15/16/17)")
    p_resume.add_argument(
        "--runner-config", default=None, dest="runner_config",
        help="runner config YAML of --unattended (else $BUGHUNTER_RUNNER_CONFIG)")
    add_config_flags(p_resume, hidden=True)
    p_resume.set_defaults(func=cmd_campaign_resume)

    p_cstatus = csub.add_parser("status", help="campaign summary (read-only, no model)")
    add_target(p_cstatus)
    p_cstatus.add_argument("--json", action="store_true", help="machine-readable JSON")
    p_cstatus.add_argument(
        "--tokens", action="store_true",
        help="per-card server-reported token usage of this campaign (from its trajectories; "
             "no price table)",
    )
    p_cstatus.set_defaults(func=cmd_campaign_status)

    p_review = csub.add_parser("review", help="show a checkpoint (default: the pending one)")
    add_target(p_review)
    p_review.add_argument("checkpoint", nargs="?", default=None, help="ck_… id")
    p_review.add_argument("--json", action="store_true", help="machine-readable JSON")
    p_review.set_defaults(func=cmd_campaign_review)

    p_approve = csub.add_parser("approve", help="decide a pending checkpoint")
    add_target(p_approve)
    p_approve.add_argument("checkpoint", help="ck_… id")
    choice = p_approve.add_mutually_exclusive_group(required=True)
    choice.add_argument("--all", action="store_true", help="approve every item")
    choice.add_argument("--only", default=None,
                        help="approve only these (#n or wi_… ids, comma list); reject the rest")
    choice.add_argument("--reject", default=None,
                        help="reject these (#n or wi_… ids, comma list); approve the rest")
    p_approve.add_argument("--note", default="", help="human note (scrubbed, capped)")
    p_approve.set_defaults(func=cmd_campaign_approve)

    p_reject = csub.add_parser("reject", help="reject every item of a pending checkpoint")
    add_target(p_reject)
    p_reject.add_argument("checkpoint", help="ck_… id")
    p_reject.add_argument("--note", default="", help="human note (scrubbed, capped)")
    p_reject.set_defaults(func=cmd_campaign_reject)

    p_requeue = csub.add_parser("requeue", help="requeue a needs_human item")
    add_target(p_requeue)
    p_requeue.add_argument("item", help="wi_… id")
    p_requeue.add_argument("--note", default="", help="human note (scrubbed, capped)")
    p_requeue.set_defaults(func=cmd_campaign_requeue)

    p_discard = csub.add_parser("discard", help="discard work items")
    add_target(p_discard)
    p_discard.add_argument("items", help="wi_… id(s), comma list")
    p_discard.add_argument("--note", default="", help="human note (scrubbed, capped)")
    p_discard.set_defaults(func=cmd_campaign_discard)

    p_creport = csub.add_parser(
        "report", help="(re)write the latest approved LOCAL report; never sends anything")
    add_target(p_creport)
    p_creport.set_defaults(func=cmd_campaign_report)


# --- runner: kill-switch (S4-1, PLAN §S4.4.3 / §S4.4.10) --------------------------------

KILL_REASON_MAX_CHARS = 200


def _kill_paths(args: argparse.Namespace) -> tuple[Path, ...]:
    """``--target``: ``bughunter_<t>/KILL``; global: ``<runner_state_root>/.runner/KILL`` AND,
    when set, ``$BUGHUNTER_KILL_FILE`` (A2: both are engaged / lifted together). ``--llm``
    (S4-9c): the LLM-stop flags of the same places INSTEAD (``KILL_LLM``,
    ``$BUGHUNTER_LLM_KILL_FILE``) — never both sets."""
    if args.llm:
        if args.target is not None:
            return (target_llm_kill_path(config.target_dir(args.target)),)
        return global_llm_kill_paths(config.runner_state_root())
    if args.target is not None:
        return (target_kill_path(config.target_dir(args.target)),)
    return global_kill_paths(config.runner_state_root())


def _kill_noun(args: argparse.Namespace) -> str:
    return "LLM stop" if args.llm else "kill-switch"


_FLAG_ALIAS = ("it is another stop's flag (check $BUGHUNTER_KILL_FILE and "
               "$BUGHUNTER_LLM_KILL_FILE)")


_DOTENV_IGNORED = (
    "warning: .env cannot be used and was ignored: a process whose state root or kill variable "
    "comes from .env may not read the flag(s) above; run this command again from another "
    "directory with the runner's BUGHUNTER_STATE_DIR (absolute) and kill variables set in the "
    "environment, or stop the runner service")
_DOTENV_REFUSED = (
    ".env cannot be used: nothing was lifted; fix .env, or run this command from another "
    "directory with the runner's environment, or remove the flag by hand")


def _display(messages: list[tuple[bool, str]]) -> bool:
    """Print every ``(on stderr, text)``, in order; ``False`` when one could not be printed —
    the others still are (S4-10d)."""
    shown = True
    for on_stderr, text in messages:
        try:
            print(text, file=sys.stderr if on_stderr else sys.stdout)
        except Exception:  # full, closed, unencodable: never undoes what was done
            shown = False
    return shown


def cmd_runner_kill(args: argparse.Namespace) -> int:
    """Engage the kill-switch — or, with ``--llm``, the LLM stop (S4-9c) — (global, or one
    target): atomic and idempotent. An existing
    flag of any kind (file, directory, link) is left exactly as it is; one that cannot be READ is
    not an existing one: the write is tried, a failure is exit 1 (hyp. 328). A target without a
    ``scope.json`` is still killed (fail safe), with a warning (A3). Never blocked: only the
    variable's EXTRA path is skipped (exit 1) when it is another stop's flag (v1.25.7).

    S4-10d (§S4.19.9): EVERY path is attempted, each on its own, before anything is printed,
    whatever ``.env``, the reason or the output are. An unusable ``.env`` is ignored as a whole
    (the process environment, else the defaults, give the paths): warning last, exit 1. Exit 1
    too when a path failed or a message could not be printed."""
    loaded = config.try_load_dotenv()  # the same BUGHUNTER_STATE_DIR / … as a run
    noun = _kill_noun(args)
    try:
        reason = redact_observation_text(args.reason or "")[:KILL_REASON_MAX_CHARS]
    except Exception:  # never the raw one
        reason = ""
    body = json.dumps({"ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "reason": reason}, sort_keys=True) + "\n"
    said: list[tuple[bool, str]] = []  # (on stderr, text): printed after the LAST attempt
    failed = False
    for n, path in enumerate(_kill_paths(args)):
        label = flag_label(path, state_root=config.runner_state_root(),
                           llm=args.llm)  # never raises
        try:
            if n and (flag_alias(path, state_root=config.runner_state_root(), llm=args.llm)
                      or flag_alias(path, state_root=config.workspace_root(), llm=args.llm)):
                failed = True
                said.append((True, f"error: cannot engage the {noun} at {label}: {_FLAG_ALIAS}"))
                continue
            try:
                os.lstat(path)
                engaged = True
            except OSError:
                # absent, or unreadable HERE: another user may see no flag (hyp. 328) => write
                engaged = False
        except Exception as exc:  # THIS path's failure (a RecursionError too), never the next's
            failed = True
            said.append((True, f"error: cannot engage the {noun} at {label} "
                               f"({error_kind(exc)})"))
            continue
        if engaged:
            said.append((False, f"{noun} already engaged: {path}"))
            continue
        try:
            tmp = path.with_name(f".{path.name}.tmp")  # the one atomic_write_text opens
            try:
                mode = os.stat(tmp).st_mode
            except OSError:
                mode = stat.S_IFREG  # absent, dangling…: the write itself decides, as before
            if not stat.S_ISREG(mode):  # a FIFO would wait for ever, a device swallow the flag
                failed = True
                said.append((True, f"error: cannot engage the {noun} at {label}: its temporary "
                                   "file exists and is not a regular file"))
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(path, body)
        except Exception as exc:
            failed = True
            try:
                os.lstat(path)  # replaced, then the directory fsync failed (A4)
            except Exception:
                said.append((True, f"error: cannot engage the {noun} at {label} "
                                   f"({error_kind(exc)})"))
                continue
            said.append((True, f"error: {noun} flag engaged at {label}, but the directory fsync "
                               f"failed ({error_kind(exc)}): it may not survive a power loss"))
            continue
        said.append((False, f"{noun} engaged: {path}"))
    if args.target is not None:
        try:
            scoped = config.scope_path(args.target).exists()
        except Exception:
            scoped = False
        if not scoped:
            said.insert(0, (True, "warning: no scope.json for the given target: is it the right "
                                  f"target name? engaging its {noun} anyway"))
    if loaded and not failed and args.llm:
        said.append((False, "  every bughunter process stops before its next model call (exit "
                            "19); recon, gates and reports continue; lift it with `bughunter "
                            "runner unkill --llm"
                            + (f" --target {shlex.quote(args.target)}`"
                               if args.target is not None else "`")))
    elif loaded and not failed:
        said.append((False, "  every bughunter process stops before its next request, model "
                            "call or recon launch (exit 14); lift it with `bughunter runner "
                            "unkill"
                            + (f" --target {shlex.quote(args.target)}`"
                               if args.target is not None else "`")))
    if not loaded:
        said.append((True, _DOTENV_IGNORED))
    shown = _display(said)
    return EXIT_DONE if loaded and not failed and shown else EXIT_ERROR


def cmd_runner_unkill(args: argparse.Namespace) -> int:
    """Lift the kill-switch (or ``--llm``: the LLM stop) — HUMAN only: the ONLY code that
    removes a kill path (I63, I103). One path that is another stop's flag => 2, NOTHING
    touched (v1.25.7). An unusable ``.env`` => 2 before anything is even looked at (S4-10d: a
    lift at the wrong place would disarm a stop)."""
    if not config.try_load_dotenv():
        return _fail(_DOTENV_REFUSED, EXIT_USAGE)
    noun = _kill_noun(args)
    code = EXIT_DONE
    paths = _kill_paths(args)
    for path in paths:
        if (flag_alias(path, state_root=config.runner_state_root(), llm=args.llm)
                or flag_alias(path, state_root=config.workspace_root(), llm=args.llm)):
            label = flag_label(path, state_root=config.runner_state_root(), llm=args.llm)
            return _fail(f"cannot lift the {noun} at {label}: {_FLAG_ALIAS}; nothing was lifted: "
                         "fix the variable, or remove the flag by hand", EXIT_USAGE)
    for path in paths:
        label = flag_label(path, state_root=config.runner_state_root(), llm=args.llm)
        try:
            mode = os.lstat(path).st_mode
        except (FileNotFoundError, NotADirectoryError):
            print(f"{noun} not engaged: {path}")
            continue
        except OSError as exc:
            code = _fail(f"cannot inspect the {noun} at {label} ({error_kind(exc)}); remove it "
                         "by hand", EXIT_ERROR)
            continue
        try:
            if stat.S_ISDIR(mode):
                os.rmdir(path)  # a human-made directory; a non-empty one is left to the human
            else:
                os.unlink(path)  # file or link (never followed)
        except OSError as exc:
            code = _fail(f"cannot lift the {noun} at {label} ({error_kind(exc)}); remove it by "
                         "hand", EXIT_ERROR)
            continue
        print(f"{noun} lifted: {path}")
    return code


# --- runner: supervisor, review queue, stop, release (S4-3, PLAN §S4.4.7–§S4.4.10) --------


def _runner_now() -> float:
    """Wall clock of `runner status|review|stop|release` (a seam: tests freeze it)."""
    return time.time()


def _runner_deps(cfg: RunnerConfig) -> RunnerDeps:
    """The real dependencies of `runner run` (a seam: tests inject fakes, never a child)."""
    return default_deps(cfg)


def _runner_config(args: argparse.Namespace) -> RunnerConfig | None:
    """``--config`` > ``$BUGHUNTER_RUNNER_CONFIG``; invalid => a closed text (known key
    or section, never a value, an unknown key nor the path)."""
    try:
        return load_runner_config(resolve_runner_config_path(args.config))
    except RunnerConfigError as exc:
        _fail(f"{exc}; nothing written", EXIT_USAGE)
        return None


def _runner_check_endpoints(cfg: RunnerConfig, resolved: ResolvedChannels) -> None:
    """S4-5 (§S4.16.3, rule 4): a notification endpoint is never a target —
    ``RunnerConfigError`` when one lies inside the scope of a configured target (its host
    allowed, its URL covered, or its literal IP — or an IPv4 it embeds — inside an IP/CIDR
    asset; the host canonicalised first, v1.22.7). Read-only; ``[log]``
    alone => returns at once (no ``scope.json`` read); an unreadable scope is skipped here
    (that target's child exits 2). The message names the role and the alias only."""
    endpoints = resolved.endpoint_hosts(cfg)
    if not endpoints:
        return
    for target in cfg.targets:
        try:
            scope = load_scope(config.scope_path(target.target))
            guard = ScopeGuard(scope.assets, config.build_policy(scope))
            networks = [ipaddress.ip_network(asset.normalized, strict=False)
                        for asset in scope.assets if asset.fmt in ("IP", "CIDR")]
        except (OSError, ValueError):
            continue
        for role, raw_host in endpoints:
            host = canonical_host(raw_host)          # v1.22.7 (§S4.16.15.E.1)
            inside = guard.check_host(host).allow or (
                role == "webhook endpoint" and resolved.webhook_url is not None
                and guard.covers_url(resolved.webhook_url)) or (
                (ip := literal_ip(host)) is not None
                and any(a in net for a in embedded_addresses(ip) for net in networks))
            if inside:
                raise RunnerConfigError(f"{role} is inside the scope of target {target.alias}")


def cmd_runner_run(args: argparse.Namespace) -> int:
    """The unattended supervisor (§S4.4.7, §S4.16.3): config (2, nothing written) -> channel
    secrets (2) -> endpoints outside every scope (2) -> dependencies, clients built (2) ->
    runner lock (13) -> global kill-switch (14, zero launch) -> ticks until a stop (0)."""
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    try:
        resolved = resolve_channels(cfg)        # [log] alone: no environment / file access
        _runner_check_endpoints(cfg, resolved)  # [log] alone: no scope.json read
        deps = _runner_deps(cfg)                # build_notifier: the clients are built here
    except RunnerConfigError as exc:
        return _fail(f"{exc}; nothing written", EXIT_USAGE)
    try:
        return run_runner(cfg, deps, once=args.once)
    finally:
        close_notifier(deps.notifier)            # v1.22.6: no network client left open


def _read_runner_state(root: Path) -> tuple[RunnerState | None, str | None]:
    try:
        return load_runner_state(root), None
    except ValueError as exc:
        return None, str(exc)


def _runner_cost_payload(cfg: RunnerConfig, root: Path) -> dict[str, Any] | None:
    """The cost meter for `runner status` (S4-9a; a cap is configured): integers in MICRO-units
    of the currency, spent = settled + reserved, rounded UP; ``None``: unreadable."""
    cap = cfg.budget.cost
    assert cap is not None
    meter = CostMeter(cost_meter_path(root), cap=cap.cap, currency=cap.currency,
                      clock=_runner_now)
    try:
        spent = meter.usage()
    except (ValueError, OSError):
        return None
    return {"currency": cap.currency, "used_micro": micro_ceil(spent.used + spent.reserved),
            "reserved_micro": micro_ceil(spent.reserved),
            "cap_micro": cap.cap // PICO_PER_MICRO, "calls": spent.calls,
            "estimated_calls": spent.estimated_calls}


def _runner_money(micro: int) -> str:
    """``micro``-units as a decimal amount (exact: no float)."""
    return f"{micro // MICRO_PER_UNIT}.{micro % MICRO_PER_UNIT:06d}"


def _runner_status_payload(cfg: RunnerConfig, now: float) -> dict[str, Any]:
    """Everything `runner status` shows — read-only: lstat/read, nothing created."""
    root = config.runner_state_root()
    state, error = _read_runner_state(root)
    halts = {t.target: config.default_halts(t.target) for t in cfg.targets}
    kills = {t: source.kill.paths for t, source in halts.items()}
    llms = {t: source.llm.paths for t, source in halts.items() if source.llm is not None}
    global_kill = KillSwitch(kills[cfg.targets[0].target][:-1]).engaged()
    global_llm = KillSwitch(llms[cfg.targets[0].target][:-1]).engaged()   # S4-9c
    meter = TokenMeter(token_meter_path(root), max_tokens=cfg.budget.tokens_per_24h,
                       max_calls=cfg.budget.llm_calls_per_24h, clock=_runner_now)
    try:
        used = meter.usage()
        usage: dict[str, Any] | None = {
            "tokens": used.tokens, "calls": used.calls,
            "estimated_calls": used.estimated_calls, "max_tokens": meter.max_tokens,
            "max_calls": meter.max_calls}
    except (ValueError, OSError):
        usage = None
    heartbeat: dict[str, Any] | None = None
    if state is not None and state.heartbeat_ts:
        age = max(0.0, now - state.heartbeat_ts)
        heartbeat = {"ts": state.heartbeat_ts, "age_s": age, "pid": state.pid,
                     "status": "alive" if age <= 3 * cfg.poll_interval_s else "stale"}
    targets: list[dict[str, Any]] = []
    for tc in cfg.targets:
        cap = HourlyCap(hourly_cap_path(root, config.safe_target_name(tc.target)),
                        limit=tc.requests_per_hour, clock=_runner_now)
        try:
            headroom: int | None = cap.headroom()
        except (ValueError, OSError):
            headroom = None
        view = read_view(tc.target)
        st = state.targets.get(tc.target, TargetState()) if state is not None else TargetState()
        target_kill = KillSwitch((kills[tc.target][-1],)).engaged()
        target_llm = KillSwitch((llms[tc.target][-1],)).engaged()
        targets.append({
            "target": tc.target, "alias": tc.alias, "campaign_id": view.campaign_id,
            "state": view.state, "campaign_last_exit": view.last_exit,
            "pending_checkpoint": list(view.pending) if view.pending else None,
            "needs_human": view.needs_human, "headroom": headroom,
            "requests_per_hour": tc.requests_per_hour,
            "kill": str(target_kill) if target_kill is not None else None,
            "running": state is not None and tc.target in state.running,
            "runner_last_exit": st.last_exit, "suspended": st.suspended,
            "consecutive_errors": st.consecutive_errors,
            "next_eligible_ts": st.next_eligible_ts,
            "waiting_on_human": st.last_exit in (EXIT_CHECKPOINT, EXIT_NEEDS_HUMAN, EXIT_CAP)
            and view.fingerprint == st.wait_fingerprint,
            # S4-9c: the key exists only while the target's own LLM stop is engaged
            **({} if target_llm is None else {"llm_stop": str(target_llm)})})
    cost = ({} if cfg.budget.cost is None   # S4-9a: the key exists only under a cost cap
            else {"cost": _runner_cost_payload(cfg, root)})
    return {"runner_label": cfg.runner_label, "heartbeat": heartbeat,
            "runner_state_error": error, **cost,
            "memory_halt": state is not None and state.memory_halt,
            "kill": str(global_kill) if global_kill is not None else None,
            **({} if global_llm is None else {"llm_stop": str(global_llm)}),
            "budget_halted": budget_halt_engaged(root), "meter": usage, "targets": targets}


def cmd_runner_status(args: argparse.Namespace) -> int:
    """Read-only (no lock, no model, no network; creates NOTHING, not even the runner .runner/)."""
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    payload = _runner_status_payload(cfg, _runner_now())
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2))
        return EXIT_DONE
    hb = payload["heartbeat"]
    print(f"runner {cfg.runner_label}: " + (
        f"{hb['status']} (heartbeat {hb['age_s']:.0f}s ago, pid {hb['pid']})" if hb
        else "no heartbeat (never ran here)"))
    if payload["runner_state_error"]:
        print(f"  runner.json unreadable ({payload['runner_state_error']}): rebuilt by the "
              "next tick")
    print(f"  kill-switch: {payload['kill'] or 'not engaged'}")
    if "llm_stop" in payload:
        print(f"  LLM stop: {payload['llm_stop']} (recon only; a human lifts it: `bughunter "
              "runner unkill --llm`)")
    print("  budget: " + ("HALTED — a human releases it: `bughunter runner release --budget`"
                          if payload["budget_halted"] else "not halted"))
    if payload["memory_halt"]:
        print("  budget: HALTED IN MEMORY (the HALT file could not be written): the runner "
              "launches nothing; release the budget, then restart the runner")
    meter = payload["meter"]
    print("  meter (24 h): " + (
        f"tokens {meter['tokens']}/{meter['max_tokens']} calls {meter['calls']}/"
        f"{meter['max_calls']} (estimated {meter['estimated_calls']})" if meter
        else "unreadable (fail closed: no launch)"))
    if "cost" in payload:
        cost = payload["cost"]
        print("  cost (24 h): " + (
            f"{_runner_money(cost['used_micro'])}/{_runner_money(cost['cap_micro'])} "
            f"{cost['currency']} (estimated {cost['estimated_calls']}, reserved "
            f"{_runner_money(cost['reserved_micro'])})" if cost
            else "unreadable (fail closed: no launch)"))
    for t in payload["targets"]:
        bits = [f"state={t['state'] or '-'}", f"headroom={t['headroom']}"
                f"/{t['requests_per_hour']}" if t["headroom"] is not None
                else "headroom=unreadable"]
        if t["running"]:
            bits.append("running")
        if t["pending_checkpoint"]:
            bits.append(f"pending={t['pending_checkpoint'][0]}")
        if t["waiting_on_human"]:
            bits.append("waiting on a human")
        if t["suspended"]:
            bits.append(f"suspended={t['suspended']}")
        if t["kill"]:
            bits.append("target kill-switch engaged")
        if "llm_stop" in t:
            bits.append("target LLM stop engaged")
        if t["runner_last_exit"] is not None:
            bits.append(f"last_exit={t['runner_last_exit']}")
        print(f"  {t['alias']} ({t['target']}): " + " ".join(bits))
    return EXIT_DONE


def cmd_runner_review(args: argparse.Namespace) -> int:
    """The async review queue (§S4.4.8): pending checkpoints + targets waiting on a human or
    suspended, with the EXISTING commands to run. Read-only; decides nothing."""
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    state, _ = _read_runner_state(config.runner_state_root())
    entries = review_queue(cfg, state.targets if state is not None else {}, _runner_now())
    if args.json:
        print(json.dumps({"queue": [e.to_record() for e in entries]}, ensure_ascii=False,
                         sort_keys=True, indent=2))
        return EXIT_DONE
    if not entries:
        print("review queue: nothing waits for a human")
        return EXIT_DONE
    print(f"review queue: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}")
    for e in entries:
        what = {"checkpoint": f"checkpoint {e.checkpoint_id} ({e.gate}, {e.items} item(s)"
                              + (f", {e.age_s:.0f}s old)" if e.age_s is not None else ")"),
                "needs_human": f"{e.items} needs_human item(s)",
                "capped": f"max_iterations reached ({e.detail})",
                "suspended": f"suspended ({e.detail})"}[e.kind]
        print(f"  {e.alias} ({e.target}) campaign {e.campaign_id or '-'}: {what}")
        for command in e.commands:
            print(f"      {command}")
    print("  the runner resumes a campaign by itself once your decision changed its state")
    return EXIT_DONE


def cmd_runner_stop(args: argparse.Namespace) -> int:
    """Pose ``<runner_state_root>/.runner/STOP``: the runner stops its children gracefully,
    removes the request and exits 0 (v1.20.3)."""
    config.load_dotenv()
    if args.config is not None and _runner_config(args) is None:
        return EXIT_USAGE
    root = config.runner_state_root()
    try:
        write_stop(root, _runner_now())
    except OSError as exc:
        return _fail(f"cannot request the stop ({error_kind(exc)})", EXIT_ERROR)
    print(f"stop requested under {runner_dir(root)}: the runner stops its children "
          "gracefully at its next tick, then exits 0")
    return EXIT_DONE


def _runner_record(cfg: RunnerConfig, root: Path, event: Event) -> None:
    """Journal ``event`` (caller holds state.lock) — events.py is the only writer."""
    EventLog(events_path(runner_dir(root)), max_bytes=cfg.logs.events_max_bytes,
             keep=cfg.logs.events_keep).append(event)


def _runner_notify(cfg: RunnerConfig, notifier: Notifier, event: Event) -> None:
    """AFTER persistence; a failed notification blocks nothing (I71). Builds NOTHING: the
    notifier was built before any persistence (v1.22.6, §S4.16.15.B)."""
    dispatch_safely(notifier, notification_payload(event, runner=cfg.runner_label,
                                                   alias_of=aliases(cfg)))


def cmd_runner_release(args: argparse.Namespace) -> int:
    """HUMAN release (§S4.4.10, v1.20.3), under ``state.lock`` so it works while a runner
    runs: ``--budget`` removes ``HALT`` (the ONLY removal site, I66); ``--target T`` clears
    T's suspension and resets its consecutive errors (hyp. 157). The notifier is resolved,
    checked and built BEFORE anything is persisted (2, nothing written) and closed after
    (v1.22.6, §S4.16.15.B)."""
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    try:
        resolved = resolve_channels(cfg)
        _runner_check_endpoints(cfg, resolved)
        notifier = build_notifier(cfg)
    except RunnerConfigError as exc:
        return _fail(f"{exc}; nothing written", EXIT_USAGE)
    try:
        root, now = config.runner_state_root(), _runner_now()
        if args.budget:
            halt = budget_halt_path(root)
            try:
                os.lstat(halt)
            except (FileNotFoundError, NotADirectoryError):
                print("budget not halted: nothing to release")
                return EXIT_DONE
            except OSError as exc:
                return _fail(f"cannot inspect {halt} ({error_kind(exc)}); remove it by hand",
                             EXIT_ERROR)
            event = Event("budget_released", now)
            with state_lock(root):
                try:
                    os.unlink(halt)
                except OSError as exc:
                    return _fail(f"cannot release the budget halt {halt} "
                                 f"({error_kind(exc)})", EXIT_ERROR)
                _runner_record(cfg, root, event)
            _runner_notify(cfg, notifier, event)
            print(f"budget released: {halt} removed; the runner launches again while the "
                  "global budget admits a call (else it halts again)")
            return EXIT_DONE
        target = args.target
        if cfg.target(target) is None:
            return _fail("the given target is not a target of the runner config", EXIT_USAGE)
        if not runner_state_path(root).is_file():
            print(f"{target}: not suspended (no runner state yet)")
            return EXIT_DONE
        with state_lock(root):
            state, _ = _read_runner_state(root)
            if state is None:
                return _fail(f"unreadable {runner_state_path(root)}; the runner rebuilds it at "
                             "its next tick, then retry", EXIT_ERROR)
            current = state.targets.get(target, TargetState())
            if current.suspended is None:
                print(f"{target}: not suspended")
                return EXIT_DONE
            state.targets[target] = replace(current, suspended=None, consecutive_errors=0)
            save_runner_state(root, state)
            event = Event("target_released", now, target=target, detail=current.suspended)
            _runner_record(cfg, root, event)
        _runner_notify(cfg, notifier, event)
        print(f"{target}: suspension ({current.suspended}) released; the runner considers it "
              "again at its next tick")
        return EXIT_DONE
    finally:
        close_notifier(notifier)


_REQUESTS_LAST_DEFAULT = 50


def _request_key(record: dict[str, Any]) -> str:
    """``<kind>/<phase>/<reason>`` of a VALID record (``-`` where it has none)."""
    return f"{record['kind']}/{record.get('phase', '-')}/{record.get('reason', '-')}"


def _requests_entry(target: str, alias: str, last: int) -> dict[str, Any]:
    """One target of `runner requests`: the LIVE journal only, read-only (rotated files are
    never read). ``OSError``/``ValueError`` (unreadable file) propagate to the caller."""
    path = request_log_path(config.runner_state_root(), config.safe_target_name(target))
    records = read_request_log(path)
    summary: dict[str, int] = {}
    valid: list[dict[str, Any]] = []
    for record in records:
        try:
            validate_request_record(record)
        except ValueError:
            key = "invalid"
        else:
            key = _request_key(record)
            valid.append(record)
        summary[key] = summary.get(key, 0) + 1
    return {"target": target, "alias": alias, "exists": os.path.lexists(path),
            "summary": dict(sorted(summary.items())), "last": valid[-last:]}


def cmd_runner_requests(args: argparse.Namespace) -> int:
    """The per-request journals (S4-6, §S4.16.2): read-only — no lock, no network, creates
    NOTHING (not even .runner/). Local output for the operator, never notified."""
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    if not 1 <= args.last <= REQUEST_LAST_MAX:
        return _fail(f"--last must be in 1..{REQUEST_LAST_MAX}", EXIT_USAGE)
    if args.target is not None:
        chosen = cfg.target(args.target)
        if chosen is None:
            return _fail("the given target is not a target of the runner config", EXIT_USAGE)
        targets = [chosen]
    else:
        targets = list(cfg.targets)
    entries: list[dict[str, Any]] = []
    for tc in targets:
        try:
            entries.append(_requests_entry(tc.target, tc.alias, args.last))
        except (OSError, ValueError) as exc:
            return _fail(f"{tc.alias}: unreadable request journal ({error_kind(exc)})",
                         EXIT_ERROR)
    if args.json:
        print(json.dumps({"targets": entries}, ensure_ascii=False, sort_keys=True, indent=2))
        return EXIT_DONE
    for entry in entries:
        total = sum(entry["summary"].values())
        print(f"{entry['alias']} ({entry['target']}): {total} record(s)")
        for key, count in entry["summary"].items():
            print(f"  {key}: {count}")
        for record in entry["last"]:
            print("  " + json.dumps(record, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":")))
    return EXIT_DONE


def _runner_egress_endpoints(cfg: RunnerConfig) -> list[Endpoint]:
    """S4-7b (§S4.16.4(b) v1.22.9): the hosts of the DISTINCT model cards (by id) of every
    target, in config order — ``llm endpoint #<n>`` / ``tokenizer endpoint #<n>`` (``n`` = the
    card's rank) — identical hosts merged (the first role wins). ``RunnerConfigError`` naming
    the alias only when a target's card(s) cannot be loaded, the role only when its URL is not
    one (S4-10b)."""
    cards: dict[str, ModelCard] = {}
    for target in cfg.targets:
        try:
            if target.model is not None:
                loaded: tuple[ModelCard, ...] = (load_model_card(target.model),)
            else:
                assert target.routing is not None
                loaded = resolve_routing(required=ROUTABLE_PHASES, global_card=None,
                                         routing=load_phase_routing(target.routing)).distinct()
        except (OSError, ValueError, yaml.YAMLError) as exc:
            raise RunnerConfigError(f"target {target.alias}: cannot load its model card(s) "
                                    f"({type(exc).__name__})") from None
        for card in loaded:
            cards.setdefault(card.id, card)
    endpoints: list[Endpoint] = []
    seen: set[str] = set()
    for rank, card in enumerate(cards.values(), start=1):
        for role, url in ((f"llm endpoint #{rank}", card.endpoint),
                          (f"tokenizer endpoint #{rank}", card.tokenize_endpoint)):
            try:
                host = urlsplit(url).hostname if url else None
            except ValueError:
                raise RunnerConfigError(f"{role}: not a valid URL") from None
            if host and host not in seen:
                seen.add(host)
                endpoints.append(Endpoint(role, host))
    return endpoints


def cmd_runner_egress(args: argparse.Namespace) -> int:
    """S4-7b: RENDER the kernel egress drop-in on stdout (an extra layer under the scope
    guard, never a replacement). Reads the environment like `runner run`; writes nothing,
    creates no .runner/, installs nothing: the operator reviews and installs it."""
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    try:
        resolved = resolve_channels(cfg)
    except RunnerConfigError as exc:
        return _fail(f"{exc}; nothing written", EXIT_USAGE)
    try:
        endpoints = _runner_egress_endpoints(cfg)
    except RunnerConfigError as exc:
        return _fail(str(exc), EXIT_USAGE)
    endpoints += [Endpoint(role, host) for role, host in resolved.endpoint_hosts(cfg)]
    scopes: dict[str, Scope | None] = {}
    for target in cfg.targets:
        try:
            scopes[target.alias] = load_scope(config.scope_path(target.target))
        except (OSError, ValueError):
            scopes[target.alias] = None
    try:
        resolvers: tuple[str, ...] | None = egress.parse_resolv_conf(
            egress.RESOLV_CONF.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        resolvers = None
    try:
        plan = egress.plan_egress(mode=args.egress_mode, endpoints=endpoints, scopes=scopes,
                                  resolve=None if args.no_resolve else egress._resolve,
                                  resolvers=resolvers)
    except EgressError as exc:
        return _fail(str(exc), EXIT_USAGE)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_runner_now()))
    sys.stdout.write(egress.render_dropin(plan, generated_ts=stamp))
    return EXIT_DONE


_LLM_HELP = ("the LLM stop (KILL_LLM) instead of the kill-switch: only what the model drives "
             "stops (exit 19); recon, gates and reports continue")


def _add_runner_parser(sub: Any) -> None:
    p_runner = sub.add_parser(
        "runner", help="unattended runner: supervisor loop, review queue, kill-switch")
    rsub = p_runner.add_subparsers(dest="runner_command", required=True)

    def add_config(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", default=None,
                       help="runner config YAML (else $BUGHUNTER_RUNNER_CONFIG)")

    p_run = rsub.add_parser(
        "run", help="supervise the configured campaigns: resumes them unattended in child "
                    "processes; never approves anything")
    add_config(p_run)
    p_run.add_argument("--once", action="store_true",
                       help="one planning tick, then wait for its children and exit "
                            "(timer / cron)")
    p_run.set_defaults(func=cmd_runner_run)
    p_rstatus = rsub.add_parser("status", help="heartbeat, kill-switch, budget, per-target "
                                               "state (read-only)")
    add_config(p_rstatus)
    p_rstatus.add_argument("--json", action="store_true")
    p_rstatus.set_defaults(func=cmd_runner_status)
    p_rreview = rsub.add_parser("review", help="what waits for a human, with the campaign "
                                               "commands to run (read-only)")
    add_config(p_rreview)
    p_rreview.add_argument("--json", action="store_true")
    p_rreview.set_defaults(func=cmd_runner_review)
    p_stop = rsub.add_parser("stop", help="ask the runner to stop gracefully (STOP file)")
    add_config(p_stop)
    p_stop.set_defaults(func=cmd_runner_stop)
    p_release = rsub.add_parser("release", help="human release of a budget halt or of a "
                                                "suspended target")
    add_config(p_release)
    which = p_release.add_mutually_exclusive_group(required=True)
    which.add_argument("--budget", action="store_true", help="remove the budget halt")
    which.add_argument("--target", default=None, help="clear this target's suspension")
    p_release.set_defaults(func=cmd_runner_release)
    p_requests = rsub.add_parser("requests", help="per-request journals of the unattended "
                                                  "runs (read-only, local)")
    add_config(p_requests)
    p_requests.add_argument("--target", default=None, help="only this configured target")
    p_requests.add_argument("--last", type=int, default=_REQUESTS_LAST_DEFAULT,
                            help=f"show the last N valid records (1..{REQUEST_LAST_MAX}, "
                                 f"default {_REQUESTS_LAST_DEFAULT})")
    p_requests.add_argument("--json", action="store_true")
    p_requests.set_defaults(func=cmd_runner_requests)
    p_egress = rsub.add_parser(
        "egress", help="render the kernel egress drop-in (IPAddressDeny/IPAddressAllow) on "
                       "stdout for review; writes and installs nothing")
    add_config(p_egress)
    p_egress.add_argument("--egress-mode", choices=("deny-internal", "allowlist"),
                          default="deny-internal",
                          help="deny-internal (default: internal ranges denied, public open) "
                               "or allowlist (everything denied but the listed addresses)")
    p_egress.add_argument("--no-resolve", action="store_true",
                          help="never resolve a host name (unresolved endpoints are noted)")
    p_egress.set_defaults(func=cmd_runner_egress)
    p_kill = rsub.add_parser(
        "kill", help="engage the kill-switch (global, or one --target): stops every "
                     "request, model call and recon launch")
    p_kill.add_argument("--target", default=None, help="only this target (bughunter_<t>/KILL)")
    p_kill.add_argument("--llm", action="store_true", help=_LLM_HELP)
    p_kill.add_argument("--reason", default="", help="diagnostic note (scrubbed, capped)")
    p_kill.set_defaults(func=cmd_runner_kill)
    p_unkill = rsub.add_parser("unkill", help="lift the kill-switch (human only)")
    p_unkill.add_argument("--target", default=None, help="only this target (bughunter_<t>/KILL)")
    p_unkill.add_argument("--llm", action="store_true", help=_LLM_HELP)
    p_unkill.set_defaults(func=cmd_runner_unkill)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bughunter", description=__doc__)
    # The ONLY model lever, placed before the command.
    parser.add_argument("--model", default=None,
                        help="model card: a NAME (see `bughunter status`) or a path to a card "
                             "YAML (global)")
    # Phase -> card routing (PLAN §S2.3), global like --model. Per phase, the first present
    # source wins: --model-<phase> > --routing phases > --routing default > --model.
    parser.add_argument("--routing", default=None,
                        help="routing file, one model card per phase: a NAME (a file of "
                             "models/routing/) or a path to a routing YAML")
    for phase in ROUTABLE_PHASES:
        attr, flag = _PHASE_FLAG[phase]
        parser.add_argument(flag, default=None, dest=attr,
                            help=f"model card for the {phase} phase: a NAME or a path to a "
                                 "card YAML (beats --routing)")
    parser.add_argument("--models-dir", default=None, metavar="DIR",
                        help="extra model-card folder, searched FIRST for card and routing "
                             "NAMES")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_target(p: argparse.ArgumentParser) -> None:
        p.add_argument("target", help="target name / asset (domain, *.wildcard, URL, IP)")

    p_status = sub.add_parser("status", help="list model cards + external recon tools")
    p_status.set_defaults(func=cmd_status)

    # No option ever carries a key (S9-D.3(1)): --key/--api-key exist only to refuse it without
    # echoing it; no abbreviation either (`--api-key-e x` is never read as --api-key-env).
    p_setup = sub.add_parser(
        "setup", allow_abbrev=False,
        help="configure the LLM provider (or create the config file if absent)")
    p_setup.add_argument("--provider", choices=provider_setup.PROVIDERS, default=None,
                         help="anthropic (a shipped Claude card) or openai-compatible (a card "
                              "written for your endpoint); absent: the wizard on a terminal, "
                              "else only create the config file")
    p_setup.add_argument("--card-name", default=None, metavar="NAME",
                         help="the card to use (anthropic: a shipped card, default from the "
                              "config template; openai-compatible: the card to write, default "
                              f"{provider_setup.DEFAULT_CUSTOM_CARD})")
    p_setup.add_argument("--endpoint", default=None, metavar="URL",
                         help="openai-compatible: the base URL before /chat/completions, e.g. "
                              "http://127.0.0.1:11434/v1")
    p_setup.add_argument("--model-id", default=None, metavar="ID",
                         help="openai-compatible: the model id as the server names it")
    p_setup.add_argument("--api-key-env", default=None, metavar="NAME",
                         help="openai-compatible: NAME of the variable holding the key (ends in "
                              "_KEY or _TOKEN); absent: a keyless endpoint")
    p_setup.add_argument("--context-window", type=int, default=None, metavar="N",
                         help="openai-compatible: context window in tokens (default "
                              f"{provider_setup.DEFAULT_CONTEXT_WINDOW}, "
                              f"{provider_setup.CONTEXT_WINDOW_RANGE[0]} to "
                              f"{provider_setup.CONTEXT_WINDOW_RANGE[1]})")
    p_setup.add_argument("--key-stdin", action="store_true",
                         help="read the key from standard input (a pipe or a file, never a "
                              "terminal) and store it in credentials.env (mode 0600)")
    p_setup.add_argument("--force", action="store_true",
                         help="openai-compatible: replace a different existing card of that "
                              "name")

    class RefuseKeyOption(argparse.Action):
        """``--key`` / ``--api-key``: refused with a FIXED line, the value never printed."""

        def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace,
                     values: object, option_string: str | None = None) -> None:
            parser.exit(EXIT_USAGE, "error: setup never takes a key as an option: use the "
                                    "prompt or --key-stdin\n")

    p_setup.add_argument("--key", "--api-key", nargs="?", action=RefuseKeyOption,
                         default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    p_setup.set_defaults(func=cmd_setup)

    p_doctor = sub.add_parser(
        "doctor",
        help="environment + Claude Code bootstrap checks (cards, recon tools, claude CLI, "
             "project .mcp.json, Burp Suite MCP)",
    )
    p_doctor.set_defaults(func=cmd_doctor)

    p_recon = sub.add_parser("recon", aliases=["r"], help="deterministic recon -> endpoints.jsonl")
    add_target(p_recon)
    p_recon.add_argument("--nuclei", action="store_true", help="add a light nuclei signal sweep")
    p_recon.add_argument("--no-crawl", action="store_true", help="skip katana/gau crawling")
    p_recon.add_argument("--katana-jsluice", action="store_true",
                         help="also parse JS with katana -jsl (jsluice; memory intensive, "
                              "off by default)")
    p_recon.set_defaults(func=cmd_recon)

    p_surface = sub.add_parser("surface", help="LLM ranks the attack surface for hunting")
    add_target(p_surface)
    p_surface.set_defaults(func=cmd_surface)

    p_hunt = sub.add_parser("hunt", aliases=["h"], help="run the ReAct loop against the model")
    add_target(p_hunt)
    p_hunt.add_argument("--goal", default=None, help="override the hunt goal")
    p_hunt.add_argument("--max-steps", type=int, default=6, dest="max_steps",
                        help=f"ReAct steps of the generic probe loop (default 6, at most "
                             f"{MAX_STEPS_CAP})")
    p_hunt.add_argument(
        "--max-cost", default=None, dest="max_cost", metavar="AMOUNT",
        help="HARD cap on what the model may cost in this run, in the currency of the card's "
             "tariff, e.g. 2.00 (default: none); reached: everything is saved, exit 20")
    p_hunt.add_argument(
        "--stall-calls", type=int, default=DEFAULT_STALL_CALLS, dest="stall_calls", metavar="N",
        help="early stop of a track after N tool calls without anything new "
             f"(default {DEFAULT_STALL_CALLS}; 0 = off)")
    p_hunt.add_argument(
        "--stall-cost", default=None, dest="stall_cost", metavar="AMOUNT",
        help=f"same, after AMOUNT spent without anything new (default {DEFAULT_STALL_COST}; "
             "0 = off)")
    p_hunt.add_argument(
        "--stall-seconds", type=int, default=DEFAULT_STALL_SECONDS, dest="stall_seconds",
        metavar="N", help="same, after N seconds without anything new "
                          f"(default {DEFAULT_STALL_SECONDS}; 0 = off)")
    p_hunt.add_argument(
        "--enable-mutation", action="store_true", dest="enable_mutation",
        help="enable MUTATING verticals (CSRF: benign, reversible state change); off by default",
    )
    p_hunt.add_argument(
        "--enable-timing", action="store_true", dest="enable_timing",
        help="enable the SQLi time-based (bounded SLEEP) signal; off by default (loads server)",
    )
    p_hunt.add_argument(
        "--enable-second-order", action="store_true", dest="enable_second_order",
        help="enable SQLi second-order points (the setter WRITES server state); off by default",
    )
    p_hunt.add_argument(
        "--max-leads", type=int, default=DEFAULT_MAX_LEADS, dest="max_leads",
        help=f"auto-hunt: max leads probed across all classes (default {DEFAULT_MAX_LEADS})",
    )
    p_hunt.add_argument(
        "--max-per-class", type=int, default=DEFAULT_MAX_PER_CLASS, dest="max_per_class",
        help=f"auto-hunt: max leads probed per class (default {DEFAULT_MAX_PER_CLASS})",
    )
    p_hunt.add_argument(  # BH73 (PLAN §BH73.5)
        "--as", dest="as_identity", default=None, metavar="LABEL",
        help="carry this accounts.json identity on the model's http_fetch/http_probe, "
             "to the origins it declares in model_hunt_identities that are in scope "
             "(opt-in; off by default); when the scope covers only a path, a bare origin is "
             "out of scope: declare the path, e.g. https://host:port/path/")
    p_hunt.set_defaults(func=cmd_hunt)

    p_validate = sub.add_parser("validate", aliases=["v"], help="independent re-test of findings")
    add_target(p_validate)
    p_validate.add_argument(
        "--enable-mutation", action="store_true", dest="enable_mutation",
        help="enable MUTATING verticals (CSRF re-test); off by default",
    )
    p_validate.add_argument(
        "--enable-timing", action="store_true", dest="enable_timing",
        help="enable the SQLi time-based (bounded SLEEP) signal on re-test; off by default",
    )
    p_validate.add_argument(
        "--enable-second-order", action="store_true", dest="enable_second_order",
        help="enable SQLi second-order re-test (the setter WRITES server state); off by default",
    )
    p_validate.add_argument(
        "--max-leads", type=int, default=DEFAULT_MAX_LEADS, dest="max_leads",
        help=f"auto-validate: max leads re-tested across all classes (default {DEFAULT_MAX_LEADS})",
    )
    p_validate.add_argument(
        "--max-per-class", type=int, default=DEFAULT_MAX_PER_CLASS, dest="max_per_class",
        help=f"auto-validate: max leads re-tested per class (default {DEFAULT_MAX_PER_CLASS})",
    )
    p_validate.set_defaults(func=cmd_validate)

    p_report = sub.add_parser("report", help="print findings sorted by severity")
    add_target(p_report)
    p_report.set_defaults(func=cmd_report)

    p_notebook = sub.add_parser(
        "notebook", help="offline: refresh hunt.md + findings/ drafts from local files")
    add_target(p_notebook)
    p_notebook.add_argument(
        "--show-mutating", action="store_true", dest="show_mutating",
        help="also list the checks of the human opt-in (mutating) checklists; enables nothing")
    p_notebook.set_defaults(func=cmd_notebook)

    p_esc = sub.add_parser(
        "escalations",
        help="offline: list the recorded human escalations (escalations.jsonl); ack / resolve "
             "/ dismiss one")
    add_target(p_esc)
    p_esc.add_argument("--all", action="store_true", dest="show_all",
                       help="list every state, not only open")
    esc_sub = p_esc.add_subparsers(dest="esc_action", required=False,
                                   metavar="{ack,resolve,dismiss}")
    p_esc_ack = esc_sub.add_parser("ack", help="human decision: acknowledge one escalation")
    p_esc_ack.add_argument("esc_id", metavar="ID", help="the escalation id (esc_…)")
    for esc_name, esc_help in (("resolve", "mark one escalation resolved"),
                               ("dismiss", "dismiss one escalation")):
        p_esc_action = esc_sub.add_parser(esc_name, help=f"human decision: {esc_help}")
        p_esc_action.add_argument("esc_id", metavar="ID", help="the escalation id (esc_…)")
        p_esc_action.add_argument(
            "--note", default="", metavar="TEXT",
            help="optional reason (at most 500 printable characters on one line, without '@' "
                 "or '%%'; known secret forms are scrubbed)")
    p_esc.set_defaults(func=cmd_escalations)

    p_ua = sub.add_parser(
        "user-agent", help="offline: show or set the workspace's User-Agent (scope.json)")
    add_target(p_ua)
    ua_change = p_ua.add_mutually_exclusive_group()
    ua_change.add_argument(
        "--set", default=None, dest="set_ua", metavar="UA",
        help="store UA in scope.json (1 to 256 printable ASCII characters); it beats "
             "config.toml and the environment for this workspace")
    ua_change.add_argument(
        "--unset", action="store_true",
        help="remove the workspace's User-Agent (config.toml, then the environment, apply)")
    p_ua.set_defaults(func=cmd_user_agent)

    p_mcp = sub.add_parser("mcp", help="MCP server: expose the engine to Claude/ChatGPT")
    mcp_sub = p_mcp.add_subparsers(dest="mcp_command", required=True)
    p_serve = mcp_sub.add_parser("serve", help="serve the scope-gated tools over stdio")
    p_serve.add_argument(  # the ONLY optional target (S9-B.4): add_target stays mandatory
        "target", nargs="?", default=None,
        help=f"target name / asset (domain, *.wildcard, URL, IP) (default: ${MCP_TARGET_ENV})")
    p_serve.add_argument(
        "--enable-mutation", action="store_true", dest="enable_mutation",
        help="allow mutating tools (auth/login); off by default",
    )
    p_serve.add_argument(
        "--runner-config", default=None, dest="runner_config",
        help="opt in to the read-only `runner_status` tool: the runner config YAML (always "
             "explicit: $BUGHUNTER_RUNNER_CONFIG alone enables nothing)")
    p_serve.set_defaults(func=cmd_mcp_serve)
    p_mcp_doctor = mcp_sub.add_parser("doctor", help="list exposed tools + preflight checks")
    add_target(p_mcp_doctor)
    p_mcp_doctor.add_argument(
        "--enable-mutation", action="store_true", dest="enable_mutation",
        help="show mutating tools as exposed",
    )
    p_mcp_doctor.add_argument(
        "--runner-config", default=None, dest="runner_config",
        help="also check and list the opt-in `runner_status` tool of `mcp serve --runner-config`")
    p_mcp_doctor.set_defaults(func=cmd_mcp_doctor)

    p_burp = sub.add_parser("burp", help="read-only Burp MCP client (off by default)")
    burp_sub = p_burp.add_subparsers(dest="burp_command", required=True)
    p_burp_doctor = burp_sub.add_parser(
        "doctor", help="connect to Burp MCP and list resolved/unavailable/denied tools")
    p_burp_doctor.add_argument(
        "target", nargs="?", default=None,
        help="connect with the User-Agent of this workspace's existing scope.json "
             "(read only; else the global User-Agent)")
    p_burp_doctor.add_argument(
        "--burp-config", default=None, dest="burp_config",
        help="Burp MCP config YAML (else $BUGHUNTER_BURP_CONFIG; no implicit default)")
    p_burp_doctor.add_argument(
        "--item-shape", action="store_true", dest="item_shape",
        help="read ONE proxy-history item and print its key names and JSON types only")
    p_burp_doctor.set_defaults(func=cmd_burp_doctor)
    p_burp_import = burp_sub.add_parser(
        "import", help="import the in-scope proxy history (method, URL, parameter names) "
                       "into endpoints.jsonl (read only, no model)")
    p_burp_import.add_argument(
        "target", help="workspace whose EXISTING scope.json filters every history item")
    p_burp_import.add_argument(
        "--burp-config", default=None, dest="burp_config",
        help="Burp MCP config YAML (else $BUGHUNTER_BURP_CONFIG; no implicit default)")
    p_burp_import.set_defaults(func=cmd_burp_import)

    p_export = sub.add_parser(
        "export-dataset",
        help="export SFT/KTO training data from trajectories (files only, no training)",
    )
    p_export.add_argument("--target", required=True, help="target name (reads bughunter_<target>/)")
    p_export.add_argument("--format", required=True, choices=["sft", "kto"], dest="fmt")
    p_export.add_argument(
        "--model", default=None, dest="model_filter",
        help="export only this model_id (or the id of this model card YAML)",
    )
    p_export.add_argument(
        "--out", default=None, help="output dir (default: bughunter_<target>/datasets/<format>)"
    )
    p_export.add_argument(
        "--expectations", default=None,
        help="ground-truth JSON (family/endpoint/level -> vulnerable) for false-negative labels",
    )
    p_export.add_argument(
        "--split", choices=["run", "target"], default="run",
        help="held-out unit: run groups (endpoint-disjoint, default) or the whole target",
    )
    p_export.add_argument(
        "--heldout-fraction", type=float, default=0.2, dest="heldout_fraction",
        help="deterministic share of groups/targets sent to held-out (default 0.2)",
    )
    p_export.add_argument(
        "--strict-labels", action="store_true", dest="strict_labels",
        help="no GOOD without independent proof: unverified negatives, environmental tool "
        "errors and rate-limit stops become unlabeled",
    )
    p_export.set_defaults(func=cmd_export_dataset)

    p_bench = sub.add_parser("bench", help="run a benchmark suite and print metrics")
    p_bench.add_argument("--suite", default="xbow", help="benchmark suite (default: xbow)")
    p_bench.add_argument("--xbow-root", default=None, dest="xbow_root",
                         help="local XBOW challenges root (or $BUGHUNTER_XBOW_ROOT)")
    p_bench.add_argument("--select", default=None, help="comma-separated challenge ids to run")
    p_bench.add_argument("--limit", type=int, default=None, help="cap the number of challenges")
    p_bench.add_argument("--max-steps", type=int, default=12, dest="max_steps",
                         help="per-challenge ReAct step budget")
    p_bench.add_argument("--timeout", type=float, default=300.0,
                         help="per-challenge wall-clock budget (seconds)")
    p_bench.add_argument("--include-holdout", action="store_true", dest="include_holdout",
                         help="unlock the private hold-out split (final eval ONLY)")
    p_bench.add_argument("--json", action="store_true", help="emit the metrics as JSON")
    p_bench.set_defaults(func=cmd_bench)

    _add_campaign_parser(sub, add_target)
    _add_runner_parser(sub)

    return parser


def _halt_message(halt: Halt, *, fixed: bool = False) -> str:
    """``fixed`` (S4-10b): the flag as :func:`flag_label`, never its path (the other details are
    fixed phrases)."""
    detail = halt.detail
    if fixed and halt.kind in ("KILL_SWITCH", "LLM_STOP"):
        detail = flag_label(Path(detail), state_root=config.runner_state_root(),
                            llm=halt.kind == "LLM_STOP")
    if halt.kind == "KILL_SWITCH":
        return f"halted: kill-switch engaged ({detail})"
    return f"halted: {halt.kind}" + (f" ({detail})" if detail else "")


def _fixed_errors(args: argparse.Namespace) -> bool:
    """The commands whose stderr carries no data (S4-10b): ``runner *`` and ``campaign resume
    --unattended``."""
    return bool(args.command == "runner" or (
        args.command == "campaign" and args.campaign_command == "resume" and args.unattended))


def _unexpected(exc: Exception) -> str:
    """What it was and where (S4-10b, ``diagnostics``) — never its text; an error of the ``.env``
    loader says so."""
    hint = "; check .env" if in_function(exc, "load_dotenv") else ""
    return f"error: unexpected error ({describe(exc)}){hint}"


def main(argv: list[str] | None = None) -> int:
    """Parse, run, return the exit code. ``Halt`` => its code; any other exception of a
    :func:`_fixed_errors` command => one fixed line and 1, of another command => raised."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        refused = _apply_card_refs(args)
        if refused is not None:
            return refused
        return int(args.func(args))
    except Halt as halt:  # a non-campaign command stopped before an outbound action
        print(_halt_message(halt, fixed=_fixed_errors(args)), file=sys.stderr)
        return HALT_EXIT[halt.kind]
    except config.ConfigFileError as exc:  # fixed reason: never a value nor a key of the file
        print(f"error: invalid config file {exc.path}: {exc.reason}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:
        if not _fixed_errors(args):
            raise
        _display([(True, _unexpected(exc))])  # an unusable stderr changes nothing
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
