"""bughunter CLI — status | recon | surface | hunt | validate | report.

Model selection is a SINGLE global lever placed BEFORE the command:
    bughunter --model models/qwen3-moe-a3b.yaml recon target.com
Swapping ``--model`` is the only change needed to run on a different model (27B ↔ MoE).

`recon` is deterministic and NON-LLM (it burns no model tokens); `surface`/`hunt`/
`validate` drive the local model through the model-agnostic ReAct loop.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from bughunter import config, doctor
from bughunter.agents.base import HUNTER
from bughunter.eval.harness import XbowAdapter, run_bench
from bughunter.eval.logger import TrajectoryLogger
from bughunter.eval.xbow_solver import DockerComposeRunner, SolverConfig, XbowLiveSolver
from bughunter.llm import (
    Budget,
    ModelCard,
    OpenAICompatibleProvider,
    get_template,
    load_model_card,
    make_counter,
    thinking_label,
)
from bughunter.mcp import McpRuntime, McpServer, StdioTransport, build_mcp_report
from bughunter.memory import Endpoint, Finding, Memory
from bughunter.orchestrator.context import load_agents_md, load_skill_md
from bughunter.orchestrator.pipeline import (
    CmdiPoint,
    CsrfPoint,
    RuntimeDeps,
    SqliPoint,
    SqliSetter,
    XssPoint,
    run_hunt,
    run_hunt_cmdi,
    run_hunt_csrf,
    run_hunt_sqli,
    run_hunt_xss,
    run_surface,
    run_validate,
    run_validate_cmdi,
    run_validate_csrf,
    run_validate_sqli,
    run_validate_xss,
)
from bughunter.orchestrator.react import run_react
from bughunter.orchestrator.recon_pipeline import run_recon_pipeline
from bughunter.orchestrator.tools_registry import build_runtime_tools, tool_specs
from bughunter.security import Scope, ScopeError
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.training import export_dataset, load_expectations

_PKG_ROOT = Path(__file__).resolve().parent
_SKILLS_ROOT = _PKG_ROOT / "skills"
_MODELS_DIR = Path("models")
# Ledger rotation: compact a ledger once it passes this size (correctness-preserving).
_LEDGER_MAX_BYTES = 2_000_000


def _fail(msg: str, code: int = 2) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return code


def _resolve_scope(target: str, *, create: bool) -> Scope | None:
    """Load (optionally derive) the target's scope, or print guidance and return None."""
    path = config.scope_path(target)
    try:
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
        print(
            "error: this command needs a model card. Put --model BEFORE the command:\n"
            "       bughunter --model models/qwen3-27b.yaml "
            f"{args.command} <target>",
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
    """Optional test-account config at state/<target>/accounts.json (gitignored)."""
    path = config.target_dir(target) / "accounts.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    return data if isinstance(data, dict) else None


def _idor_inputs(
    accounts: dict[str, object] | None,
) -> tuple[str, str, dict[str, tuple[int, int]]] | None:
    """Extract (attacker, victim, id_map) from accounts.json for the IDOR vertical.

    Returns None when the config is absent, incomplete, or malformed — the caller then
    falls back to the generic probe loop. A well-formed ``id_map`` is an object of
    ``path -> [id_self, id_other]`` with at least one entry.
    """
    if not isinstance(accounts, dict):
        return None
    if not all(k in accounts for k in ("attacker", "victim", "id_map")):
        return None
    raw_map = accounts["id_map"]
    if not isinstance(raw_map, dict) or not raw_map:
        return None
    id_map: dict[str, tuple[int, int]] = {}
    for key, pair in raw_map.items():
        seq = list(pair) if isinstance(pair, (list, tuple)) else []
        if len(seq) != 2:
            return None
        try:
            id_map[str(key)] = (int(seq[0]), int(seq[1]))
        except (TypeError, ValueError):
            return None
    return str(accounts["attacker"]), str(accounts["victim"]), id_map


def _seed_id_map_endpoints(
    memory: Memory, scope: Scope, id_map: dict[str, tuple[int, int]]
) -> int:
    """Seed each id_map path as an auth, untested-for-idor endpoint template.

    ``run_hunt`` only tests endpoints already recorded in the ledger whose ``path`` is a
    key of ``id_map`` (``untested_endpoints(... 'idor', auth=True)``). Recon records the
    CONCRETE ids it observes (``/rest/basket/1``), never the ``{id}`` template, so without
    this the CLI IDOR vertical would have nothing to hunt. Idempotent: a path already in
    the ledger is left alone (re-runs don't duplicate it; folds last-wins on id).
    """
    existing = {ep.path for ep in memory.endpoints()}
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for path in id_map:
        if path in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method="GET", url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": "id", "in": "path"}], auth=True, source="id_map",
                tested_for=[],
            )
        )
        seeded += 1
    return seeded


def _cmdi_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[CmdiPoint]] | None:
    """Extract (identity, points) from accounts.json for the command-injection vertical.

    Shape::

        "cmdi": {"identity": "A",
                 "points": [{"endpoint": "/api/ping", "param": "host", "method": "GET"}]}

    Returns None when absent/malformed (the caller then skips the cmdi vertical). A valid
    config has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults
    to GET. ``identity`` is optional (cmdi may be unauthenticated).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("cmdi")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[CmdiPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        points.append(
            CmdiPoint(endpoint=endpoint, param=param, method=method, extra_params=extra)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_cmdi_endpoints(
    memory: Memory, scope: Scope, points: list[CmdiPoint]
) -> int:
    """Seed each cmdi point's endpoint path as an untested-for-cmdi endpoint template.

    ``run_hunt_cmdi`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the cmdi vertical would have nothing to hunt. Idempotent: a path already
    in the ledger is left alone (folds last-wins).
    """
    # Key by (path, param): two parameters on the same path are each seeded (and tested),
    # never collapsed to one. Idempotent across re-runs.
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (ep.params or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="cmdi_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _xss_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[XssPoint]] | None:
    """Extract (identity, points) from accounts.json for the reflected-XSS vertical.

    Shape::

        "xss": {"identity": "A",
                "points": [{"endpoint": "/search", "param": "q", "method": "GET",
                            "extra_params": {"Submit": "Submit"}}]}

    Returns None when absent/malformed (the caller then skips the xss vertical). A valid
    config has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults to
    GET. ``identity`` is optional (reflected XSS is often unauthenticated).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("xss")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[XssPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        points.append(
            XssPoint(endpoint=endpoint, param=param, method=method, extra_params=extra)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_xss_endpoints(
    memory: Memory, scope: Scope, points: list[XssPoint]
) -> int:
    """Seed each xss point's endpoint path as an untested-for-xss endpoint template.

    ``run_hunt_xss`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the xss vertical would have nothing to hunt. Idempotent: a path already in
    the ledger is left alone (folds last-wins). Keyed by (path, param) like cmdi.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (ep.params or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="xss_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _sqli_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[SqliPoint]] | None:
    """Extract (identity, points) from accounts.json for the SQL-injection vertical.

    Shape (single-request)::

        "sqli": {"identity": "A",
                 "points": [{"endpoint": "/vulnerabilities/sqli/", "param": "id",
                             "method": "GET", "extra_params": {"Submit": "Submit"}}]}

    Shape (SECOND-ORDER — add an optional ``setter``; endpoint/param/method then describe the
    READER)::

        "points": [{"endpoint": "/vulnerabilities/sqli/", "param": "id", "method": "GET",
                    "setter": {"endpoint": "/vulnerabilities/sqli/session-input.php",
                               "param": "id", "method": "POST",
                               "extra_params": {"Submit": "Submit"}}}]

    Returns None when absent/malformed (the caller then skips the sqli vertical). A valid
    config has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults to
    GET. ``identity`` is optional. The time-based signal (``--enable-timing``) and second-order
    mode (``--enable-second-order``) are run-level flags; a point WITHOUT a ``setter`` keeps the
    single-request behaviour unchanged (backward compatible).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("sqli")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[SqliPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        try:
            setter = _sqli_setter(entry.get("setter"))
        except ValueError:
            return None  # a present-but-malformed setter rejects the whole config
        points.append(
            SqliPoint(
                endpoint=endpoint, param=param, method=method, extra_params=extra,
                setter=setter,
            )
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _sqli_setter(raw: object) -> SqliSetter | None:
    """Parse an optional second-order ``setter`` object. None when absent; ValueError when
    present-but-malformed (so the caller rejects the whole sqli config rather than silently
    downgrading an intended second-order point to single-request)."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("sqli setter must be an object")
    endpoint = raw.get("endpoint")
    param = raw.get("param")
    if not isinstance(endpoint, str) or not endpoint:
        raise ValueError("sqli setter needs a non-empty 'endpoint'")
    if not isinstance(param, str) or not param:
        raise ValueError("sqli setter needs a non-empty 'param'")
    method = str(raw.get("method", "POST")).upper()
    if method not in ("GET", "POST"):
        raise ValueError("sqli setter 'method' must be GET or POST")
    raw_extra = raw.get("extra_params", {})
    if not isinstance(raw_extra, dict):
        raise ValueError("sqli setter 'extra_params' must be an object")
    extra = {str(k): str(v) for k, v in raw_extra.items()}
    return SqliSetter(endpoint=endpoint, param=param, method=method, extra_params=extra)


def _seed_sqli_endpoints(
    memory: Memory, scope: Scope, points: list[SqliPoint]
) -> int:
    """Seed each sqli point's endpoint path as an untested-for-sqli endpoint template.

    ``run_hunt_sqli`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the sqli vertical would have nothing to hunt. Idempotent; keyed by
    (path, param) like cmdi/xss so two params on one path are each tested.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (ep.params or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="sqli_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _csrf_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[CsrfPoint]] | None:
    """Extract (identity, points) from accounts.json for the CSRF (mutating) vertical.

    Shape::

        "csrf": {"identity": "A",
                 "points": [{"endpoint": "/account/password", "method": "GET",
                             "fields": {"password_new": "bhx-Pw-1", "password_conf":
                             "bhx-Pw-1", "Change": "Change"},
                             "success": "Password Changed",
                             "restore": {"password_new": "<orig>", "password_conf":
                             "<orig>", "Change": "Change"}}]}

    Returns None when absent/malformed (the caller then skips the csrf vertical). A valid
    point has a non-empty ``endpoint``, ``fields`` and a ``success`` signal; ``method``
    defaults to GET; ``restore`` is optional but strongly recommended (reversibility).
    ``identity`` is optional but CSRF normally needs an authenticated session.
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("csrf")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[CsrfPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_fields = entry.get("fields")
        if not isinstance(raw_fields, dict) or not raw_fields:
            return None
        fields = {str(k): str(v) for k, v in raw_fields.items()}
        success = entry.get("success")
        if not isinstance(success, str) or not success:
            return None
        # Reversibility is a hard constraint for this MUTATING vertical: a point MUST carry a
        # non-empty 'restore' so the benign change is always put back (never leave state
        # mutated). A missing/empty restore makes the whole config invalid (vertical skipped).
        raw_restore = entry.get("restore")
        if not isinstance(raw_restore, dict) or not raw_restore:
            return None
        restore = {str(k): str(v) for k, v in raw_restore.items()}
        points.append(
            CsrfPoint(
                endpoint=endpoint, method=method, fields=fields,
                success=success, restore=restore,
            )
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_csrf_endpoints(
    memory: Memory, scope: Scope, points: list[CsrfPoint]
) -> int:
    """Seed each csrf point's endpoint path as an untested-for-csrf endpoint template.

    ``run_hunt_csrf`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these action endpoints, so
    without seeding the csrf vertical would have nothing to hunt. Idempotent: a path already
    in the ledger is left alone (folds last-wins).
    """
    existing = {ep.path for ep in memory.endpoints()}
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if path in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": "csrf", "in": "form"}], auth=True, source="csrf_config",
                tested_for=[],
            )
        )
        existing.add(path)
        seeded += 1
    return seeded


def _memory(target: str) -> Memory:
    return Memory(
        config.target_dir(target),
        rotate_max_bytes=_LEDGER_MAX_BYTES,
        rotate_backups=3,
    )


def _build_deps(
    args: argparse.Namespace, scope: Scope, card: ModelCard
) -> tuple[RuntimeDeps, HttpClient]:
    """Assemble RuntimeDeps + the HttpClient (caller manages their lifecycles)."""
    guard = config.build_guard(scope, args.target)
    provider = OpenAICompatibleProvider(card)
    template = get_template(card.chat_template)
    counter = make_counter(card, provider)
    budget = Budget(card, counter)
    http = HttpClient(guard)
    sessions = SessionStore()
    accounts = _load_accounts(args.target) or {}
    identities = accounts.get("identities", {})
    if isinstance(identities, dict):
        for label, headers in identities.items():
            if isinstance(headers, dict):
                sessions.set(Identity(str(label), {str(k): str(v) for k, v in headers.items()}))
    # CSRF is a MUTATING family: only wire it when --enable-mutation was explicitly passed
    # (and it never reaches the MCP surface, which calls build_runtime_tools positionally).
    include_csrf = bool(getattr(args, "enable_mutation", False))
    # cmdi, xss and sqli are read-only (active but no state change): always wired in the CLI.
    # csrf is MUTATING and gated behind --enable-mutation. The MCP runtime calls
    # build_runtime_tools positionally, so none of these ever reaches the MCP surface.
    tools, specs = build_runtime_tools(
        http, sessions, include_cmdi=True, include_xss=True, include_sqli=True,
        include_csrf=include_csrf,
    )
    ctx = RunCtx(
        target=args.target,
        raw_dir=config.raw_dir(args.target),
        tool_output_max_tokens=card.tool_output_max_tokens,
        count_tokens=counter.count,
    )
    traj = config.trajectories_path(args.target)
    traj.parent.mkdir(parents=True, exist_ok=True)
    logger = TrajectoryLogger(traj, run_id=uuid.uuid4().hex, model_id=card.id)
    deps = RuntimeDeps(
        card=card, provider=provider, template=template, budget=budget, guard=guard,
        ctx=ctx, memory=_memory(args.target), logger=logger, tools=tools, tool_specs=specs,
        pkg_root=_PKG_ROOT, skills_root=_SKILLS_ROOT,
    )
    return deps, http


# --- commands ----------------------------------------------------------------


def cmd_status(args: argparse.Namespace) -> int:
    """Doctor: list model cards + which external recon tools are present."""
    config.load_dotenv()
    report = doctor.build_report(_MODELS_DIR)
    print(report.render())
    return 0


def cmd_recon(args: argparse.Namespace) -> int:
    """Deterministic, NON-LLM recon pipeline → endpoints.jsonl (burns no model tokens)."""
    config.load_dotenv()
    scope = _resolve_scope(args.target, create=True)
    if scope is None:
        return 2
    guard = config.build_guard(scope, args.target)
    memory = _memory(args.target)
    # recon output is deterministic text written to disk; no model tokenizer involved.
    ctx = RunCtx(
        target=args.target, raw_dir=config.raw_dir(args.target),
        tool_output_max_tokens=10_000, count_tokens=lambda s: len(s.split()),
    )
    print(f"target: {args.target}  assets: {len(scope.assets)}")
    report = run_recon_pipeline(
        scope=scope, guard=guard, ctx=ctx, memory=memory,
        light_nuclei=args.nuclei, crawl=not args.no_crawl,
    )
    for line in report.tool_lines():
        print(line)
    print(f"endpoints recorded: {len(report.endpoints)} -> {memory.endpoints_path}")
    return 0


def cmd_surface(args: argparse.Namespace) -> int:
    """LLM ranks the script-generated attack surface to prioritise hunting."""
    config.load_dotenv()
    card = _require_model(args)
    if card is None:
        return 2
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


def cmd_hunt(args: argparse.Namespace) -> int:
    """Hunt for IDOR via the model when accounts.json gives an id_map; else probe seeds.

    With ``state/<target>/accounts.json`` providing attacker/victim/id_map (and unless
    ``--goal`` overrides), the real IDOR vertical runs: each id_map path is seeded as an
    endpoint, then the model-driven ``run_hunt`` persists draft findings for
    ``validate`` to re-test independently. Without an id_map (or behind ``--goal``) it
    falls back to the generic probe-and-summarise loop.
    """
    config.load_dotenv()
    card = _require_model(args)
    if card is None:
        return 2
    scope = _resolve_scope(args.target, create=False)
    if scope is None:
        return 2
    deps, http = _build_deps(args, scope, card)
    accounts = None if args.goal else _load_accounts(args.target)
    idor = _idor_inputs(accounts) if accounts is not None else None
    cmdi = _cmdi_config(accounts) if accounts is not None else None
    xss = _xss_config(accounts) if accounts is not None else None
    sqli = _sqli_config(accounts) if accounts is not None else None
    enable_timing = bool(getattr(args, "enable_timing", False))
    enable_second_order = bool(getattr(args, "enable_second_order", False))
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
    mutation = bool(getattr(args, "enable_mutation", False))
    csrf = _csrf_config(accounts) if (accounts is not None and mutation) else None
    if accounts is not None and not mutation and _csrf_config(accounts) is not None:
        print(
            "note: accounts.json has a 'csrf' block but CSRF is MUTATING and off by "
            "default; re-run with --enable-mutation to test it.",
            file=sys.stderr,
        )
    if (
        idor is not None or cmdi is not None or xss is not None
        or sqli is not None or csrf is not None
    ):
        findings = []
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
        except Exception as exc:  # noqa: BLE001 - CLI boundary
            print(f"error: hunt aborted: {type(exc).__name__}: {exc}", file=sys.stderr)
            print(f"       (is the LLM endpoint reachable at {card.endpoint}?)", file=sys.stderr)
            return 1
        for f in findings:
            print(f"  draft {f.id}: {f.title} (status={f.status})")
        print(f"draft findings: {len(findings)} -> {deps.memory.findings_path}")
        print(f"next: bughunter --model {args.model} validate {args.target}")
        return 0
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
    try:
        with http, deps.logger:
            steps = run_react(
                task, card=card, provider=deps.provider, template=deps.template,
                budget=deps.budget, guard=deps.guard, tools=deps.tools, tool_specs=tool_specs(),
                ctx=deps.ctx, logger=deps.logger, agents_md=load_agents_md(_PKG_ROOT),
                skill_md=load_skill_md(_SKILLS_ROOT, task.skill), reasoning=card.reasoning,
                skills_root=_SKILLS_ROOT,
            )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: hunt aborted: {type(exc).__name__}: {exc}", file=sys.stderr)
        print(f"       (is the LLM endpoint reachable at {card.endpoint}?)", file=sys.stderr)
        return 1
    for step in steps:
        tag = "final" if step.done and step.action.tool == "final" else step.action.tool
        print(f"  step {step.step}: {tag}")
    print(f"trajectory: {config.trajectories_path(args.target)}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Independent re-test of draft findings (IDOR, cmdi, xss and/or csrf, per accounts.json)."""
    config.load_dotenv()
    card = _require_model(args)
    if card is None:
        return 2
    scope = _resolve_scope(args.target, create=False)
    if scope is None:
        return 2
    accounts = _load_accounts(args.target)
    idor = _idor_inputs(accounts)
    cmdi = _cmdi_config(accounts)
    xss = _xss_config(accounts)
    sqli = _sqli_config(accounts)
    enable_timing = bool(getattr(args, "enable_timing", False))
    enable_second_order = bool(getattr(args, "enable_second_order", False))
    mutation = bool(getattr(args, "enable_mutation", False))
    csrf = _csrf_config(accounts) if mutation else None
    if accounts is not None and not mutation and _csrf_config(accounts) is not None:
        print(
            "note: accounts.json has a 'csrf' block but CSRF is MUTATING and off by "
            "default; re-run validate with --enable-mutation to re-test it.",
            file=sys.stderr,
        )
    if idor is None and cmdi is None and xss is None and sqli is None and csrf is None:
        print(
            "validate needs a test-account config. Create "
            f"{config.target_dir(args.target) / 'accounts.json'} with an IDOR, cmdi, xss, "
            "sqli and/or csrf vertical:\n"
            '  IDOR: {"attacker":"A","victim":"B","identities":{"A":{"Authorization":'
            '"Bearer .."},"B":{...}},"id_map":{"/rest/basket/{id}":[6,7]}}\n'
            '  cmdi: {"identities":{"A":{"Cookie":"session=.."}},"cmdi":{"identity":"A",'
            '"points":[{"endpoint":"/api/ping","param":"host","method":"GET"}]}}\n'
            '  xss:  {"xss":{"identity":"A","points":[{"endpoint":"/search","param":"q",'
            '"method":"GET"}]}}\n'
            '  sqli: {"sqli":{"identity":"A","points":[{"endpoint":"/vulnerabilities/sqli/",'
            '"param":"id","method":"GET","extra_params":{"Submit":"Submit"}}]}}'
            " (time-based signal needs --enable-timing)\n"
            '  csrf (needs --enable-mutation): {"identities":{"A":{"Cookie":"session=.."}},'
            '"csrf":{"identity":"A","points":[{"endpoint":"/account/password","method":'
            '"GET","fields":{"password_new":"bhx1","password_conf":"bhx1","Change":"Change"},'
            '"success":"Password Changed","restore":{"password_new":"orig","password_conf":'
            '"orig","Change":"Change"}}]}}',
            file=sys.stderr,
        )
        return 2
    deps, http = _build_deps(args, scope, card)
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
            if csrf is not None:
                csrf_identity, csrf_points = csrf
                validated += run_validate_csrf(
                    deps, identity=csrf_identity, points=csrf_points
                )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        return _fail(f"validate aborted: {type(exc).__name__}: {exc}", 1)
    for f in validated:
        verdict = f.validator.verdict if f.validator else "?"
        print(f"  {f.id}: {f.title} -> {verdict} (status={f.status})")
    print(f"findings: {deps.memory.findings_path}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Print validated/draft findings sorted by severity (full triage is P3)."""
    config.load_dotenv()
    memory = _memory(args.target)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings = sorted(
        memory.findings(), key=lambda f: (order.get(f.severity, 9), f.id)
    )
    if not findings:
        print("no findings yet.")
        return 0
    for f in findings:
        verdict = f.validator.verdict if f.validator else "unvalidated"
        cwes = ", ".join(f.cwe)
        print(f"[{f.severity}] {f.title} ({cwes}) status={f.status} validator={verdict}")
    return 0


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    """Serve the scope-gated bughunter tools over stdio MCP (the Claude/ChatGPT brain).

    Requires an EXPLICITLY loaded scope (state/<target>/scope.json). The model card is
    optional: without one, recon/http_probe/idor_probe still run and the LLM-backed tools
    report a clear error when called. stdout is the JSON-RPC channel — all human-facing
    messages go to stderr.
    """
    config.load_dotenv()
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
    runtime = McpRuntime(
        target=args.target, scope=scope, guard=guard, card=card,
        enable_mutation=args.enable_mutation, models_dir=_MODELS_DIR,
    )
    server = McpServer(runtime)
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
    config.load_dotenv()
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
        enable_mutation=args.enable_mutation, models_dir=_MODELS_DIR,
    )
    print(report.render())
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    """Run a benchmark suite against a model card and print a metrics report."""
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
        state_root=config.state_root() / "bench",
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bughunter", description=__doc__)
    # The ONLY model lever, placed before the command.
    parser.add_argument("--model", default=None, help="path to a model card YAML (global)")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_target(p: argparse.ArgumentParser) -> None:
        p.add_argument("target", help="target name / asset (domain, *.wildcard, URL, IP)")

    p_status = sub.add_parser("status", help="list model cards + external recon tools")
    p_status.set_defaults(func=cmd_status)

    p_recon = sub.add_parser("recon", aliases=["r"], help="deterministic recon -> endpoints.jsonl")
    add_target(p_recon)
    p_recon.add_argument("--nuclei", action="store_true", help="add a light nuclei signal sweep")
    p_recon.add_argument("--no-crawl", action="store_true", help="skip katana/gau crawling")
    p_recon.set_defaults(func=cmd_recon)

    p_surface = sub.add_parser("surface", help="LLM ranks the attack surface for hunting")
    add_target(p_surface)
    p_surface.set_defaults(func=cmd_surface)

    p_hunt = sub.add_parser("hunt", aliases=["h"], help="run the ReAct loop against the model")
    add_target(p_hunt)
    p_hunt.add_argument("--goal", default=None, help="override the hunt goal")
    p_hunt.add_argument("--max-steps", type=int, default=6, dest="max_steps")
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
    p_validate.set_defaults(func=cmd_validate)

    p_report = sub.add_parser("report", help="print findings sorted by severity")
    add_target(p_report)
    p_report.set_defaults(func=cmd_report)

    p_mcp = sub.add_parser("mcp", help="MCP server: expose the engine to Claude/ChatGPT")
    mcp_sub = p_mcp.add_subparsers(dest="mcp_command", required=True)
    p_serve = mcp_sub.add_parser("serve", help="serve the scope-gated tools over stdio")
    add_target(p_serve)
    p_serve.add_argument(
        "--enable-mutation", action="store_true", dest="enable_mutation",
        help="allow mutating tools (auth/login); off by default",
    )
    p_serve.set_defaults(func=cmd_mcp_serve)
    p_mcp_doctor = mcp_sub.add_parser("doctor", help="list exposed tools + preflight checks")
    add_target(p_mcp_doctor)
    p_mcp_doctor.add_argument(
        "--enable-mutation", action="store_true", dest="enable_mutation",
        help="show mutating tools as exposed",
    )
    p_mcp_doctor.set_defaults(func=cmd_mcp_doctor)

    p_export = sub.add_parser(
        "export-dataset",
        help="export SFT/KTO training data from trajectories (files only, no training)",
    )
    p_export.add_argument("--target", required=True, help="target name (reads state/<target>/)")
    p_export.add_argument("--format", required=True, choices=["sft", "kto"], dest="fmt")
    p_export.add_argument(
        "--model", default=None, dest="model_filter",
        help="export only this model_id (or the id of this model card YAML)",
    )
    p_export.add_argument(
        "--out", default=None, help="output dir (default: state/<target>/datasets/<format>)"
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

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
