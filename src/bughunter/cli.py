"""bughunter CLI — recon | hunt | validate | report | bench.

The ONLY lever to switch models is ``--model <card.yaml>`` (27B dense ↔ MoE).
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

from bughunter import config
from bughunter.agents.base import HUNTER
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import (
    Budget,
    OpenAICompatibleProvider,
    get_template,
    load_model_card,
    make_counter,
)
from bughunter.orchestrator.context import load_agents_md, load_skill_md
from bughunter.orchestrator.react import run_react
from bughunter.orchestrator.tools_registry import build_tools, tool_specs
from bughunter.security import ScopeError, load_scope
from bughunter.tools.base import RunCtx
from bughunter.tools.http import HttpClient

_PKG_ROOT = Path(__file__).resolve().parent
_SKILLS_ROOT = _PKG_ROOT / "skills"


def _load_scope_or_exit(target: str) -> object:
    path = config.scope_path(target)
    if not path.exists():
        print(
            f"error: no scope for target '{target}'.\n"
            f"       create {path} : {{\"assets\": [\"example.com\"], \"exclusions\": []}}",
            file=sys.stderr,
        )
        raise SystemExit(2)
    try:
        return load_scope(path)
    except (ScopeError, ValueError) as exc:
        print(f"error: invalid scope.json: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def cmd_recon(args: argparse.Namespace) -> int:
    """Offline: print the resolved scope and the probe seeds (no LLM)."""
    scope = _load_scope_or_exit(args.target)
    seeds = config.seed_urls(scope)  # type: ignore[arg-type]
    print(f"target: {args.target}")
    print(f"assets: {len(scope.assets)}  exclusions: {len(scope.exclusions)}")  # type: ignore[attr-defined]
    for asset in scope.assets:  # type: ignore[attr-defined]
        print(f"  - {asset.normalized} [{asset.fmt}] executable={asset.executable}")
    print(f"seeds ({len(seeds)}):")
    for seed in seeds:
        print(f"  - {seed}")
    print("\nRun `bughunter hunt` to probe them with a model.")
    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    config.load_dotenv()
    card = load_model_card(args.model)
    scope = _load_scope_or_exit(args.target)
    guard = config.build_guard(scope, args.target)  # type: ignore[arg-type]
    seeds = config.seed_urls(scope)[:10]  # type: ignore[arg-type]

    provider = OpenAICompatibleProvider(card)
    template = get_template(card.chat_template)
    counter = make_counter(card, provider)
    budget = Budget(card, counter)

    http = HttpClient(guard)
    tools = build_tools(http)
    ctx = RunCtx(
        target=args.target,
        raw_dir=config.raw_dir(args.target),
        tool_output_max_tokens=card.tool_output_max_tokens,
        count_tokens=counter.count,
    )

    traj = config.trajectories_path(args.target)
    traj.parent.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex
    logger = TrajectoryLogger(traj, run_id=run_id, model_id=card.id)

    goal = args.goal or (
        "Probe each in-scope seed URL with http_probe and report status, server and "
        "title. When you have probed them, finish with a short summary."
    )
    task = HUNTER.make_task(goal, state_slice={"seeds": seeds}, max_steps=args.max_steps)

    print(f"target={args.target} model={card.id} endpoint={card.endpoint} run={run_id}")
    try:
        with http, logger:
            steps = run_react(
                task,
                card=card,
                provider=provider,
                template=template,
                budget=budget,
                guard=guard,
                tools=tools,
                tool_specs=tool_specs(),
                ctx=ctx,
                logger=logger,
                agents_md=load_agents_md(_PKG_ROOT),
                skill_md=load_skill_md(_SKILLS_ROOT, task.skill),
                reasoning=card.reasoning,
            )
    except Exception as exc:  # noqa: BLE001 - CLI boundary: report, don't traceback
        print(f"error: hunt aborted: {type(exc).__name__}: {exc}", file=sys.stderr)
        print(f"       (is the LLM endpoint reachable at {card.endpoint}?)", file=sys.stderr)
        return 1

    for step in steps:
        tag = "final" if step.done and step.action.tool == "final" else step.action.tool
        print(f"  step {step.step}: {tag}")
    print(f"trajectory: {traj}")
    return 0


def _not_yet(name: str, phase: str) -> int:
    print(f"`{name}` is planned for {phase}. See PLAN.md §12.", file=sys.stderr)
    return 1


def cmd_validate(args: argparse.Namespace) -> int:
    return _not_yet("validate", "P2")


def cmd_report(args: argparse.Namespace) -> int:
    return _not_yet("report", "P3")


def cmd_bench(args: argparse.Namespace) -> int:
    return _not_yet("bench", "P2")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bughunter", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def add_target(p: argparse.ArgumentParser) -> None:
        p.add_argument("--target", required=True, help="target name -> state/<target>/")

    def add_model(p: argparse.ArgumentParser) -> None:
        p.add_argument("--model", required=True, help="path to a model card YAML")

    p_recon = sub.add_parser("recon", help="show resolved scope + probe seeds (offline)")
    add_target(p_recon)
    p_recon.set_defaults(func=cmd_recon)

    p_hunt = sub.add_parser("hunt", help="run the ReAct loop against the local endpoint")
    add_target(p_hunt)
    add_model(p_hunt)
    p_hunt.add_argument("--goal", default=None, help="override the hunt goal")
    p_hunt.add_argument("--max-steps", type=int, default=6, dest="max_steps")
    p_hunt.add_argument("--family", default=None, help="vuln family (P1+)")
    p_hunt.set_defaults(func=cmd_hunt)

    p_validate = sub.add_parser("validate", help="(P2) independent re-test of findings")
    add_target(p_validate)
    add_model(p_validate)
    p_validate.set_defaults(func=cmd_validate)

    p_report = sub.add_parser("report", help="(P3) sortable final report")
    add_target(p_report)
    p_report.set_defaults(func=cmd_report)

    p_bench = sub.add_parser("bench", help="(P2) benchmark harness")
    add_model(p_bench)
    p_bench.add_argument("--suite", default="dvwa")
    p_bench.set_defaults(func=cmd_bench)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = args.func
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
