"""Deliverable B/9: the LLM chain runs IDENTICALLY on two shipped cloud model cards.

No live endpoint is ever contacted here, so a deterministic brain stands in — but two real
cards (claude-opus frontier + claude-haiku cheap tier) drive the SAME code with no model-specific
branch. A smaller budget triggers model-bound history compaction. Any assumption baked to
one model would make one of these fall.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import httpx
import pytest

from bughunter.agents.base import HUNTER
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import Budget, CompletionRequest, CompletionResult, get_template
from bughunter.llm.model_card import load_model_card
from bughunter.memory import Memory
from bughunter.orchestrator.pipeline import RuntimeDeps, run_hunt, run_recon, run_validate
from bughunter.orchestrator.react import run_react
from bughunter.orchestrator.tools_registry import build_runtime_tools, build_tools, tool_specs
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from test_pipeline import _Brain, _Counter, _mock_shop

_MODELS = Path(__file__).resolve().parents[1] / "models"
_CARDS = [_MODELS / "claude-opus.yaml", _MODELS / "claude-haiku.yaml"]
BASE = "https://shop.test"


def _deps_for_card(card_path: Path, tmp_path: Path) -> tuple[RuntimeDeps, Memory, HttpClient]:
    # Use the REAL card (its template/tool_calling/context), but a word counter so no live
    # tokenizer endpoint is contacted.
    card = load_model_card(card_path)
    guard = ScopeGuard(
        [detect_scope_asset("shop.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=_mock_shop(), follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("alice", {"Authorization": "Bearer TOK-alice"}))
    sessions.set(Identity("bob", {"Authorization": "Bearer TOK-bob"}))
    tools, specs = build_runtime_tools(http, sessions)
    state = tmp_path / "state"
    memory = Memory(state)
    pkg = Path("src/bughunter").resolve()
    deps = RuntimeDeps(
        card=card, provider=_Brain(), template=get_template(card.chat_template),
        budget=Budget(card, _Counter()), guard=guard,
        ctx=RunCtx(target="t", raw_dir=state / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split())),
        memory=memory, logger=TrajectoryLogger(state / "t.jsonl", run_id="r", model_id=card.id),
        tools=tools, tool_specs=specs, pkg_root=pkg, skills_root=pkg / "skills",
    )
    return deps, memory, http


@pytest.mark.parametrize("card_path", _CARDS, ids=lambda p: p.stem)
def test_chain_runs_identically_on_each_card(card_path: Path, tmp_path: Path) -> None:
    deps, memory, http = _deps_for_card(card_path, tmp_path)
    id_map = {"/rest/basket/{id}": (10, 11), "/api/Cards/{id}": (20, 21)}
    with http, deps.logger:
        run_recon(deps, BASE)
        findings = run_hunt(deps, attacker="alice", victim="bob", id_map=id_map)
        validated = run_validate(deps, attacker="alice", victim="bob", id_map=id_map)
    # Same outcome regardless of card: exactly the basket IDOR, validated.
    assert [f.title for f in findings] == ["IDOR on /rest/basket/{id}"]
    assert len(validated) == 1 and validated[0].status == "validated"
    # Results are tagged with THIS card's id (model-agnostic, never hardcoded).
    assert validated[0].validator is not None
    assert validated[0].validator.model_id == deps.card.id


def test_both_cards_share_template_but_differ_in_model_and_tariff() -> None:
    frontier = load_model_card(_CARDS[0])
    cheap = load_model_card(_CARDS[1])
    assert frontier.chat_template == cheap.chat_template == "generic"  # same handling
    assert frontier.id != cheap.id  # distinct ids tag trajectories
    # The two Claude tiers genuinely differ (model id + price), driving the same code.
    assert frontier.model != cheap.model
    assert frontier.tariff != cheap.tariff


def _html(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<title>x</title>")


class _AlwaysProbe:
    def __init__(self) -> None:
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        text = json.dumps(
            {"action": {"tool": "http_probe", "args": {"url": "https://example.com/"}}}
        )
        return CompletionResult(
            text=text, prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None
        )


def _history_len(req: CompletionRequest) -> int:
    return sum(1 for m in req.messages if m.role in ("assistant", "user"))


def _run_budget(tmp_path: Path, kv_budget: int) -> list[int]:
    card = dataclasses.replace(
        load_model_card(_CARDS[0]), kv_cache_budget_tokens=kv_budget, max_output_tokens=5
    )
    guard = ScopeGuard(
        [detect_scope_asset("example.com")], ExecutionPolicy(required_user_agent="t/1.0")
    )
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(_html)))
    provider = _AlwaysProbe()
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=50,
                 count_tokens=lambda s: len(s.split()))
    logger = TrajectoryLogger(tmp_path / "t.jsonl", run_id="r", model_id=card.id)
    with http, logger:
        run_react(
            HUNTER.make_task("t", {}, max_steps=6), card=card, provider=provider,
            template=get_template("qwen3"), budget=Budget(card, _Counter()), guard=guard,
            tools=build_tools(http), tool_specs=tool_specs(), ctx=ctx, logger=logger,
        )
    return [_history_len(r) for r in provider.requests]


def test_small_budget_triggers_model_bound_history_compaction(tmp_path: Path) -> None:
    # A generous budget lets history grow step by step; a tight one (base fits, but little
    # room for history) caps it (oldest dropped) via the model-bound counter.
    generous = _run_budget(tmp_path / "a", kv_budget=100_000)
    tight = _run_budget(tmp_path / "b", kv_budget=200)
    assert generous[-1] > generous[0]  # history accumulated
    assert max(tight) <= max(generous)  # the tight budget bounded the context
    assert max(tight) < generous[-1]  # and genuinely trimmed vs the generous run
