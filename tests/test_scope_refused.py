"""S2-6 — the ``SCOPE_REFUSED`` reason for all-refused unprobed subtasks (PLAN §S2.7, I39).

A subtask whose EVERY attempted tool call was refused by the scope guard (no probe facts) is
flagged ``scope_refused`` (never also ``step_budget_exhausted``: the most precise cause wins)
and takes the EXISTING unprobed path (rows 5/8, +1 attempt, exhaustion => ``needs_human`` /
exit 11) with the reason ``SCOPE_REFUSED`` (``EXHAUSTED_SCOPE_REFUSED`` once exhausted). A
hunt retry gets the existing ``HINTS["HUNT_UNPROBED"]`` hint, never a ``CAUSE_HINTS`` one.
One refusal + one tool error / observation => not scope-refused; unknown tools only => the
step budget (I26 unchanged). Also S2-5 advisory A1: the MCP ``hunt`` tool passes
``max_steps`` RAW to ``make_task`` (bool/str/float/inf => a clean ``isError``).

Hermetic: placeholder hosts, a REAL ``ScopeGuard`` refusing an out-of-scope placeholder host,
scripted providers, benign spy tools (no payload), the HTTP mock transport is never reached,
any socket connect refused (I9).
"""

from __future__ import annotations

import json
import socket
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from _campaign_fakes import World, digest, world
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_NEEDS_HUMAN,
    CampaignStore,
    IllegalTransition,
    Transition,
    WorkItem,
    decide,
    transition,
)
from bughunter.campaign.feedback import _UNPROBED_HINT, CAUSE_HINTS, HINTS
from bughunter.campaign.model import (
    EXHAUSTED_REASONS,
    SCOPE_REFUSED_REASONS,
    STEP_BUDGET_REASONS,
    TRANSITION_EVENTS,
    UNPROBED_EVENTS,
)
from bughunter.campaign.transitions import EXHAUSTION, LEGAL_EDGES, check_successor
from bughunter.cli import main
from bughunter.llm import CompletionRequest, CompletionResult, ToolCall
from bughunter.llm.model_card import load_model_card
from bughunter.mcp import McpRuntime, McpServer
from bughunter.orchestrator import pipeline
from bughunter.orchestrator.pipeline import (
    HuntOutcome,
    ValidateOutcome,
    _budget_cause,
    _scope_refused,
)
from bughunter.orchestrator.react import StepResult
from bughunter.orchestrator.verticals import Lead
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools import ScopeViolation, ToolResult
from bughunter.tools.base import RunCtx
from bughunter.tools.http import HttpClient
from test_campaign_step_budget import BudgetVertical, _forge_reason, cfg, reasons
from test_campaign_transitions import DRAFT, LEGAL, _item, _kwargs
from test_step_budget import (
    FAMILIES,
    GARBAGE,
    KINDS,
    NEVER,
    Script,
    call,
    endpoint,
    make_deps,
    probe,
)

TARGET = "shop.example"
OUTSIDE = "https://other.invalid/c/1"            # never covered by any test scope
_CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")
HINT = HINTS["HUNT_UNPROBED"]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a scope-refused test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# --- frozen vocabulary ------------------------------------------------------------------------

def test_vocabulary_and_unchanged_table() -> None:
    assert set(SCOPE_REFUSED_REASONS) == {"SCOPE_REFUSED", "EXHAUSTED_SCOPE_REFUSED"}
    assert {"STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"} == set(STEP_BUDGET_REASONS)
    assert {"EXHAUSTED_NEGATIVE", "EXHAUSTED_DISPUTED", "EXHAUSTED_UNPROBED",
            "EXHAUSTED_RECON"} == set(EXHAUSTED_REASONS)
    assert len(LEGAL_EDGES) == 22
    assert EXHAUSTION["HUNT_UNPROBED"] == EXHAUSTION["VALIDATE_UNPROBED"] == (
        "needs_human", "EXHAUSTED_UNPROBED")
    assert set(CAUSE_HINTS) == {"STEP_BUDGET", "PARTIAL_REFUSED"}  # no SCOPE_REFUSED hint
    assert HINT == HINTS["VALIDATE_UNPROBED"] == _UNPROBED_HINT
    assert EXIT_NEEDS_HUMAN == 11


# --- StepResult.outcome + the pure detection ---------------------------------------------------

def test_step_result_outcome_is_a_final_defaulted_field() -> None:
    assert list(StepResult.__dataclass_fields__)[-1] == "outcome"
    assert StepResult(1, ToolCall("t", {}), None, None, False).outcome == ""


def _s(outcome: str, n: int = 1) -> StepResult:
    return StepResult(n, ToolCall("x", {}), None, None, outcome in (
        "done", "parse_failed", "budget_exceeded"), outcome=outcome)


@pytest.mark.parametrize(("outcomes", "facts", "expected"), [
    (["scope_denied"], None, True),
    (["scope_denied", "scope_denied", "scope_denied"], None, True),
    (["scope_denied", "unknown_tool"], None, True),          # unknown: nothing attempted
    (["unknown_tool", "scope_denied", "done"], None, True),
    (["scope_denied", "parse_failed"], None, True),
    (["scope_denied", "budget_exceeded"], None, True),
    (["scope_denied", "tool_error"], None, False),            # one refusal + one tool error
    (["tool_error", "scope_denied"], None, False),
    (["scope_denied", "observed"], None, False),
    (["unknown_tool", "unknown_tool"], None, False),          # unknown only: not refused
    (["done"], None, False),
    ([], None, False),
    (["scope_denied"], {"x": 1}, False),                      # probe facts => probed
])
def test_scope_refused_is_a_pure_function_of_the_steps(
    outcomes: list[str], facts: dict[str, Any] | None, expected: bool
) -> None:
    steps = [_s(o, n) for n, o in enumerate(outcomes, 1)]
    assert _scope_refused(steps, facts) is expected


def test_scope_refused_wins_over_the_step_budget() -> None:
    steps = [_s("scope_denied", n) for n in (1, 2)]
    assert _budget_cause(steps, None, 2) is False                 # would be exhaustion
    mixed = [_s("scope_denied", 1), _s("tool_error", 2)]
    assert _budget_cause(mixed, None, 2) is True


# --- the *_one with a real guard refusal -------------------------------------------------------

class SpyProbe:
    """``<family>_probe`` that never touches HTTP. Per call, a mode (the last repeats):
    ``refuse`` => the REAL guard's Decision on an out-of-scope placeholder URL, raised as
    ScopeViolation; ``error`` => a benign ValueError (tool_error)."""

    category = "AUTHENTICATED_TESTING"

    def __init__(self, family: str, modes: list[str]) -> None:
        self.name = f"{family}_probe"
        self.modes = modes
        self.calls = 0
        self.decisions: list[str] = []

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        mode = self.modes[min(self.calls, len(self.modes) - 1)]
        self.calls += 1
        if mode == "error":
            raise ValueError("benign tool error")
        decision = guard.check_url(OUTSIDE, "AUTHENTICATED_TESTING")
        self.decisions.append(decision.reason)
        assert not decision.allow
        raise ScopeViolation(decision)


class NoteTool:
    """A known, non-probe tool that returns an observation without probe facts."""

    name = "note_tool"
    category = "PASSIVE"

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        return ToolResult(tool=self.name, summary="noted", facts={}, raw_ref="", truncated=False)


# (kind, persist_unprobed): validate runs on BOTH paths — the historical CLI path
# (persist_unprobed=True) and the engine's row-8 path (persist_unprobed=False).
PATHS: list[tuple[str, bool | None]] = [("hunt", None), ("validate", True), ("validate", False)]
PATH_IDS = ["hunt", "validate-persist", "validate-engine"]


def run_one(tmp_path: Path, kind: str, family: str, actions: list[Any], modes: list[str],
            max_steps: int = 3, persist: bool | None = None) -> tuple[Any, Script, SpyProbe]:
    provider = Script(actions)
    deps, _fake = make_deps(tmp_path, family, provider)
    spy = SpyProbe(family, modes)
    deps.tools.clear()
    deps.tools.update({spy.name: spy, "note_tool": NoteTool()})  # type: ignore[dict-item]
    ep = endpoint(deps.memory, family)
    with deps.logger:
        extra: dict[str, Any] = {} if persist is None else {"persist_unprobed": persist}
        out = call(kind, family, deps, ep, max_steps=max_steps, **extra)
    if persist is False:
        assert out.finding is None  # engine path: an unprobed validate writes no verdict
    return out, provider, spy


@pytest.mark.parametrize(("kind", "persist"), PATHS, ids=PATH_IDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_every_call_refused_is_scope_refused_not_step_budget(
    tmp_path: Path, family: str, kind: str, persist: bool | None
) -> None:
    out, provider, spy = run_one(tmp_path, kind, family, [probe(family)], ["refuse"],
                                 persist=persist)
    assert len(provider.requests) == 3 and spy.calls == 3
    assert spy.decisions == ["OUT_OF_SCOPE"] * 3
    assert (out.probed, out.scope_refused, out.step_budget_exhausted) == (False, True, False)


@pytest.mark.parametrize(("kind", "persist"), PATHS, ids=PATH_IDS)
@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize(("actions", "modes"), [
    ("probe", ["refuse", "error", "refuse"]),                   # a refusal + a tool error
    ("probe-then-note", ["refuse"]),                            # a refusal + an observation
], ids=["tool_error", "observed"])
def test_a_mixed_run_is_not_scope_refused(
    tmp_path: Path, family: str, kind: str, persist: bool | None, actions: str,
    modes: list[str],
) -> None:
    script: list[Any] = ([probe(family)] if actions == "probe"
                         else [probe(family), {"tool": "note_tool", "args": {}}])
    out, provider, _spy = run_one(tmp_path, kind, family, script, modes, persist=persist)
    assert len(provider.requests) == 3
    assert (out.probed, out.scope_refused, out.step_budget_exhausted) == (False, False, True)


@pytest.mark.parametrize(("kind", "persist"), PATHS, ids=PATH_IDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_unknown_tool_only_stays_step_budget(
    tmp_path: Path, family: str, kind: str, persist: bool | None
) -> None:
    out, _provider, spy = run_one(tmp_path, kind, family, [NEVER], ["refuse"], persist=persist)
    assert spy.calls == 0
    assert (out.scope_refused, out.step_budget_exhausted) == (False, True)


@pytest.mark.parametrize("kind", KINDS)
def test_refusals_then_final_is_scope_refused(tmp_path: Path, kind: str) -> None:
    out, provider, _ = run_one(tmp_path, kind, "idor",
                               [probe("idor"), {"tool": "final", "args": {}}], ["refuse"])
    assert len(provider.requests) == 2
    assert (out.scope_refused, out.step_budget_exhausted) == (True, False)


@pytest.mark.parametrize(("actions", "expected"), [
    ([probe("idor"), {"tool": "note_tool", "args": {}}, NEVER, probe("idor"),
      {"tool": "final", "args": {}}],
     ["scope_denied", "observed", "unknown_tool", "tool_error", "done"]),
    ([GARBAGE], ["parse_failed"]),
], ids=["every-kind", "parse_failed"])
def test_step_results_carry_the_logged_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, actions: list[Any], expected: list[str]
) -> None:
    seen: list[list[str]] = []
    real = pipeline._scope_refused

    def spy(steps: list[StepResult], facts: Any) -> bool:
        seen.append([s.outcome for s in steps])
        return real(steps, facts)

    monkeypatch.setattr(pipeline, "_scope_refused", spy)
    run_one(tmp_path, "hunt", "idor", actions, ["refuse", "error"], max_steps=6)
    assert seen and seen[0] == expected
    lines = (tmp_path / "state" / "traj.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["outcome"] for line in lines] == expected   # == the logged value


# --- outcome invariants ------------------------------------------------------------------------

def _hunt(**kw: Any) -> HuntOutcome:
    base: dict[str, Any] = {"endpoint_id": "ep_1", "family": "idor", "probed": False,
                            "positive": False, "hypothesis": None, "finding": None,
                            "digest": digest("idor", probed=False)}
    return HuntOutcome(**(base | kw))


def _validate(**kw: Any) -> ValidateOutcome:
    base: dict[str, Any] = {"finding_id": "fd_1", "family": "idor", "probed": False,
                            "confirmed": False, "finding": None,
                            "digest": digest("idor", probed=False)}
    return ValidateOutcome(**(base | kw))


def test_outcome_invariants() -> None:
    assert _hunt().scope_refused is False and _validate().scope_refused is False
    assert _hunt(scope_refused=True).probed is False
    for bad in ({"probed": True}, {"step_budget_exhausted": True},
                {"hypothesis": object()}, {"finding": DRAFT}):
        with pytest.raises(ValueError, match="scope_refused"):
            _hunt(scope_refused=True, **bad)
    assert _validate(scope_refused=True, finding=DRAFT).finding is DRAFT
    for bad in ({"probed": True}, {"step_budget_exhausted": True}):
        with pytest.raises(ValueError, match="scope_refused"):
            _validate(scope_refused=True, **bad)


# --- the pure table: rows 5/8 only ------------------------------------------------------------

ROWS = [("to_hunt", "HUNT_UNPROBED", {"feedback": "fb"}),
        ("to_validate", "VALIDATE_UNPROBED", {"finding": DRAFT})]


@pytest.mark.parametrize(("src", "event", "fb"), ROWS)
def test_rows_5_and_8_take_scope_refused_and_exhaust_to_its_own_reason(
    src: str, event: Any, fb: dict[str, Any]
) -> None:
    first = transition(_item(src), event, actor="engine", step=1, reason="SCOPE_REFUSED", **fb)
    assert first.last is not None
    assert (first.status, first.attempts, first.last.reason) == (src, 1, "SCOPE_REFUSED")
    second = transition(first, event, actor="engine", step=2, reason="SCOPE_REFUSED", **fb)
    assert second.last is not None
    assert (second.status, second.attempts, second.last.reason) == (
        "needs_human", 2, "EXHAUSTED_SCOPE_REFUSED")
    plain = transition(_item(src), event, actor="engine", step=1, **fb)
    assert replace(plain, last=None) == replace(first, last=None)  # only the reason differs
    budget = transition(_item(src), event, actor="engine", step=1, reason="STEP_BUDGET", **fb)
    assert budget.last is not None and budget.last.reason == "STEP_BUDGET"   # unchanged


@pytest.mark.parametrize(("src", "event", "actor"),
                         sorted(k for k in LEGAL if k[1] not in UNPROBED_EVENTS))
def test_scope_refused_on_any_other_row_is_illegal(src: str, event: str, actor: str) -> None:
    kwargs = _kwargs(event)
    item = _item(src, attempts=1 if src == "needs_human" else 0)
    transition(item, event, actor=actor, step=1, **kwargs)  # type: ignore[arg-type] # control
    kwargs["reason"] = "SCOPE_REFUSED"
    with pytest.raises(IllegalTransition):
        transition(item, event, actor=actor, step=1, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("event", sorted(UNPROBED_EVENTS))
@pytest.mark.parametrize("reason", ["EXHAUSTED_SCOPE_REFUSED", "scope_refused", "SCOPE_REVOKED"])
def test_unprobed_rows_refuse_other_caller_reasons(event: Any, reason: str) -> None:
    src = "to_hunt" if event == "HUNT_UNPROBED" else "to_validate"
    with pytest.raises(IllegalTransition):
        transition(_item(src), event, actor="engine", step=1, reason=reason, **_kwargs(event))


@pytest.mark.parametrize("reason", sorted(SCOPE_REFUSED_REASONS))
@pytest.mark.parametrize("event", sorted(TRANSITION_EVENTS))
def test_transition_accepts_scope_refused_reasons_only_on_unprobed_events(
    event: str, reason: str
) -> None:
    def t(r: str) -> Transition:
        return Transition(src="to_hunt", dst="to_hunt", event=event, reason=r, actor="engine",
                          step=1)
    if event in UNPROBED_EVENTS:
        assert Transition.from_record(t(reason).to_record()) == t(reason)
        return
    with pytest.raises(ValueError, match="invalid"):
        t(reason)
    with pytest.raises(ValueError):
        Transition(src=None, dst="to_hunt", event="CREATED", reason=reason, actor="engine",
                   step=0)


@pytest.mark.parametrize(("src", "event", "fb"), ROWS)
def test_check_successor_ties_scope_refused_to_exhaustion(
    src: str, event: Any, fb: dict[str, Any]
) -> None:
    for attempts in (0, 1):                     # max_attempts=2: 0 -> retry, 1 -> exhausted
        prev = _item(src, attempts=attempts)
        out = transition(prev, event, actor="engine", step=1, reason="SCOPE_REFUSED", **fb)
        check_successor(prev, out)
        exhausted = attempts == 1
        # A reason inconsistent with exhaustion (any cause) is refused.
        wrongs = (("SCOPE_REFUSED", "STEP_BUDGET", event) if exhausted else
                  ("EXHAUSTED_SCOPE_REFUSED", "EXHAUSTED_STEP_BUDGET", "EXHAUSTED_UNPROBED"))
        for wrong in wrongs:
            with pytest.raises(ValueError, match="reason"):
                check_successor(prev, _forge_reason(out, wrong))


@pytest.mark.parametrize(("src", "event", "actor"),
                         sorted(k for k in LEGAL if k[1] not in UNPROBED_EVENTS))
@pytest.mark.parametrize("reason", sorted(SCOPE_REFUSED_REASONS))
def test_check_successor_refuses_scope_refused_outside_rows_5_and_8(
    src: str, event: str, actor: str, reason: str
) -> None:
    prev = _item(src, attempts=1 if src == "needs_human" else 0)
    out = transition(prev, event, actor=actor, step=1, **_kwargs(event))  # type: ignore[arg-type]
    check_successor(prev, out)
    with pytest.raises(ValueError):
        check_successor(prev, _forge_reason(out, reason))


def test_a_stored_line_with_scope_refused_on_another_event_is_refused() -> None:
    good = transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=1, feedback="fb")
    record = good.to_record()
    record["last"]["reason"] = "SCOPE_REFUSED"
    with pytest.raises(ValueError, match="invalid"):
        WorkItem.from_record(record)


# --- the engine (scripted vertical) ------------------------------------------------------------

class ScopeVertical(BudgetVertical):
    """``BudgetVertical`` + the outcome kind ``"refused"`` (unprobed, every call refused)."""

    def hunt(self, deps: Any, lead: Lead, feedback: Any, *,
             max_steps: int | None = None) -> HuntOutcome:
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.hunt_calls if p == path)
        if self._next(self.hunts, path, n, "negative") != "refused":
            return super().hunt(deps, lead, feedback, max_steps=max_steps)
        self.hunt_calls.append((path, tuple(feedback)))
        return HuntOutcome(lead.endpoint.id, self.family, probed=False, positive=False,
                           hypothesis=None, finding=None,
                           digest=digest(self.family, probed=False), scope_refused=True)

    def validate(self, deps: Any, lead: Lead, finding: Any, *, persist_unprobed: bool,
                 max_steps: int | None = None) -> ValidateOutcome:
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.validate_calls if p == path)
        if self._next(self.validates, path, n, "confirm") != "refused":
            return super().validate(deps, lead, finding, persist_unprobed=persist_unprobed,
                                    max_steps=max_steps)
        self.validate_calls.append((path, finding))
        return ValidateOutcome(finding.id, self.family, probed=False, confirmed=False,
                               finding=None, digest=digest(self.family, probed=False),
                               scope_refused=True)


def test_engine_hunt_scope_refused_then_exhaustion_needs_human_exit_11(tmp_path: Path) -> None:
    v = ScopeVertical("idor", hunts={"/a": ["refused"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    r = w.run()
    item = w.item(":/a:")
    assert (r.exit_code, r.state) == (EXIT_NEEDS_HUMAN, "blocked")
    assert (item.status, item.attempts, item.last.reason) == (
        "needs_human", 2, "EXHAUSTED_SCOPE_REFUSED")
    assert reasons(w, "HUNT_UNPROBED") == ["SCOPE_REFUSED", "EXHAUSTED_SCOPE_REFUSED"]
    first = f"a1 HUNT_UNPROBED idor: ; hint: {HINT}"
    assert item.feedback == (first, f"a2 HUNT_UNPROBED idor: ; hint: {HINT}")
    assert v.hunt_calls == [("/a", ()), ("/a", (first,))]       # the retry got the hint


def test_engine_scope_refused_retry_can_still_succeed(tmp_path: Path) -> None:
    v = ScopeVertical("idor", hunts={"/a": ["refused", "positive"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    assert w.run().exit_code == EXIT_DONE
    assert w.item(":/a:").status == "confirmed"
    assert reasons(w, "HUNT_UNPROBED") == ["SCOPE_REFUSED"]


def test_engine_validate_scope_refused_without_feedback(tmp_path: Path) -> None:
    v = ScopeVertical("idor", hunts={"/a": ["positive"]}, validates={"/a": ["refused"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    item = w.item(":/a:")
    assert (item.status, item.last.reason, item.feedback) == (
        "needs_human", "EXHAUSTED_SCOPE_REFUSED", ())
    assert reasons(w, "VALIDATE_UNPROBED") == ["SCOPE_REFUSED", "EXHAUSTED_SCOPE_REFUSED"]
    finding = {f.id: f for f in w.memory.findings()}[str(item.finding_id)]
    assert finding.status == "draft"


# --- status / review rendering -----------------------------------------------------------------

def three_items(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> World:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    verticals = [ScopeVertical("idor", hunts={"/a": ["refused"]}),
                 ScopeVertical("cmdi", hunts={"/a": ["budget"]}),
                 ScopeVertical("xss", hunts={"/a": ["unprobed"]})]
    return world(tmp_path, verticals, config=cfg(max_steps=3, **kw))


def test_status_text_and_json_show_scope_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = three_items(tmp_path, monkeypatch, max_attempts=1)
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    idor, cmdi, xss = w.item("idor:"), w.item("cmdi:"), w.item("xss:")
    capsys.readouterr()
    assert main(["campaign", "status", "t"]) == EXIT_DONE
    out = capsys.readouterr().out.splitlines()
    assert (f"  needs_human: {idor.id} (EXHAUSTED_SCOPE_REFUSED) — scope refused (every tool "
            "call was denied by the scope guard)") in out
    assert (f"  needs_human: {cmdi.id} (EXHAUSTED_STEP_BUDGET) — step budget reached "
            "(max_steps=3)") in out
    assert f"  needs_human: {xss.id} (EXHAUSTED_UNPROBED)" in out
    assert "  step budget reached: 1 item(s)" in out
    assert main(["campaign", "status", "t", "--json"]) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert payload["scope_refused"] == [idor.id] and payload["step_budget"] == [cmdi.id]
    assert payload["needs_human_reasons"][idor.id] == "EXHAUSTED_SCOPE_REFUSED"


def test_review_shows_the_scope_refused_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = three_items(tmp_path, monkeypatch, max_attempts=1, gates=frozenset({"before_hunt"}))
    r = w.run()
    assert r.exit_code == EXIT_CHECKPOINT and r.pending_checkpoint is not None
    ck_id = r.pending_checkpoint
    with w.store.lock():
        decide(w.store, w.meta(), ck_id, approve="all")
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    idor = w.item("idor:")
    capsys.readouterr()
    assert main(["campaign", "review", "t", ck_id, "--json"]) == EXIT_DONE
    rows = {row["id"]: row for row in json.loads(capsys.readouterr().out)["items"]}
    assert rows[idor.id]["last_reason"] == "EXHAUSTED_SCOPE_REFUSED"
    assert rows[idor.id]["feedback"] == [f"a1 HUNT_UNPROBED idor: ; hint: {HINT}"]
    assert main(["campaign", "review", "t", ck_id]) == EXIT_DONE
    text = capsys.readouterr().out.splitlines()
    assert text.count("    last: EXHAUSTED_SCOPE_REFUSED — scope refused") == 1
    assert text.count("    last: EXHAUSTED_STEP_BUDGET — step budget reached") == 1
    assert sum("scope refused" in line for line in text) == 1


# --- user-visible: `campaign run` with the REAL idor vertical and a REAL guard refusal ---------

class OutOfScopeBrain:
    """The model keeps calling idor_probe on an OUT-OF-SCOPE placeholder host."""

    def __init__(self) -> None:
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        action = {"tool": "idor_probe", "args": {
            "url_template": "https://other.invalid/c/{id}", "id_self": 1, "id_other": 2,
            "identity_self": "alice", "identity_other": "bob"}}
        return CompletionResult(text=json.dumps({"thought": "t", "action": action}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def test_cli_campaign_idor_deviation_is_unprobed_exit_11(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # BH80 (PLAN §BH80.10, hyp. 1459): for idor the object is judged BEFORE the probe, so a model
    # URL that deviates to another origin is object_mismatch (the probe is never called) -> the
    # campaign cause is EXHAUSTED_UNPROBED, not EXHAUSTED_SCOPE_REFUSED. Same exit 11 / needs_human,
    # still no egress. End-to-end EXHAUSTED_SCOPE_REFUSED stays covered by the engine/status tests.
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, sent = OutOfScopeBrain(), list[str]()

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(404)

    transport = httpx.MockTransport(handle)
    monkeypatch.setattr(cli, "make_provider", lambda card: brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    monkeypatch.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
        scope.assets, ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100)))
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [TARGET], "exclusions": []}),
                                     encoding="utf-8")
    (tdir / "accounts.json").write_text(json.dumps({
        "attacker": "alice", "victim": "bob",
        "identities": {"alice": {"X-Test-User": "alice"}, "bob": {"X-Test-User": "bob"}},
        "id_map": {"/c/{id}": [1, 2]}}), encoding="utf-8")
    code = main(["--model", _CARD, "campaign", "run", TARGET, "--skip-recon", "--no-surface",
                 "--gates", "none", "--max-steps", "2"])
    assert code == EXIT_NEEDS_HUMAN
    assert len(brain.requests) == 4 and sent == []           # 2 attempts x 2 steps, no egress
    store = CampaignStore(tdir)
    meta = store.load_meta()
    assert meta is not None
    (item,) = store.items(meta.id)
    assert (item.status, item.attempts, item.last.reason if item.last else None) == (
        "needs_human", 2, "EXHAUSTED_UNPROBED")
    assert item.feedback[0] == f"a1 HUNT_UNPROBED idor: ; hint: {HINT}"
    capsys.readouterr()
    assert main(["campaign", "status", TARGET]) == EXIT_DONE
    out = capsys.readouterr().out
    assert f"needs_human: {item.id} (EXHAUSTED_UNPROBED)" in out
    assert "step budget reached" not in out


# --- A1: MCP hunt passes max_steps RAW to make_task --------------------------------------------

def _mcp(tmp_path: Path, brain: Any, built: list[str]) -> McpServer:
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=[])
    guard = ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                     requests_per_second=100))
    transport = httpx.MockTransport(lambda request: httpx.Response(404))

    def provider(card: Any) -> Any:
        built.append(card.id)
        return brain

    runtime = McpRuntime(
        target=TARGET, scope=scope, guard=guard, card=load_model_card(Path(_CARD)),
        models_dir=tmp_path,
        http_factory=lambda g: HttpClient(g, client=httpx.Client(transport=transport)),
        provider_factory=provider, counter_factory=lambda card, provider: _Counter(),
    )
    return McpServer(runtime)


def _mcp_hunt(server: McpServer, args: dict[str, Any]) -> dict[str, Any]:
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "hunt", "arguments": {"goal": "g", **args}}})
    assert resp is not None and "result" in resp
    result: dict[str, Any] = resp["result"]
    return result


@pytest.mark.parametrize("raw", [True, False, "7", 7.0, 2.5, float("inf"), None, [3]],
                         ids=repr)
def test_mcp_hunt_refuses_a_non_int_max_steps_as_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: Any
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, built = Script([NEVER]), list[str]()
    result = _mcp_hunt(_mcp(tmp_path, brain, built), {"max_steps": raw})
    assert result["isError"] is True
    assert "max_steps must be an int in 1..20" in json.dumps(result)
    assert built == [] and brain.requests == []


def test_mcp_hunt_infinity_from_the_wire_is_an_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``Infinity`` is accepted by ``json.loads``: it reaches make_task as a float."""
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, built = Script([NEVER]), list[str]()
    args = json.loads('{"max_steps": Infinity}')
    result = _mcp_hunt(_mcp(tmp_path, brain, built), args)
    assert result["isError"] is True and built == [] and brain.requests == []


@pytest.mark.parametrize(("args", "steps"), [({"max_steps": 3}, 3), ({}, 6)])
def test_mcp_hunt_int_or_default_max_steps_still_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: dict[str, Any], steps: int
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, built = Script([NEVER]), list[str]()
    result = _mcp_hunt(_mcp(tmp_path, brain, built), args)
    assert result["isError"] is False and len(brain.requests) == steps
