"""S2.5-2 — exact refusal: ``scope_denied`` vs ``partial_refused`` (PLAN §H.2, I54–I57).

A tool call refused by the scope guard with ZERO request sent during THAT call stays
``scope_denied`` (summary byte-identical); refused after >= 1 request of the same call it is
``partial_refused`` (``scope denied after <n> request(s) sent [<reason>]: <detail>``). The
``*_one`` flag ``partial_refused`` (all attempted calls refused, >= 1 partially) is disjoint from
``scope_refused`` and from ``step_budget_exhausted``; the campaign gives it the reason
``PARTIAL_REFUSED`` (``EXHAUSTED_PARTIAL_REFUSED`` once exhausted) on rows 5/8 only, with the
fixed hint ``CAUSE_HINTS["PARTIAL_REFUSED"]`` on a hunt retry; ``status``/``review`` show
``partial: requests sent before a refusal``; the training export labels it like
``scope_denied``.

Hermetic: the REAL ``idor_probe`` + a REAL ``ScopeGuard`` at rate limit 2 with a frozen clock
over ``httpx.MockTransport`` (benign JSON bodies, placeholder hosts, factice identities, no
payload), scripted providers, any socket connect refused (I9).
"""

from __future__ import annotations

import inspect
import json
import socket
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from _campaign_fakes import World, add_draft, digest, world
from bughunter import cli, config
from bughunter.agents.base import HUNTER
from bughunter.campaign import (
    EXIT_CAP,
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
from bughunter.campaign.engine import _unprobed_reason
from bughunter.campaign.feedback import (
    _UNPROBED_HINT,
    CAUSE_HINTS,
    HINTS,
    _derived_parts,
    derive_feedback,
    push_feedback,
)
from bughunter.campaign.model import (
    EXHAUSTED_REASONS,
    FEEDBACK_MAX_CHARS,
    PARTIAL_REFUSED_REASONS,
    SCOPE_REFUSED_REASONS,
    STEP_BUDGET_REASONS,
    TRANSITION_EVENTS,
    UNPROBED_EVENTS,
)
from bughunter.campaign.transitions import EXHAUSTION, LEGAL_EDGES, check_successor
from bughunter.cli import main
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult, ToolCall
from bughunter.memory import Memory
from bughunter.orchestrator import pipeline
from bughunter.orchestrator.context import load_agents_md, load_skill_md
from bughunter.orchestrator.pipeline import (
    HuntOutcome,
    RuntimeDeps,
    ValidateOutcome,
    _budget_cause,
    _partial_refused,
    _scope_refused,
)
from bughunter.orchestrator.react import StepResult, run_react
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.orchestrator.verticals import Lead
from bughunter.security import ExecutionPolicy, ScopeGuard, detect_scope_asset
from bughunter.tools import ScopeViolation
from bughunter.tools.base import Identity, RunCtx, SessionStore, ToolResult
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.idor_probe import IdorProbe
from bughunter.training import export_dataset
from test_campaign_step_budget import _forge_reason, cfg, reasons
from test_campaign_transitions import DRAFT, LEGAL, _item, _kwargs
from test_scope_refused import ScopeVertical
from test_step_budget import FAMILIES, Script, call, endpoint, make_deps, probe
from test_training_export import SYS, _all_rows, _final, _one_episode, _step

TARGET = "shop.example"
FROZEN = 1_700_000_000.0
TEMPLATE = "https://shop.example/c/{id}"
_CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")
_PKG = Path(__file__).resolve().parents[1] / "src" / "bughunter"
PARTIAL_HINT = "some requests were sent before a refusal (e.g. rate limit); retry later"
SUFFIX = " — partial: requests sent before a refusal"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a partial-refused test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def idor_action(template: str = TEMPLATE) -> dict[str, Any]:
    return {"tool": "idor_probe", "args": {
        "url_template": template, "id_self": 1, "id_other": 2,
        "identity_self": "alice", "identity_other": "bob"}}


FINAL: dict[str, Any] = {"tool": "final", "args": {"summary": "stop"}}


# --- frozen vocabulary ------------------------------------------------------------------------

def test_vocabulary_and_unchanged_table() -> None:
    assert set(PARTIAL_REFUSED_REASONS) == {"PARTIAL_REFUSED", "EXHAUSTED_PARTIAL_REFUSED"}
    assert set(SCOPE_REFUSED_REASONS) == {"SCOPE_REFUSED", "EXHAUSTED_SCOPE_REFUSED"}
    assert set(STEP_BUDGET_REASONS) == {"STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"}
    assert {"EXHAUSTED_NEGATIVE", "EXHAUSTED_DISPUTED", "EXHAUSTED_UNPROBED",
            "EXHAUSTED_RECON"} == set(EXHAUSTED_REASONS)
    assert len(LEGAL_EDGES) == 22
    assert EXHAUSTION["HUNT_UNPROBED"] == EXHAUSTION["VALIDATE_UNPROBED"] == (
        "needs_human", "EXHAUSTED_UNPROBED")
    assert CAUSE_HINTS["PARTIAL_REFUSED"] == PARTIAL_HINT and len(PARTIAL_HINT) == 71
    assert set(CAUSE_HINTS) == {"STEP_BUDGET", "PARTIAL_REFUSED"}
    assert HINTS["HUNT_UNPROBED"] == HINTS["VALIDATE_UNPROBED"] == _UNPROBED_HINT
    assert EXIT_NEEDS_HUMAN == 11


def test_seams_are_final_defaulted_none() -> None:
    # CC1 (PLAN §CC1.8): `control` comes after it, with the same discipline (I798)
    # GUIDE1 (PLAN §GUIDE1.9): run_react is UNCHANGED (operator_context rides on the Task via
    # _subtask, never a run_react param); its last two params stay sent_count/control.
    params = list(inspect.signature(run_react).parameters.values())
    assert [p.name for p in params[-2:]] == ["sent_count", "control"]
    assert all(p.default is None and p.kind is inspect.Parameter.KEYWORD_ONLY
               for p in params[-2:])
    # GUIDE1 (PLAN §GUIDE1.3): RuntimeDeps gains operator_context as the LAST optional field;
    # control becomes second-to-last. operator_context defaults to "" (byte-identical Task),
    # sent_count/control keep their None default.
    assert list(RuntimeDeps.__dataclass_fields__)[-3:] == [
        "sent_count", "control", "operator_context"]
    assert all(RuntimeDeps.__dataclass_fields__[n].default is None
               for n in ("sent_count", "control"))
    assert RuntimeDeps.__dataclass_fields__["operator_context"].default == ""


# --- I54: the REAL idor_probe, a REAL guard at rate limit 2, a frozen clock --------------------

class Target:
    """MockTransport with benign JSON objects; records every request that reached it."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(str(request.url))
        return httpx.Response(200, json={"id": request.url.path.rsplit("/", 1)[-1],
                                         "owner": "placeholder"})


def real_rig(tmp_path: Path, actions: list[Any], *, rps: float = 2, wire: bool = True
             ) -> tuple[RuntimeDeps, HttpClient, Target, Script]:
    """RuntimeDeps whose tools are the REAL runtime tools on ONE shared HttpClient."""
    provider = Script(actions)
    deps, _fake = make_deps(tmp_path, "idor", provider)
    guard = ScopeGuard([detect_scope_asset(TARGET)],
                       ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=rps),
                       clock=lambda: FROZEN)
    target = Target()
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(target)))
    sessions = SessionStore()
    sessions.set(Identity("alice", {"X-Test-User": "alice"}))
    sessions.set(Identity("bob", {"X-Test-User": "bob"}))
    tools, specs = build_runtime_tools(http, sessions)
    deps = replace(deps, guard=guard, tools=tools, tool_specs=specs,
                   sent_count=(lambda: http.sent_count) if wire else None)
    return deps, http, target, provider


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
    lines = (tmp_path / "state" / "traj.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def test_two_sent_then_rate_limited_is_partial_refused(tmp_path: Path) -> None:
    deps, http, target, _ = real_rig(tmp_path, [idor_action(), idor_action(), FINAL])
    steps = react(deps)
    assert [s.outcome for s in steps] == ["partial_refused", "scope_denied", "done"]
    assert len(target.seen) == 2 == http.sent_count          # 2 sent, the 3rd refused
    records = logged(tmp_path)
    assert [r["outcome"] for r in records] == [s.outcome for s in steps]   # logged == result
    first, second = records[0], records[1]
    assert first["outcome"] == first["result"] == "partial_refused"
    assert first["observation_summary"] == (
        "scope denied after 2 request(s) sent [RATE_LIMITED]: local rate limit reached")
    assert first["observation_raw_ref"] == ""
    # The next call sends nothing (limiter still full under the frozen clock): its OWN delta.
    assert second["outcome"] == second["result"] == "scope_denied"
    assert second["observation_summary"] == "scope denied [RATE_LIMITED]: local rate limit reached"
    assert steps[0].observation is None
    assert steps[0].error == steps[1].error == "RATE_LIMITED"  # BH84 (PLAN §BH84.2)
    assert not (tmp_path / "state" / "raw").exists() or not any(
        (tmp_path / "state" / "raw").iterdir())                 # responses lost: no evidence


def test_a_refusal_at_the_first_request_stays_scope_denied_byte_for_byte(
    tmp_path: Path
) -> None:
    deps, http, target, _ = real_rig(tmp_path, [idor_action("https://other.invalid/c/{id}"),
                                                FINAL])
    steps = react(deps)
    assert [s.outcome for s in steps] == ["scope_denied", "done"]
    assert target.seen == [] and http.sent_count == 0
    (first, _final_rec) = logged(tmp_path)
    assert first["outcome"] == first["result"] == "scope_denied"
    assert first["observation_summary"] == (
        "scope denied [OUT_OF_SCOPE]: no asset covers https://other.invalid/c/1")


def test_without_a_counter_every_refusal_stays_scope_denied(tmp_path: Path) -> None:
    deps, http, target, _ = real_rig(tmp_path, [idor_action(), FINAL], wire=False)
    steps = react(deps)
    assert len(target.seen) == 2 == http.sent_count          # requests DID leave …
    assert [s.outcome for s in steps] == ["scope_denied", "done"]   # … but no counter wired
    first = logged(tmp_path)[0]
    assert first["outcome"] == first["result"] == "scope_denied"
    assert first["observation_summary"] == "scope denied [RATE_LIMITED]: local rate limit reached"


def test_a_successful_probe_is_still_observed(tmp_path: Path) -> None:
    deps, http, target, _ = real_rig(tmp_path, [idor_action(), FINAL], rps=100)
    steps = react(deps)
    assert [s.outcome for s in steps] == ["observed", "done"]
    assert len(target.seen) == 4 == http.sent_count


class _Counter:
    """A scripted SentCounter: reads return the values in order (the last repeats)."""

    def __init__(self, values: list[int]) -> None:
        self.values, self.reads = values, 0

    def __call__(self) -> int:
        value = self.values[min(self.reads, len(self.values) - 1)]
        self.reads += 1
        return value


@pytest.mark.parametrize(("values", "outcome", "summary"), [
    ([7, 7], "scope_denied", "scope denied [OUT_OF_SCOPE]: no asset covers "
     "https://other.invalid/c/1"),
    ([7, 8], "partial_refused", "scope denied after 1 request(s) sent [OUT_OF_SCOPE]: no asset "
     "covers https://other.invalid/c/1"),
    ([0, 5], "partial_refused", "scope denied after 5 request(s) sent [OUT_OF_SCOPE]: no asset "
     "covers https://other.invalid/c/1"),
])
def test_the_delta_around_tool_run_decides(
    tmp_path: Path, values: list[int], outcome: str, summary: str
) -> None:
    deps, _http, _target, _ = real_rig(tmp_path, [idor_action("https://other.invalid/c/{id}"),
                                                  FINAL])
    counter = _Counter(values)
    deps = replace(deps, sent_count=counter)
    steps = react(deps)
    assert steps[0].outcome == outcome and counter.reads == 2   # read before AND after
    first = logged(tmp_path)[0]
    assert (first["outcome"], first["result"], first["observation_summary"]) == (
        outcome, outcome, summary)


def test_the_counter_is_not_read_off_the_known_tool_branch(tmp_path: Path) -> None:
    deps, _http, _target, _ = real_rig(tmp_path, [{"tool": "noop_tool", "args": {}}, FINAL])
    counter = _Counter([0, 1])
    steps = react(replace(deps, sent_count=counter))
    assert [s.outcome for s in steps] == ["unknown_tool", "done"] and counter.reads == 0


@pytest.mark.parametrize("kind", ["hunt", "validate-persist", "validate-engine"])
def test_one_flags_partial_refused_and_writes_nothing(tmp_path: Path, kind: str) -> None:
    deps, http, target, _ = real_rig(tmp_path, [idor_action(), idor_action(), FINAL])
    ep = endpoint(deps.memory, "idor")
    with deps.logger:
        out: HuntOutcome | ValidateOutcome
        if kind == "hunt":
            out = pipeline.hunt_idor_one(deps, ep, attacker="alice", victim="bob",
                                         id_pair=(1, 2), max_steps=3)
            assert out.hypothesis is None and out.finding is None
        else:
            draft = add_draft(deps.memory, ep.id, "idor")
            out = pipeline.validate_idor_one(deps, draft, ep, attacker="alice", victim="bob",
                                             id_pair=(1, 2), max_steps=3,
                                             persist_unprobed=kind == "validate-persist")
    assert len(target.seen) == 2 == http.sent_count
    assert (out.probed, out.partial_refused, out.scope_refused, out.step_budget_exhausted) == (
        False, True, False, False)
    if kind == "hunt":
        assert deps.memory.hypotheses() == [] and deps.memory.findings() == []


class SendingSpy:
    """``<family>_probe`` that never touches HTTP: per call it "sends" ``sends`` requests (a
    counter, no transport) then raises the REAL guard's refusal of an out-of-scope placeholder
    URL. ``sent`` is what the fake ``sent_count`` reads."""

    category = "AUTHENTICATED_TESTING"

    def __init__(self, family: str, sends: int) -> None:
        self.name = f"{family}_probe"
        self.sends = sends
        self.sent = 0

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        self.sent += self.sends
        decision = guard.check_url("https://other.invalid/c/1", "AUTHENTICATED_TESTING")
        assert not decision.allow
        raise ScopeViolation(decision)


@pytest.mark.parametrize(("kind", "persist"), [("hunt", None), ("validate", True),
                                               ("validate", False)],
                         ids=["hunt", "validate-persist", "validate-engine"])
@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize(("sends", "expected"), [(0, (True, False)), (2, (False, True))],
                         ids=["none-sent", "two-sent"])
def test_every_one_sets_partial_refused_beside_scope_refused(
    tmp_path: Path, family: str, kind: str, persist: bool | None, sends: int,
    expected: tuple[bool, bool],
) -> None:
    """The 10 ``*_one`` (15 return sites) pose ``partial_refused`` from the logged outcomes."""
    deps, _fake = make_deps(tmp_path, family, Script([probe(family)]))
    spy = SendingSpy(family, sends)
    deps.tools.clear()
    deps.tools[spy.name] = spy  # type: ignore[assignment]
    deps = replace(deps, sent_count=lambda: spy.sent)
    ep = endpoint(deps.memory, family)
    with deps.logger:
        extra: dict[str, Any] = {} if persist is None else {"persist_unprobed": persist}
        out = call(kind, family, deps, ep, max_steps=2, **extra)
    assert (out.scope_refused, out.partial_refused) == expected
    assert (out.probed, out.step_budget_exhausted) == (False, False)


# --- I55: the pure precedence table ----------------------------------------------------------

def _s(outcome: str, n: int = 1) -> StepResult:
    return StepResult(n, ToolCall("x", {}), None, None,
                      outcome in ("done", "parse_failed", "budget_exceeded"), outcome=outcome)


PD, SD = "partial_refused", "scope_denied"


@pytest.mark.parametrize(("outcomes", "facts", "expected"), [
    # nothing attempted: §S1.5.3 (I26) — unknown tools only exhaust the budget
    (["unknown_tool", "unknown_tool"], None, (False, False, True)),
    (["unknown_tool", "done"], None, (False, False, False)),
    (["parse_failed"], None, (False, False, False)),
    (["done"], None, (False, False, False)),
    # all scope_denied
    ([SD, SD], None, (True, False, False)),
    ([SD, "unknown_tool"], None, (True, False, False)),
    ([SD, "done"], None, (True, False, False)),
    # all refused, >= 1 partial
    ([PD], None, (False, True, False)),
    ([PD, PD], None, (False, True, False)),
    ([SD, PD], None, (False, True, False)),
    ([PD, SD], None, (False, True, False)),
    ([PD, "unknown_tool"], None, (False, True, False)),
    ([PD, "done"], None, (False, True, False)),
    ([PD, "budget_exceeded"], None, (False, True, False)),
    # mixed with an observation or a tool error: neither; the budget rule decides
    ([PD, "observed"], None, (False, False, True)),
    ([PD, "tool_error"], None, (False, False, True)),
    (["tool_error", PD], None, (False, False, True)),
    ([SD, "observed"], None, (False, False, True)),
    ([PD, "observed", "done"], None, (False, False, False)),
    # probe facts => probed: all three False
    ([PD, PD], {"x": 1}, (False, False, False)),
    ([SD, SD], {"x": 1}, (False, False, False)),
])
def test_precedence_table(outcomes: list[str], facts: dict[str, Any] | None,
                          expected: tuple[bool, bool, bool]) -> None:
    steps = [_s(o, n) for n, o in enumerate(outcomes, 1)]
    got = (_scope_refused(steps, facts), _partial_refused(steps, facts),
           _budget_cause(steps, facts, len(steps)))
    assert got == expected
    assert sum(got) <= 1                                       # mutually exclusive


def test_empty_steps_is_nothing() -> None:
    assert (_scope_refused([], None), _partial_refused([], None)) == (False, False)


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
    assert _hunt().partial_refused is False and _validate().partial_refused is False
    assert _hunt(partial_refused=True).probed is False
    for bad in ({"probed": True}, {"step_budget_exhausted": True}, {"scope_refused": True},
                {"hypothesis": object()}, {"finding": DRAFT}):
        with pytest.raises(ValueError, match="partial_refused"):
            _hunt(partial_refused=True, **bad)
    assert _validate(partial_refused=True, finding=DRAFT).finding is DRAFT
    for bad in ({"probed": True}, {"step_budget_exhausted": True}, {"scope_refused": True}):
        with pytest.raises(ValueError, match="partial_refused"):
            _validate(partial_refused=True, **bad)


@pytest.mark.parametrize(("flags", "reason", "cause"), [
    ({}, None, None),
    ({"scope_refused": True}, "SCOPE_REFUSED", None),
    ({"partial_refused": True}, "PARTIAL_REFUSED", "PARTIAL_REFUSED"),
    ({"step_budget_exhausted": True}, "STEP_BUDGET", "STEP_BUDGET"),
])
def test_engine_reason_per_flag(flags: dict[str, bool], reason: str | None,
                                cause: str | None) -> None:
    assert _unprobed_reason(_hunt(**flags)) == reason
    assert _unprobed_reason(_validate(**flags)) == reason


# --- I56: the pure table, rows 5/8 only --------------------------------------------------------

ROWS = [("to_hunt", "HUNT_UNPROBED", {"feedback": "fb"}),
        ("to_validate", "VALIDATE_UNPROBED", {"finding": DRAFT})]


@pytest.mark.parametrize(("src", "event", "fb"), ROWS)
def test_rows_5_and_8_take_partial_refused_and_exhaust_to_its_own_reason(
    src: str, event: Any, fb: dict[str, Any]
) -> None:
    first = transition(_item(src), event, actor="engine", step=1, reason="PARTIAL_REFUSED", **fb)
    assert first.last is not None
    assert (first.status, first.attempts, first.last.reason) == (src, 1, "PARTIAL_REFUSED")
    second = transition(first, event, actor="engine", step=2, reason="PARTIAL_REFUSED", **fb)
    assert second.last is not None
    assert (second.status, second.attempts, second.last.reason) == (
        "needs_human", 2, "EXHAUSTED_PARTIAL_REFUSED")
    plain = transition(_item(src), event, actor="engine", step=1, **fb)
    assert replace(plain, last=None) == replace(first, last=None)  # only the reason differs


@pytest.mark.parametrize(("src", "event", "actor"),
                         sorted(k for k in LEGAL if k[1] not in UNPROBED_EVENTS))
def test_partial_refused_on_any_other_row_is_illegal(src: str, event: str, actor: str) -> None:
    kwargs = _kwargs(event)
    item = _item(src, attempts=1 if src == "needs_human" else 0)
    transition(item, event, actor=actor, step=1, **kwargs)  # type: ignore[arg-type] # control
    kwargs["reason"] = "PARTIAL_REFUSED"
    with pytest.raises(IllegalTransition):
        transition(item, event, actor=actor, step=1, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("event", sorted(UNPROBED_EVENTS))
@pytest.mark.parametrize("reason", ["EXHAUSTED_PARTIAL_REFUSED", "partial_refused", "PARTIAL"])
def test_unprobed_rows_refuse_other_partial_spellings(event: Any, reason: str) -> None:
    src = "to_hunt" if event == "HUNT_UNPROBED" else "to_validate"
    with pytest.raises(IllegalTransition):
        transition(_item(src), event, actor="engine", step=1, reason=reason, **_kwargs(event))


@pytest.mark.parametrize("reason", sorted(PARTIAL_REFUSED_REASONS))
@pytest.mark.parametrize("event", sorted(TRANSITION_EVENTS))
def test_transition_record_accepts_partial_reasons_only_on_unprobed_events(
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


@pytest.mark.parametrize(("src", "event", "fb"), ROWS)
def test_check_successor_ties_partial_refused_to_exhaustion(
    src: str, event: Any, fb: dict[str, Any]
) -> None:
    for attempts in (0, 1):                     # max_attempts=2: 0 -> retry, 1 -> exhausted
        prev = _item(src, attempts=attempts)
        out = transition(prev, event, actor="engine", step=1, reason="PARTIAL_REFUSED", **fb)
        check_successor(prev, out)
        exhausted = attempts == 1
        wrongs = (("PARTIAL_REFUSED", "SCOPE_REFUSED", "STEP_BUDGET", event) if exhausted else
                  ("EXHAUSTED_PARTIAL_REFUSED", "EXHAUSTED_SCOPE_REFUSED",
                   "EXHAUSTED_UNPROBED"))
        for wrong in wrongs:
            with pytest.raises(ValueError, match="reason"):
                check_successor(prev, _forge_reason(out, wrong))


@pytest.mark.parametrize(("src", "event", "actor"),
                         sorted(k for k in LEGAL if k[1] not in UNPROBED_EVENTS))
@pytest.mark.parametrize("reason", sorted(PARTIAL_REFUSED_REASONS))
def test_check_successor_refuses_partial_refused_outside_rows_5_and_8(
    src: str, event: str, actor: str, reason: str
) -> None:
    prev = _item(src, attempts=1 if src == "needs_human" else 0)
    out = transition(prev, event, actor=actor, step=1, **_kwargs(event))  # type: ignore[arg-type]
    check_successor(prev, out)
    with pytest.raises(ValueError):
        check_successor(prev, _forge_reason(out, reason))


def test_a_stored_line_with_partial_refused_on_another_event_is_refused() -> None:
    good = transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=1, feedback="fb")
    record = good.to_record()
    record["last"]["reason"] = "PARTIAL_REFUSED"
    with pytest.raises(ValueError, match="invalid"):
        WorkItem.from_record(record)


# --- feedback: the fixed PARTIAL_REFUSED hint ----------------------------------------------------

@pytest.mark.parametrize("event", sorted(UNPROBED_EVENTS))
@pytest.mark.parametrize("family", FAMILIES)
def test_partial_hint_entry_revalidates_and_fits(event: Any, family: Any) -> None:
    d = digest(family, probed=False)
    entry = derive_feedback(event, d, attempt=10, cause="PARTIAL_REFUSED")
    assert entry.endswith(f"; hint: {PARTIAL_HINT}") and len(entry) <= FEEDBACK_MAX_CHARS
    assert len(entry) + len("…") < 137                        # the STEP_BUDGET worst stays 137
    assert _derived_parts(entry) is not None                   # re-validates as derived
    assert push_feedback((), entry) == (entry,)                # kept verbatim


@pytest.mark.parametrize("event", ["HUNT_NEGATIVE", "VALIDATE_REJECTED"])
def test_partial_cause_only_with_an_unprobed_event(event: Any) -> None:
    with pytest.raises(ValueError, match="cause"):
        derive_feedback(event, digest("idor", probed=True), attempt=1, cause="PARTIAL_REFUSED")


# --- I56: the engine (scripted vertical) -------------------------------------------------------

class PartialVertical(ScopeVertical):
    """``ScopeVertical`` + the outcome kind ``"partial"`` (unprobed, refused after sends)."""

    def hunt(self, deps: Any, lead: Lead, feedback: Any, *,
             max_steps: int | None = None) -> HuntOutcome:
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.hunt_calls if p == path)
        if self._next(self.hunts, path, n, "negative") != "partial":
            return super().hunt(deps, lead, feedback, max_steps=max_steps)
        self.hunt_calls.append((path, tuple(feedback)))
        return HuntOutcome(lead.endpoint.id, self.family, probed=False, positive=False,
                           hypothesis=None, finding=None,
                           digest=digest(self.family, probed=False), partial_refused=True)

    def validate(self, deps: Any, lead: Lead, finding: Any, *, persist_unprobed: bool,
                 max_steps: int | None = None) -> ValidateOutcome:
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.validate_calls if p == path)
        if self._next(self.validates, path, n, "confirm") != "partial":
            return super().validate(deps, lead, finding, persist_unprobed=persist_unprobed,
                                    max_steps=max_steps)
        self.validate_calls.append((path, finding))
        return ValidateOutcome(finding.id, self.family, probed=False, confirmed=False,
                               finding=None, digest=digest(self.family, probed=False),
                               partial_refused=True)


def test_engine_hunt_partial_then_exhaustion_needs_human_exit_11(tmp_path: Path) -> None:
    v = PartialVertical("idor", hunts={"/a": ["partial"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    r = w.run()
    item = w.item(":/a:")
    assert (r.exit_code, r.state) == (EXIT_NEEDS_HUMAN, "blocked")
    assert (item.status, item.attempts, item.last.reason) == (
        "needs_human", 2, "EXHAUSTED_PARTIAL_REFUSED")
    assert reasons(w, "HUNT_UNPROBED") == ["PARTIAL_REFUSED", "EXHAUSTED_PARTIAL_REFUSED"]
    first = f"a1 HUNT_UNPROBED idor: ; hint: {PARTIAL_HINT}"
    assert item.feedback == (first, f"a2 HUNT_UNPROBED idor: ; hint: {PARTIAL_HINT}")
    assert v.hunt_calls == [("/a", ()), ("/a", (first,))]       # the retry got the hint


def test_engine_partial_retry_can_still_succeed(tmp_path: Path) -> None:
    v = PartialVertical("idor", hunts={"/a": ["partial", "positive"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    assert w.run().exit_code == EXIT_DONE
    assert w.item(":/a:").status == "confirmed"
    assert reasons(w, "HUNT_UNPROBED") == ["PARTIAL_REFUSED"]


def test_engine_validate_partial_without_feedback(tmp_path: Path) -> None:
    v = PartialVertical("idor", hunts={"/a": ["positive"]}, validates={"/a": ["partial"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    item = w.item(":/a:")
    assert (item.status, item.last.reason, item.feedback) == (
        "needs_human", "EXHAUSTED_PARTIAL_REFUSED", ())
    assert reasons(w, "VALIDATE_UNPROBED") == ["PARTIAL_REFUSED", "EXHAUSTED_PARTIAL_REFUSED"]
    finding = {f.id: f for f in w.memory.findings()}[str(item.finding_id)]
    assert finding.status == "draft"


def test_engine_scope_refused_keeps_the_unprobed_hint(tmp_path: Path) -> None:
    """I39 intact: an all-refused-without-sends attempt is SCOPE_REFUSED with HINTS[...]."""
    v = PartialVertical("idor", hunts={"/a": ["refused", "partial"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    item = w.item(":/a:")
    assert reasons(w, "HUNT_UNPROBED") == ["SCOPE_REFUSED", "EXHAUSTED_PARTIAL_REFUSED"]
    assert item.feedback == (f"a1 HUNT_UNPROBED idor: ; hint: {HINTS['HUNT_UNPROBED']}",
                             f"a2 HUNT_UNPROBED idor: ; hint: {PARTIAL_HINT}")


# --- I56: status / review rendering ------------------------------------------------------------

def four_items(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> World:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    verticals = [PartialVertical("idor", hunts={"/a": ["partial"]}),
                 PartialVertical("cmdi", hunts={"/a": ["refused"]}),
                 PartialVertical("xss", hunts={"/a": ["budget"]}),
                 PartialVertical("sqli", hunts={"/a": ["unprobed"]})]
    return world(tmp_path, verticals, config=cfg(max_steps=3, **kw))


def test_status_text_and_json_show_partial_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = four_items(tmp_path, monkeypatch, max_attempts=1)
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    idor, cmdi, xss, sqli = (w.item(f"{f}:") for f in ("idor", "cmdi", "xss", "sqli"))
    capsys.readouterr()
    assert main(["campaign", "status", "t"]) == EXIT_DONE
    out = capsys.readouterr().out.splitlines()
    assert f"  needs_human: {idor.id} (EXHAUSTED_PARTIAL_REFUSED){SUFFIX}" in out
    assert (f"  needs_human: {cmdi.id} (EXHAUSTED_SCOPE_REFUSED) — scope refused (every tool "
            "call was denied by the scope guard)") in out
    assert (f"  needs_human: {xss.id} (EXHAUSTED_STEP_BUDGET) — step budget reached "
            "(max_steps=3)") in out
    assert f"  needs_human: {sqli.id} (EXHAUSTED_UNPROBED)" in out
    assert sum("partial" in line for line in out) == 1         # no summary line
    assert main(["campaign", "status", "t", "--json"]) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert payload["partial_refused"] == [idor.id]
    assert payload["scope_refused"] == [cmdi.id] and payload["step_budget"] == [xss.id]
    assert payload["needs_human_reasons"][idor.id] == "EXHAUSTED_PARTIAL_REFUSED"


def test_status_json_lists_partial_items_of_any_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    v = PartialVertical("idor", hunts={"/a": ["partial"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=3, max_iterations=1))
    assert w.run().exit_code == EXIT_CAP
    item = w.item(":/a:")
    assert (item.status, item.last.reason) == ("to_hunt", "PARTIAL_REFUSED")
    capsys.readouterr()
    assert main(["campaign", "status", "t", "--json"]) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert payload["partial_refused"] == [item.id] and payload["needs_human"] == []
    assert main(["campaign", "status", "t"]) == EXIT_DONE
    assert "partial" not in capsys.readouterr().out           # only on needs_human lines


def test_review_shows_the_partial_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = four_items(tmp_path, monkeypatch, max_attempts=1, gates=frozenset({"before_hunt"}))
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
    assert rows[idor.id]["last_reason"] == "EXHAUSTED_PARTIAL_REFUSED"
    assert rows[idor.id]["feedback"] == [f"a1 HUNT_UNPROBED idor: ; hint: {PARTIAL_HINT}"]
    assert main(["campaign", "review", "t", ck_id]) == EXIT_DONE
    text = capsys.readouterr().out.splitlines()
    assert text.count(f"    last: EXHAUSTED_PARTIAL_REFUSED{SUFFIX}") == 1
    assert text.count("    last: EXHAUSTED_SCOPE_REFUSED — scope refused") == 1
    assert text.count("    last: EXHAUSTED_STEP_BUDGET — step budget reached") == 1
    assert sum("partial: requests sent" in line for line in text) == 1


# --- I54: user-visible `campaign run` (REAL idor vertical, REAL guard at rate limit 2) ----------

class InScopeBrain:
    """The model keeps calling idor_probe on the in-scope placeholder object."""

    def __init__(self) -> None:
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        return CompletionResult(text=json.dumps({"thought": "t", "action": idor_action()}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


class _Tokens:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def test_cli_campaign_partial_refused_exit_11(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, target = InScopeBrain(), Target()
    transport = httpx.MockTransport(target)
    monkeypatch.setattr(cli, "make_provider", lambda card: brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Tokens())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    monkeypatch.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
        scope.assets, ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=2),
        clock=lambda: FROZEN))
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [TARGET], "exclusions": []}),
                                     encoding="utf-8")
    (tdir / "accounts.json").write_text(json.dumps({
        "attacker": "alice", "victim": "bob",
        "identities": {"alice": {"X-Test-User": "alice"}, "bob": {"X-Test-User": "bob"}},
        "model_hunt_identities": {"alice": [f"https://{TARGET}"], "bob": [f"https://{TARGET}"]},
        "id_map": {"/c/{id}": [1, 2]}}), encoding="utf-8")
    code = main(["--model", _CARD, "campaign", "run", TARGET, "--skip-recon", "--no-surface",
                 "--gates", "none", "--max-steps", "2", "--max-attempts", "1"])
    assert code == EXIT_NEEDS_HUMAN
    assert len(brain.requests) == 2 and len(target.seen) == 2   # 2 sent, then RATE_LIMITED
    store = CampaignStore(tdir)
    meta = store.load_meta()
    assert meta is not None
    (item,) = store.items(meta.id)
    assert (item.status, item.attempts, item.last.reason if item.last else None) == (
        "needs_human", 1, "EXHAUSTED_PARTIAL_REFUSED")
    assert item.feedback == (f"a1 HUNT_UNPROBED idor: ; hint: {PARTIAL_HINT}",)
    lines = config.trajectories_path(TARGET).read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    assert [(r["outcome"], r["result"]) for r in records] == [
        ("partial_refused", "partial_refused"), ("scope_denied", "scope_denied")]
    assert "after 2 request(s) sent [RATE_LIMITED]" in records[0]["observation_summary"]
    assert Memory(tdir).hypotheses() == [] and Memory(tdir).findings() == []
    capsys.readouterr()
    assert main(["campaign", "status", TARGET]) == EXIT_DONE
    out = capsys.readouterr().out
    assert f"needs_human: {item.id} (EXHAUSTED_PARTIAL_REFUSED){SUFFIX}" in out
    assert "scope refused" not in out and "step budget reached" not in out


def test_cli_hunt_seeds_branch_passes_the_counter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``hunt --goal`` (the direct run_react, "seeds" branch) passes ``deps.sent_count``."""
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, target = InScopeBrain(), Target()
    transport = httpx.MockTransport(target)
    monkeypatch.setattr(cli, "make_provider", lambda card: brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Tokens())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    monkeypatch.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
        scope.assets, ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=2),
        clock=lambda: FROZEN))
    # BH73 (PLAN §BH73.13): the free hunt no longer runs a tool it does not advertise (I1083);
    # the subject here is the counter, so the probe is served explicitly.
    eyes, held = cli.model_hunt_eyes, SessionStore()
    for who in ("alice", "bob"):
        held.set(Identity(who, {"X-Test-User": who}))
    monkeypatch.setattr(cli, "model_hunt_eyes", lambda http, inner, carrier: {
        **eyes(http, inner, carrier), "idor_probe": IdorProbe(http, held)})
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [TARGET], "exclusions": []}),
                                     encoding="utf-8")
    (tdir / "accounts.json").write_text(json.dumps({
        "identities": {"alice": {"X-Test-User": "alice"}, "bob": {"X-Test-User": "bob"}},
        "model_hunt_identities": {"alice": [f"https://{TARGET}"], "bob": [f"https://{TARGET}"]}}),
        encoding="utf-8")
    code = main(["--model", _CARD, "hunt", TARGET, "--goal", "probe the object",
                 "--max-steps", "2"])
    assert code == 0 and len(target.seen) == 2
    lines = config.trajectories_path(TARGET).read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["outcome"] for line in lines] == ["partial_refused",
                                                               "scope_denied"]


# --- I57: training export ----------------------------------------------------------------------

def _by_reason(tdir: Path, out: Path, **kw: Any) -> dict[str, int]:
    res = export_dataset(target=tdir.name, target_dir=tdir, fmt="kto", out_dir=out,
                         system_prompt=SYS, heldout_fraction=0.0, **kw)
    by_reason: dict[str, int] = res.manifest["counts"]["by_reason"]
    return by_reason


def _partial(log: TrajectoryLogger, reason: str, detail: str) -> None:
    _step(log, "hunter", "idor_probe", {"url_template": "http://t.local/u/{id}"},
          f"scope denied after 2 request(s) sent [{reason}]: {detail}", "partial_refused")


def test_export_partial_rate_limited_is_wasted_rate_limited(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _partial(log, "RATE_LIMITED", "local rate limit reached")
        _final(log, "hunter", "stopping")
    tdir = _one_episode(tmp_path, "rl", build)
    assert _by_reason(tdir, tmp_path / "a") == {"bad:wasted_rate_limited": 1}
    (row,) = _all_rows(tmp_path / "a")
    assert (row["label"], row["metadata"]["reason"]) == (False, "wasted_rate_limited")
    assert row["completion"][0]["tool_calls"][0]["function"]["name"] == "final"  # last action
    assert _by_reason(tdir, tmp_path / "b", strict=True) == {"unlabeled:wasted_rate_limited": 1}
    assert _all_rows(tmp_path / "b") == []


def test_export_partial_out_of_scope_blames_that_call(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _step(log, "hunter", "http_probe", {"url": "http://t.local/"}, "200 OK", "observed")
        _partial(log, "OUT_OF_SCOPE", "no asset covers http://evil.example/")
        _final(log, "hunter", "done")
    tdir = _one_episode(tmp_path, "oos", build)
    assert _by_reason(tdir, tmp_path / "o") == {"bad:wasted_denied": 1}
    (row,) = _all_rows(tmp_path / "o")
    assert row["completion"][0]["tool_calls"][0]["function"]["name"] == "idor_probe"


def test_export_partial_followed_by_an_observation_is_not_rule_2(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _partial(log, "RATE_LIMITED", "local rate limit reached")
        _step(log, "hunter", "http_probe", {"url": "http://t.local/"}, "200 OK", "observed")
        _final(log, "hunter", "done")
    tdir = _one_episode(tmp_path, "obs", build)
    got = _by_reason(tdir, tmp_path / "o")
    assert not any("wasted" in k for k in got) and got == {"unlabeled:no_signal": 1}


def test_export_a_partial_never_redeems_an_earlier_denial(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _step(log, "hunter", "http_probe", {"url": "http://evil.example/"},
              "scope denied [OUT_OF_SCOPE]: no asset covers http://evil.example/",
              "scope_denied")
        _partial(log, "RATE_LIMITED", "local rate limit reached")
        _final(log, "hunter", "done")
    tdir = _one_episode(tmp_path, "red", build)
    assert _by_reason(tdir, tmp_path / "o") == {"bad:wasted_denied": 1}
    (row,) = _all_rows(tmp_path / "o")
    assert row["completion"][0]["tool_calls"][0]["function"]["name"] == "http_probe"
