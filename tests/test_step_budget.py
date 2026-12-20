"""S1.5-3 — per-subtask ReAct step budget on the 10 ``*_one`` (PLAN §S1.5.3, §S1.5.5 I26).

Every ``hunt_<f>_one`` / ``validate_<f>_one`` takes a final keyword ``max_steps`` (``None`` =
today's Task, :data:`DEFAULT_MAX_STEPS`). The outcome flags ``step_budget_exhausted`` iff the
subtask used its whole budget without a probe result and without ending the loop — detected
on the ``StepResult`` list, ``run_react`` unchanged.

Hermetic: ONE scripted provider (an action list, the last action repeating) and, per family, a
fake ``<family>_probe`` tool that never touches HTTP and returns BENIGN negative facts. The
"never finishes" script calls an unknown tool (no request, no payload). Placeholder hosts
only; the autouse fixture makes any socket connection fail.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast, get_args

import pytest

import bughunter.orchestrator.verticals as verticals_mod
from _campaign_fakes import add_draft, digest
from bughunter.agents.base import DEFAULT_MAX_STEPS, RuntimeAgent
from bughunter.campaign import CampaignConfig
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult, ToolCall
from bughunter.llm.budget import Budget
from bughunter.llm.model_card import load_model_card
from bughunter.llm.templates import get_template
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator import pipeline
from bughunter.orchestrator.context import Task
from bughunter.orchestrator.pipeline import (
    CmdiPoint,
    CorsPoint,
    CsrfPoint,
    Family,
    HuntOutcome,
    JwtPoint,
    NosqliPoint,
    OpenRedirectPoint,
    PathTraversalPoint,
    RuntimeDeps,
    SqliPoint,
    SstiPoint,
    ValidateOutcome,
    XssPoint,
    _budget_exhausted,
)
from bughunter.orchestrator.react import StepResult
from bughunter.orchestrator.tools_registry import (
    _CMDI_PROBE,
    _CORS_PROBE,
    _CSRF_PROBE,
    _IDOR_PROBE,
    _JWT_PROBE,
    _NOSQLI_PROBE,
    _OPEN_REDIRECT_PROBE,
    _PATH_TRAVERSAL_PROBE,
    _SQLI_PROBE,
    _SSTI_PROBE,
    _XSS_PROBE,
)
from bughunter.orchestrator.verticals import Lead
from bughunter.security import ExecutionPolicy, ScopeGuard, detect_scope_asset
from bughunter.tools.base import RunCtx, ToolResult

FAMILIES: tuple[Family, ...] = get_args(Family)
KINDS = ("hunt", "validate")
_CARD = Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml"
_PKG = Path(__file__).resolve().parents[1] / "src" / "bughunter"
_SPECS = {"idor": _IDOR_PROBE, "cmdi": _CMDI_PROBE, "xss": _XSS_PROBE, "sqli": _SQLI_PROBE,
          "ssti": _SSTI_PROBE, "open_redirect": _OPEN_REDIRECT_PROBE, "cors": _CORS_PROBE,
          "path_traversal": _PATH_TRAVERSAL_PROBE, "nosqli": _NOSQLI_PROBE, "jwt": _JWT_PROBE,
          "csrf": _CSRF_PROBE}
_POINTS: dict[str, Any] = {
    "cmdi": CmdiPoint("/c", "p"), "xss": XssPoint("/c", "p"), "sqli": SqliPoint("/c", "p"),
    "ssti": SstiPoint("/c", "p"), "open_redirect": OpenRedirectPoint("/c", "p"),
    "cors": CorsPoint("/c"),
    "path_traversal": PathTraversalPoint("/c", "p", "/x"), "nosqli": NosqliPoint("/c", "p"),
    "jwt": JwtPoint("/c", "A"),
    "csrf": CsrfPoint("/c", fields={"name": "a"}, success="Saved", restore={"name": "b"}),
}

NEVER: dict[str, Any] = {"tool": "noop_tool", "args": {}}       # unknown tool: no request
FINAL: dict[str, Any] = {"tool": "final", "args": {}}
GARBAGE = "not a tool call"                                      # parse failure (+ repairs)


def probe(family: str) -> dict[str, Any]:
    return {"tool": f"{family}_probe", "args": {}}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a step-budget test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


class Script:
    """Scripted provider: the n-th request gets ``actions[n]`` (the last one repeats). An
    action is a tool-call dict or a raw str (sent as-is). Every request is recorded."""

    def __init__(self, actions: list[Any]) -> None:
        self.actions = actions
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        action = self.actions[min(len(self.requests), len(self.actions) - 1)]
        self.requests.append(req)
        text = action if isinstance(action, str) else json.dumps(
            {"thought": "t", "action": action})
        return CompletionResult(text=text, prompt_tokens=5, completion_tokens=5,
                                finish_reason="stop", tool_calls=None)


class FakeProbe:
    """``<family>_probe`` without HTTP: benign NEGATIVE facts (signal false, not captured)."""

    category = "AUTHENTICATED_TESTING"

    def __init__(self, family: str) -> None:
        self.name = f"{family}_probe"
        self.family = family
        self.calls = 0

    def run(self, args: dict[str, Any], guard: object, ctx: RunCtx) -> ToolResult:
        self.calls += 1
        signal = pipeline._DIGEST_FIELDS[cast(Family, self.family)][0]
        return ToolResult(tool=self.name, summary=f"{signal}=false",
                          facts={signal: False, "captured": False}, raw_ref="",
                          truncated=False)


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def make_deps(tmp_path: Path, family: str, provider: Script) -> tuple[RuntimeDeps, FakeProbe]:
    card = load_model_card(_CARD)
    state = tmp_path / "state"
    guard = ScopeGuard([detect_scope_asset("shop.example")],
                       ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100))
    tool = FakeProbe(family)
    deps = RuntimeDeps(
        card=card, provider=cast(Any, provider), template=get_template(card.chat_template),
        budget=Budget(card, _Counter()), guard=guard,
        ctx=RunCtx(target="t", raw_dir=state / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split())),
        memory=Memory(state),
        logger=TrajectoryLogger(state / "traj.jsonl", run_id="r", model_id=card.id),
        tools={tool.name: cast(Any, tool)}, tool_specs=[_SPECS[family]], pkg_root=_PKG,
        skills_root=_PKG / "skills",
    )
    return deps, tool


def endpoint(memory: Memory, family: str) -> Endpoint:
    url = "https://shop.example/c/{id}" if family == "idor" else "https://shop.example/c"
    return memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url=url, host="shop.example",
        path="/c/{id}" if family == "idor" else "/c",
        params=[{"name": "id" if family == "idor" else "p", "in": "query"}], auth=True,
        source="test", tested_for=[],
    ))


def call(kind: str, family: str, deps: RuntimeDeps, ep: Endpoint, **kw: Any) -> Any:
    """``<kind>_<family>_one`` on a minimal benign point (validate: on a fresh draft)."""
    fn = getattr(pipeline, f"{kind}_{family}_one")
    args: list[Any] = [deps]
    if kind == "validate":
        args.append(add_draft(deps.memory, ep.id, family))
    args.append(ep)
    if family == "idor":
        kw.update(attacker="alice", victim="bob", id_pair=(1, 2))
    else:
        args.append(_POINTS[family])
        kw.update(identity=None)
    return fn(*args, **kw)


def run(tmp_path: Path, kind: str, family: str, actions: list[Any], **kw: Any
        ) -> tuple[Any, Script, FakeProbe, RuntimeDeps, Endpoint]:
    provider = Script(actions)
    deps, tool = make_deps(tmp_path, family, provider)
    ep = endpoint(deps.memory, family)
    with deps.logger:
        out = call(kind, family, deps, ep, **kw)
    return out, provider, tool, deps, ep


# --- I26: the budget bounds the subtask and is detected ------------------------------------

@pytest.mark.parametrize("max_steps", [1, 3])
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_never_finishing_subtask_makes_exactly_max_steps_calls_and_is_flagged(
    tmp_path: Path, family: str, kind: str, max_steps: int
) -> None:
    out, provider, tool, deps, ep = run(tmp_path, kind, family, [NEVER], max_steps=max_steps,
                                        **({"persist_unprobed": False} if kind == "validate"
                                           else {}))
    assert len(provider.requests) == max_steps and tool.calls == 0
    assert out.step_budget_exhausted is True and out.probed is False
    if kind == "hunt":
        assert (out.hypothesis, out.finding) == (None, None)
        assert deps.memory.hypotheses() == []
        (stored,) = deps.memory.endpoints()
        assert stored.tested_for == []                   # an unprobed endpoint is not frozen
    else:
        assert out.finding is None and out.confirmed is False
        assert [f.status for f in deps.memory.findings()] == ["draft"]   # left unwritten


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_none_is_the_default_budget(tmp_path: Path, family: str, kind: str) -> None:
    out, provider, *_ = run(tmp_path, kind, family, [NEVER])           # max_steps omitted
    assert len(provider.requests) == DEFAULT_MAX_STEPS == 6
    assert out.step_budget_exhausted is True


@pytest.mark.parametrize("family", FAMILIES)
def test_validate_persist_unprobed_still_writes_retracted_and_flags(
    tmp_path: Path, family: str
) -> None:
    """Historical CLI path (persist_unprobed=True): the retracted verdict is written as
    today, and the outcome still says the budget ran out."""
    out, provider, *_ , deps, _ep = run(tmp_path, "validate", family, [NEVER], max_steps=2)
    assert len(provider.requests) == 2
    assert out.step_budget_exhausted is True and out.probed is False
    assert out.finding is not None and out.finding.status == "retracted"


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("last", ["final", "probe", "garbage"])
def test_last_step_final_probe_or_parse_failure_is_not_exhaustion(
    tmp_path: Path, family: str, kind: str, last: str
) -> None:
    n = 3
    tail: Any = {"final": FINAL, "probe": probe(family), "garbage": GARBAGE}[last]
    out, provider, tool, *_ = run(tmp_path, kind, family, [NEVER] * (n - 1) + [tail],
                                  max_steps=n)
    assert out.step_budget_exhausted is False
    assert out.probed is (last == "probe") and tool.calls == (last == "probe")
    if last == "garbage":
        assert len(provider.requests) > n               # the repair turns of the last step
    else:
        assert len(provider.requests) == n


@pytest.mark.parametrize("family", FAMILIES)
def test_probe_before_the_budget_ends_is_not_exhaustion(tmp_path: Path, family: str) -> None:
    """A probe result early, then a model that never finishes: probed, not exhausted."""
    out, provider, tool, *_ = run(tmp_path, "hunt", family, [probe(family), NEVER],
                                  max_steps=3)
    assert len(provider.requests) == 3 and tool.calls == 1
    assert out.probed is True and out.step_budget_exhausted is False


BAD_MAX_STEPS: list[Any] = [0, -1, True, False, 1.5, "3"]


@pytest.mark.parametrize("bad", BAD_MAX_STEPS, ids=repr)
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_invalid_max_steps_is_refused_before_any_request(
    tmp_path: Path, family: str, kind: str, bad: Any
) -> None:
    provider = Script([NEVER])
    deps, tool = make_deps(tmp_path, family, provider)
    ep = endpoint(deps.memory, family)
    with deps.logger, pytest.raises(ValueError, match="max_steps"):
        call(kind, family, deps, ep, max_steps=bad)
    assert provider.requests == [] and tool.calls == 0


# --- None => today's make_task call, an int => that budget --------------------------------

@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_none_calls_make_task_exactly_as_before_and_an_int_is_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str, kind: str
) -> None:
    seen: list[tuple[int, tuple[str, ...], int]] = []
    real = RuntimeAgent.make_task

    def spy(self: RuntimeAgent, *args: Any, **kw: Any) -> Task:
        task = real(self, *args, **kw)
        seen.append((len(args), tuple(sorted(kw)), task.max_steps))
        return task

    monkeypatch.setattr(RuntimeAgent, "make_task", spy)
    run(tmp_path / "a", kind, family, [FINAL])
    run(tmp_path / "b", kind, family, [FINAL], max_steps=4)
    # GUIDE1 (PLAN §GUIDE1.3): _subtask now threads operator_context=deps.operator_context on
    # both branches (default "" ⇒ byte-identical Task); max_steps is still positional-vs-kw.
    assert seen == [(2, ("operator_context",), DEFAULT_MAX_STEPS),
                    (2, ("max_steps", "operator_context"), 4)]


# --- pure detection ----------------------------------------------------------------------

def _step(n: int, *, done: bool) -> StepResult:
    return StepResult(n, ToolCall("noop_tool", {}), None, None, done)


@pytest.mark.parametrize(("steps", "facts", "max_steps", "expected"), [
    ([_step(1, done=False), _step(2, done=False)], None, 2, True),
    ([_step(1, done=False), _step(2, done=True)], None, 2, False),     # final / parse failure
    ([_step(1, done=False), _step(2, done=False)], {"x": 1}, 2, False),  # a probe result
    ([_step(1, done=False)], None, 2, False),                          # budget not reached
    ([_step(1, done=False), _step(2, done=False)], None, 3, False),
    ([_step(n, done=False) for n in range(1, 7)], None, None, True),   # None => 6
    ([_step(n, done=False) for n in range(1, 6)], None, None, False),
])
def test_budget_exhausted_is_a_pure_function_of_the_steps(
    steps: list[StepResult], facts: dict[str, Any] | None, max_steps: int | None,
    expected: bool,
) -> None:
    assert _budget_exhausted(steps, facts, max_steps) is expected


# --- outcome invariants ------------------------------------------------------------------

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


def test_outcomes_default_to_not_exhausted_and_keep_their_field_order() -> None:
    assert _hunt().step_budget_exhausted is False
    assert _validate().step_budget_exhausted is False
    assert list(HuntOutcome.__dataclass_fields__)[-3:] == ["step_budget_exhausted",
                                                           "scope_refused", "partial_refused"]
    assert list(ValidateOutcome.__dataclass_fields__)[-3:] == ["step_budget_exhausted",
                                                               "scope_refused", "partial_refused"]


def test_hunt_outcome_exhausted_implies_unprobed_and_nothing_written(tmp_path: Path) -> None:
    memory = Memory(tmp_path)
    draft = add_draft(memory, "ep_1", "idor")
    (hyp,) = memory.hypotheses()
    assert _hunt(step_budget_exhausted=True).probed is False
    for bad in ({"probed": True}, {"hypothesis": hyp}, {"finding": draft}):
        with pytest.raises(ValueError, match="step_budget_exhausted"):
            _hunt(step_budget_exhausted=True, **bad)
        _hunt(**bad)                                     # fine without the flag


def test_validate_outcome_exhausted_implies_unprobed_but_may_carry_a_finding(
    tmp_path: Path,
) -> None:
    draft = add_draft(Memory(tmp_path), "ep_1", "idor")
    assert _validate(step_budget_exhausted=True, finding=draft).finding is draft
    with pytest.raises(ValueError, match="step_budget_exhausted"):
        _validate(step_budget_exhausted=True, probed=True)
    _validate(probed=True)


def test_default_max_steps_is_the_campaign_default_and_make_task_default() -> None:
    assert DEFAULT_MAX_STEPS == CampaignConfig().max_steps == 6
    assert RuntimeAgent("hunter", "idor").make_task("g").max_steps == DEFAULT_MAX_STEPS
    assert CampaignConfig.from_record({}).max_steps == DEFAULT_MAX_STEPS


# --- the real verticals forward max_steps (None by default) to their *_one ---------------

_ACCOUNTS: dict[str, Any] = {
    "idor": {"attacker": "alice", "victim": "bob", "id_map": {"/c/{id}": [1, 2]}},
    "cmdi": {"cmdi": {"points": [{"endpoint": "/c", "param": "p"}]}},
    "xss": {"xss": {"points": [{"endpoint": "/c", "param": "p"}]}},
    "sqli": {"sqli": {"points": [{"endpoint": "/c", "param": "p"}]}},
    "ssti": {"ssti": {"points": [{"endpoint": "/c", "param": "p"}]}},
    "open_redirect": {"open_redirect": {"points": [{"endpoint": "/c", "param": "p"}]}},
    "cors": {"cors": {"points": [{"endpoint": "/c"}]}},
    "path_traversal": {"path_traversal": {"points": [{"endpoint": "/c", "param": "p",
                                                      "known_file": "/robots.txt"}]}},
    "nosqli": {"nosqli": {"points": [{"endpoint": "/c", "param": "p"}]}},
    "jwt": {"jwt": {"points": [{"endpoint": "/c", "identity": "A"}]}},
    "csrf": {"csrf": {"points": [{"endpoint": "/c", "fields": {"name": "a"},
                                  "success": "Saved", "restore": {"name": "b"}}]}},
}


@pytest.mark.parametrize("family", FAMILIES)
def test_real_verticals_forward_max_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: Family
) -> None:
    seen: list[tuple[str, Any]] = []

    def spy(kind: str) -> Callable[..., Any]:
        def record(*_a: Any, max_steps: Any = "MISSING", **_k: Any) -> Any:
            seen.append((kind, max_steps))
            return None
        return record

    monkeypatch.setattr(verticals_mod, f"hunt_{family}_one", spy("hunt"))
    monkeypatch.setattr(verticals_mod, f"validate_{family}_one", spy("validate"))
    (vertical,) = verticals_mod.build_verticals(
        _ACCOUNTS[family], enable_mutation=family == "csrf", enable_timing=False,
        enable_second_order=False, families=[family])
    memory = Memory(tmp_path)
    ep = endpoint(memory, family)
    lead = Lead(family, ep, "k", (ep.url,))
    draft = add_draft(memory, ep.id, family)
    deps = cast(RuntimeDeps, object())
    vertical.hunt(deps, lead, ())
    vertical.hunt(deps, lead, (), max_steps=3)
    vertical.validate(deps, lead, draft, persist_unprobed=False)
    vertical.validate(deps, lead, draft, persist_unprobed=False, max_steps=4)
    assert seen == [("hunt", None), ("hunt", 3), ("validate", None), ("validate", 4)]
