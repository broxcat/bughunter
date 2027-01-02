"""P1 pipeline: recon -> hunt -> independent validate, persisting to the ledgers.

Each phase runs its agent as a ReAct subtask (model-agnostic) and the orchestrator —
not the LLM — persists the structured results and generates the filtered views.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import parse_qsl, unquote, unquote_plus, urljoin, urlsplit

from bughunter.agents.base import (
    DEFAULT_MAX_STEPS,
    HUNTER,
    MAX_STEPS_CAP,
    RECON,
    SURFACE,
    VALIDATOR,
)
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import Budget, ChatTemplate, ModelCard, Provider, ToolSpec
from bughunter.memory import (
    Endpoint,
    Evidence,
    Finding,
    Hypothesis,
    Memory,
    ValidatorVerdict,
    draft_findings,
    surface_candidates,
    untested_endpoints,
)
from bughunter.memory.durable import atomic_write_text
from bughunter.memory.ledger import templated_path
from bughunter.memory.replay import ReplayProof
from bughunter.security import ScopeGuard
from bughunter.tools.base import RunCtx, Tool, ToolResult
from bughunter.tools.identity_carrier import IdentityGate
from bughunter.tools.proof import unsent_proof
from bughunter.tools.recon.params import config_params

from .context import build_validator_context, load_agents_md, load_skill_md
from .react import SentCounter, StepResult, run_react
from .run_control import RunControl


@dataclass(frozen=True)
class CmdiPoint:
    """One configured command-injection point: a parameter on an endpoint + method.

    ``extra_params`` are co-required form fields (e.g. ``{"Submit": "Submit"}``) that the
    endpoint needs for its handler to run; they are sent alongside the injected param.
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/api/ping"
    param: str
    method: str = "GET"
    extra_params: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class XssPoint:
    """One configured reflected-XSS point: a parameter on an endpoint + method.

    ``extra_params`` are co-required fields (e.g. ``{"Submit": "Submit"}``) sent alongside
    the injected marker so the reflecting handler actually runs. Read-only (no state change).
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/search"
    param: str
    method: str = "GET"
    extra_params: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SstiPoint:
    """One configured server-side template-injection point: a parameter on an endpoint + method.

    ``extra_params`` are co-required fields (e.g. ``{"Submit": "Submit"}``) sent alongside the
    injected expression so the rendering handler actually runs. Read-only, benign: the probe
    only proves TEMPLATE EVALUATION of integer arithmetic (never RCE).
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/page"
    param: str
    method: str = "GET"
    extra_params: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class OpenRedirectPoint:
    """One configured open-redirect point: a parameter on an endpoint + method.

    ``extra_params`` are co-required fields sent alongside the redirect parameter. Read-only:
    the probe NEVER follows the redirect; it only observes that an off-domain target it supplied
    is named in a Location header / meta-refresh / JS sink.
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/redirect"
    param: str
    method: str = "GET"
    extra_params: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class CorsPoint:
    """One configured CORS point: an endpoint + method (header analysis, so NO parameter).

    The probe sends a read-only GET with an arbitrary ``Origin`` and inspects the CORS response
    headers; no credentialed request is issued.
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/api/data"
    method: str = "GET"


@dataclass(frozen=True)
class PathTraversalPoint:
    """One configured path-traversal point: a parameter on an endpoint + method.

    ``known_file`` is a PUBLIC, non-sensitive file that already lives on the same host (e.g.
    ``/robots.txt``) — the marker whose bytes a ``../`` sequence must reproduce. Read-only,
    benign: the probe NEVER reads a sensitive/system/config path and never extracts anything.
    ``extra_params`` are co-required fields sent alongside the traversal value.
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/download"
    param: str
    known_file: str
    method: str = "GET"
    extra_params: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class NosqliPoint:
    """One configured NoSQL-injection point: a filter/search parameter on an endpoint + method.

    ``body`` (optional) is a JSON-object template that turns the probe into body injection on a
    POST (the parser sets ``param`` to ``{"$ne":marker}`` / ``{"$eq":marker}``); without it the
    probe uses query bracket notation. Read-only, benign: a boolean operator differential only,
    never any extraction. ``extra_params`` are co-required fields sent alongside the operator.

    BH62 (§BH62.3(a)): ``params`` is the GROUP-mode member list. ``params == ()`` (default) is
    the mono-param mode ABOVE, byte-identical. A NON-empty ``params`` makes the probe hit the
    operator on ALL named params TOGETHER (a multi-field bypass, typically auth): ``param`` is
    then the REPRESENTATIVE (title/identity/InjectedParam) and is the FIRST member of ``params``
    by construction. Group mode is BODY-ONLY — ``method == "POST"`` with a non-null JSON ``body``
    template; ``extra_params`` stays empty (the siblings travel in ``body`` / ``group_params``).
    ``tuple`` (not ``list``) keeps the frozen dataclass hashable.
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/search"
    param: str
    method: str = "GET"
    body: str | None = None
    extra_params: dict[str, str] = field(default_factory=dict)
    params: tuple[str, ...] = ()  # BH62: GROUP mode member names (empty = mono, unchanged)


@dataclass(frozen=True)
class JwtPoint:
    """One configured JWT point: an endpoint + the identity whose token is manipulated.

    ``identity`` is PER POINT (the probe manipulates the token of THIS identity) and is
    required. Header analysis, so NO parameter. Read-only, benign: the payload is left
    unchanged, no secret is cracked, nothing is extracted.
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/api/me"
    identity: str
    method: str = "GET"


@dataclass(frozen=True)
class CsrfPoint:
    """One configured CSRF point: a state-changing endpoint + how to prove/reverse it.

    ``fields`` are the benign values the forged request sets; ``success`` is the signal
    that appears in the response only when the change actually happened; ``restore`` puts
    the prior state back (reversibility). The action is MUTATING by nature.
    """

    endpoint: str  # the endpoint PATH (ledger key), e.g. "/account/password"
    method: str = "GET"
    fields: dict[str, str] = field(default_factory=dict)
    success: str = ""
    restore: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SqliSetter:
    """The second-order WRITE endpoint: where the payload is POSTed before the reader is read.

    ``endpoint`` is the setter PATH; ``param`` the field the payload goes into; ``method``
    defaults to POST (a state write); ``extra_params`` are its co-required fields.
    """

    endpoint: str
    param: str
    method: str = "POST"
    extra_params: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SqliPoint:
    """One configured SQL-injection point: a parameter on an endpoint + method.

    ``extra_params`` are co-required fields (e.g. ``{"Submit": "Submit"}``) sent alongside the
    injected value so the querying handler actually runs. Read-only, benign (no data read). The
    time-based signal is only attempted when ``enable_timing`` is set at run time (CLI flag).

    ``setter`` (optional) turns this into a SECOND-ORDER point: ``endpoint``/``param``/``method``
    then describe the READER, and the payload is written via the setter first. It is only acted
    on when the CLI passes ``--enable-second-order`` (the setter writes server state).
    """

    endpoint: str  # the endpoint PATH (ledger key = the READER), e.g. "/vulnerabilities/sqli/"
    param: str
    method: str = "GET"
    extra_params: dict[str, str] = field(default_factory=dict)
    setter: SqliSetter | None = None


Family = Literal[
    "idor", "cmdi", "xss", "sqli", "ssti", "open_redirect", "cors",
    "path_traversal", "nosqli", "jwt", "csrf",
]

# Per-family whitelist for ``digest_facts`` (PLAN §S1.2): short, safe scalars only. The FIRST
# entry of each tuple is the family SIGNAL (``FactsDigest.signal``). NEVER diff/refs/body/headers.
_DIGEST_FIELDS: dict[Family, tuple[str, ...]] = {
    "idor": ("cross_user_access", "status_self_own", "status_self_other",
             "status_other_own", "status_anon_other"),
    "cmdi": ("executed", "separator_used"),
    "xss": ("reflected_unescaped", "variant_used"),
    "sqli": ("confirmed", "signal_type", "variant_used", "engine", "second_order"),
    "ssti": ("evaluated", "variant_used"),
    "open_redirect": ("redirected_offsite", "vector"),
    "cors": ("reflected_with_credentials", "acao_reflected", "acac_true"),
    "path_traversal": ("traversed", "variant_used"),
    "nosqli": ("confirmed", "operator_used", "location"),
    "jwt": ("accepted", "variant_used"),
    "csrf": ("confirmed", "bypass_used", "restore_attempted"),
}
_DIGEST_VALUE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,32}")  # always .fullmatch (no "$" newline gap)


@dataclass(frozen=True)
class FactsDigest:
    """Deterministic, safe extract of a probe's facts (per-family whitelist, short scalars)."""

    family: Family
    probed: bool                               # False <=> facts absent (scope/rate-limit/error)
    signal: bool                               # the family signal (cross_user_access|executed|…)
    fields: tuple[tuple[str, str], ...] = ()   # (whitelisted key, value) in fixed order


def _digest_value(value: Any) -> str | None:
    """Render a whitelisted fact value, or ``None`` to omit it (bool/int, or short safe str)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        rendered = str(value)
        return rendered if _DIGEST_VALUE_RE.fullmatch(rendered) else None
    if isinstance(value, str) and _DIGEST_VALUE_RE.fullmatch(value):
        return value
    return None


def digest_facts(family: Family, facts: Mapping[str, Any] | None) -> FactsDigest:
    """Whitelist a probe's facts into a safe digest (PLAN §S1.2). Never leaks raw evidence."""
    if facts is None:
        return FactsDigest(family=family, probed=False, signal=False, fields=())
    keys = _DIGEST_FIELDS[family]
    fields: list[tuple[str, str]] = []
    for key in keys:
        if key not in facts:
            continue
        rendered = _digest_value(facts[key])
        if rendered is not None:
            fields.append((key, rendered))
    return FactsDigest(
        family=family, probed=True, signal=bool(facts.get(keys[0])), fields=tuple(fields),
    )


@dataclass(frozen=True)
class HuntOutcome:
    endpoint_id: str
    family: Family
    # False => endpoint NOT frozen (no probe result). A kept INCONCLUSIVE proof DOES
    # freeze the endpoint: it is a real probe result (BH97).
    probed: bool
    positive: bool                   # the family signal
    hypothesis: Hypothesis | None    # written iff probed
    finding: Finding | None          # draft written iff positive AND facts.captured
    digest: FactsDigest
    # v1.13 (S1.5-3, §S1.5.3): the subtask used its whole step budget without a probe result.
    step_budget_exhausted: bool = False
    # v1.15 (S2-6, §S2.7): unprobed because EVERY attempted tool call was refused by the scope
    # guard. The most precise cause wins: scope_refused => not step_budget_exhausted.
    scope_refused: bool = False
    # v1.18 (S2.5-2, §H.2(c)): unprobed because every attempted call was refused by the guard
    # and AT LEAST ONE of them had already sent requests (``partial_refused`` step outcome).
    partial_refused: bool = False

    def __post_init__(self) -> None:
        if self.step_budget_exhausted and (
            self.probed or self.hypothesis is not None or self.finding is not None
        ):
            raise ValueError("step_budget_exhausted implies an unprobed outcome "
                             "(probed=False, no hypothesis, no finding)")
        if self.scope_refused and (
            self.probed or self.step_budget_exhausted
            or self.hypothesis is not None or self.finding is not None
        ):
            raise ValueError("scope_refused implies an unprobed outcome (probed=False, no "
                             "hypothesis, no finding) and not step_budget_exhausted")
        if self.partial_refused and (
            self.probed or self.step_budget_exhausted or self.scope_refused
            or self.hypothesis is not None or self.finding is not None
        ):
            raise ValueError("partial_refused implies an unprobed outcome (probed=False, no "
                             "hypothesis, no finding), not step_budget_exhausted and not "
                             "scope_refused")


@dataclass(frozen=True)
class ValidateOutcome:
    finding_id: str
    family: Family
    probed: bool
    confirmed: bool
    # written (validated|retracted, or draft marked INCONCLUSIVE); None iff unprobed & dropped
    finding: Finding | None
    digest: FactsDigest
    # v1.13 (S1.5-3): unprobed because the step budget ran out. ``finding`` may still be set
    # with persist_unprobed=True (the historical CLI path writes ``retracted`` as before).
    step_budget_exhausted: bool = False
    # v1.15 (S2-6): every attempted tool call was refused by the scope guard (see HuntOutcome).
    scope_refused: bool = False
    # v1.18 (S2.5-2): refused after requests were sent (see HuntOutcome).
    partial_refused: bool = False

    def __post_init__(self) -> None:
        if self.step_budget_exhausted and self.probed:
            raise ValueError("step_budget_exhausted implies probed=False")
        if self.scope_refused and (self.probed or self.step_budget_exhausted):
            raise ValueError("scope_refused implies probed=False and not step_budget_exhausted")
        if self.partial_refused and (
            self.probed or self.step_budget_exhausted or self.scope_refused
        ):
            raise ValueError("partial_refused implies probed=False, not step_budget_exhausted "
                             "and not scope_refused")


def _feedback_slice(state: dict[str, Any], feedback: Sequence[str]) -> dict[str, Any]:
    """Single shared helper: add a ``feedback`` key to a hunter STATE SLICE iff non-empty.

    The one place the ``feedback`` key is introduced (PLAN §S1.2): with ``feedback=()`` the
    slice is returned untouched (no key), so the goal and every default request are identical
    to the pre-refactor code. Validators never call this — their context has no feedback.
    """
    if not feedback:
        return state
    return {**state, "feedback": list(feedback)}


@dataclass
class RuntimeDeps:
    card: ModelCard
    provider: Provider
    template: ChatTemplate
    budget: Budget
    guard: ScopeGuard
    ctx: RunCtx
    memory: Memory
    logger: TrajectoryLogger
    tools: dict[str, Tool]
    tool_specs: list[ToolSpec]
    pkg_root: Path
    skills_root: Path
    # BH77 (PLAN §BH77.2): the gate the tools borrow identities from, asked by ``validate`` whether
    # the configured one would travel. None => never asked, every re-test concludes (as before).
    identities: IdentityGate | None = None
    # S2.5-2 (§H.2(b)): the shared HttpClient's emission counter, passed to run_react by
    # _subtask. None => every scope refusal stays "scope_denied" (as before).
    sent_count: SentCounter | None = None
    # CC1: the cost control of the command, passed to run_react by _subtask.
    # None => no cap, no early stop (as before). Only ``bughunter hunt`` sets it.
    control: RunControl | None = None
    # GUIDE1 (PLAN §GUIDE1.3): operator steering (``context.md``), threaded onto every
    # recon/surface/hunter Task by ``_subtask``. FINAL field; default "" ⇒ byte-identical Task
    # and no change to the validator (it builds its independent context, §9).
    operator_context: str = ""


def _step_budget(max_steps: int | None) -> int:
    """The effective step budget of a per-item subtask (PLAN §S1.5.3).

    ``None`` => :data:`DEFAULT_MAX_STEPS` (today's Task). Anything else must be an ``int`` in
    ``1..MAX_STEPS_CAP`` (``bool`` refused) — checked by every ``*_one`` BEFORE any request
    (the cap: S2-5, defence in depth behind ``validate_config``).
    """
    if max_steps is None:
        return DEFAULT_MAX_STEPS
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
        raise ValueError(f"max_steps must be an int >= 1 or None, got {max_steps!r}")
    if max_steps > MAX_STEPS_CAP:
        raise ValueError(f"max_steps must be <= {MAX_STEPS_CAP}, got {max_steps!r}")
    return max_steps


def _budget_exhausted(
    steps: list[StepResult], facts: Mapping[str, Any] | None, max_steps: int | None
) -> bool:
    """PURE detection on the StepResults (``run_react`` unchanged): no probe facts, every step
    of the budget used, and the last step did not end the loop. A ``final`` (even on the last
    step), a parse failure or a context ``BudgetExceeded`` (all ``done``) is NOT exhaustion,
    nor is a probe that returned facts (even on the last step)."""
    return (facts is None and len(steps) == _step_budget(max_steps)
            and not steps[-1].done)


# Step outcomes that ATTEMPTED a known tool (S2-6): a guard refusal (with or without requests
# already sent, S2.5-2), a result, or a tool error. An unknown tool, a final, a parse failure or
# a context budget overflow attempted nothing.
_ATTEMPTED_OUTCOMES = frozenset({"observed", "scope_denied", "partial_refused", "tool_error"})
# Guard refusals (S2.5-2, §H.2(c)): none sent ("scope_denied") or >= 1 sent ("partial_refused").
_REFUSED_OUTCOMES = frozenset({"scope_denied", "partial_refused"})


def _scope_refused(steps: list[StepResult], facts: Mapping[str, Any] | None) -> bool:
    """PURE (S2-6, §S2.7): no probe facts, at least one attempted tool call, and EVERY
    attempted call was refused by the scope guard (any ``DecisionReason``: out of scope,
    exclusion, category, time window, rate limit…) with ZERO request sent (``scope_denied``).
    One refusal + one tool error => False; only unknown tools => False (stays
    ``STEP_BUDGET`` / plain unprobed); any ``partial_refused`` => False (S2.5-2)."""
    attempted = [s for s in steps if s.outcome in _ATTEMPTED_OUTCOMES]
    return (facts is None and bool(attempted)
            and all(s.outcome == "scope_denied" for s in attempted))


def _partial_refused(steps: list[StepResult], facts: Mapping[str, Any] | None) -> bool:
    """PURE (S2.5-2, §H.2(c)): no probe facts, at least one attempted tool call, EVERY attempted
    call refused by the scope guard, and at least one of them refused AFTER requests were sent
    (``partial_refused``). Disjoint from :func:`_scope_refused` (which needs all
    ``scope_denied``); a refusal mixed with an observation or a tool error => False."""
    attempted = [s for s in steps if s.outcome in _ATTEMPTED_OUTCOMES]
    return (facts is None and bool(attempted)
            and all(s.outcome in _REFUSED_OUTCOMES for s in attempted)
            and any(s.outcome == "partial_refused" for s in attempted))


def _budget_cause(
    steps: list[StepResult], facts: Mapping[str, Any] | None, max_steps: int | None
) -> bool:
    """``step_budget_exhausted`` of a ``*_one``: the most precise cause wins, so a subtask
    whose every attempt was scope-refused (with or without requests sent) is never also
    flagged as budget exhaustion."""
    return (not _scope_refused(steps, facts) and not _partial_refused(steps, facts)
            and _budget_exhausted(steps, facts, max_steps))


def _subtask(
    deps: RuntimeDeps, agent: str, skill: str, goal: str, state: dict[str, Any],
    *, base_messages: list[Any] | None = None, max_steps: int | None = None,
) -> list[StepResult]:
    agent_obj = {"recon": RECON, "surface": SURFACE, "hunter": HUNTER,
                 "validator": VALIDATOR}[agent]
    # None => EXACTLY today's call (same Task); an int => that budget (PLAN §S1.5.3).
    # GUIDE1 (PLAN §GUIDE1.3): the operator context rides on both branches; default "" keeps the
    # Task byte-identical.
    task = (agent_obj.make_task(goal, state, operator_context=deps.operator_context)
            if max_steps is None
            else agent_obj.make_task(goal, state, max_steps=_step_budget(max_steps),
                                     operator_context=deps.operator_context))
    return run_react(
        task,
        card=deps.card,
        provider=deps.provider,
        template=deps.template,
        budget=deps.budget,
        guard=deps.guard,
        tools=deps.tools,
        tool_specs=deps.tool_specs,
        ctx=deps.ctx,
        logger=deps.logger,
        agents_md=load_agents_md(deps.pkg_root),
        skill_md=load_skill_md(deps.skills_root, skill),
        reasoning=deps.card.reasoning,
        skills_root=deps.skills_root,
        base_messages=base_messages,
        sent_count=deps.sent_count,
        control=deps.control,
    )


def _last_facts(steps: list[StepResult], tool: str) -> dict[str, Any] | None:
    for step in reversed(steps):
        if step.action.tool == tool and step.observation is not None:
            return step.observation.facts_with_proof()
    return None


def _deciding_facts(
        steps: list[StepResult], tool: str, lead: str, key: str) -> dict[str, Any] | None:
    """The facts an idor subtask is decided on: those of ``_last_facts``, unless that call was set
    aside for its URL (``object_mismatch``). It sent nothing, so it does not undo a flaw PROVEN by
    the last call that aimed at the lead. That call proves nothing ⇒ ``object_mismatch`` decides, as
    before: a refusal is not brought back, nor a proof that a later call at the lead contradicts
    (PLAN §BH91.2). Nor is a proof that a later call reads again, be it by another origin
    (``_reads_again``), when its URL is not surely the one of ``lead``: that call may have been the
    right one, and nobody saw its answer (PLAN §BH95.2, §BH96.2)."""
    last = _last_facts(steps, tool)
    if last is None or last.get("unproven") != "object_mismatch":
        return last
    calls = [(str(step.action.args.get("url_template")), step.observation)
             for step in steps if step.action.tool == tool and step.observation is not None]
    aside: list[str] = []
    while calls and calls[-1][1].facts.get("unproven") == "object_mismatch":
        aside.append(calls.pop()[0])
    if not calls:
        return last
    asked, seen = calls[-1]
    aimed = seen.facts_with_proof()
    proven = (aimed.get("cross_user_access") and aimed.get("captured")
              and not aimed.get("unproven"))
    kept = proven and (_certain(asked, lead, key)
                       or not any(_reads_again(other, asked, lead) for other in aside))
    return aimed if kept else last


def _evidence(facts: Mapping[str, Any]) -> Evidence:
    """The evidence of a probe finding, with its replayable proof (PLAN §RE1)."""
    replay = facts.get("replay")
    return Evidence(
        request_ref=str(facts["request_ref"]), response_ref=str(facts["response_ref"]),
        diff=str(facts.get("diff", "")), captured=True,
        replay=replay if isinstance(replay, ReplayProof) else None,
    )


# BH77 (PLAN §BH77.2): the reasons for which the re-test would stop ``validate`` dead: neither the
# model nor the probe is run. ``identity_unsendable`` is not one: jwt sends its token alone.
_NOT_SENT: Final = frozenset({"identity_missing", "identity_withheld"})


def proven_labels(finding: Finding) -> tuple[str, ...]:
    """The identity labels of the steps of ``finding.evidence.replay``; () without a proof."""
    proof = finding.evidence.replay
    if proof is None:
        return ()
    return tuple(dict.fromkeys(step.identity for step in proof.steps if step.identity))


def _untestable(deps: RuntimeDeps, ep: Endpoint, labels: Sequence[str | None]) -> str:
    """Why the identities the CONFIGURATION names could not re-test ``ep``; "" when all of them
    travel, when none is named, or without a gate. A reason of ``_NOT_SENT`` wins over another.
    Neither the proof of the draft nor what the model writes is read here."""
    if deps.identities is None:
        return ""
    reasons = [deps.identities.unusable(label, ep.url) for label in labels if label]
    return next((why for why in reasons if why in _NOT_SENT), next(filter(None, reasons), ""))


def _given(steps: Sequence[StepResult], tool: str) -> str | None:
    """The label given to the call of ``tool`` whose facts decide (the one of ``_last_facts``), as
    the probe reads it; None when it was given none, or when no call gave facts."""
    for step in reversed(steps):
        if step.action.tool == tool and step.observation is not None:
            label = step.action.args.get("identity")
            return str(label) if label else None
    return None


def _carried(
    deps: RuntimeDeps, ep: Endpoint, steps: Sequence[StepResult], tool: str,
    facts: Mapping[str, Any] | None,
) -> tuple[str, ...] | None:
    """The label carried by the call whose ``facts`` decide; () for none, for an identity that
    cannot travel, or when nothing was sent (jwt without a token). None without facts."""
    if facts is None:
        return None
    label = _given(steps, tool) if facts.get("captured") else None
    return () if not label or _untestable(deps, ep, (label,)) else (label,)


def _unproven(finding: Finding, carried: Sequence[str] | None) -> str:
    """Why the re-test cannot refute a draft whose proof names an identity: "no_result" when no
    probe call gave facts (``carried`` is None), "identity_not_carried" when the deciding one did
    not carry each label of the proof; "" otherwise, and for a proof that names none (PLAN
    §BH83.2)."""
    needed = set(proven_labels(finding))
    if not needed:
        return ""
    if carried is None:
        return "no_result"
    return "" if needed <= set(carried) else "identity_not_carried"


# BH84 (PLAN §BH84.2): the requests sent as the identity with nothing forged in them. A healthy
# session is let in: a 401 or a 403 there says the session is gone. Each has the SAME role in the
# recorded proof (I1133): that is how a code it always got is known. ``setter`` is the harmless
# write of a second-order sqli; its proof keeps the write of the attack instead (hyp. 1490).
_SIGNED_IN: Final = frozenset({
    "baseline", "reference", "valid", "self_own", "other_own", "setter"})


def _no_answer(finding: Finding, facts: Mapping[str, Any] | None) -> str:
    """Why the answers of the deciding call refute nothing; "" when the server did answer (PLAN
    §BH84.2). For a proof that names an identity, an expired session is a 401 / 403 to a signed-in
    request, unless the SAME request of the proof got that code; or a 401 to a parameter, unless
    any request of the proof sent with an identity got one."""
    if facts is None:
        return ""
    answers = facts.get("answers") or [  # idor: one ``status_<role>`` for each of its requests
        (key.removeprefix("status_"), n) for key, n in facts.items() if key.startswith("status_")]
    if proven_labels(finding) and finding.evidence.replay is not None:
        seen = {(step.role, step.status) for step in finding.evidence.replay.steps if step.identity}
        usual = {code for _, code in seen}
        if any((code in (401, 403) and (role, code) not in seen) if role in _SIGNED_IN
               else role == "test" and code == 401 and code not in usual
               for role, code in answers):
            return "session_expired"
    codes = {code for _, code in answers}
    if 429 in codes:
        return "rate_limited"
    if 503 in codes:
        return "unavailable"
    return "server_error" if any(500 <= code <= 599 for code in codes) else ""


def _quarantined(steps: Sequence[StepResult], facts: Mapping[str, Any] | None) -> str:
    """Why a re-test without facts refutes nothing, whoever the proof names: "unavailable" when the
    availability breaker (S18-E) cut a call, "" otherwise (PLAN §BH84.2)."""
    cut = facts is None and any(step.error == "ORIGIN_QUARANTINED" for step in steps)
    return "unavailable" if cut else ""


def _settle(
    memory: Memory, model_id: str, finding: Finding, family: Family,
    facts: dict[str, Any] | None, confirmed: bool, *, untestable: str | None,
    persist_unprobed: bool, scope_refused: bool, partial_refused: bool,
    step_budget_exhausted: bool,
) -> ValidateOutcome:
    """THE decision point of the eleven families (PLAN §BH77.2): validated, retracted, or a draft
    marked ``INCONCLUSIVE:<reason>`` when the vulnerability was not seen AND the re-test could not
    tell: an identity was not carried, or the server gave an error (BH84). That is no refutation:
    the draft waits for a re-test that can. ``untestable`` is a
    reason, "" for none, or None when the caller had NO identity loaded: a draft proven with one
    is then not testable either. The mark holds a reason of the closed list, nothing else."""
    if untestable is None:
        untestable = "identity_missing" if proven_labels(finding) else ""
    # BH84: an error or an expired session refutes no more than an identity that did not travel
    untestable = untestable or _no_answer(finding, facts)
    marked = bool(untestable) and not confirmed
    digest = digest_facts(family, facts)
    if marked:
        verdict, status = f"INCONCLUSIVE:{untestable}", "draft"
        # the cause a campaign reports; a refusal of the scope itself is never erased
        scope_refused = scope_refused or untestable == "identity_withheld"
    elif facts is None and not persist_unprobed:
        return ValidateOutcome(finding.id, family, probed=False, confirmed=False,
                               finding=None, digest=digest, scope_refused=scope_refused,
                               partial_refused=partial_refused,
                               step_budget_exhausted=step_budget_exhausted)
    else:
        verdict, status = ("CONFIRMED", "validated") if confirmed else ("REJECTED", "retracted")
    saved = memory.add_finding(replace(
        finding, ts="", status=status, validator=ValidatorVerdict(
            verdict=verdict, independent=True, model_id=model_id,
            evidence_ref=str((facts or {}).get("response_ref", "")))))
    return ValidateOutcome(finding.id, family, probed=facts is not None and not marked,
                           confirmed=confirmed, finding=saved, digest=digest,
                           scope_refused=scope_refused, partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)


def run_recon(deps: RuntimeDeps, base: str) -> list[Endpoint]:
    """Recon agent enumerates endpoints; the orchestrator writes them to the ledger."""
    steps = _subtask(
        deps, "recon", "recon",
        f"Enumerate the in-scope target at {base} with recon_probe, then finish.",
        {"base": base},
    )
    recorded: list[Endpoint] = []
    for step in steps:
        if step.action.tool != "recon_probe" or step.observation is None:
            continue
        for entry in step.observation.facts.get("endpoints", []):
            url = str(entry.get("url", ""))
            ep = Endpoint(
                id=deps.memory.new_id("ep"), ts="", method=str(entry.get("method", "GET")),
                url=url, host=urlsplit(url).hostname or "", path=str(entry.get("path", "")),
                params=[{"name": "id", "in": "path"}] if entry.get("has_id") else [],
                auth=bool(entry.get("auth", False)), source="recon",
                status=entry.get("status"), tested_for=[],
            )
            recorded.append(deps.memory.add_endpoint(ep))
    return recorded


def _final_args(steps: list[StepResult]) -> dict[str, Any]:
    for step in steps:
        if step.done and step.action.tool == "final":
            return dict(step.action.args)
    return {}


def run_surface(deps: RuntimeDeps, *, limit: int = 50) -> list[dict[str, Any]]:
    """Surface agent: rank the SCRIPT-generated attack-surface view for hunting.

    The view (candidate endpoints) is produced deterministically by ``surface_candidates``;
    the PRIORITY ORDER is the model's decision. Returns the ranking as
    ``[{endpoint_id, reason}]`` and persists it to ``surface.json`` in the target dir.
    """
    view = surface_candidates(deps.memory, limit=limit)
    if not view:
        return []
    ids = {str(c["id"]) for c in view}
    steps = _subtask(
        deps, "surface", "surface",
        "Rank these endpoints by IDOR/broken-access-control attack-surface priority. "
        "Emit final with args {\"ranking\": [{\"endpoint_id\": \"<id>\", \"reason\": "
        "\"<one line>\"}, ...]}, highest priority first; include only ids from the view.",
        {"endpoints": view},
    )
    raw = _final_args(steps).get("ranking", [])
    ranking: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        eid = str(item.get("endpoint_id", ""))
        if eid in ids and eid not in seen:  # never trust an id the view did not offer
            ranking.append({"endpoint_id": eid, "reason": str(item.get("reason", ""))})
            seen.add(eid)
    # Any un-ranked candidate is appended in the script's stable order (no endpoint lost).
    for cand in view:
        eid = str(cand["id"])
        if eid not in seen:
            ranking.append({"endpoint_id": eid, "reason": "(unranked; script order)"})
    out_path = deps.memory.endpoints_path.parent / "surface.json"
    atomic_write_text(out_path, json.dumps(ranking, indent=2, ensure_ascii=False))
    return ranking


# BH78 (PLAN §BH78.2): why an idor test proves nothing -> what the operator is told on stderr.
# Fixed texts: no label, no URL, no value.
_UNPROVEN: Final = {
    "identity_shared": "les identités attacker et victim portent la même session ; rien n'est "
                       "conclu, donner deux sessions distinctes dans accounts.json",
    "identity_no_session": "une des deux identités ne porte aucune session ; rien n'est conclu",
    "identity_not_owner": "le serveur refuse à l'attaquant l'objet donné comme le sien ; rien "
                          "n'est conclu, vérifier id_map et que les deux comptes sont différents",
    # BH80 (PLAN §BH80.2): produced by the BINDING, not the probe. No label, no URL, no value.
    "object_mismatch": "l'URL testée ne vise pas l'objet du lead ; rien n'est conclu, "
                       "recommencer avec l'URL exacte du lead",
}


# BH80 (PLAN §BH80.2 B): the id-hole the FROZEN probe substitutes, a private sentinel that no URL
# carries and that survives percent-decoding, so the LITERAL ``{id}`` is marked BEFORE any decode
# (``%7Bid%7D``, which decodes to ``{id}``, is NOT the hole).
_ID_HOLE: Final = "\ue000"
# a named placeholder embedded in a segment or a value: ``{…}`` or ``<…>`` (``:name`` is handled by
# ``_is_id_segment`` so it is only an id at the START of a segment).
_PLACEHOLDER: Final = re.compile(r"\{[^{}/]*\}|<[^<>/]*>")
_DEFAULT_PORTS: Final = {"http": 80, "https": 443}
# BH81 (PLAN §BH81.2 B): what some server cuts a query at; a ``;`` may be percent-encoded.
_SEPARATOR: Final = re.compile("[;&]|%3b", re.IGNORECASE)
# BH88 (PLAN §BH88.2): a placeholder the LEAD names, ``{uid}``, ``<int:id>`` or ``:id``, as written:
# percent-encoded, it is text. Then a bare id, and what cuts a segment: the hole, each delimiter of
# RFC 3986 §2.2, and ``|``, ``\``, ``^``, which httpx sends as written: none equals its encoding.
_NAMED: Final = re.compile(
    r"[{<][*;+]?([^\W\d][\w. -]*)(?:[:=(][^{}<>/]*)?[}>]|(?<![^/=]):([^\W\d][\w-]*)")
_PLAIN_ID: Final = re.compile("[0-9A-Za-z-]+")
_HOLE_TEXT: Final = re.compile(r"(\{id\})")
_FRAME: Final = re.compile(r"(\{id\}|[!$&'()*+,;=:@\[\]|\\^])")
# BH96 (PLAN §BH96.2): an authority, with its scheme or without; a first segment that looks like a
# host, written without ``//``.
_AUTHORITY: Final = re.compile("(?:[a-z][a-z0-9+.-]*:)?//[^/?#]*", re.I)
_HOST_LIKE: Final = re.compile("(?=[^/?#]*[.:{<]|localhost/)[^/?#]*(?=/)", re.I)


def _origin(url: str) -> tuple[str, str, int] | None:
    """R2: (scheme, lower-case host, port with the default filled in); None when the scheme or the
    host is missing, or the port is not a number — then it can never match a lead."""
    split = urlsplit(url)
    if not split.scheme or not split.hostname:
        return None
    try:
        port = split.port
    except ValueError:
        return None
    resolved = port if port is not None else _DEFAULT_PORTS.get(split.scheme)
    return None if resolved is None else (split.scheme, split.hostname, resolved)


def _is_id_segment(seg: str) -> bool:
    """R6: ``seg`` is an identifier — a ``:name`` placeholder at the head, or a value that
    ``memory.ledger.templated_path`` reads as ``{id}`` (a number, a uuid, a hex, a named ``{…}``).
    A plain word (``books``, ``order``) never is."""
    core = seg.split(";", 1)[0]
    return bool(core) and (core.startswith(":") or templated_path(core) == "/{id}")


def _seg_shape(seg: str) -> str:
    """One raw path segment, normalised so every id-piece becomes ``_ID_HOLE`` while the literal
    frame is kept (``{id}.json`` -> ``<hole>.json``, so a representation never matches a bare id).
    Decoded ONCE; ``%2F`` stays inside the segment, ``..`` is never resolved (R3)."""
    marked = _PLACEHOLDER.sub(_ID_HOLE, seg)  # named {…}/<…>; the hole is already the sentinel
    decoded = unquote(marked)
    if _ID_HOLE not in decoded and _is_id_segment(decoded):
        return _ID_HOLE
    return decoded


def _path_shapes(path: str) -> list[str]:
    """The ordered segment shapes; empty segments dropped (trailing/doubled slash cosmetic, R3)."""
    return [_seg_shape(seg) for seg in path.split("/") if seg]


def _val_shape(val: str) -> str:
    """One query value, an id-piece becoming ``_ID_HOLE`` so a lead ``id={id}`` aligns on the
    hole or on the same id value; a plain value is compared literally. A value that holds a ``;``
    is never an id: ``7;view=mine`` is not the id ``7``, it is compared WHOLE. A placeholder is
    read first: ``{orderId};v=1`` keeps its hole and what follows it, but a ``;`` INSIDE a
    placeholder goes with it; ``_query_shape`` reads those (PLAN §BH81.2)."""
    marked = _PLACEHOLDER.sub(_ID_HOLE, val)
    if _ID_HOLE in marked:
        return marked
    return _ID_HOLE if ";" not in val and _is_id_segment(val) else val


def _piece_shape(piece: str) -> tuple[str, str]:
    """One piece of a cut query, split at its first RAW ``=``. The name may be an id-piece too: a
    lead ``tab=1;{orderId}`` has its id there (PLAN §BH81.2)."""
    name, _, val = piece.partition("=")
    return _val_shape(unquote_plus(name)), _val_shape(unquote_plus(val))


def _query_shape(query: str) -> tuple[
        list[tuple[str, str]], tuple[list[tuple[str, str]], list[str]] | None]:
    """The query read twice; two queries match when BOTH readings do (R4, PLAN §BH81.2).
    (1) A MULTISET of (name, value-shape) where ``;`` is NOT a separator: ``page[size]`` keeps its
    brackets (a name distinct from ``page[number]``), nothing is added, removed or repeated.
    (2) None without a ``;``, raw or encoded. Else servers disagree on what the query means, so it
    is not interpreted: the pieces between ``&``, ``;`` and ``%3B``, then these separators, IN
    ORDER, empty pieces included. What may differ: an id-piece, how a character that separates
    nothing is encoded, and ``y`` for ``y=`` between two ``&``. ``{id}`` is marked before the cut,
    in the lead as in the model's URL, so an exact copy has the same second reading."""
    whole = sorted((name, _val_shape(val))
                   for name, val in parse_qsl(query, separator="&", keep_blank_values=True))
    if ";" not in unquote(query):
        return whole, None
    marked = query.replace("{id}", _ID_HOLE)
    return whole, ([_piece_shape(piece) for piece in _SEPARATOR.split(marked)],
                   [mark.upper() for mark in _SEPARATOR.findall(marked)])


def _frame(seg: str) -> list[str]:
    """One raw segment cut at the literal ``{id}`` and at each raw delimiter, the pieces decoded
    without loss: ``%7Bid%7D`` is not the hole, ``%3B`` is not ``;`` (PLAN §BH88.2)."""
    return [unquote(part, errors="surrogateescape") for part in _FRAME.split(seg)]


def _with_holes(lead: str) -> str:
    """``lead``, or a part of it, each placeholder it names written ``{id}``. A name that is itself
    an id, as in a GUID between braces, names nothing: it is a value, left as it is."""
    return _NAMED.sub(lambda m: m[0] if _is_id_segment(m[1] or m[2]) else "{id}", lead)


def _names(lead: str) -> list[str]:
    """The names of the placeholders that ``_with_holes`` writes ``{id}``, with their type if any:
    ``<int:uid>`` and ``<int:oid>`` both begin with ``int``."""
    return [m[2] or m[0][1:-1] for m in _NAMED.finditer(lead) if not _is_id_segment(m[1] or m[2])]


def _value(val: str) -> list[str]:
    """One raw name or value of a query, cut at the literal ``{id}``, the pieces decoded as a form,
    without loss: ``+`` is a space, ``%7Bid%7D`` is not the hole (PLAN §BH89.2)."""
    return [unquote_plus(part, errors="surrogateescape") for part in _HOLE_TEXT.split(val)]


def _varies(asked: str, lead: str) -> tuple[bool, bool]:
    """Where the lead has its id, on whole raw URLs (PLAN §BH88.2). (1) At its named placeholders:
    it has no ``{id}``, in the path or the query (a fragment is never sent). (2) At ONE of its
    concrete ids: it has no placeholder at all, and ``asked`` has one hole."""
    sent = lead.partition("#")[0]
    return "{id}" not in sent, "{id}" not in _with_holes(sent) and asked.count("{id}") == 1


def _same_piece(mine: str, its: str, read: Callable[[str], list[str]],
                named: bool, concrete: bool) -> bool:
    """Is ``mine`` the piece ``its`` of the lead, both raw: the same text once ``read``; the hole,
    or a bare id, for a placeholder ``named`` by the lead; the hole for a ``concrete`` id."""
    def bare(text: str) -> bool:
        return _PLAIN_ID.fullmatch("".join(read(text))) is not None

    holes = _with_holes(its)
    return (read(mine) == read(its)
            or named and "{id}" not in its and (
                read(mine) == read(holes) or holes == "{id}" and bare(mine))
            or concrete and mine == "{id}" and bare(its))


def _segments(url: str) -> list[str]:
    """The raw segments of a path, empty ones dropped."""
    return [seg for seg in urlsplit(url).path.split("/") if seg]


def _same_path(asked: str, lead: str) -> bool:
    """R7 (PLAN §BH88.2), on two paths of as many segments: each segment of ``asked`` is the one
    of ``lead``, except where the lead has an id (``_varies``)."""
    named, concrete = _varies(asked, lead)
    return all(_same_piece(mine, its, _frame, named, concrete)
               for mine, its in zip(_segments(asked), _segments(lead), strict=True))


def _written(query: str) -> list[tuple[str, str]]:
    """The raw (name, value) of a query, by name; those of one name in the order written."""
    return sorted(((name, val) for name, _, val in (
        piece.partition("=") for piece in query.split("&") if piece)),
        key=lambda pair: unquote_plus(pair[0]))


def _params(query: str) -> list[tuple[str, str]]:
    """The same in the order R4 pairs them: by name and shape, then as they are written."""
    return sorted(_written(query), key=lambda pair: (
        unquote_plus(pair[0]), _val_shape(unquote_plus(pair[1]))))


def _same_query(asked: str, lead: str) -> bool:
    """R8 (PLAN §BH89.2), on two queries that R4 holds for equal: each parameter of ``asked`` has
    the value of ``lead``, except where the lead has an id (``_varies``). The parameters are paired
    as in R4, by name and shape; those R4 cannot tell apart, in the order they are written. When the
    lead's query holds a RAW ``;``, its named placeholders vary though it has its ``{id}``: two
    decisions of BH81 need it, and it is a known hole (hyp. 1533)."""
    ours, theirs = (_params(urlsplit(url).query) for url in (asked, lead))
    named, concrete = _varies(asked, lead)
    named = named or ";" in urlsplit(lead).query
    return all(_value(name) == _value(its_name) and _same_piece(val, its, _value, named, concrete)
               for (name, val), (its_name, its) in zip(ours, theirs, strict=True))


def _one_id(asked: str, lead: str) -> bool:
    """R9 (PLAN §BH93.2), on two URLs that R3 to R8 hold for equal, ``lead`` without ``{id}``: the
    holes of ``asked`` stand for ONE placeholder of ``lead``, however often it is written. Two that
    vary together, ``/users/{id}/orders/{id}`` for ``/users/{uid}/orders/{oid}``, read another
    user's orders."""
    def parts(url: str) -> list[str]:
        return [*_segments(url), *(val for _, val in _params(urlsplit(url).query))]

    return len({name for mine, its in zip(parts(asked), parts(lead), strict=True) if "{id}" in mine
                for name in _names(its)}) < 2


def _key_url(lead: str, key: str) -> str:
    """The whole URL of ``key``, the key of id_map, when it says which id of ``lead`` is the object:
    it has one ``{id}``, and ``lead`` is one of its URLs, by its path alone if it has no ``?``. Else
    ``""``."""
    def covers(its: str, text: str, read: Callable[[str], list[str]]) -> bool:
        if _names(text):  # the lead has a placeholder there: the hole is its own, or any value fits
            if "{id}" in its:
                return read(_with_holes(its)) == read(_with_holes(text))
            if not _names(its) and re.search("[{}]", unquote(its)):  # a placeholder no rule reads
                return False
            its, text = text, its
        first, *rest = (
            re.escape("\0".join(read(part))) for part in _with_holes(its).split("{id}"))
        # each placeholder takes the least it can, once: no backtracking on a key of many
        holes = "".join(f"(?>.+?{part})" for part in rest[:-1]) + "".join(
            f".+{part}" for part in rest[-1:])
        return re.fullmatch(first + holes, "\0".join(read(text)), re.DOTALL) is not None

    key = key.partition("#")[0]
    if not key.lower().startswith(("http://", "https://")):
        key = "{0.scheme}://{0.netloc}{1}".format(urlsplit(lead), key)
    try:
        if key.count("{id}") != 1 or _origin(key) != _origin(lead):
            return ""
    except ValueError:  # a key that is no URL
        return ""
    ours, theirs = _segments(key), _segments(lead)
    said = len(ours) == len(theirs) and all(
        covers(its, text, _frame) for its, text in zip(ours, theirs, strict=True))
    if said and "?" in key:
        mine, its_own = (_written(urlsplit(url).query) for url in (key, lead))
        said = len(mine) == len(its_own) and all(
            _value(name) == _value(own) and covers(its, text, _value)
            for (name, its), (own, text) in zip(mine, its_own, strict=True))
    return key if said else ""


def _hole_of_key(asked: str, key: str) -> bool:
    """R10 (PLAN §BH93.2), on two URLs of one lead: ``asked`` has its hole where ``key`` has its
    ``{id}``. A placeholder that ``key`` names elsewhere says nothing: R7 and R8 have judged what is
    written there. Any other text is the one of ``key``. Without ``?``, its path alone is read."""
    def fits(mine: str, its: str, read: Callable[[str], list[str]]) -> bool:
        if "{id}" not in its and _names(its):
            return "{id}" not in mine
        return read(mine) == read(its)

    return all(fits(mine, its, _frame) for mine, its in zip(
        _segments(asked), _segments(key), strict=True)) and ("?" not in key or all(
            fits(val, its, _value) for (_, val), (_, its) in zip(
                _written(urlsplit(asked).query), _written(urlsplit(key).query), strict=True)))


def _reads_lead(asked: str, lead: str) -> bool:
    """R1 to R8: is each piece of ``asked`` the one of ``lead``, or an id where the lead has one?
    Not yet WHICH of its ids varies (R9, R10), nor in what order two parameters of one name are when
    their shapes differ (R12): a URL refused for that only still reads the lead (PLAN §BH95.2)."""
    if "{id}" not in asked:                       # R1: the literal hole is required
        return False
    marked = asked.replace("{id}", _ID_HOLE)      # mark it BEFORE any decoding
    origin = _origin(marked)
    if origin is None or origin != _origin(lead):  # R2: same origin, default ports normalised
        return False
    a, lead_split = urlsplit(marked), urlsplit(lead)
    if _path_shapes(a.path) != _path_shapes(lead_split.path):  # R3 + R5 + R6
        return False
    if not _same_path(asked, lead):               # R7
        return False
    if _query_shape(a.query) != _query_shape(lead_split.query):  # R4
        return False
    return _same_query(asked, lead)               # R8


def _reads_again(other: str, asked: str, lead: str) -> bool:
    """Does ``other``, a URL set aside, read ``lead`` again: as it is, or once resolved and brought
    to the origin of ``lead`` (PLAN §BH96.2)? The same path on ``localhost`` or elsewhere is not
    another page, it is the lead badly written. A URL without an authority is read against ``lead``,
    at the root, and without its first segment when that looks like a host: one reading is enough.
    Nor is an authority always one: ``//users/5`` may be a path. Not when it is ``asked``, the URL
    of the proof, only made relative or put between quotes: it asks nothing new. Nor, but for a URL
    that R1 to R8 take as it is, when ``asked`` is ``lead`` with its only placeholder written
    ``{id}``: no other object was possible. Only ever used to drop a proof: nothing is sent to what
    is resolved here."""
    if _reads_lead(other, lead):
        return True
    if asked.partition("#")[0].count("{id}") == 1 and _certain(asked, _with_holes(lead), ""):
        return False
    text = other.strip(" \t\r\n\"'`")
    root = "{0.scheme}://{0.netloc}".format(urlsplit(lead))

    def resolved(base: str, rest: str) -> str:  # ``urljoin`` drops a last ``;`` if it sees it
        return urljoin(base.replace(";", "\ue001"), rest.replace(";", "\ue001")).replace(
            "\ue001", ";")

    def at_root(rest: str) -> str:
        return resolved(root, "/" + rest.lstrip("/"))

    try:
        if elsewhere := _AUTHORITY.match(text):
            path = at_root(text.partition("//")[2])
            same = [text, path] if text.startswith("//") else [text]
            read = [at_root(text[elsewhere.end():]), path]
        else:
            same = read = [resolved(lead, text), at_root(text)]
            if host := _HOST_LIKE.match(text):
                read = [*read, at_root(text[host.end():])]
    except ValueError:  # a tab inside hides an authority that is none: undecidable, so refused
        return True
    if asked.partition("#")[0] in [url.partition("#")[0] for url in same]:
        return False
    return any(_reads_lead(url, lead) for url in read)


def _in_order(asked: str, lead: str) -> bool:
    """R12 (PLAN §BH95.2): the parameters of ONE name have the shapes of ``lead`` in the order
    written. A server may keep the first or the last, so ``view=mine&view=public`` is not
    ``view=public&view=mine``. Those of different names may move (hyp. 1535)."""
    ours, theirs = ([(unquote_plus(name), _val_shape(unquote_plus(val)))
                     for name, val in _written(urlsplit(url).query)] for url in (asked, lead))
    return ours == theirs


def _certain(asked: str, lead: str, key: str) -> bool:
    """Is ``asked``, to the letter, the URL the operator wrote: ``lead`` when it has its ``{id}``,
    else ``key`` when it speaks (``_key_url``), with the query of ``lead`` if it has none? Not if
    another placeholder is left in it, even one no rule reads, ``{}`` or ``%7Buid%7D``: the operator
    did not say what goes there. A fragment is never sent (PLAN §BH95.2)."""
    sent = lead.partition("#")[0]
    said = sent if "{id}" in sent else _key_url(sent, key)
    if said and "?" not in said and "?" in sent:
        said += "?" + sent.partition("?")[2]
    rest = unquote(said.replace("{id}", "0"))
    return (bool(said) and asked.partition("#")[0] == said
            and not _names(rest) and not re.search("[{}<>]", rest))


def _targets_lead_object(asked: str, lead: str, key: str = "") -> bool:
    """Does the model's ``asked`` URL template (hole ``{id}``) aim at the OBJECT of ``lead`` (the
    id_map key / record URL, from ``claim["url_template"]``), varying ONLY the identifier? The
    comparison is against ``lead`` itself, NEVER a canonical form. Any rule not proven TRUE ⇒ FALSE
    ⇒ ``object_mismatch``. The shapes of R3 to R6 take any id for any other, so R7 and R8 also
    compare the texts: ``/shops/2/items/{id}`` is not ``/shops/1/items/{id}``, ``?shop=2&id={id}``
    is not ``?shop=1&id={id}``. A segment or a parameter varies only where the lead has its id
    (``_same_path``, ``_same_query``). A lead without ``{id}`` may have several: one alone varies
    (R9), the one where ``key``, its key in id_map, has its ``{id}`` (R10); when the key does not
    say, any one of them. Two parameters of one name keep their order (R12). It compares two texts
    and knows nothing of the server: TRUE is not a proof that the object is the same, FALSE may set
    a right URL aside; the known cases are in PLAN §BH81.7, §BH88.7, §BH89.7, §BH93.7 and §BH95.7.
    Pure; cites nothing (rules R1–R10 and R12)."""
    if not _reads_lead(asked, lead) or not _in_order(asked, lead):  # R1 to R8, R12
        return False
    if "{id}" in lead.partition("#")[0]:
        return True
    if not _one_id(asked, lead):                  # R9
        return False
    said = _key_url(lead, key)
    return not said or _hole_of_key(asked, said)  # R10


def _spared(
    steps: list[StepResult], family: Family, state: Mapping[str, Any], model_id: str,
) -> tuple[list[StepResult], ValidatorVerdict | None]:
    """What a hunt is decided on, when the last call that PROVES the flaw is followed by an error:
    the steps up to that proof, and the ``INCONCLUSIVE:<reason>`` its draft is marked with. An error
    refutes a proof no more here than in ``validate`` (PLAN §BH94.2), and ``_no_answer`` is the
    judge of both. ``(steps, None)``, nothing changes: no proof, a later call that refutes it or
    could not tell for another reason, no error, or a proof that is not surely the one of
    ``state``. ``(fewer steps, None)``: an idor proof that an error alone would have spared, but
    that a URL set aside reads again; they end on that URL, for ``_deciding_facts`` (PLAN §BH96.2).
    Pure."""
    tool, signal = f"{family}_probe", _DIGEST_FIELDS[family][0]
    calls = [(end, step.action.args, step.observation.facts_with_proof())
             for end, step in enumerate(steps, 1)
             if step.action.tool == tool and step.observation is not None]
    proofs = [n for n, (_, _, facts) in enumerate(calls)
              if facts.get(signal) and facts.get("captured") and not facts.get("unproven")]
    if not proofs or proofs[-1] == len(calls) - 1:
        return steps, None
    end, asked, proof = calls[proofs[-1]]
    if family == "csrf":  # its probe gives no proof: the one its draft will hold
        proof = {**proof, "replay": unsent_proof(
            "csrf_state_change", str(state["method"]), str(state["url"]),
            _given(steps[:end], tool))}
    draft = Finding("", "", "", "", "", [], [], [], _evidence(proof), None, "draft")
    why = ref = ""
    aside: list[tuple[int, str]] = []
    failed: list[str] = []
    for at, args, facts in calls[proofs[-1] + 1:]:
        if facts.get("unproven") == "object_mismatch":  # nothing was sent
            aside.append((at, str(args.get("url_template"))))
            continue
        why = "" if facts.get("unproven") else _no_answer(draft, facts)
        if not why:
            return steps, None
        ref = str(facts.get("response_ref", ""))
        failed.append(str(args.get("url_template")))
    if family == "idor":
        # not surely the URL of the lead: the call in error, or the one set aside, may have been
        # the right one, and nobody saw its answer (PLAN §BH95.2, §BH96.2)
        url, lead = str(asked.get("url_template")), str(state["url_template"])
        sure = _certain(url, lead, str(state["endpoint"]["path"]))
        aimed = sure or all(other == url for other in failed)
        again = [] if sure else [at for at, other in aside if _reads_again(other, url, lead)]
        if failed and aimed and again:
            # the last URL that reads the lead again decides, not the error: nothing is concluded
            return steps[:again[-1]], None
    else:
        aimed = all(str(asked.get(name)) == str(state[name])
                    for name in ("url", "param") if name in state) and (
            # as the ten probes read it: GET by default, whatever its case
            str(asked.get("method", "GET")).upper() == str(state["method"]).upper())
    if not failed or not aimed:
        return steps, None
    # no validator ran: never independent, so never confirmable
    return steps[:end], ValidatorVerdict(f"INCONCLUSIVE:{why}", False, model_id, ref)


def _save_draft(
    memory: Memory, family: Family, finding: Finding, held: ValidatorVerdict | None,
) -> Finding:
    """Write the draft of a hunt; with ``held``, mark it then, under the id it was GIVEN: BH25
    merges no finding that holds a verdict, so each later hunt would add a twin (PLAN §BH94.2). A
    finding already ``validated`` that BH25 gives back is left as it is."""
    saved = memory.add_finding(finding)
    if held is None or saved.status != "draft":
        return saved
    print(f"{family}: {held.verdict} : faille prouvée, puis une erreur qui ne la réfute pas ; "
          "draft gardé, endpoint marqué testé", file=sys.stderr)
    return memory.add_finding(replace(saved, ts="", validator=held))


class _BoundIdor:
    """``idor_probe`` for ONE subtask (PLAN §BH78.2 A, §BH80.2 A). WHO asks and for WHICH ids come
    from the configuration, whatever the model wrote or left out; and the model's URL is now JUDGED
    before the probe runs — it must aim at the OBJECT of the lead (``_targets_lead_object``)."""

    def __init__(self, tool: Tool, claim: Mapping[str, Any], key: str = "") -> None:
        self._tool = tool
        self._fixed = {name: claim[name] for name in (
            "identity_self", "identity_other", "id_self", "id_other")}
        self._lead = str(claim["url_template"])  # the template/object OF THE LEAD (= ep.url)
        self._key = key  # the key of id_map (= ep.path)
        self.name = tool.name
        self.category = tool.category

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        # "url_template" left out entirely: passed through unchanged (the probe raises KeyError ->
        # STOPPED, hyp. 1456). Present but not aiming at the lead object -> object_mismatch, the
        # probe is NOT run, so no request leaves and no evidence of a foreign object touches disk.
        asked = args.get("url_template")
        if "url_template" not in args or _targets_lead_object(
                str(asked), self._lead, self._key):
            return self._tool.run({**args, **self._fixed}, guard, ctx)
        return ToolResult(
            tool=self.name, summary="idor_probe: INCONCLUSIVE:object_mismatch",
            facts={"cross_user_access": False, "unproven": "object_mismatch", "captured": False},
            raw_ref="", truncated=False, replay=None)


def _bound_idor(deps: RuntimeDeps, claim: Mapping[str, Any], key: str = "") -> RuntimeDeps:
    """``deps`` whose ``idor_probe`` is bound to the identities and ids of ``claim``. ``deps``
    itself does not change."""
    tool = deps.tools.get("idor_probe")
    if tool is None:
        return deps
    return replace(deps, tools={**deps.tools, "idor_probe": _BoundIdor(tool, claim, key)})


def hunt_idor_one(
    deps: RuntimeDeps, ep: Endpoint, *, attacker: str, victim: str,
    id_pair: tuple[int, int], feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt IDOR on ONE object-id endpoint (PLAN §S1.2). No selection; the caller filters."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    id_self, id_other = id_pair
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url, "auth": ep.auth},
        "url_template": ep.url, "id_self": id_self, "id_other": id_other,
        "identity_self": attacker, "identity_other": victim, "family": "idor",
    }
    steps = _subtask(
        _bound_idor(deps, state, ep.path), "hunter", "idor",
        f"Test {ep.path} for IDOR (WSTG-ATHZ-04) with idor_probe using identities "
        f"{attacker} (self) and {victim} (other). Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "idor", state, deps.card.id)
    facts = _deciding_facts(steps, "idor_probe", ep.url, ep.path)
    if facts is not None and facts.get("unproven"):
        # BH78 (PLAN §BH78.2 D): the probe ran and could prove nothing. No finding, no hypothesis,
        # and the endpoint stays untested: a repaired configuration takes it up again.
        print(f"idor: INCONCLUSIVE:{facts['unproven']} : {_UNPROVEN[facts['unproven']]}",
              file=sys.stderr)
        return HuntOutcome(ep.id, "idor", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest_facts("idor", None))
    digest = digest_facts("idor", facts)
    if facts is None:
        # The probe was scope-denied, errored, or never sent a request (no captured
        # facts). Do NOT mark the endpoint tested — that would freeze it and a later
        # run (e.g. after the rate limit clears) would silently never retry it.
        return HuntOutcome(ep.id, "idor", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=_scope_refused(steps, facts),
                           partial_refused=_partial_refused(steps, facts),
                           step_budget_exhausted=_budget_cause(steps, facts, max_steps))
    # Append-only update of ``tested_for`` (folds last-wins).
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    deps.memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "idor"}))
    )
    cross = bool(facts.get("cross_user_access"))
    hyp = deps.memory.add_hypothesis(
        Hypothesis(
            id=deps.memory.new_id("hy"), ts="", endpoint_id=ep.id, family="idor",
            wstg=["WSTG-ATHZ-04"], state="confirmed" if cross else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if cross else "no cross-user access",
            skill="idor", agent="hunter", model_id=deps.card.id,
        )
    )
    if not (cross and facts.get("captured")):
        return HuntOutcome(ep.id, "idor", probed=True, positive=cross,
                           hypothesis=hyp, finding=None, digest=digest)
    url_other = ep.url.replace("{id}", str(id_other))
    finding = Finding(
        id=deps.memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"IDOR on {ep.path}", severity="HIGH", cwe=["CWE-639"],
        wstg=["WSTG-ATHZ-04"],
        repro_steps=[
            f"Authenticate as two users ({attacker}, {victim}).",
            f"As {attacker}, GET {url_other} ({victim}'s object).",
            f"Observe HTTP {facts.get('status_self_other')}: the response equals "
            f"{victim}'s own view of the object (cross-user read).",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(deps.memory, "idor", finding, held)
    return HuntOutcome(ep.id, "idor", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def validate_idor_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, *, attacker: str, victim: str,
    id_pair: tuple[int, int], persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft IDOR finding (PLAN §S1.2; no hunter reasoning/feedback)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    id_self, id_other = id_pair
    claim = {
        "family": "idor", "wstg": ["WSTG-ATHZ-04"], "url_template": ep.url,
        "id_self": id_self, "id_other": id_other,
        "identity_self": attacker, "identity_other": victim,
        "expected_signal": "the acting identity receives HTTP 200 with the other "
        "identity's object (cross-user access)",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (attacker, victim))
    steps = [] if untestable in _NOT_SENT else _subtask(
        _bound_idor(deps, claim, ep.path), "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _deciding_facts(steps, "idor_probe", ep.url, ep.path)
    confirmed = bool(facts and facts.get("cross_user_access") and facts.get("captured"))
    return _settle(
        deps.memory, deps.card.id, finding, "idor", facts, confirmed,
        # a reason of the configuration comes before the one of the probe (PLAN §BH78.2 E)
        untestable=(untestable or _quarantined(steps, facts)
                    or str((facts or {}).get("unproven", ""))
                    or _unproven(finding, (attacker, victim) if facts is not None else None)),
        persist_unprobed=persist_unprobed,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt(
    deps: RuntimeDeps, *, attacker: str, victim: str, id_map: dict[str, tuple[int, int]]
) -> list[Finding]:
    """Hunt IDOR on each untested auth object-id endpoint; persist hypotheses/findings."""
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "idor", auth=True):
        if ep.path not in id_map:
            continue
        outcome = hunt_idor_one(deps, ep, attacker=attacker, victim=victim,
                                id_pair=id_map[ep.path])
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate(
    deps: RuntimeDeps, *, attacker: str, victim: str, id_map: dict[str, tuple[int, int]]
) -> list[Finding]:
    """Independent validator re-tests each draft finding (never sees hunter reasoning)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        # Only this vertical's drafts: a cmdi draft is left for run_validate_cmdi.
        if hyp is None or hyp.family != "idor" or ep is None or ep.path not in id_map:
            continue
        outcome = validate_idor_one(deps, finding, ep, attacker=attacker, victim=victim,
                                    id_pair=id_map[ep.path])
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- command injection (cmdi) vertical ---------------------------------------
# Mirrors the IDOR vertical: the MODEL drives cmdi_probe; the CODE (here) decides the
# finding from the captured facts. Benign confirmation only (arithmetic marker).


def _endpoint_param(ep: Endpoint) -> str:
    """The parameter name a cmdi-seeded endpoint carries (its first CONFIGURATION param).

    Points are matched by (path, param), so two parameters on the same path are each
    tested rather than one silently shadowing the other. Recon discovery params (S10-PD
    ``source`` katana-js / form / url-query / openapi) never key a point: the first item of
    ``config_params`` (PLAN §S10-PD.7), the same view the ``*_config`` seeding reads.
    """
    configured = config_params(ep.params)
    return str(configured[0].get("name", "")) if configured else ""


def decide_hunt_cmdi(
    memory: Memory, model_id: str, ep: Endpoint, point: CmdiPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_cmdi_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_cmdi_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("cmdi", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint, so a
        # later run (e.g. after the rate limit clears) retries it instead of silently
        # skipping it forever.
        return HuntOutcome(ep.id, "cmdi", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # Append-only update of ``tested_for`` (folds last-wins).
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "cmdi"}))
    )
    executed = bool(facts.get("executed"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="cmdi",
            wstg=["WSTG-INPV-12"], state="confirmed" if executed else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if executed else "no command execution proven",
            skill="cmdi", agent="hunter", model_id=model_id,
        )
    )
    if not (executed and facts.get("captured")):
        return HuntOutcome(ep.id, "cmdi", probed=True, positive=executed,
                           hypothesis=hyp, finding=None, digest=digest)
    sep = facts.get("separator_used")
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"Command injection on {ep.path} [{point.param}]",
        severity="CRITICAL", cwe=["CWE-78"], wstg=["WSTG-INPV-12"],
        repro_steps=[
            f"Send a {point.method} request to {ep.url} with parameter "
            f"'{point.param}' set to a benign shell-injection payload that asks the "
            f"shell to COMPUTE an arithmetic expression (echo $((A*B))), using "
            f"separator '{sep}'.",
            "Observe that the response contains the COMPUTED product (which was never "
            "present in the payload text), proving the server executed the command "
            "rather than merely reflecting the input.",
            f"Confirmed via separator '{sep}' with a captured request/response pair.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "cmdi", finding, held)
    return HuntOutcome(ep.id, "cmdi", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_cmdi_one(
    deps: RuntimeDeps, ep: Endpoint, point: CmdiPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt command injection on ONE configured point (PLAN §S1.2). WSTG-INPV-12 / CWE-78."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "param": point.param, "method": point.method,
        "identity": identity, "extra_params": dict(point.extra_params),
        "family": "cmdi",
    }
    steps = _subtask(
        deps, "hunter", "cmdi",
        f"Test {ep.path} parameter '{point.param}' for OS command injection "
        f"(WSTG-INPV-12) with cmdi_probe (benign arithmetic confirmation). "
        f"Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "cmdi", state, deps.card.id)
    facts = _last_facts(steps, "cmdi_probe")
    return decide_hunt_cmdi(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_cmdi(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: CmdiPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_cmdi_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("executed") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "cmdi", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_cmdi_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: CmdiPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft cmdi finding (fresh cmdi_probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "cmdi", "wstg": ["WSTG-INPV-12"], "url": ep.url,
        "param": point.param, "method": point.method, "identity": identity,
        "extra_params": dict(point.extra_params),
        "expected_signal": "a benign command's COMPUTED arithmetic result appears in "
        "the response and was never present in the payload (proven execution, not "
        "reflection)",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "cmdi_probe")
    return decide_validate_cmdi(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "cmdi_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_cmdi(
    deps: RuntimeDeps, *, identity: str | None, points: list[CmdiPoint]
) -> list[Finding]:
    """Hunt command injection on each untested configured injection point.

    Persists a hypothesis per point and a draft finding ONLY when the probe captured
    proof of execution (the computed benign marker present in the response, absent from
    the payload). WSTG-INPV-12 / CWE-78.
    """
    by_key = {(p.endpoint, p.param): p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "cmdi"):
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = hunt_cmdi_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_cmdi(
    deps: RuntimeDeps, *, identity: str | None, points: list[CmdiPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft cmdi finding (fresh cmdi_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "cmdi" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = validate_cmdi_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- reflected cross-site scripting (xss) vertical ---------------------------
# Mirrors the cmdi vertical: the MODEL drives xss_probe; the CODE (here) decides the finding
# from the captured facts. Read-only, benign confirmation only (an inert nonce-tag reflected
# un-escaped). A positive is REFLECTION, not browser-verified execution — the finding says so.


def decide_hunt_xss(
    memory: Memory, model_id: str, ep: Endpoint, point: XssPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_xss_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_xss_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("xss", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
        # run (e.g. after the rate limit clears) retries it instead of skipping forever.
        return HuntOutcome(ep.id, "xss", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "xss"}))
    )
    reflected = bool(facts.get("reflected_unescaped"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="xss",
            wstg=["WSTG-INPV-01"], state="confirmed" if reflected else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if reflected else "no un-escaped reflection in HTML",
            skill="xss", agent="hunter", model_id=model_id,
        )
    )
    if not (reflected and facts.get("captured")):
        return HuntOutcome(ep.id, "xss", probed=True, positive=reflected,
                           hypothesis=hyp, finding=None, digest=digest)
    variant = facts.get("variant_used")
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"Reflected XSS on {ep.path} [{point.param}]",
        severity="MEDIUM", cwe=["CWE-79"], wstg=["WSTG-INPV-01"],
        repro_steps=[
            f"Send a {point.method} request to {ep.url} with parameter "
            f"'{point.param}' set to a benign, inert nonce-tag marker (variant "
            f"'{variant}', e.g. an unknown tag or a non-script event-handler tag).",
            "Observe that the marker's '<' and '>' are reflected into the HTML response "
            "UN-escaped (not as &lt;/&gt;) and were absent from the baseline — the input "
            "broke out of its context.",
            "Note: confirmation is un-escaped reflection in an HTML context; browser "
            "EXECUTION was not verified (bughunter has no DOM). Replay in a browser to "
            "confirm script execution.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "xss", finding, held)
    return HuntOutcome(ep.id, "xss", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_xss_one(
    deps: RuntimeDeps, ep: Endpoint, point: XssPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt reflected XSS on ONE configured point (PLAN §S1.2). WSTG-INPV-01 / CWE-79."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "param": point.param, "method": point.method,
        "identity": identity, "extra_params": dict(point.extra_params),
        "family": "xss",
    }
    steps = _subtask(
        deps, "hunter", "xss",
        f"Test {ep.path} parameter '{point.param}' for reflected XSS (WSTG-INPV-01) "
        f"with xss_probe (benign inert-marker confirmation). Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "xss", state, deps.card.id)
    facts = _last_facts(steps, "xss_probe")
    return decide_hunt_xss(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_xss(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: XssPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_xss_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("reflected_unescaped") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "xss", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_xss_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: XssPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft xss finding (fresh xss_probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "xss", "wstg": ["WSTG-INPV-01"], "url": ep.url,
        "param": point.param, "method": point.method, "identity": identity,
        "extra_params": dict(point.extra_params),
        "expected_signal": "a benign inert marker's '<' '>' are reflected UN-escaped in "
        "an HTML response and were absent from the baseline (reflection, not "
        "browser-verified execution)",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "xss_probe")
    return decide_validate_xss(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "xss_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_xss(
    deps: RuntimeDeps, *, identity: str | None, points: list[XssPoint]
) -> list[Finding]:
    """Hunt reflected XSS on each untested configured injection point.

    Persists a hypothesis per point and a draft finding ONLY when the probe captured proof
    that the benign marker's ``<`` ``>`` were reflected UN-escaped in an HTML context
    (``facts.reflected_unescaped``). An input that is escaped/encoded everywhere yields a
    rejected hypothesis and NO finding (true negative). WSTG-INPV-01 / CWE-79.
    """
    by_key = {(p.endpoint, p.param): p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "xss"):
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = hunt_xss_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_xss(
    deps: RuntimeDeps, *, identity: str | None, points: list[XssPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft xss finding (fresh xss_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "xss" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = validate_xss_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- server-side template injection (ssti) vertical -------------------------
# Mirrors the xss vertical: the MODEL drives ssti_probe; the CODE (here) decides the finding
# from the captured facts. Read-only, benign confirmation only (a fixed integer-arithmetic
# expression whose COMPUTED product appears in the response, absent from the payload and the
# baseline). A positive proves TEMPLATE EVALUATION, not RCE — the finding says so.


def decide_hunt_ssti(
    memory: Memory, model_id: str, ep: Endpoint, point: SstiPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_ssti_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_ssti_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("ssti", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
        # run (e.g. after the rate limit clears) retries it instead of skipping forever.
        return HuntOutcome(ep.id, "ssti", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "ssti"}))
    )
    evaluated = bool(facts.get("evaluated"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="ssti",
            wstg=["WSTG-INPV-18"], state="confirmed" if evaluated else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if evaluated else "no server-side template evaluation proven",
            skill="ssti", agent="hunter", model_id=model_id,
        )
    )
    if not (evaluated and facts.get("captured")):
        return HuntOutcome(ep.id, "ssti", probed=True, positive=evaluated,
                           hypothesis=hyp, finding=None, digest=digest)
    variant = facts.get("variant_used")
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"Server-side template injection on {ep.path} [{point.param}]",
        severity="HIGH", cwe=["CWE-1336", "CWE-94"], wstg=["WSTG-INPV-18"],
        repro_steps=[
            f"Send a {point.method} request to {ep.url} with parameter "
            f"'{point.param}' set to a benign template expression that asks the engine to "
            f"COMPUTE integer arithmetic (variant '{variant}', e.g. the product 1337*7331).",
            "Observe that the response contains the COMPUTED product 9801547, which was "
            "never present in the payload text and was absent from the baseline — the server "
            "EVALUATED the expression as a template (proven evaluation, not reflection).",
            "Note: this proves TEMPLATE EVALUATION with benign integer arithmetic only (no "
            "code-execution gadget was sent). Escalation to RCE is left to a human, in scope.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "ssti", finding, held)
    return HuntOutcome(ep.id, "ssti", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_ssti_one(
    deps: RuntimeDeps, ep: Endpoint, point: SstiPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt server-side template injection on ONE configured point (PLAN §S1.2).

    WSTG-INPV-18 / CWE-1336 + CWE-94.
    """
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "param": point.param, "method": point.method,
        "identity": identity, "extra_params": dict(point.extra_params),
        "family": "ssti",
    }
    steps = _subtask(
        deps, "hunter", "ssti",
        f"Test {ep.path} parameter '{point.param}' for server-side template injection "
        f"(WSTG-INPV-18) with ssti_probe (benign integer-arithmetic confirmation). "
        f"Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "ssti", state, deps.card.id)
    facts = _last_facts(steps, "ssti_probe")
    return decide_hunt_ssti(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_ssti(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: SstiPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_ssti_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("evaluated") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "ssti", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_ssti_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: SstiPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft ssti finding (fresh ssti_probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "ssti", "wstg": ["WSTG-INPV-18"], "url": ep.url,
        "param": point.param, "method": point.method, "identity": identity,
        "extra_params": dict(point.extra_params),
        "expected_signal": "a benign template expression's COMPUTED integer product (9801547) "
        "appears in the response and was never present in the payload nor the baseline "
        "(proven template evaluation, not reflection)",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "ssti_probe")
    return decide_validate_ssti(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "ssti_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_ssti(
    deps: RuntimeDeps, *, identity: str | None, points: list[SstiPoint]
) -> list[Finding]:
    """Hunt server-side template injection on each untested configured injection point.

    Persists a hypothesis per point and a draft finding ONLY when the probe captured proof
    that the benign integer-arithmetic expression was EVALUATED (``facts.evaluated`` — the
    computed product in the response, absent from the payload and baseline). An input that is
    escaped or merely reflected yields a rejected hypothesis and NO finding (true negative).
    WSTG-INPV-18 / CWE-1336 + CWE-94.
    """
    by_key = {(p.endpoint, p.param): p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "ssti"):
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = hunt_ssti_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_ssti(
    deps: RuntimeDeps, *, identity: str | None, points: list[SstiPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft ssti finding (fresh ssti_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "ssti" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = validate_ssti_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- open redirect (open_redirect) vertical ----------------------------------
# Mirrors the xss vertical: the MODEL drives open_redirect_probe; the CODE (here) decides the
# finding from the captured facts. Read-only, benign confirmation only (a reserved off-domain
# host supplied in the parameter is named as the redirect target, absent from a same-site
# baseline). The redirect is NEVER followed. The skill DIR is hyphenated ("open-redirect").


def decide_hunt_open_redirect(
    memory: Memory, model_id: str, ep: Endpoint, point: OpenRedirectPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_open_redirect_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_open_redirect_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("open_redirect", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
        # run (e.g. after the rate limit clears) retries it instead of skipping forever.
        return HuntOutcome(ep.id, "open_redirect", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "open_redirect"}))
    )
    redirected = bool(facts.get("redirected_offsite"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="open_redirect",
            wstg=["WSTG-CLNT-04"], state="confirmed" if redirected else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if redirected else "no off-domain redirect controlled by input",
            skill="open-redirect", agent="hunter", model_id=model_id,
        )
    )
    if not (redirected and facts.get("captured")):
        return HuntOutcome(ep.id, "open_redirect", probed=True, positive=redirected,
                           hypothesis=hyp, finding=None, digest=digest)
    vector = facts.get("vector")
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"Open redirect on {ep.path} [{point.param}]",
        severity="MEDIUM", cwe=["CWE-601"], wstg=["WSTG-CLNT-04"],
        repro_steps=[
            f"Send a {point.method} request to {ep.url} with parameter "
            f"'{point.param}' set to a benign off-domain host (a reserved .example host that "
            f"is never contacted).",
            f"Observe that the off-domain host is named as the redirect target in the "
            f"response's {vector} (Location header / meta-refresh / JS sink) and was absent "
            f"from a same-site baseline — the parameter controls the redirect destination.",
            "Note: the redirect was NOT followed (read-only confirmation). Escalation "
            "(phishing / OAuth token theft) is left to a human, in scope.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "open_redirect", finding, held)
    return HuntOutcome(ep.id, "open_redirect", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_open_redirect_one(
    deps: RuntimeDeps, ep: Endpoint, point: OpenRedirectPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt open redirect on ONE configured point (PLAN §S1.2). WSTG-CLNT-04 / CWE-601."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "param": point.param, "method": point.method,
        "identity": identity, "extra_params": dict(point.extra_params),
        "family": "open_redirect",
    }
    steps = _subtask(
        deps, "hunter", "open-redirect",
        f"Test {ep.path} parameter '{point.param}' for open redirect (WSTG-CLNT-04) "
        f"with open_redirect_probe (benign off-domain target; the redirect is NOT followed). "
        f"Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "open_redirect", state, deps.card.id)
    facts = _last_facts(steps, "open_redirect_probe")
    return decide_hunt_open_redirect(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_open_redirect(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: OpenRedirectPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_open_redirect_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("redirected_offsite") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "open_redirect", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_open_redirect_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: OpenRedirectPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft open-redirect finding (fresh probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "open_redirect", "wstg": ["WSTG-CLNT-04"], "url": ep.url,
        "param": point.param, "method": point.method, "identity": identity,
        "extra_params": dict(point.extra_params),
        "expected_signal": "a benign off-domain host supplied in the parameter is named as "
        "the redirect target (Location / meta-refresh / JS) and was absent from a same-site "
        "baseline; the redirect is NOT followed",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "open_redirect_probe")
    return decide_validate_open_redirect(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "open_redirect_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_open_redirect(
    deps: RuntimeDeps, *, identity: str | None, points: list[OpenRedirectPoint]
) -> list[Finding]:
    """Hunt open redirect on each untested configured injection point.

    Persists a hypothesis per point and a draft finding ONLY when the probe captured proof
    that a benign off-domain host it supplied was named as the redirect target and was absent
    from a same-site baseline (``facts.redirected_offsite``). A same-site-only redirect yields
    a rejected hypothesis and NO finding (true negative). WSTG-CLNT-04 / CWE-601.
    """
    by_key = {(p.endpoint, p.param): p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "open_redirect"):
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = hunt_open_redirect_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_open_redirect(
    deps: RuntimeDeps, *, identity: str | None, points: list[OpenRedirectPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft open-redirect finding (fresh probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "open_redirect" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = validate_open_redirect_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- cross-origin resource sharing (cors) vertical ---------------------------
# Mirrors the csrf vertical's SHAPE (point keyed by path, no param) but is READ-ONLY: the MODEL
# drives cors_probe; the CODE (here) decides the finding from the captured facts. Confirmed only
# when an arbitrary Origin is reflected in Access-Control-Allow-Origin AND
# Access-Control-Allow-Credentials is true. No credentialed request is ever issued.


def decide_hunt_cors(
    memory: Memory, model_id: str, ep: Endpoint, point: CorsPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_cors_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_cors_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("cors", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint.
        return HuntOutcome(ep.id, "cors", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "cors"}))
    )
    reflected = bool(facts.get("reflected_with_credentials"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="cors",
            wstg=["WSTG-CLNT-07"], state="confirmed" if reflected else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if reflected else "no arbitrary Origin reflected with credentials",
            skill="cors", agent="hunter", model_id=model_id,
        )
    )
    if not (reflected and facts.get("captured")):
        return HuntOutcome(ep.id, "cors", probed=True, positive=reflected,
                           hypothesis=hyp, finding=None, digest=digest)
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"Insecure CORS configuration on {ep.path}",
        severity="MEDIUM", cwe=["CWE-942", "CWE-346"], wstg=["WSTG-CLNT-07"],
        repro_steps=[
            f"Send a {point.method} request to {ep.url} with an arbitrary Origin header (a "
            f"reserved .example host).",
            "Observe that the response reflects that arbitrary Origin in "
            "Access-Control-Allow-Origin AND sets Access-Control-Allow-Credentials: true — "
            "any origin can read authenticated responses.",
            "Note: no credentialed cross-origin request was issued (read-only). A bare '*' "
            "without credentials would NOT be a finding.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "cors", finding, held)
    return HuntOutcome(ep.id, "cors", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_cors_one(
    deps: RuntimeDeps, ep: Endpoint, point: CorsPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt insecure CORS on ONE configured point (PLAN §S1.2). WSTG-CLNT-07 / CWE-942+CWE-346."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "method": point.method, "identity": identity,
        "family": "cors",
    }
    steps = _subtask(
        deps, "hunter", "cors",
        f"Test {ep.path} for insecure CORS configuration (WSTG-CLNT-07) with cors_probe: "
        f"send a read-only GET with an arbitrary Origin and inspect the CORS response headers. "
        f"Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "cors", state, deps.card.id)
    facts = _last_facts(steps, "cors_probe")
    return decide_hunt_cors(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_cors(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: CorsPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_cors_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("reflected_with_credentials") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "cors", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_cors_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: CorsPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft cors finding (fresh cors_probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "cors", "wstg": ["WSTG-CLNT-07"], "url": ep.url,
        "method": point.method, "identity": identity,
        "expected_signal": "an arbitrary request Origin is reflected in "
        "Access-Control-Allow-Origin AND Access-Control-Allow-Credentials is true in the same "
        "response (a bare '*' without credentials is NOT a finding)",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "cors_probe")
    return decide_validate_cors(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "cors_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_cors(
    deps: RuntimeDeps, *, identity: str | None, points: list[CorsPoint]
) -> list[Finding]:
    """Hunt insecure CORS on each untested configured point; persist hypotheses/findings.

    A draft finding is created ONLY when the probe captured proof that an arbitrary Origin is
    reflected in ``Access-Control-Allow-Origin`` AND ``Access-Control-Allow-Credentials`` is
    true (``facts.reflected_with_credentials``). A fixed allow-list, or a bare ``*`` without
    credentials, yields a rejected hypothesis and NO finding (true negative). WSTG-CLNT-07.
    """
    by_path = {p.endpoint: p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "cors"):
        point = by_path.get(ep.path)
        if point is None:
            continue
        outcome = hunt_cors_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_cors(
    deps: RuntimeDeps, *, identity: str | None, points: list[CorsPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft cors finding (fresh cors_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_path = {p.endpoint: p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "cors" or ep is None:
            continue
        point = by_path.get(ep.path)
        if point is None:
            continue
        outcome = validate_cors_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- path traversal (path_traversal) vertical --------------------------------
# Mirrors the ssti vertical: the MODEL drives path_traversal_probe; the CODE (here) decides the
# finding from the captured facts. Read-only, benign confirmation only (a ``../`` sequence that
# reproduces a caller-declared PUBLIC file's bytes octet-for-octet, while a non-traversing
# baseline differs). No sensitive path is read; nothing is extracted. The skill DIR is
# hyphenated ("path-traversal").


def decide_hunt_path_traversal(
    memory: Memory, model_id: str, ep: Endpoint, point: PathTraversalPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_path_traversal_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_path_traversal_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("path_traversal", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
        # run (e.g. after the rate limit clears) retries it instead of skipping forever.
        return HuntOutcome(ep.id, "path_traversal", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "path_traversal"}))
    )
    traversed = bool(facts.get("traversed"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="path_traversal",
            wstg=["WSTG-ATHZ-01"], state="confirmed" if traversed else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if traversed else "no input-controlled directory traversal proven",
            skill="path-traversal", agent="hunter", model_id=model_id,
        )
    )
    if not (traversed and facts.get("captured")):
        return HuntOutcome(ep.id, "path_traversal", probed=True, positive=traversed,
                           hypothesis=hyp, finding=None, digest=digest)
    variant = facts.get("variant_used")
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"Path traversal on {ep.path} [{point.param}]",
        severity="HIGH", cwe=["CWE-22"], wstg=["WSTG-ATHZ-01"],
        repro_steps=[
            f"Send a {point.method} request to {ep.url} with parameter "
            f"'{point.param}' set to a depth-escalating '../' sequence prefixed to the basename "
            f"of the PUBLIC marker file '{point.known_file}' (variant '{variant}').",
            f"Observe that the response body equals a direct fetch of the public file "
            f"'{point.known_file}' OCTET FOR OCTET, while a benign non-traversing baseline "
            f"differed — so the '../' sequence (not a sink that always serves that file) "
            f"controls which file is returned.",
            "Note: the ONLY file targeted was the caller-declared PUBLIC marker; no sensitive "
            "path was read and nothing was extracted (read-only confirmation). Escalation to a "
            "sensitive file is left to a human, in scope.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "path_traversal", finding, held)
    return HuntOutcome(ep.id, "path_traversal", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_path_traversal_one(
    deps: RuntimeDeps, ep: Endpoint, point: PathTraversalPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt path traversal on ONE configured point (PLAN §S1.2). WSTG-ATHZ-01 / CWE-22."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "param": point.param, "method": point.method,
        "identity": identity, "known_file": point.known_file,
        "extra_params": dict(point.extra_params), "family": "path_traversal",
    }
    steps = _subtask(
        deps, "hunter", "path-traversal",
        f"Test {ep.path} parameter '{point.param}' for path traversal (WSTG-ATHZ-01) with "
        f"path_traversal_probe (benign: the ONLY target is the PUBLIC marker file "
        f"'{point.known_file}'; no sensitive path is read). Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "path_traversal", state, deps.card.id)
    facts = _last_facts(steps, "path_traversal_probe")
    return decide_hunt_path_traversal(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_path_traversal(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: PathTraversalPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_path_traversal_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("traversed") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "path_traversal", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_path_traversal_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: PathTraversalPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft path-traversal finding (fresh probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "path_traversal", "wstg": ["WSTG-ATHZ-01"], "url": ep.url,
        "param": point.param, "method": point.method, "identity": identity,
        "known_file": point.known_file, "extra_params": dict(point.extra_params),
        "expected_signal": "a depth-escalating '../' sequence in the parameter reproduces a "
        "caller-declared PUBLIC file's bytes OCTET FOR OCTET while a benign non-traversing "
        "baseline differs (input-controlled traversal; no sensitive path read, no extraction)",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "path_traversal_probe")
    return decide_validate_path_traversal(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "path_traversal_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_path_traversal(
    deps: RuntimeDeps, *, identity: str | None, points: list[PathTraversalPoint]
) -> list[Finding]:
    """Hunt path traversal on each untested configured injection point.

    Persists a hypothesis per point and a draft finding ONLY when the probe captured proof that
    a ``../`` sequence reproduced a caller-declared PUBLIC file's bytes octet-for-octet while a
    non-traversing baseline differed (``facts.traversed``). An endpoint that always serves that
    file (baseline already matches) yields a rejected hypothesis and NO finding (true negative).
    WSTG-ATHZ-01 / CWE-22.
    """
    by_key = {(p.endpoint, p.param): p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "path_traversal"):
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = hunt_path_traversal_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_path_traversal(
    deps: RuntimeDeps, *, identity: str | None, points: list[PathTraversalPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft path-traversal finding (fresh probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "path_traversal" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = validate_path_traversal_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- NoSQL injection (nosqli) vertical ---------------------------------------
# Mirrors the ssti vertical: the MODEL drives nosqli_probe; the CODE (here) decides the finding
# from the captured facts. Read-only, benign confirmation only (a reproducible boolean $ne/$eq
# operator differential over captured bytes). No data is ever extracted.


def decide_hunt_nosqli(
    memory: Memory, model_id: str, ep: Endpoint, point: NosqliPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_nosqli_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_nosqli_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("nosqli", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
        # run (e.g. after the rate limit clears) retries it instead of skipping forever.
        return HuntOutcome(ep.id, "nosqli", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "nosqli"}))
    )
    confirmed_signal = bool(facts.get("confirmed"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="nosqli",
            wstg=["WSTG-INPV-05"], state="confirmed" if confirmed_signal else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=(
                None if confirmed_signal else "no reproducible NoSQL operator differential"
            ),
            skill="nosqli", agent="hunter", model_id=model_id,
        )
    )
    if not (confirmed_signal and facts.get("captured")):
        return HuntOutcome(ep.id, "nosqli", probed=True, positive=confirmed_signal,
                           hypothesis=hyp, finding=None, digest=digest)
    location = facts.get("location")
    # BH62 (§BH62 ambiguity (b)): group mode enriches the repro STRICTLY conditionally — the
    # operator hit ALL members TOGETHER and no single member alone suffices (the whole point of
    # the multi-field case). The mono path takes NO branch, so its repro stays byte-identical.
    if facts.get("group"):
        members = facts.get("params") or []
        first_step = (
            f"Send a {point.method} request to {ep.url} with EVERY parameter of {list(members)} "
            f"carrying, TOGETHER, a benign not-equal comparison operator wrapping a reserved "
            f"non-matching marker (TRUE, {location} injection) and, separately, an equal "
            f"operator on the same marker on every one of them (FALSE). The operator hits all "
            f"group members at once — this is the multi-field case where no single member alone "
            f"produces the differential."
        )
    else:
        first_step = (
            f"Send a {point.method} request to {ep.url} with parameter "
            f"'{point.param}' carrying a benign not-equal comparison operator wrapping a "
            f"reserved non-matching marker (TRUE, {location} injection) and, separately, an "
            f"equal operator on the same marker (FALSE)."
        )
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"NoSQL injection on {ep.path} [{point.param}]",
        severity="HIGH", cwe=["CWE-943"], wstg=["WSTG-INPV-05"],
        repro_steps=[
            first_step,
            "Observe a reproducible boolean differential across independent trials: the TRUE "
            "(not-equal) response differs from and is longer than the FALSE (equal) response — "
            "the parameter changes the query's comparison semantics (operator injection).",
            "Note: only a comparison operator was varied on a read-only search/filter field; "
            "no data was extracted (no projection, $where, regex dump or auth bypass). "
            "Escalation is left to a human, in scope.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "nosqli", finding, held)
    return HuntOutcome(ep.id, "nosqli", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_nosqli_one(
    deps: RuntimeDeps, ep: Endpoint, point: NosqliPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt NoSQL injection on ONE configured point (PLAN §S1.2). WSTG-INPV-05 / CWE-943."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state: dict[str, object] = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "param": point.param, "method": point.method,
        "identity": identity, "body": point.body,
        "extra_params": dict(point.extra_params), "family": "nosqli",
    }
    # BH62 (§BH62.3(e)): a group point carries its member list; a mono point does NOT add the
    # key, so the mono-mode ``state`` stays byte-identical (no model golden ripple).
    if point.params:
        state["group_params"] = list(point.params)
    group_clause = (
        f" The operator must hit ALL of {list(point.params)} TOGETHER (group mode: a "
        f"multi-field bypass where no single field alone suffices)."
        if point.params else ""
    )
    steps = _subtask(
        deps, "hunter", "nosqli",
        f"Test {ep.path} parameter '{point.param}' for NoSQL injection (WSTG-INPV-05) with "
        f"nosqli_probe (benign boolean operator differential; no data is extracted).{group_clause} "
        f"Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "nosqli", state, deps.card.id)
    facts = _last_facts(steps, "nosqli_probe")
    return decide_hunt_nosqli(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_nosqli(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: NosqliPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_nosqli_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("confirmed") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "nosqli", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_nosqli_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: NosqliPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft nosqli finding (fresh nosqli_probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "nosqli", "wstg": ["WSTG-INPV-05"], "url": ep.url,
        "param": point.param, "method": point.method, "identity": identity,
        "body": point.body, "extra_params": dict(point.extra_params),
        "expected_signal": "a reproducible boolean differential where a benign not-equal "
        "operator widens the result set versus an equal operator on the same reserved marker "
        "(TRUE body differs from and is longer than FALSE across trials); no data is extracted",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "nosqli_probe")
    return decide_validate_nosqli(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "nosqli_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_nosqli(
    deps: RuntimeDeps, *, identity: str | None, points: list[NosqliPoint]
) -> list[Finding]:
    """Hunt NoSQL injection on each untested configured injection point.

    Persists a hypothesis per point and a draft finding ONLY when the probe captured proof of a
    reproducible boolean ``$ne``/``$eq`` operator differential (``facts.confirmed``). A field
    that ignores the operator yields a rejected hypothesis and NO finding (true negative).
    WSTG-INPV-05 / CWE-943.
    """
    by_key = {(p.endpoint, p.param): p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "nosqli"):
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = hunt_nosqli_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_nosqli(
    deps: RuntimeDeps, *, identity: str | None, points: list[NosqliPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft nosqli finding (fresh nosqli_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "nosqli" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        outcome = validate_nosqli_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- JWT signature verification (jwt) vertical -------------------------------
# Mirrors the cors vertical's SHAPE (point keyed by path, no param) but manipulates the token of
# the point's OWN identity: the MODEL drives jwt_probe; the CODE (here) decides the finding from
# the captured facts. Confirmed only when the original token is accepted, a no-token request is
# rejected, AND a signature-broken variant (payload UNCHANGED) is still accepted. No secret is
# cracked and nothing is extracted. The ``identity`` keyword is kept for the uniform call
# signature (callers pass ``identity=point.identity``).


def hunt_jwt_one(
    deps: RuntimeDeps, ep: Endpoint, point: JwtPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt JWT signature non-verification on ONE configured point. WSTG-SESS-10 / CWE-347."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "method": point.method, "identity": identity,
        "family": "jwt",
    }
    steps = _subtask(
        deps, "hunter", "jwt",
        f"Test {ep.path} for JWT signature verification (WSTG-SESS-10) with jwt_probe: replay "
        f"signature-broken variants of identity '{identity}'s token (PAYLOAD UNCHANGED; no "
        f"secret is cracked). Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "jwt", state, deps.card.id)
    facts = _last_facts(steps, "jwt_probe")
    digest = digest_facts("jwt", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint.
        return HuntOutcome(ep.id, "jwt", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=_scope_refused(steps, facts),
                           partial_refused=_partial_refused(steps, facts),
                           step_budget_exhausted=_budget_cause(steps, facts, max_steps))
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    deps.memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "jwt"}))
    )
    accepted = bool(facts.get("accepted"))
    hyp = deps.memory.add_hypothesis(
        Hypothesis(
            id=deps.memory.new_id("hy"), ts="", endpoint_id=ep.id, family="jwt",
            wstg=["WSTG-SESS-10"], state="confirmed" if accepted else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if accepted else "JWT signature appears verified",
            skill="jwt", agent="hunter", model_id=deps.card.id,
        )
    )
    if not (accepted and facts.get("captured")):
        return HuntOutcome(ep.id, "jwt", probed=True, positive=accepted,
                           hypothesis=hyp, finding=None, digest=digest)
    variant = facts.get("variant_used")
    finding = Finding(
        id=deps.memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"JWT signature not verified on {ep.path}",
        severity="HIGH", cwe=["CWE-347"], wstg=["WSTG-SESS-10"],
        repro_steps=[
            f"Send a {point.method} request to {ep.url} with the ORIGINAL JWT of identity "
            f"'{identity}' (observe 2xx), then with NO token (observe non-2xx — the endpoint "
            f"requires and keys off the token, not a session cookie).",
            f"Re-send the request with a signature-broken variant of the SAME token (variant "
            f"'{variant}': alg:none / stripped / altered signature) with the PAYLOAD UNCHANGED, "
            f"and observe it is still accepted (2xx) — the endpoint does not verify the "
            f"signature.",
            "Note: the payload was never modified and no secret was cracked (read-only "
            "confirmation). Escalation (forging a privileged claim) is left to a human, in "
            "scope.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(deps.memory, "jwt", finding, held)
    return HuntOutcome(ep.id, "jwt", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def validate_jwt_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: JwtPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft jwt finding (fresh jwt_probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "jwt", "wstg": ["WSTG-SESS-10"], "url": ep.url,
        "method": point.method, "identity": identity,
        "expected_signal": "the original token is accepted (2xx), a no-token request is "
        "rejected (non-2xx), AND a signature-broken variant of the same token (payload "
        "unchanged) is still accepted — the endpoint does not verify the JWT signature",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "jwt_probe")
    confirmed = bool(facts and facts.get("accepted") and facts.get("captured"))
    return _settle(
        deps.memory, deps.card.id, finding, "jwt", facts, confirmed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "jwt_probe", facts)),
        persist_unprobed=persist_unprobed,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_jwt(
    deps: RuntimeDeps, *, points: list[JwtPoint]
) -> list[Finding]:
    """Hunt JWT signature non-verification on each untested configured point.

    The identity is taken PER POINT (``point.identity``) — jwt manipulates the token of THAT
    identity. A draft finding is created ONLY when the probe captured proof that the original
    token is accepted, a no-token request is rejected, AND a signature-broken variant (payload
    unchanged) is still accepted (``facts.accepted``). An endpoint that rejects the broken
    variant yields a rejected hypothesis and NO finding (true negative). WSTG-SESS-10 / CWE-347.
    """
    by_path = {p.endpoint: p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "jwt"):
        point = by_path.get(ep.path)
        if point is None:
            continue
        outcome = hunt_jwt_one(deps, ep, point, identity=point.identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_jwt(
    deps: RuntimeDeps, *, points: list[JwtPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft jwt finding (fresh jwt_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_path = {p.endpoint: p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "jwt" or ep is None:
            continue
        point = by_path.get(ep.path)
        if point is None:
            continue
        outcome = validate_jwt_one(deps, finding, ep, point, identity=point.identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- cross-site request forgery (csrf) vertical ------------------------------
# MUTATING family: the MODEL drives csrf_probe; the CODE (here) decides the finding from the
# captured facts. The probe replays a BENIGN, REVERSIBLE state change without the anti-CSRF
# token and RESTORES it. Confirmed only when the change succeeded without a valid token and
# no SameSite cookie would have blocked it (WSTG-SESS-05 / CWE-352).


def hunt_csrf_one(
    deps: RuntimeDeps, ep: Endpoint, point: CsrfPoint, *, identity: str | None,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt CSRF on ONE configured point (PLAN §S1.2). MUTATING. WSTG-SESS-05 / CWE-352."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    state = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "method": point.method, "fields": dict(point.fields),
        "success": point.success, "restore": dict(point.restore),
        "identity": identity, "family": "csrf",
    }
    steps = _subtask(
        deps, "hunter", "csrf",
        f"Test {ep.path} for Cross-Site Request Forgery (WSTG-SESS-05) with csrf_probe: "
        f"replay the benign state change without the anti-CSRF token, verify it, then "
        f"restore. Make one test, then finish.",
        _feedback_slice(state, feedback),
        max_steps=max_steps,
    )
    steps, held = _spared(steps, "csrf", state, deps.card.id)
    facts = _last_facts(steps, "csrf_probe")
    digest = digest_facts("csrf", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint.
        return HuntOutcome(ep.id, "csrf", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=_scope_refused(steps, facts),
                           partial_refused=_partial_refused(steps, facts),
                           step_budget_exhausted=_budget_cause(steps, facts, max_steps))
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    deps.memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "csrf"}))
    )
    confirmed = bool(facts.get("confirmed"))
    hyp = deps.memory.add_hypothesis(
        Hypothesis(
            id=deps.memory.new_id("hy"), ts="", endpoint_id=ep.id, family="csrf",
            wstg=["WSTG-SESS-05"], state="confirmed" if confirmed else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if confirmed else "no state change without a valid token",
            skill="csrf", agent="hunter", model_id=deps.card.id,
        )
    )
    if not (confirmed and facts.get("captured")):
        return HuntOutcome(ep.id, "csrf", probed=True, positive=confirmed,
                           hypothesis=hyp, finding=None, digest=digest)
    bypass = facts.get("bypass_used")
    who = _given(steps, "csrf_probe")  # the probe's, not the configuration's (BH83)
    # The reversibility step is reported ONLY when restore actually ran (SKILL Signal
    # POSITIF); never claim a restore that did not happen.
    restore_step = (
        "The probe then restored the prior value; a captured request/response pair "
        "is on disk."
        if facts.get("restore_attempted")
        else "A captured request/response pair is on disk (no restore value was "
        "configured — restore manually)."
    )
    finding = Finding(
        id=deps.memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=f"CSRF on {ep.path}",
        severity="MEDIUM", cwe=["CWE-352"], wstg=["WSTG-SESS-05"],
        repro_steps=[
            f"Authenticate as {who or 'the test user'} and load the form at "
            f"{ep.url}.",
            f"Replay the {point.method} state-changing request to {ep.url} with the "
            f"benign fields {sorted(point.fields)} but with the anti-CSRF token "
            f"REMOVED"
            + (
                " and a forged Referer that merely contains the target host"
                if bypass == "referer" else ""
            )
            + ".",
            f"Observe the success signal '{point.success}' in the response: the state "
            f"changed with no valid token (bypass '{bypass}'), proving a cross-site "
            f"attacker could forge it.",
            restore_step,
        ],
        evidence=_evidence({**facts, "replay": unsent_proof(
            "csrf_state_change", point.method, ep.url, who)}),
        validator=None, status="draft",
    )
    saved = _save_draft(deps.memory, "csrf", finding, held)
    return HuntOutcome(ep.id, "csrf", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def validate_csrf_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: CsrfPoint, *,
    identity: str | None, persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft csrf finding (fresh csrf_probe run; PLAN §S1.2)."""
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    claim = {
        "family": "csrf", "wstg": ["WSTG-SESS-05"], "url": ep.url,
        "method": point.method, "fields": dict(point.fields), "success": point.success,
        "restore": dict(point.restore), "identity": identity,
        "expected_signal": "the benign state change succeeds (the success signal "
        "appears) when the request is replayed WITHOUT a valid anti-CSRF token",
    }
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "csrf_probe")
    confirmed = bool(facts and facts.get("confirmed") and facts.get("captured"))
    return _settle(
        deps.memory, deps.card.id, finding, "csrf", facts, confirmed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "csrf_probe", facts)),
        persist_unprobed=persist_unprobed,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_csrf(
    deps: RuntimeDeps, *, identity: str | None, points: list[CsrfPoint]
) -> list[Finding]:
    """Hunt CSRF on each untested configured point; persist hypotheses/findings.

    A draft finding is created ONLY when the probe captured proof that the state change
    succeeded WITHOUT a valid anti-CSRF token (``facts.confirmed``). A token-protected
    endpoint whose tokenless request is rejected yields a rejected hypothesis and NO finding
    (true negative — the hard zero-false-positive bar for the DVWA-high regime).
    """
    by_path = {p.endpoint: p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "csrf"):
        point = by_path.get(ep.path)
        if point is None:
            continue
        outcome = hunt_csrf_one(deps, ep, point, identity=identity)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_csrf(
    deps: RuntimeDeps, *, identity: str | None, points: list[CsrfPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft csrf finding (fresh csrf_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_path = {p.endpoint: p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "csrf" or ep is None:
            continue
        point = by_path.get(ep.path)
        if point is None:
            continue
        outcome = validate_csrf_one(deps, finding, ep, point, identity=identity)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out


# --- SQL injection (sqli) vertical -------------------------------------------
# Mirrors the cmdi/xss verticals: the MODEL drives sqli_probe; the CODE (here) decides the
# finding from captured facts. Benign INJECTABILITY proof only (boolean differential / SQL
# error signature / gated bounded-sleep timing) — NEVER data extraction. WSTG-INPV-05 / CWE-89.


def _sqli_setter_state(ep: Endpoint, setter: SqliSetter) -> dict[str, Any]:
    """Build the probe's second-order ``setter`` arg, URL resolved against the reader origin."""
    parts = urlsplit(ep.url)
    origin = f"{parts.scheme}://{parts.netloc}"
    s_path = setter.endpoint
    s_url = s_path if s_path.lower().startswith(("http://", "https://")) else f"{origin}{s_path}"
    return {
        "url": s_url, "param": setter.param, "method": setter.method,
        "extra_params": dict(setter.extra_params),
    }


def decide_hunt_sqli(
    memory: Memory, model_id: str, ep: Endpoint, point: SqliPoint,
    facts: dict[str, Any] | None, *, scope_refused: bool = False,
    partial_refused: bool = False, step_budget_exhausted: bool = False,
    held: ValidatorVerdict | None = None,
) -> HuntOutcome:
    """Decision tail of :func:`hunt_sqli_one` (PURE; PLAN §S10-C3.5).

    Extracted verbatim so the model path ({hunt,validate}_sqli_one) and the auto
    path (run_autohunt) share one byte-identical decision; the ONLY variation point is
    ``model_id`` (``deps.card.id`` for the model, ``AUTO_MODEL_ID`` for auto).
    """
    digest = digest_facts("sqli", facts)
    if facts is None:
        # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
        # run (e.g. after the rate limit clears) retries it instead of skipping forever.
        return HuntOutcome(ep.id, "sqli", probed=False, positive=False,
                           hypothesis=None, finding=None, digest=digest,
                           scope_refused=scope_refused,
                           partial_refused=partial_refused,
                           step_budget_exhausted=step_budget_exhausted)
    # BH97: a real probe result — a positive, a negative, or a proof kept despite a
    # trailing error (INCONCLUSIVE) — marks the endpoint tested (terminal). Only an
    # absent-facts outcome (scope/rate-limit/error with no proof) stays untested.
    memory.add_endpoint(
        replace(ep, ts="", tested_for=sorted({*ep.tested_for, "sqli"}))
    )
    confirmed = bool(facts.get("confirmed"))
    hyp = memory.add_hypothesis(
        Hypothesis(
            id=memory.new_id("hy"), ts="", endpoint_id=ep.id, family="sqli",
            wstg=["WSTG-INPV-05"], state="confirmed" if confirmed else "rejected",
            rationale=str(facts.get("diff", "")),
            reject_reason=None if confirmed else "no reproducible injectability signal",
            skill="sqli", agent="hunter", model_id=model_id,
        )
    )
    if not (confirmed and facts.get("captured")):
        return HuntOutcome(ep.id, "sqli", probed=True, positive=confirmed,
                           hypothesis=hyp, finding=None, digest=digest)
    signal = facts.get("signal_type")
    variant = facts.get("variant_used")
    engine = facts.get("engine")
    is_so = bool(facts.get("second_order"))
    if signal == "boolean" and is_so:
        how = (
            f"against a benign non-existent-id baseline (the reader returns no row), a "
            f"widening predicate (variant '{variant}', e.g. OR '1'='1') makes the reader "
            f"return a LIMIT-bounded row while its non-widening twin (OR '1'='2') leaves the "
            f"reader at the empty baseline, reproducibly — the stored value is interpreted "
            f"as SQL by the reader."
        )
    elif signal == "boolean":
        how = (
            f"a TRUE predicate (variant '{variant}', e.g. AND 1=1) makes the page match "
            f"the benign baseline while a FALSE predicate (AND 1=2) makes it diverge, "
            f"reproducibly — the parameter is interpreted as SQL."
        )
    elif signal == "error":
        how = (
            f"a syntax-breaking value (a stray quote) makes a known {engine} SQL error "
            f"appear that is absent from the baseline — the parameter reaches the SQL "
            f"parser unsafely (variant '{variant}')."
        )
    else:  # timing
        how = (
            "a bounded time-based payload (AND SLEEP(n)) is slow while a SLEEP(0) control "
            "and the baseline are fast — the parameter is interpreted as SQL (blind)."
        )
    setter_ep = facts.get("setter_endpoint")
    if is_so:
        title = f"Second-order SQL injection on {ep.path} [{point.param}]"
        step1 = (
            f"Write a benign SQL-injection probe value (variant '{variant}', {signal} "
            f"signal) by POSTing it to the setter endpoint {setter_ep}, then read it back "
            f"with a {point.method} request to the reader {ep.url}."
        )
    else:
        title = f"SQL injection on {ep.path} [{point.param}]"
        step1 = (
            f"Send a {point.method} request to {ep.url} with parameter "
            f"'{point.param}' set to a benign SQL-injection probe value (variant "
            f"'{variant}', {signal} signal)."
        )
    finding = Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=title,
        severity="HIGH", cwe=["CWE-89"], wstg=["WSTG-INPV-05"],
        repro_steps=[
            step1,
            f"Observe that {how}",
            "Note: this confirms INJECTABILITY with benign, data-free payloads — no data "
            "was extracted (no UNION, no information_schema). Escalation to data impact is "
            "left to a human, in scope.",
        ],
        evidence=_evidence(facts),
        validator=None, status="draft",
    )
    saved = _save_draft(memory, "sqli", finding, held)
    return HuntOutcome(ep.id, "sqli", probed=True, positive=True,
                       hypothesis=hyp, finding=saved, digest=digest)


def hunt_sqli_one(
    deps: RuntimeDeps, ep: Endpoint, point: SqliPoint, *, identity: str | None,
    enable_timing: bool = False, enable_second_order: bool = False,
    feedback: Sequence[str] = (), max_steps: int | None = None,
) -> HuntOutcome:
    """Hunt SQL injection on ONE configured point (PLAN §S1.2). WSTG-INPV-05 / CWE-89.

    A point carrying a ``setter`` is SECOND-ORDER (the payload is POSTed to the setter — a state
    WRITE — then the reader is read). Calling this on such a point WITHOUT
    ``enable_second_order`` raises ``ValueError`` BEFORE any request (explicit refusal, never
    silent); the caller must gate it out.
    """
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    if point.setter is not None and not enable_second_order:
        raise ValueError(
            "second-order sqli point requires enable_second_order (setter writes server state)"
        )
    state: dict[str, Any] = {
        "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
        "url": ep.url, "param": point.param, "method": point.method,
        "identity": identity, "extra_params": dict(point.extra_params),
        "enable_timing": enable_timing, "family": "sqli",
    }
    second_order = point.setter is not None and enable_second_order
    if second_order:
        assert point.setter is not None  # narrowed; for mypy
        state["setter"] = _sqli_setter_state(ep, point.setter)
    goal = (
        f"Test {ep.path} parameter '{point.param}' for SQL injection (WSTG-INPV-05) "
        f"with sqli_probe (benign injectability proof: boolean differential and SQL-error "
        f"signal; no data extraction)."
    )
    if second_order:
        goal += (
            " This is SECOND-ORDER: the payload is written via the configured setter, then "
            "read back at this reader; apply the confirmation to the reader's response."
        )
    goal += " Make one test, then finish."
    steps = _subtask(deps, "hunter", "sqli", goal, _feedback_slice(state, feedback),
                     max_steps=max_steps)
    steps, held = _spared(steps, "sqli", state, deps.card.id)
    facts = _last_facts(steps, "sqli_probe")
    return decide_hunt_sqli(
        deps.memory, deps.card.id, ep, point, facts,
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps), held=held,
    )


def decide_validate_sqli(
    memory: Memory, model_id: str, finding: Finding, ep: Endpoint, point: SqliPoint,
    facts: dict[str, Any] | None, *, persist_unprobed: bool = True,
    scope_refused: bool = False, partial_refused: bool = False,
    step_budget_exhausted: bool = False,
    untestable: str | None = None,
) -> ValidateOutcome:
    """Decision tail of :func:`validate_sqli_one` (PURE; PLAN §S10-C3.5).

    Byte-identical move; ``model_id`` is the sole model/auto variation point.
    ``untestable`` (PLAN §BH77.2): None when the caller had no identity loaded at all.
    """
    confirmed = bool(facts and facts.get("confirmed") and facts.get("captured"))
    return _settle(
        memory, model_id, finding, "sqli", facts, confirmed,
        untestable=untestable, persist_unprobed=persist_unprobed,
        scope_refused=scope_refused, partial_refused=partial_refused,
        step_budget_exhausted=step_budget_exhausted,
    )


def validate_sqli_one(
    deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: SqliPoint, *,
    identity: str | None, enable_timing: bool = False, enable_second_order: bool = False,
    persist_unprobed: bool = True, max_steps: int | None = None,
) -> ValidateOutcome:
    """Independently re-test ONE draft sqli finding (fresh sqli_probe run; PLAN §S1.2).

    Calling this on a second-order point (its point carries a ``setter``) WITHOUT
    ``enable_second_order`` raises ``ValueError`` before any request (re-testing it would
    write server state); the caller must gate it out.
    """
    _step_budget(max_steps)  # ValueError BEFORE any request (PLAN §S1.5.3)
    if point.setter is not None and not enable_second_order:
        raise ValueError(
            "second-order sqli point requires enable_second_order (setter writes server state)"
        )
    claim = {
        "family": "sqli", "wstg": ["WSTG-INPV-05"], "url": ep.url,
        "param": point.param, "method": point.method, "identity": identity,
        "extra_params": dict(point.extra_params), "enable_timing": enable_timing,
        "expected_signal": "a benign boolean differential (AND 1=1 matches the baseline, "
        "AND 1=2 diverges, reproducibly) OR a known SQL error signature absent from the "
        "baseline — injectability, NOT data extraction",
    }
    if point.setter is not None and enable_second_order:
        claim["setter"] = _sqli_setter_state(ep, point.setter)
        claim["second_order"] = True
    vctx = build_validator_context(
        claim, finding.repro_steps, load_skill_md(deps.skills_root, "validate"),
        deps.template, deps.card.reasoning, tool_specs=deps.tool_specs,
    )
    untestable = _untestable(deps, ep, (identity,))
    steps = [] if untestable in _NOT_SENT else _subtask(
        deps, "validator", "validate",
        "Re-test this claim independently and emit a verdict.", {},
        base_messages=vctx,
        max_steps=max_steps,
    )
    facts = _last_facts(steps, "sqli_probe")
    return decide_validate_sqli(
        deps.memory, deps.card.id, finding, ep, point, facts,
        persist_unprobed=persist_unprobed,
        untestable=untestable or _quarantined(steps, facts) or _unproven(
            finding, _carried(deps, ep, steps, "sqli_probe", facts)),
        scope_refused=_scope_refused(steps, facts),
        partial_refused=_partial_refused(steps, facts),
        step_budget_exhausted=_budget_cause(steps, facts, max_steps),
    )


def run_hunt_sqli(
    deps: RuntimeDeps, *, identity: str | None, points: list[SqliPoint],
    enable_timing: bool = False, enable_second_order: bool = False,
) -> list[Finding]:
    """Hunt SQL injection on each untested configured injection point.

    Persists a hypothesis per point and a draft finding ONLY when the probe captured a
    reproducible injectability signal (``facts.confirmed`` — boolean differential, a SQL error
    signature absent from the baseline, or the gated time-based signal). A parameterised/escaped
    sink yields a rejected hypothesis and NO finding (true negative; zero false positive).

    A point carrying a ``setter`` is SECOND-ORDER (the payload is POSTed to the setter — a state
    WRITE — then the reader is read). Such a point is tested ONLY when ``enable_second_order`` is
    set; otherwise it is skipped (not frozen), so nothing is written to the server by default.
    """
    by_key = {(p.endpoint, p.param): p for p in points}
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "sqli"):
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        if point.setter is not None and not enable_second_order:
            # Second-order writes server state: skip (don't freeze) until --enable-second-order.
            continue
        outcome = hunt_sqli_one(deps, ep, point, identity=identity,
                                enable_timing=enable_timing,
                                enable_second_order=enable_second_order)
        if outcome.finding is not None:
            findings.append(outcome.finding)
    return findings


def run_validate_sqli(
    deps: RuntimeDeps, *, identity: str | None, points: list[SqliPoint],
    enable_timing: bool = False, enable_second_order: bool = False,
) -> list[Finding]:
    """Independent validator re-tests each draft sqli finding (fresh sqli_probe run).

    A second-order draft (its point carries a ``setter``) is re-tested ONLY when
    ``enable_second_order`` is set; otherwise it is left as a draft (re-testing it would write
    server state).
    """
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "sqli" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        if point.setter is not None and not enable_second_order:
            continue  # second-order re-test writes state; skip until --enable-second-order
        outcome = validate_sqli_one(deps, finding, ep, point, identity=identity,
                                    enable_timing=enable_timing,
                                    enable_second_order=enable_second_order)
        if outcome.finding is not None:
            out.append(outcome.finding)
    return out
