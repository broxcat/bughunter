"""P1 pipeline: recon -> hunt -> independent validate, persisting to the ledgers.

Each phase runs its agent as a ReAct subtask (model-agnostic) and the orchestrator —
not the LLM — persists the structured results and generates the filtered views.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from bughunter.agents.base import HUNTER, RECON, SURFACE, VALIDATOR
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
from bughunter.security import ScopeGuard
from bughunter.tools.base import RunCtx, Tool

from .context import build_validator_context, load_agents_md, load_skill_md
from .react import StepResult, run_react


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


def _subtask(
    deps: RuntimeDeps, agent: str, skill: str, goal: str, state: dict[str, Any],
    *, base_messages: list[Any] | None = None,
) -> list[StepResult]:
    task = (
        {"recon": RECON, "surface": SURFACE, "hunter": HUNTER, "validator": VALIDATOR}[agent]
    ).make_task(goal, state)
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
    )


def _last_facts(steps: list[StepResult], tool: str) -> dict[str, Any] | None:
    for step in reversed(steps):
        if step.action.tool == tool and step.observation is not None:
            return step.observation.facts
    return None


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
    out_path.write_text(json.dumps(ranking, indent=2, ensure_ascii=False), encoding="utf-8")
    return ranking


def run_hunt(
    deps: RuntimeDeps, *, attacker: str, victim: str, id_map: dict[str, tuple[int, int]]
) -> list[Finding]:
    """Hunt IDOR on each untested auth object-id endpoint; persist hypotheses/findings."""
    findings: list[Finding] = []
    for ep in untested_endpoints(deps.memory, "idor", auth=True):
        if ep.path not in id_map:
            continue
        id_self, id_other = id_map[ep.path]
        steps = _subtask(
            deps, "hunter", "idor",
            f"Test {ep.path} for IDOR (WSTG-ATHZ-04) with idor_probe using identities "
            f"{attacker} (self) and {victim} (other). Make one test, then finish.",
            {
                "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url, "auth": ep.auth},
                "url_template": ep.url, "id_self": id_self, "id_other": id_other,
                "identity_self": attacker, "identity_other": victim, "family": "idor",
            },
        )
        facts = _last_facts(steps, "idor_probe")
        if facts is None:
            # The probe was scope-denied, errored, or never sent a request (no captured
            # facts). Do NOT mark the endpoint tested — that would freeze it and a later
            # run (e.g. after the rate limit clears) would silently never retry it.
            continue
        # A real probe result (positive or negative) marks the endpoint tested for idor
        # (append-only update; folds last-wins).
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
            continue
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
            evidence=Evidence(
                request_ref=str(facts["request_ref"]), response_ref=str(facts["response_ref"]),
                diff=str(facts.get("diff", "")), captured=True,
            ),
            validator=None, status="draft",
        )
        findings.append(deps.memory.add_finding(finding))
    return findings


def run_validate(
    deps: RuntimeDeps, *, attacker: str, victim: str, id_map: dict[str, tuple[int, int]]
) -> list[Finding]:
    """Independent validator re-tests each draft finding (never sees hunter reasoning)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    validate_skill = load_skill_md(deps.skills_root, "validate")
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        # Only this vertical's drafts: a cmdi draft is left for run_validate_cmdi.
        if hyp is None or hyp.family != "idor" or ep is None or ep.path not in id_map:
            continue
        id_self, id_other = id_map[ep.path]
        claim = {
            "family": "idor", "wstg": ["WSTG-ATHZ-04"], "url_template": ep.url,
            "id_self": id_self, "id_other": id_other,
            "identity_self": attacker, "identity_other": victim,
            "expected_signal": "the acting identity receives HTTP 200 with the other "
            "identity's object (cross-user access)",
        }
        vctx = build_validator_context(
            claim, finding.repro_steps, validate_skill, deps.template, deps.card.reasoning,
            tool_specs=deps.tool_specs,
        )
        steps = _subtask(
            deps, "validator", "validate",
            "Re-test this claim independently and emit a verdict.", {},
            base_messages=vctx,
        )
        facts = _last_facts(steps, "idor_probe")
        confirmed = bool(facts and facts.get("cross_user_access") and facts.get("captured"))
        verdict = ValidatorVerdict(
            verdict="CONFIRMED" if confirmed else "REJECTED", independent=True,
            model_id=deps.card.id, evidence_ref=str((facts or {}).get("response_ref", "")),
        )
        out.append(
            deps.memory.add_finding(
                replace(
                    finding, ts="", validator=verdict,
                    status="validated" if confirmed else "retracted",
                )
            )
        )
    return out


# --- command injection (cmdi) vertical ---------------------------------------
# Mirrors the IDOR vertical: the MODEL drives cmdi_probe; the CODE (here) decides the
# finding from the captured facts. Benign confirmation only (arithmetic marker).


def _endpoint_param(ep: Endpoint) -> str:
    """The parameter name a cmdi-seeded endpoint carries (its first recorded param).

    Points are matched by (path, param), so two parameters on the same path are each
    tested rather than one silently shadowing the other.
    """
    return str(ep.params[0].get("name", "")) if ep.params else ""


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
        steps = _subtask(
            deps, "hunter", "cmdi",
            f"Test {ep.path} parameter '{point.param}' for OS command injection "
            f"(WSTG-INPV-12) with cmdi_probe (benign arithmetic confirmation). "
            f"Make one test, then finish.",
            {
                "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
                "url": ep.url, "param": point.param, "method": point.method,
                "identity": identity, "extra_params": dict(point.extra_params),
                "family": "cmdi",
            },
        )
        facts = _last_facts(steps, "cmdi_probe")
        if facts is None:
            # Scope-denied / errored / no request sent: don't freeze the endpoint, so a
            # later run (e.g. after the rate limit clears) retries it instead of silently
            # skipping it forever.
            continue
        # A real probe result (positive or negative) marks the endpoint tested for cmdi
        # (append-only update; folds last-wins).
        deps.memory.add_endpoint(
            replace(ep, ts="", tested_for=sorted({*ep.tested_for, "cmdi"}))
        )
        executed = bool(facts.get("executed"))
        hyp = deps.memory.add_hypothesis(
            Hypothesis(
                id=deps.memory.new_id("hy"), ts="", endpoint_id=ep.id, family="cmdi",
                wstg=["WSTG-INPV-12"], state="confirmed" if executed else "rejected",
                rationale=str(facts.get("diff", "")),
                reject_reason=None if executed else "no command execution proven",
                skill="cmdi", agent="hunter", model_id=deps.card.id,
            )
        )
        if not (executed and facts.get("captured")):
            continue
        sep = facts.get("separator_used")
        finding = Finding(
            id=deps.memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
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
            evidence=Evidence(
                request_ref=str(facts["request_ref"]), response_ref=str(facts["response_ref"]),
                diff=str(facts.get("diff", "")), captured=True,
            ),
            validator=None, status="draft",
        )
        findings.append(deps.memory.add_finding(finding))
    return findings


def run_validate_cmdi(
    deps: RuntimeDeps, *, identity: str | None, points: list[CmdiPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft cmdi finding (fresh cmdi_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    validate_skill = load_skill_md(deps.skills_root, "validate")
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "cmdi" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        claim = {
            "family": "cmdi", "wstg": ["WSTG-INPV-12"], "url": ep.url,
            "param": point.param, "method": point.method, "identity": identity,
            "extra_params": dict(point.extra_params),
            "expected_signal": "a benign command's COMPUTED arithmetic result appears in "
            "the response and was never present in the payload (proven execution, not "
            "reflection)",
        }
        vctx = build_validator_context(
            claim, finding.repro_steps, validate_skill, deps.template, deps.card.reasoning,
            tool_specs=deps.tool_specs,
        )
        steps = _subtask(
            deps, "validator", "validate",
            "Re-test this claim independently and emit a verdict.", {},
            base_messages=vctx,
        )
        facts = _last_facts(steps, "cmdi_probe")
        confirmed = bool(facts and facts.get("executed") and facts.get("captured"))
        verdict = ValidatorVerdict(
            verdict="CONFIRMED" if confirmed else "REJECTED", independent=True,
            model_id=deps.card.id, evidence_ref=str((facts or {}).get("response_ref", "")),
        )
        out.append(
            deps.memory.add_finding(
                replace(
                    finding, ts="", validator=verdict,
                    status="validated" if confirmed else "retracted",
                )
            )
        )
    return out


# --- reflected cross-site scripting (xss) vertical ---------------------------
# Mirrors the cmdi vertical: the MODEL drives xss_probe; the CODE (here) decides the finding
# from the captured facts. Read-only, benign confirmation only (an inert nonce-tag reflected
# un-escaped). A positive is REFLECTION, not browser-verified execution — the finding says so.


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
        steps = _subtask(
            deps, "hunter", "xss",
            f"Test {ep.path} parameter '{point.param}' for reflected XSS (WSTG-INPV-01) "
            f"with xss_probe (benign inert-marker confirmation). Make one test, then finish.",
            {
                "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
                "url": ep.url, "param": point.param, "method": point.method,
                "identity": identity, "extra_params": dict(point.extra_params),
                "family": "xss",
            },
        )
        facts = _last_facts(steps, "xss_probe")
        if facts is None:
            # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
            # run (e.g. after the rate limit clears) retries it instead of skipping forever.
            continue
        deps.memory.add_endpoint(
            replace(ep, ts="", tested_for=sorted({*ep.tested_for, "xss"}))
        )
        reflected = bool(facts.get("reflected_unescaped"))
        hyp = deps.memory.add_hypothesis(
            Hypothesis(
                id=deps.memory.new_id("hy"), ts="", endpoint_id=ep.id, family="xss",
                wstg=["WSTG-INPV-01"], state="confirmed" if reflected else "rejected",
                rationale=str(facts.get("diff", "")),
                reject_reason=None if reflected else "no un-escaped reflection in HTML",
                skill="xss", agent="hunter", model_id=deps.card.id,
            )
        )
        if not (reflected and facts.get("captured")):
            continue
        variant = facts.get("variant_used")
        finding = Finding(
            id=deps.memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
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
            evidence=Evidence(
                request_ref=str(facts["request_ref"]), response_ref=str(facts["response_ref"]),
                diff=str(facts.get("diff", "")), captured=True,
            ),
            validator=None, status="draft",
        )
        findings.append(deps.memory.add_finding(finding))
    return findings


def run_validate_xss(
    deps: RuntimeDeps, *, identity: str | None, points: list[XssPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft xss finding (fresh xss_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_key = {(p.endpoint, p.param): p for p in points}
    validate_skill = load_skill_md(deps.skills_root, "validate")
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "xss" or ep is None:
            continue
        point = by_key.get((ep.path, _endpoint_param(ep)))
        if point is None:
            continue
        claim = {
            "family": "xss", "wstg": ["WSTG-INPV-01"], "url": ep.url,
            "param": point.param, "method": point.method, "identity": identity,
            "extra_params": dict(point.extra_params),
            "expected_signal": "a benign inert marker's '<' '>' are reflected UN-escaped in "
            "an HTML response and were absent from the baseline (reflection, not "
            "browser-verified execution)",
        }
        vctx = build_validator_context(
            claim, finding.repro_steps, validate_skill, deps.template, deps.card.reasoning,
            tool_specs=deps.tool_specs,
        )
        steps = _subtask(
            deps, "validator", "validate",
            "Re-test this claim independently and emit a verdict.", {},
            base_messages=vctx,
        )
        facts = _last_facts(steps, "xss_probe")
        confirmed = bool(facts and facts.get("reflected_unescaped") and facts.get("captured"))
        verdict = ValidatorVerdict(
            verdict="CONFIRMED" if confirmed else "REJECTED", independent=True,
            model_id=deps.card.id, evidence_ref=str((facts or {}).get("response_ref", "")),
        )
        out.append(
            deps.memory.add_finding(
                replace(
                    finding, ts="", validator=verdict,
                    status="validated" if confirmed else "retracted",
                )
            )
        )
    return out


# --- cross-site request forgery (csrf) vertical ------------------------------
# MUTATING family: the MODEL drives csrf_probe; the CODE (here) decides the finding from the
# captured facts. The probe replays a BENIGN, REVERSIBLE state change without the anti-CSRF
# token and RESTORES it. Confirmed only when the change succeeded without a valid token and
# no SameSite cookie would have blocked it (WSTG-SESS-05 / CWE-352).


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
        steps = _subtask(
            deps, "hunter", "csrf",
            f"Test {ep.path} for Cross-Site Request Forgery (WSTG-SESS-05) with csrf_probe: "
            f"replay the benign state change without the anti-CSRF token, verify it, then "
            f"restore. Make one test, then finish.",
            {
                "endpoint": {"id": ep.id, "path": ep.path, "url": ep.url},
                "url": ep.url, "method": point.method, "fields": dict(point.fields),
                "success": point.success, "restore": dict(point.restore),
                "identity": identity, "family": "csrf",
            },
        )
        facts = _last_facts(steps, "csrf_probe")
        if facts is None:
            # Scope-denied / errored / no request sent: don't freeze the endpoint.
            continue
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
            continue
        bypass = facts.get("bypass_used")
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
                f"Authenticate as {identity or 'the test user'} and load the form at "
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
            evidence=Evidence(
                request_ref=str(facts["request_ref"]), response_ref=str(facts["response_ref"]),
                diff=str(facts.get("diff", "")), captured=True,
            ),
            validator=None, status="draft",
        )
        findings.append(deps.memory.add_finding(finding))
    return findings


def run_validate_csrf(
    deps: RuntimeDeps, *, identity: str | None, points: list[CsrfPoint]
) -> list[Finding]:
    """Independent validator re-tests each draft csrf finding (fresh csrf_probe run)."""
    endpoints = {e.id: e for e in deps.memory.endpoints()}
    hypotheses = {h.id: h for h in deps.memory.hypotheses()}
    by_path = {p.endpoint: p for p in points}
    validate_skill = load_skill_md(deps.skills_root, "validate")
    out: list[Finding] = []
    for finding in draft_findings(deps.memory):
        hyp = hypotheses.get(finding.hypothesis_id)
        ep = endpoints.get(hyp.endpoint_id) if hyp else None
        if hyp is None or hyp.family != "csrf" or ep is None:
            continue
        point = by_path.get(ep.path)
        if point is None:
            continue
        claim = {
            "family": "csrf", "wstg": ["WSTG-SESS-05"], "url": ep.url,
            "method": point.method, "fields": dict(point.fields), "success": point.success,
            "restore": dict(point.restore), "identity": identity,
            "expected_signal": "the benign state change succeeds (the success signal "
            "appears) when the request is replayed WITHOUT a valid anti-CSRF token",
        }
        vctx = build_validator_context(
            claim, finding.repro_steps, validate_skill, deps.template, deps.card.reasoning,
            tool_specs=deps.tool_specs,
        )
        steps = _subtask(
            deps, "validator", "validate",
            "Re-test this claim independently and emit a verdict.", {},
            base_messages=vctx,
        )
        facts = _last_facts(steps, "csrf_probe")
        confirmed = bool(facts and facts.get("confirmed") and facts.get("captured"))
        verdict = ValidatorVerdict(
            verdict="CONFIRMED" if confirmed else "REJECTED", independent=True,
            model_id=deps.card.id, evidence_ref=str((facts or {}).get("response_ref", "")),
        )
        out.append(
            deps.memory.add_finding(
                replace(
                    finding, ts="", validator=verdict,
                    status="validated" if confirmed else "retracted",
                )
            )
        )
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
        steps = _subtask(deps, "hunter", "sqli", goal, state)
        facts = _last_facts(steps, "sqli_probe")
        if facts is None:
            # Scope-denied / errored / no request sent: don't freeze the endpoint, so a later
            # run (e.g. after the rate limit clears) retries it instead of skipping forever.
            continue
        deps.memory.add_endpoint(
            replace(ep, ts="", tested_for=sorted({*ep.tested_for, "sqli"}))
        )
        confirmed = bool(facts.get("confirmed"))
        hyp = deps.memory.add_hypothesis(
            Hypothesis(
                id=deps.memory.new_id("hy"), ts="", endpoint_id=ep.id, family="sqli",
                wstg=["WSTG-INPV-05"], state="confirmed" if confirmed else "rejected",
                rationale=str(facts.get("diff", "")),
                reject_reason=None if confirmed else "no reproducible injectability signal",
                skill="sqli", agent="hunter", model_id=deps.card.id,
            )
        )
        if not (confirmed and facts.get("captured")):
            continue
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
            id=deps.memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
            title=title,
            severity="HIGH", cwe=["CWE-89"], wstg=["WSTG-INPV-05"],
            repro_steps=[
                step1,
                f"Observe that {how}",
                "Note: this confirms INJECTABILITY with benign, data-free payloads — no data "
                "was extracted (no UNION, no information_schema). Escalation to data impact is "
                "left to a human, in scope.",
            ],
            evidence=Evidence(
                request_ref=str(facts["request_ref"]), response_ref=str(facts["response_ref"]),
                diff=str(facts.get("diff", "")), captured=True,
            ),
            validator=None, status="draft",
        )
        findings.append(deps.memory.add_finding(finding))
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
    validate_skill = load_skill_md(deps.skills_root, "validate")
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
            claim, finding.repro_steps, validate_skill, deps.template, deps.card.reasoning,
            tool_specs=deps.tool_specs,
        )
        steps = _subtask(
            deps, "validator", "validate",
            "Re-test this claim independently and emit a verdict.", {},
            base_messages=vctx,
        )
        facts = _last_facts(steps, "sqli_probe")
        confirmed = bool(facts and facts.get("confirmed") and facts.get("captured"))
        verdict = ValidatorVerdict(
            verdict="CONFIRMED" if confirmed else "REJECTED", independent=True,
            model_id=deps.card.id, evidence_ref=str((facts or {}).get("response_ref", "")),
        )
        out.append(
            deps.memory.add_finding(
                replace(
                    finding, ts="", validator=verdict,
                    status="validated" if confirmed else "retracted",
                )
            )
        )
    return out
