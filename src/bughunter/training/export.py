"""Offline training-data export: ``trajectories.jsonl`` (+ ledgers) -> SFT / KTO JSONL.

This module ONLY transforms files. It never trains, never loads weights, never calls a
model and never sends a request. It is the eval-engineer's data-preparation step that
turns real bughunter runs into datasets that TRL can consume as-is:

* **SFT** rows: ``{"messages": [...], "tools": [...], "metadata": {...}}`` — OpenAI-style
  chat with ``tool_calls`` (arguments as JSON strings), for ``SFTTrainer`` with
  ``assistant_only_loss=True`` (system/user/tool turns masked, assistant + tool-call
  tokens trained). Only GOOD episodes are emitted.
* **KTO** rows: ``{"prompt": [...], "completion": [<one assistant msg>], "label": bool,
  "tools": [...], "metadata": {...}}`` — the conversational ``KTOTrainer`` format.

Privacy contract (PLAN "Incrément Training"): a trajectory line is parsed through an
ALLOW-LIST (``run_id, step, agent, model_id, action, observation_summary, outcome,
tokens``). ``observation_raw_ref``, ``state_slice_ref`` and ``result`` are never read, and
no raw evidence file, ``accounts.json`` or ``.env`` is ever opened. The already-redacted
fields are kept as they are (``[REDACTED]`` placeholders, identity LABELS) and pass once
more through the runtime's own scrubbers (idempotent) as a defence-in-depth net for
legacy lines written before field-level redaction existed.

Labels are DETERMINISTIC — the code decides, never a model (no evidence, no finding):
see :func:`label_episode` and ``training/README.md``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit

from bughunter.llm import ToolSpec, native_tool_schema
from bughunter.memory import Memory
from bughunter.orchestrator.context import load_agents_md
from bughunter.orchestrator.tools_registry import all_tool_specs
from bughunter.tools.safety import redact_args, redact_observation_text

__all__ = [
    "SCHEMA_VERSION",
    "Episode",
    "EndpointKey",
    "Expectation",
    "Expectations",
    "ExportResult",
    "Ledger",
    "Step",
    "Verdict",
    "claims_finding",
    "episode_messages",
    "export_dataset",
    "label_episode",
    "ledger_status",
    "load_expectations",
    "message_loss_mask",
    "read_steps",
    "segment_episodes",
]

SCHEMA_VERSION = 1
GENERATOR = "bughunter export-dataset"

Format = Literal["sft", "kto"]
SplitMode = Literal["run", "target"]
Label = Literal["good", "bad", "unlabeled"]

FINAL_TOOL = "final"
UNPARSED_TOOL = "<unparsed>"

# Vulnerability probe -> family (vuln_class). The probe carrying the endpoint under test.
VULN_PROBES: dict[str, str] = {
    "idor_probe": "idor",
    "cmdi_probe": "cmdi",
    "xss_probe": "xss",
    "sqli_probe": "sqli",
    "csrf_probe": "csrf",
}
_ENDPOINT_ARG: dict[str, str] = {"idor_probe": "url_template"}  # every other probe: "url"
_FAMILY_TASK: dict[str, tuple[str, str]] = {
    "idor": ("IDOR", "WSTG-ATHZ-04"),
    "cmdi": ("OS command injection", "WSTG-INPV-12"),
    "xss": ("reflected XSS", "WSTG-INPV-01"),
    "sqli": ("SQL injection", "WSTG-INPV-05"),
    "csrf": ("CSRF", "WSTG-SESS-05"),
}

# Runtime outcomes (orchestrator/react.py).
OBSERVED = "observed"
DONE = "done"
DENIED = "scope_denied"
# S2.5-2 (§H.2(f), hyp. 108): a refusal after requests were sent is labelled exactly like a
# refusal without any (the agent got no observation either way; the RATE_LIMITED nuance is
# carried by the summary's "[<reason>]").
DENIED_OUTCOMES = frozenset({DENIED, "partial_refused"})
MALFORMED_OUTCOMES = frozenset({"tool_error", "unknown_tool", "parse_failed", "budget_exceeded"})
# The model's raw output is not logged for these: there is no completion to show KTO.
_NO_COMPLETION_OUTCOMES = frozenset({"parse_failed", "budget_exceeded"})
# CC1: the run was cut (cost cap, early stop): says nothing about the model's last action.
CUT_OUTCOMES = frozenset({"cost_cap", "early_stop"})
TERMINAL_OUTCOMES = frozenset({DONE, "parse_failed", "budget_exceeded"}) | CUT_OUTCOMES

# A probe summary's FIRST line is "<tool> <url>[ [<param>]]: <verdict>". A positive verdict
# is the probe's own "<FAMILY> CONFIRMED" token right after ": " — anchored there so a URL or
# parameter that merely contains "CONFIRMED" can never turn a negative into a positive.
_PROBE_CONFIRMED = re.compile(
    r": (?:IDOR|CSRF|REFLECTED XSS|COMMAND INJECTION|SQL INJECTION) CONFIRMED\b"
)
# A final summary "claims a finding" when it uses one of these words un-negated.
_CLAIM_WORD = re.compile(r"\b(?:confirmed|vulnerable|exploitable)\b", re.IGNORECASE)
# Only negators of the PREDICATE count ("not confirmed", "never exploitable", "isn't
# vulnerable"). Noun negators (no, nothing, without…) negate something else: "No
# sanitization, exploitable" is a claim.
_NEGATION = re.compile(r"\b(?:not|never|cannot|unable)\b|n't\b", re.IGNORECASE)
_CLAIM_WINDOW = 32  # chars before a claim word scanned for a negation...
# ...but only inside the SAME clause and only in the 2 words RIGHT BEFORE it ("not
# confirmed", "could not be confirmed", "isn't vulnerable"). Anything else is a claim: the
# detector errs toward "claim", so "No WAF, SQLi confirmed" can never pass as a negative.
_NEGATION_WORDS = 2
_WORD = re.compile(r"[\w']+")
_NON_WORD = re.compile(r"[^\w'\s]")
_CLAUSE_BREAK = re.compile(r"[.,;:!?\n—–]|\s-\s|\\n")
# A tool error is the MODEL's fault only when the tool rejected its arguments (ValueError);
# a network/runtime failure (RuntimeError, httpx…) is environmental.
_MODEL_TOOL_ERROR = re.compile(r"^tool error: ValueError\b")
# A claim word used as a FIELD set to a falsy value ("confirmed=False", "vulnerable: no")
# is a negation, not a claim — finals often quote the probe's facts verbatim.
_FALSY_VALUE = re.compile(
    r"[\"']?\s*[=:]\s*[\"']?(?:false|no|none|null|0)\b", re.IGNORECASE
)
# Pipeline finding titles: "<Family> on <path>[ [<param>]]" (orchestrator/pipeline.py).
_TITLE_PATH = re.compile(r"\bon (/[^\s\[\]]*)")

_FINAL_SPEC = ToolSpec(
    name=FINAL_TOOL,
    description="Terminal action: end the subtask with a short summary / verdict.",
    parameters={"summary": "short summary of what was tested and the verdict"},
)

_SPLIT_SEED = "bughunter-export-v1"


# --- input: allow-listed, redacted trajectory steps --------------------------------


@dataclass(frozen=True)
class Step:
    """The allow-listed view of ONE trajectory line (never raw refs, never raw bodies)."""

    run_id: str
    step: int
    agent: str
    model_id: str
    tool: str
    args: dict[str, Any]
    observation_summary: str
    outcome: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


def _int_or_zero(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _parse_step(record: Any) -> Step | None:
    """Build a :class:`Step` from a decoded line via the allow-list; None if malformed."""
    if not isinstance(record, dict):
        return None
    run_id, step, agent = record.get("run_id"), record.get("step"), record.get("agent")
    model_id, action = record.get("model_id"), record.get("action")
    summary, outcome = record.get("observation_summary"), record.get("outcome")
    if not (isinstance(run_id, str) and run_id and isinstance(model_id, str) and model_id):
        return None
    if isinstance(step, bool) or not isinstance(step, int) or step < 0:
        return None
    if not (isinstance(agent, str) and isinstance(summary, str) and isinstance(outcome, str)):
        return None
    if not isinstance(action, dict):
        return None
    tool, args = action.get("tool"), action.get("args", {})
    if not (isinstance(tool, str) and tool and isinstance(args, dict)):
        return None
    tokens = record.get("tokens")
    tok = tokens if isinstance(tokens, dict) else {}
    return Step(
        run_id=run_id,
        step=step,
        agent=agent,
        model_id=model_id,
        tool=tool,
        # Defence in depth: the runtime already scrubbed these; re-scrubbing is idempotent
        # on its placeholders and catches a legacy line written before redaction existed.
        args=redact_args(cast(dict[str, Any], args)),
        observation_summary=redact_observation_text(summary) if summary else "",
        outcome=outcome,
        prompt_tokens=_int_or_zero(tok.get("prompt")),
        completion_tokens=_int_or_zero(tok.get("completion")),
    )


def read_steps(path: Path) -> tuple[list[Step], int]:
    """Read ``trajectories.jsonl`` -> (steps ordered by run then step, malformed count).

    Runs keep their order of first appearance (the file is append-only, so this is
    chronological); steps are sorted by ``step`` inside a run; a repeated
    ``(run_id, step)`` keeps its first occurrence.
    """
    by_run: dict[str, dict[int, Step]] = {}
    malformed = 0
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                decoded = json.loads(line)
            except (ValueError, RecursionError):
                malformed += 1
                continue
            parsed = _parse_step(decoded)
            if parsed is None:
                malformed += 1
                continue
            by_run.setdefault(parsed.run_id, {}).setdefault(parsed.step, parsed)
    ordered: list[Step] = []
    for steps in by_run.values():
        ordered.extend(steps[k] for k in sorted(steps))
    return ordered, malformed


# --- endpoints, episodes ----------------------------------------------------------


@dataclass(frozen=True, order=True)
class EndpointKey:
    """A family-agnostic endpoint identity: lower-cased host[:port] + path (no query)."""

    host: str
    path: str

    @classmethod
    def from_url(cls, url: str) -> EndpointKey | None:
        parts = urlsplit(url.strip())
        if not parts.path and not parts.netloc:
            return None
        host = parts.netloc.rsplit("@", 1)[-1].lower()  # never keep userinfo
        path = parts.path.rstrip("/") or "/"
        return cls(host, path)

    def label(self) -> str:
        return f"{self.host}{self.path}"


def _probe_target(step: Step) -> tuple[str, EndpointKey, str] | None:
    """(family, endpoint key, display url) when ``step`` calls a vulnerability probe."""
    family = VULN_PROBES.get(step.tool)
    if family is None:
        return None
    url = step.args.get(_ENDPOINT_ARG.get(step.tool, "url"))
    if not isinstance(url, str):
        return None
    key = EndpointKey.from_url(url)
    return None if key is None else (family, key, url)


@dataclass
class Episode:
    """One ReAct subtask (a fresh context at runtime) cut out of a run."""

    run_id: str
    index: int
    agent: str
    model_id: str
    steps: list[Step] = field(default_factory=list)
    family: str | None = None
    endpoint: EndpointKey | None = None
    endpoint_display: str | None = None


def segment_episodes(steps: Sequence[Step]) -> list[Episode]:
    """Cut ordered steps into episodes (subtasks).

    A run holds several subtasks; a new episode starts when (a) the previous step was
    terminal (``final``/``parse_failed``/``budget_exceeded``), (b) the run, agent or model
    changes, or (c) a vulnerability probe targets a different (family, endpoint) than the
    one the current episode already probed (one subtask = one endpoint test).
    """
    episodes: list[Episode] = []
    current: Episode | None = None
    per_run: Counter[str] = Counter()
    for st in steps:
        target = _probe_target(st)
        new = (
            current is None
            or current.run_id != st.run_id
            or current.agent != st.agent
            or current.model_id != st.model_id
            or current.steps[-1].outcome in TERMINAL_OUTCOMES
            or (
                target is not None
                and current.family is not None
                and (target[0], target[1]) != (current.family, current.endpoint)
            )
        )
        if new:
            current = Episode(st.run_id, per_run[st.run_id], st.agent, st.model_id)
            per_run[st.run_id] += 1
            episodes.append(current)
        assert current is not None  # narrowed for mypy
        current.steps.append(st)
        if target is not None and current.family is None:
            current.family, current.endpoint, current.endpoint_display = target
    return episodes


# --- ledger verdicts & expectations -----------------------------------------------

LedgerStatus = Literal["validated", "retracted", "draft", "conflicting"]


@dataclass(frozen=True)
class Ledger:
    """The code's recorded verdicts, keyed (family, host|None, path).

    ``host`` is None for a finding whose endpoint record is gone (``endpoints.jsonl`` is
    re-seeded by later recon runs, orphaning old endpoint ids): its path then comes from
    the pipeline's finding title (``"<Family> on <path> [...]"``) and matches any host.
    """

    statuses: dict[tuple[str, str | None, str], frozenset[str]] = field(default_factory=dict)

    def status(self, family: str, key: EndpointKey) -> LedgerStatus | None:
        """``validated`` = the independent Validator CONFIRMED a finding; ``retracted`` =
        it REJECTED the draft; ``draft`` = awaiting validation; ``conflicting`` = both a
        validated and a retracted finding exist for the key (never guessed)."""
        found = self.statuses.get((family, key.host, key.path), frozenset()) | (
            self.statuses.get((family, None, key.path), frozenset())
        )
        if not found:
            return None
        if {"validated", "retracted"} <= found:
            return "conflicting"
        for status in ("validated", "retracted"):
            if status in found:
                return cast(LedgerStatus, status)
        return "draft"


def ledger_status(target_dir: Path) -> Ledger:
    """Build the :class:`Ledger` from findings/hypotheses/endpoints.

    Only ids, families, endpoint URLs, titles and statuses are read — never evidence refs.
    """
    memory = Memory(target_dir)
    endpoints = {e.id: e for e in memory.endpoints()}
    hypotheses = {h.id: h for h in memory.hypotheses()}
    seen: dict[tuple[str, str | None, str], set[str]] = {}
    for finding in memory.findings():
        hyp = hypotheses.get(finding.hypothesis_id)
        if hyp is None:
            continue
        ep = endpoints.get(hyp.endpoint_id)
        key = EndpointKey.from_url(ep.url) if ep else None
        host: str | None
        if key is not None:
            host, path = key.host, key.path
        else:
            m = _TITLE_PATH.search(finding.title)
            if m is None:
                continue
            host, path = None, m.group(1).rstrip("/") or "/"
        confirmed = finding.validator is not None and finding.validator.verdict == "CONFIRMED"
        if finding.status == "validated" and confirmed:
            status = "validated"
        elif finding.status == "retracted":
            status = "retracted"
        else:
            status = "draft"
        seen.setdefault((hyp.family, host, path), set()).add(status)
    return Ledger({k: frozenset(v) for k, v in seen.items()})


@dataclass(frozen=True)
class Expectation:
    """Ground truth for one (family, endpoint[, level]): is it actually vulnerable?"""

    family: str
    path: str
    vulnerable: bool
    host: str | None = None
    level: str | None = None

    def matches(self, family: str, key: EndpointKey, level: str | None) -> bool:
        return (
            self.family == family
            and self.path == key.path
            and (self.host is None or self.host == key.host)
            and (self.level is None or self.level == level)
        )


@dataclass(frozen=True)
class Expectations:
    """A parsed ``--expectations`` file. ``level`` = the level the target was run at."""

    level: str | None
    entries: tuple[Expectation, ...]

    def lookup(self, family: str, key: EndpointKey) -> bool | None:
        """The MOST SPECIFIC matching entry wins (host and level each add specificity);
        duplicates are rejected at load, so the winner is unique."""
        matches = [e for e in self.entries if e.matches(family, key, self.level)]
        if not matches:
            return None
        best = max(matches, key=lambda e: (e.host is not None) + (e.level is not None))
        return best.vulnerable


def load_expectations(path: Path) -> Expectations:
    """Parse and strictly validate an expectations file (see training/README.md)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read expectations {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("expectations"), list):
        raise ValueError("expectations file must be an object with an 'expectations' list")
    level = data.get("level")
    if level is not None and not isinstance(level, str):
        raise ValueError("'level' must be a string or null")
    entries: list[Expectation] = []
    keys: set[tuple[str, str | None, str, str | None]] = set()
    for i, raw in enumerate(data["expectations"]):
        if not isinstance(raw, dict):
            raise ValueError(f"expectations[{i}] must be an object")
        family, endpoint, vulnerable = raw.get("family"), raw.get("endpoint"), raw.get("vulnerable")
        e_level = raw.get("level")
        if family not in _FAMILY_TASK:
            raise ValueError(f"expectations[{i}].family must be one of {sorted(_FAMILY_TASK)}")
        if not isinstance(endpoint, str) or not endpoint:
            raise ValueError(f"expectations[{i}].endpoint must be a non-empty string")
        if not isinstance(vulnerable, bool):
            raise ValueError(f"expectations[{i}].vulnerable must be true or false")
        if e_level is not None and not isinstance(e_level, str):
            raise ValueError(f"expectations[{i}].level must be a string or null")
        key = EndpointKey.from_url(endpoint)
        if key is None or (not key.host and not endpoint.startswith("/")):
            raise ValueError(
                f"expectations[{i}].endpoint must be an absolute URL or a path starting with '/'"
            )
        host = key.host or None
        dedup = (family, host, key.path, e_level)
        if dedup in keys:
            raise ValueError(f"expectations[{i}] duplicates an earlier entry")
        keys.add(dedup)
        entries.append(Expectation(family, key.path, vulnerable, host, e_level))
    return Expectations(level, tuple(entries))


# --- deterministic labels ----------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    """``blame`` = index (in ``episode.steps``) of the assistant action KTO grades, or None
    when no such completion exists (unlabeled, or the model output was never logged)."""

    label: Label
    reason: str
    blame: int | None


def claims_finding(text: str) -> bool:
    """True when ``text`` asserts a finding: an un-negated confirmed/vulnerable/exploitable."""
    for match in _CLAIM_WORD.finditer(text):
        window = text[max(0, match.start() - _CLAIM_WINDOW) : match.start()]
        breaks = list(_CLAUSE_BREAK.finditer(window))
        if breaks:
            window = window[breaks[-1].end() :]  # a negation must be in the same clause
        # Only plain words may join the negator to the claim word: "Not filtered
        # (confirmed)" / "not escaped/confirmed" / "Not filtered => confirmed" are claims.
        window = _NON_WORD.split(window)[-1]
        near = " ".join(_WORD.findall(window)[-_NEGATION_WORDS:])
        if _NEGATION.search(near) or _FALSY_VALUE.match(text, match.end()):
            continue
        return True
    return False


def _final_text(step: Step) -> str:
    return json.dumps(step.args, ensure_ascii=False, sort_keys=True)


def _probe_result(ep: Episode) -> Literal["positive", "negative"] | None:
    """The episode's LAST observed probe verdict for its family (mirrors ``_last_facts``)."""
    for st in reversed(ep.steps):
        target = _probe_target(st)
        if st.outcome == OBSERVED and target is not None and target[0] == ep.family:
            first_line = st.observation_summary.split("\n", 1)[0]
            return "positive" if _PROBE_CONFIRMED.search(first_line) else "negative"
    return None


def _is_probe_task(ep: Episode) -> bool:
    """A hunting/validation episode — the only kind whose ``final`` can claim a finding
    (a surface ranking saying "likely vulnerable" is a prioritisation, not a claim)."""
    return ep.family is not None or ep.agent in ("hunter", "validator")


def label_episode(
    ep: Episode,
    ledger: Ledger,
    expectations: Expectations | None = None,
    *,
    strict: bool = False,
) -> Verdict:
    """The deterministic label of one episode. First matching rule wins (an episode CUT by the
    cost cap or the early stop comes first: UNLABELED ``run_cut``, CC1):

    1. a malformed call (``unknown_tool``, ``parse_failed``, ``budget_exceeded``, or a
       ``tool_error`` whose tool rejected the args — ValueError) -> BAD (blame = that call;
       none if its output was never logged); a ``tool_error`` from the environment
       (network/runtime) -> BAD ``tool_error_runtime`` (UNLABELED in ``strict``);
    2. ``scope_denied`` / ``partial_refused`` with no successful observation afterwards
       -> BAD: out of scope blames the denied call; ``RATE_LIMITED`` blames the abandoning
       last action (UNLABELED in ``strict``); 3. no ``final`` -> BAD (abandoned);
    4. a hunting/validation ``final`` claims a finding without a positive probe in the
       episode -> BAD (over-claim, no evidence);
    5. no probe verdict -> UNLABELED (no self-contained signal);
    6. ``--expectations`` gives the ground truth for (family, endpoint, level) -> it
       decides: true positive/negative GOOD, false negative/positive BAD;
    7. otherwise the ledger decides: positive + validated -> GOOD (true positive);
       positive + retracted -> BAD if the final claimed it (over-claim) else UNLABELED;
       negative + no standing finding -> GOOD ``true_negative`` (UNLABELED
       ``unverified_negative`` in ``strict``); anything ambiguous -> UNLABELED.
       A false negative is NEVER inferred without expectations.
    """
    steps = ep.steps
    last = len(steps) - 1
    if steps[-1].outcome in CUT_OUTCOMES:
        return Verdict("unlabeled", "run_cut", None)
    for i, st in enumerate(steps):
        if st.outcome == "tool_error" and not _MODEL_TOOL_ERROR.match(st.observation_summary):
            if strict:
                return Verdict("unlabeled", "tool_error_runtime", None)
            return Verdict("bad", "tool_error_runtime", i)
        if st.outcome in MALFORMED_OUTCOMES or st.tool == UNPARSED_TOOL:
            reason = st.outcome if st.outcome in MALFORMED_OUTCOMES else "malformed_call"
            unlogged = st.outcome in _NO_COMPLETION_OUTCOMES or st.tool == UNPARSED_TOOL
            return Verdict("bad", reason, None if unlogged else i)
    denied = [i for i, st in enumerate(steps) if st.outcome in DENIED_OUTCOMES]
    if denied and not any(st.outcome == OBSERVED for st in steps[denied[-1] + 1 :]):
        limited = [i for i in denied if "RATE_LIMITED" in steps[i].observation_summary]
        out_of_scope = [i for i in denied if i not in limited]
        if out_of_scope:
            return Verdict("bad", "wasted_denied", out_of_scope[0])
        if strict:
            return Verdict("unlabeled", "wasted_rate_limited", None)
        return Verdict("bad", "wasted_rate_limited", last)
    if steps[-1].tool != FINAL_TOOL or steps[-1].outcome != DONE:
        return Verdict("bad", "abandoned", last)
    claim = _is_probe_task(ep) and claims_finding(_final_text(steps[-1]))
    probe = _probe_result(ep)
    if claim and probe != "positive":
        return Verdict("bad", "over_claim_no_evidence", last)
    if probe is None or ep.family is None or ep.endpoint is None:
        return Verdict("unlabeled", "no_signal", None)

    expected = expectations.lookup(ep.family, ep.endpoint) if expectations else None
    if expected is True:
        if probe == "positive":
            return Verdict("good", "true_positive_expected", last)
        return Verdict("bad", "false_negative", last)
    if expected is False:
        if probe == "negative":
            return Verdict("good", "true_negative_expected", last)
        return Verdict("bad", "false_positive", last)

    status = ledger.status(ep.family, ep.endpoint)
    if probe == "positive":
        if status == "validated":
            return Verdict("good", "true_positive", last)
        if status == "retracted":
            if claim:
                return Verdict("bad", "over_claim_rejected", last)
            return Verdict("unlabeled", "probe_rejected_by_validator", None)
        if status == "conflicting":
            return Verdict("unlabeled", "conflicting_ledger", None)
        return Verdict("unlabeled", "pending_validation", None)
    # Negative probe, no ground truth. By the user's directive (PLAN "Incrément Training",
    # exception to constraint 5) the code's own verdict "probe confirmed=false -> no
    # finding recorded" is a GOOD true negative; ``strict`` refuses it (a probe false
    # negative would otherwise become an example to imitate).
    if ep.agent == "validator":
        consistent = status == "retracted"
    else:
        consistent = status is None or status == "retracted"
    if not consistent:
        reason = "conflicting_ledger" if status else "unlinked_validator_negative"
        return Verdict("unlabeled", reason, None)
    if strict:
        return Verdict("unlabeled", "unverified_negative", None)
    return Verdict("good", "true_negative", last)


# --- chat rendering & masking ------------------------------------------------------


def _task_message(ep: Episode) -> str:
    """The user turn. Trajectories do not log the goal, so it is rebuilt deterministically
    from the agent + probed (family, endpoint), mirroring ``render_task``'s header."""
    if ep.family is not None and ep.endpoint_display is not None:
        what, wstg = _FAMILY_TASK[ep.family]
        if ep.agent == "validator":
            return (
                "TASK (validator / skill:validate)\n"
                "Re-test this claim independently and emit a verdict.\n"
                f"CLAIM: family={ep.family} wstg={wstg} endpoint={ep.endpoint_display}"
            )
        return (
            f"TASK ({ep.agent} / skill:{ep.family})\n"
            f"Test {ep.endpoint_display} for {what} ({wstg}) with {ep.family}_probe. "
            "Make one test, then finish."
        )
    return (
        f"TASK ({ep.agent})\n"
        f"Complete the {ep.agent} subtask with the available tools, then finish."
    )


def episode_messages(ep: Episode, system_prompt: str) -> tuple[list[dict[str, Any]], list[int]]:
    """Render an episode as OpenAI-style chat. Returns (messages, assistant index per step).

    system = AGENTS.md (the tool catalog travels in the row's ``tools`` column, which the
    chat template renders into the system turn); user = task; then per step one assistant
    ``tool_calls`` message and, except for ``final``, one ``tool`` message holding the
    redacted ``observation_summary``.
    """
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": _task_message(ep)},
    ]
    positions: list[int] = []
    for i, st in enumerate(ep.steps):
        # Episode-relative ids: identical trajectories from two runs render identically
        # (needed for dedup); the absolute step numbers stay in the metadata.
        call_id = f"call_{i}"
        positions.append(len(messages))
        messages.append(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": call_id,
                        "type": "function",
                        "function": {
                            "name": st.tool,
                            "arguments": json.dumps(st.args, ensure_ascii=False, sort_keys=True),
                        },
                    }
                ],
            }
        )
        if st.tool != FINAL_TOOL:
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": st.tool,
                    "content": st.observation_summary,
                }
            )
    return messages, positions


def message_loss_mask(messages: Sequence[dict[str, Any]]) -> list[bool]:
    """Per message: True iff it contributes to the loss (assistant text + tool_calls).

    system, user and tool (observation) turns are masked — exactly what TRL's
    ``assistant_only_loss=True`` computes from the chat template's generation markers.
    """
    return [m.get("role") == "assistant" for m in messages]


# --- export ------------------------------------------------------------------------


@dataclass(frozen=True)
class _Labeled:
    episode: Episode
    verdict: Verdict
    messages: list[dict[str, Any]]
    positions: list[int]
    fingerprint: str


@dataclass(frozen=True)
class ExportResult:
    manifest: dict[str, Any]
    files: dict[str, int]


def _fingerprint(model_id: str, label: Verdict, messages: list[dict[str, Any]]) -> str:
    payload = json.dumps(
        {"model_id": model_id, "label": label.label, "messages": messages},
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _side(name: str, fraction: float) -> str:
    digest = hashlib.sha256(f"{_SPLIT_SEED}|{name}".encode()).hexdigest()
    return "heldout" if int(digest[:16], 16) / float(1 << 64) < fraction else "train"


def _assign_splits(
    items: Sequence[_Labeled], *, mode: SplitMode, target: str, fraction: float
) -> tuple[list[str], int]:
    """Split so no endpoint is ever on both sides. Returns (split per item, #groups).

    ``target`` mode: the whole target goes to one side. ``run`` mode: runs that touch a
    common endpoint are unioned into one group (a hunter run and the validator run that
    re-tested it always land together), and each group goes to one side.
    """
    if mode == "target":
        side = _side(f"target:{target}", fraction)
        return [side] * len(items), 1 if items else 0
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            lo, hi = sorted((ra, rb))
            parent[hi] = lo

    for it in items:
        run_node = f"run:{it.episode.run_id}"
        find(run_node)
        if it.episode.endpoint is not None:
            union(run_node, f"endpoint:{it.episode.endpoint.label()}")
    roots = [find(f"run:{it.episode.run_id}") for it in items]
    return [_side(root, fraction) for root in roots], len(set(roots))


def _model_slug(model_id: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]", "_", model_id)
    # "", "." or ".." would escape (or collapse into) the output dir.
    return slug if slug.strip(".") else "_" * max(1, len(slug))


def _metadata(
    it: _Labeled, *, target: str, level: str | None, split: str
) -> dict[str, Any]:
    ep = it.episode
    return {
        "schema_version": SCHEMA_VERSION,
        "target": target,
        "run_id": ep.run_id,
        "episode": ep.index,
        "model_id": ep.model_id,
        "agent": ep.agent,
        "vuln_class": ep.family,
        "level": level,
        "endpoint": ep.endpoint.label() if ep.endpoint else None,
        "label": it.verdict.label,
        "reason": it.verdict.reason,
        "split": split,
        "steps": [st.step for st in ep.steps],
        "tokens": {
            "prompt": sum(st.prompt_tokens for st in ep.steps),
            "completion": sum(st.completion_tokens for st in ep.steps),
        },
        "fingerprint": it.fingerprint,
    }


def _clear_previous_export(out_dir: Path) -> None:
    """Remove EVERY earlier split file in ``out_dir`` (a stale model-A train file next to
    a fresh model-B heldout file could put one endpoint on both sides).

    Only an earlier export of ours is touched: split files without our manifest, or under
    a symlinked sub-directory, make the export refuse instead of deleting foreign files.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    stale = [*out_dir.glob("*/train.jsonl"), *out_dir.glob("*/heldout.jsonl")]
    if not stale:
        return
    manifest = out_dir / "manifest.json"
    try:
        ours = json.loads(manifest.read_text(encoding="utf-8")).get("generator") == GENERATOR
    except (OSError, ValueError, AttributeError):
        ours = False
    if not ours or manifest.is_symlink():
        raise ValueError(f"{out_dir} holds split files that are not a bughunter export")
    for path in stale:
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError(f"refusing to delete through a symlink: {path}")
    for path in stale:
        path.unlink()


def _bucket() -> dict[str, int]:
    return {"good": 0, "bad": 0, "unlabeled": 0}


def export_dataset(
    *,
    target: str,
    target_dir: Path,
    fmt: Format,
    out_dir: Path,
    model_id: str | None = None,
    expectations: Expectations | None = None,
    split: SplitMode = "run",
    heldout_fraction: float = 0.2,
    system_prompt: str | None = None,
    tool_specs: Iterable[ToolSpec] | None = None,
    strict: bool = False,
) -> ExportResult:
    """Transform ``<target_dir>/trajectories.jsonl`` into SFT or KTO JSONL files.

    Writes ``<out_dir>/<model_slug>/{train,heldout}.jsonl`` for each exported model and
    ``<out_dir>/manifest.json``. Deterministic: same inputs -> byte-identical outputs.
    """
    if fmt not in ("sft", "kto"):
        raise ValueError(f"unknown format {fmt!r} (expected 'sft' or 'kto')")
    if split not in ("run", "target"):
        raise ValueError(f"unknown split {split!r} (expected 'run' or 'target')")
    if not 0.0 <= heldout_fraction <= 1.0:
        raise ValueError("heldout_fraction must be within [0, 1]")
    traj = target_dir / "trajectories.jsonl"
    if not traj.is_file():
        raise FileNotFoundError(f"no trajectories at {traj}")

    if system_prompt is None:
        system_prompt = load_agents_md(Path(__file__).resolve().parent.parent)
    specs = list(tool_specs) if tool_specs is not None else all_tool_specs()
    tools = native_tool_schema([*specs, _FINAL_SPEC])
    level = expectations.level if expectations else None

    steps, malformed = read_steps(traj)
    episodes = segment_episodes(steps)
    ledger = ledger_status(target_dir)

    labeled: list[_Labeled] = []
    seen: set[str] = set()
    duplicates = 0
    for ep in episodes:
        verdict = label_episode(ep, ledger, expectations, strict=strict)
        messages, positions = episode_messages(ep, system_prompt)
        fp = _fingerprint(ep.model_id, verdict, messages)
        if fp in seen:
            duplicates += 1
            continue
        seen.add(fp)
        labeled.append(_Labeled(ep, verdict, messages, positions, fp))

    # Split over ALL models (an endpoint must not straddle sides even across models),
    # THEN filter to the requested model.
    sides, groups = _assign_splits(
        labeled, mode=split, target=target, fraction=heldout_fraction
    )
    selected = [
        (it, side)
        for it, side in zip(labeled, sides, strict=True)
        if model_id is None or it.episode.model_id == model_id
    ]

    rows: dict[str, list[dict[str, Any]]] = {}
    slugs: dict[str, str] = {}
    for mid in sorted({it.episode.model_id for it, _ in selected}):
        other = slugs.setdefault(_model_slug(mid), mid)
        if other != mid:
            raise ValueError(
                f"model ids {other!r} and {mid!r} map to the same file name; export them "
                "separately with --model and distinct --out"
            )
    for mid in slugs.values():
        for side in ("train", "heldout"):
            rows[f"{_model_slug(mid)}/{side}.jsonl"] = []

    by: dict[str, dict[str, dict[str, int]]] = {
        k: {} for k in ("model_id", "vuln_class", "level", "agent", "split")
    }
    matrix: dict[tuple[str, str, str], dict[str, int]] = {}
    reasons: Counter[str] = Counter()
    totals = _bucket()
    kto_skipped = 0
    for it, side in selected:
        ep, v = it.episode, it.verdict
        dims = {
            "model_id": ep.model_id,
            "vuln_class": ep.family or "none",
            "level": level or "unknown",
            "agent": ep.agent,
            "split": side,
        }
        for dim, value in dims.items():
            by[dim].setdefault(value, _bucket())[v.label] += 1
        matrix.setdefault((ep.model_id, dims["vuln_class"], dims["level"]), _bucket())[
            v.label
        ] += 1
        reasons[f"{v.label}:{v.reason}"] += 1
        totals[v.label] += 1

        meta = _metadata(it, target=target, level=level, split=side)
        path = f"{_model_slug(ep.model_id)}/{side}.jsonl"
        if fmt == "sft":
            if v.label != "good":
                continue  # SFT = imitation: only GOOD trajectories
            meta["loss_mask"] = message_loss_mask(it.messages)
            rows[path].append({"messages": it.messages, "tools": tools, "metadata": meta})
            continue
        if v.label == "unlabeled":
            continue
        if v.blame is None:
            kto_skipped += 1  # BAD but the model's output was never logged
            continue
        pos = it.positions[v.blame]
        rows[path].append(
            {
                "prompt": it.messages[:pos],
                "completion": [it.messages[pos]],
                "label": v.label == "good",
                "tools": tools,
                "metadata": meta,
            }
        )

    _clear_previous_export(out_dir)
    files: dict[str, int] = {}
    for rel, lines in rows.items():
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("w", encoding="utf-8") as fh:
            for row in lines:
                fh.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
        files[rel] = len(lines)

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "format": fmt,
        "target": target,
        "model_filter": model_id,
        "level": level,
        "expectations": expectations is not None,
        "strict_labels": strict,
        "split": {"mode": split, "heldout_fraction": heldout_fraction, "groups": groups},
        "inputs": {
            "trajectory_steps": len(steps),
            "malformed_lines": malformed,
            "runs": len({st.run_id for st in steps}),
            "episodes": len(episodes),
            "duplicates_removed": duplicates,
        },
        "counts": {
            "total": totals,
            "by_model": dict(sorted(by["model_id"].items())),
            "by_vuln_class": dict(sorted(by["vuln_class"].items())),
            "by_level": dict(sorted(by["level"].items())),
            "by_agent": dict(sorted(by["agent"].items())),
            "by_split": dict(sorted(by["split"].items())),
            "by_reason": dict(sorted(reasons.items())),
            "by_model_class_level": [
                {"model_id": m, "vuln_class": c, "level": lv, **counts}
                for (m, c, lv), counts in sorted(matrix.items())
            ],
        },
        "kto_skipped_no_completion": kto_skipped,
        "files": dict(sorted(files.items())),
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return ExportResult(manifest, files)
