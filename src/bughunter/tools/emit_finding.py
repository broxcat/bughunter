"""emit_finding — the hunter submits a candidate finding; a NON-AI verifier re-checks it.

The agent provides the proof (a declared, machine-re-verifiable signal + the raw_ref paths
it captured this run); :func:`verify_finding_signal` (deterministic, non-AI) re-checks the
signal against those artefacts + a baseline; then :func:`signal_verdict` (VA1, every method)
checks on the requests as SENT, before the scrub, that only the injected input explains it. That
verdict is stored in the evidence. ACCEPT => synthesize an endpoint + hypothesis +
a DRAFT finding (``validator=None``, ``status="draft"``) for the independent ``validate``.
REFUSE => write NOTHING, return a clear reason. The hunter NEVER self-confirms. Implements
``Tool``. No network egress: this tool only reads artefacts and appends to the ledger.

S19-FIX-EVIDENCE-HANDLE (PLAN v1.78.1): ``signal`` is accepted as an object OR its JSON string
(same input => same result). Each ref of the declared kind is an ``evidence_ref`` handle
(``raw/<tool>/<file>``, printed on the FIRST line of http_fetch / http_probe output); it is mapped
under ``ctx.raw_dir`` on a COPY of the signal, then the UNCHANGED verifier decides (its
resolve-under-raw_dir guard stays the authority: this module may only ADD refusals). Contract
failures about ``signal`` are REFUSED results carrying the full guidance (an exception message
would be truncated before it reaches the agent), never a ledger write.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from bughunter.memory.ledger import (
    Endpoint,
    Evidence,
    Finding,
    Hypothesis,
    Memory,
    finding_origin,
)
from bughunter.memory.replay import ReplayProof
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from .base import RunCtx, ToolResult
from .finding_verifier import request_method, verify_finding_signal
from .proof import masked_url, model_proof, sensitive_url, signal_verdict
from .safety import redact_observation_text

_SIGNAL_KINDS: Final = frozenset(
    {"marker_raw_reflection", "boolean_differential", "timing_differential"}
)
_SEVERITIES: Final = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})

# The ref fields of each signal kind (mapped under raw_dir) and its full required field list.
_REF_FIELDS: Final[Mapping[str, tuple[str, ...]]] = {
    "marker_raw_reflection": ("response_ref", "baseline_ref"),
    "boolean_differential": ("true_ref", "false_ref", "true_ref_2", "false_ref_2"),
    "timing_differential": ("slow_ref", "fast_ref", "slow_ref_2", "fast_ref_2"),
}
_REQUIRED_FIELDS: Final[Mapping[str, tuple[str, ...]]] = {
    "marker_raw_reflection": ("kind", "marker", "response_ref", "baseline_ref"),
    "boolean_differential": ("kind", "true_ref", "false_ref", "true_ref_2", "false_ref_2"),
    "timing_differential": (
        "kind", "slow_ref", "fast_ref", "slow_ref_2", "fast_ref_2", "min_delta_ms",
    ),
}
_HANDLE_PREFIX: Final = "raw/"
# Agent-facing guidance (no literal URL in it: the observation net would rewrite one).
REF_HINT: Final = (
    "refs must be evidence_ref handles returned by a previous http_fetch (or http_probe) in "
    "this run, e.g. raw/http_fetch/<file>.http (first line of that tool's output), NOT URLs"
)
FIELDS_HINT: Final = "required fields per kind: " + "; ".join(
    f"{kind} = {', '.join(fields)}" for kind, fields in _REQUIRED_FIELDS.items()
)
SIGNAL_HINT: Final = (
    "'signal' must be an object (or its JSON string) with a 'kind' in "
    + ", ".join(sorted(_SIGNAL_KINDS))
)


def _str_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    return []


def _parse_signal(value: object) -> tuple[dict[str, object] | None, str]:
    """``signal`` as given (object or JSON string) -> a fresh dict COPY, or ``None`` + reason."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None, f"'signal' is not valid JSON; {SIGNAL_HINT}; {FIELDS_HINT}; {REF_HINT}"
    if not isinstance(value, Mapping):
        return None, f"{SIGNAL_HINT}; {FIELDS_HINT}; {REF_HINT}"
    return {str(k): v for k, v in value.items()}, ""


def _map_ref(ref: str, raw_dir: Path) -> str:
    """``raw/<rest>`` -> ``raw_dir/<rest>``; other relative -> ``raw_dir/<ref>``; absolute ->
    unchanged. NO containment decision here: the verifier's resolve guard is the authority."""
    if Path(ref).is_absolute():
        return ref
    if ref.startswith(_HANDLE_PREFIX):
        return str(raw_dir / ref[len(_HANDLE_PREFIX):])
    return str(raw_dir / ref)


def _normalize_signal(
    signal: dict[str, object], raw_dir: Path
) -> tuple[dict[str, object] | None, str]:
    """Check the kind + required fields, map every ref of the kind under ``raw_dir`` (on the
    COPY). ``None`` + an explicit, full-guidance reason on any contract failure."""
    kind = signal.get("kind")
    if not isinstance(kind, str) or kind not in _SIGNAL_KINDS:
        return None, f"unknown or missing signal kind; {SIGNAL_HINT}; {FIELDS_HINT}; {REF_HINT}"
    missing = [f for f in _REQUIRED_FIELDS[kind] if f not in signal]
    if missing:
        return None, (
            f"{kind} signal is missing {', '.join(missing)}; {FIELDS_HINT}; {REF_HINT}"
        )
    for field in _REF_FIELDS[kind]:
        ref = signal[field]
        if not isinstance(ref, str) or not ref.strip():
            return None, f"{field} must be a non-empty string; {REF_HINT}"
        if "://" in ref:
            return None, f"{field} is a URL; {REF_HINT}"
        signal[field] = _map_ref(ref, raw_dir)
    return signal, ""


def _proven_url(declared: str, proof: ReplayProof) -> str:
    """The declared URL when the proof request hit that very (origin, path); else the URL really
    requested (no query): the finding is recorded where its proof is."""
    tested = next((r for r in proof.steps if r.role in ("test", "true", "slow")), None)
    safe = masked_url(declared) if sensitive_url(declared) else declared
    if tested is None:
        return safe
    t = urlsplit(tested.url)  # scrubbed by build_proof: always parsable
    try:
        same = (finding_origin(declared) == finding_origin(tested.url)
                and (urlsplit(declared).path or "/") == (t.path or "/"))
    except ValueError:
        same = False
    return safe if same or not t.netloc else f"{t.scheme}://{t.netloc}{t.path}"


class EmitFinding:
    """Submit a candidate finding; a deterministic verifier decides ACCEPT (draft) or REFUSE."""

    name = "emit_finding"
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, memory: Memory) -> None:
        self._memory = memory

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # no network egress: emit_finding only reads artefacts and writes the ledger
        title = args.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("emit_finding requires a non-empty 'title' argument")
        url = args.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("emit_finding requires a non-empty 'url' argument")
        parsed, reason = _parse_signal(args.get("signal"))
        signal = None
        if parsed is not None:
            signal, reason = _normalize_signal(parsed, ctx.raw_dir)
        if signal is None:
            kind_raw = parsed.get("kind") if parsed is not None else None
            return self._refused(kind_raw if isinstance(kind_raw, str) else "", reason)
        kind = str(signal["kind"])
        severity_raw = args.get("severity", "INFO")
        severity = severity_raw if severity_raw in _SEVERITIES else "INFO"
        cwe = _str_list(args.get("cwe"))
        wstg = _str_list(args.get("wstg"))
        repro_steps = _str_list(args.get("repro_steps"))
        family_raw = args.get("family", "")
        family = family_raw if isinstance(family_raw, str) else ""

        vr = verify_finding_signal(signal, ctx.raw_dir)
        if not vr.ok:
            # A ref that did not resolve under raw_dir (the verifier's only "raw_dir" reasons):
            # the verifier's reason stays the PREFIX, the handle hint is appended.
            hint = f"; {REF_HINT}" if "raw_dir" in vr.reason else ""
            return self._refused(kind, vr.reason + hint)
        verdict = signal_verdict(signal, ctx)
        if not verdict.accepted:
            return self._refused(kind, verdict.reason)

        primary = vr.response_ref
        proof = model_proof(signal, ctx)
        url = _proven_url(url, proof)
        split = urlsplit(url)
        ep = self._memory.add_endpoint(
            Endpoint(
                id=self._memory.new_id("ep"),
                ts="",
                method=request_method(Path(primary)),
                url=url,
                host=split.hostname or "",
                path=split.path or "",
                source="emit_finding",
            )
        )
        h = self._memory.add_hypothesis(
            Hypothesis(
                id=self._memory.new_id("hyp"),
                ts="",
                endpoint_id=ep.id,
                family=family,
                wstg=list(wstg),
                state="open",
                rationale=redact_observation_text(vr.diff),
                agent="hunter",
                model_id="",
            )
        )
        ev = Evidence(
            request_ref=primary,
            response_ref=primary,
            diff=redact_observation_text(vr.diff),
            captured=True,
            replay=proof,
            verifier=verdict,
        )
        f = self._memory.add_finding(
            Finding(
                id=self._memory.new_id("find"),
                ts="",
                hypothesis_id=h.id,
                title=redact_observation_text(title),
                severity=severity,
                cwe=list(cwe),
                wstg=list(wstg),
                repro_steps=[redact_observation_text(s) for s in repro_steps],
                evidence=ev,
                validator=None,
                status="draft",
            )
        )
        if f.status != "draft":
            return ToolResult(
                tool=self.name,
                summary=(f"emit_finding: signal verified, but finding {f.id} is ALREADY "
                         f"{f.status}: it was left unchanged and no draft was recorded"),
                facts={"accepted": True, "already": f.status, "finding_id": f.id,
                       "hypothesis_id": f.hypothesis_id, "kind": kind, "diff": ev.diff},
                raw_ref=primary,
                truncated=False,
            )
        replay_note = "replayable" if proof.replayable else f"not replayable: {proof.reason}"
        return ToolResult(
            tool=self.name,
            summary=f"emit_finding: ACCEPTED draft {f.id} [{family}] — {ev.diff} "
                    f"(proof {replay_note})",
            facts={
                "accepted": True,
                "finding_id": f.id,
                "hypothesis_id": h.id,
                "endpoint_id": ep.id,
                "kind": kind,
                "diff": ev.diff,
            },
            raw_ref=primary,
            truncated=False,
        )

    def _refused(self, kind: str, reason: str) -> ToolResult:
        """REFUSE: nothing written; the full reason reaches the agent (no exception excerpt)."""
        return ToolResult(
            tool=self.name,
            summary=f"emit_finding: REFUSED — {reason}",
            facts={"accepted": False, "kind": kind, "reason": reason},
            raw_ref="",
            truncated=False,
        )
