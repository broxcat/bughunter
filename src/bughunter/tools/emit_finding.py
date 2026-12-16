"""emit_finding — the hunter submits a candidate finding; a NON-AI verifier re-checks it.

The agent provides the proof (a declared, machine-re-verifiable signal + the raw_ref paths
it captured this run); :func:`verify_finding_signal` (deterministic, non-AI) re-checks the
signal against those artefacts + a baseline. ACCEPT => synthesize an endpoint + hypothesis +
a DRAFT finding (``validator=None``, ``status="draft"``) for the independent ``validate``.
REFUSE => write NOTHING, return a clear reason. The hunter NEVER self-confirms. Implements
``Tool``. No network egress: this tool only reads artefacts and appends to the ledger.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final
from urllib.parse import urlsplit

from bughunter.memory.ledger import Endpoint, Evidence, Finding, Hypothesis, Memory
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from .base import RunCtx, ToolResult
from .finding_verifier import verify_finding_signal
from .safety import redact_observation_text

_SIGNAL_KINDS: Final = frozenset(
    {"marker_raw_reflection", "boolean_differential", "timing_differential"}
)
_SEVERITIES: Final = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})


def _str_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    return []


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
        signal = args.get("signal")
        if not isinstance(signal, Mapping):
            raise ValueError("emit_finding requires a 'signal' object")
        kind = signal.get("kind")
        if not isinstance(kind, str) or kind not in _SIGNAL_KINDS:
            raise ValueError(
                "emit_finding 'signal.kind' must be one of " + ", ".join(sorted(_SIGNAL_KINDS))
            )
        severity_raw = args.get("severity", "INFO")
        severity = severity_raw if severity_raw in _SEVERITIES else "INFO"
        cwe = _str_list(args.get("cwe"))
        wstg = _str_list(args.get("wstg"))
        repro_steps = _str_list(args.get("repro_steps"))
        family_raw = args.get("family", "")
        family = family_raw if isinstance(family_raw, str) else ""

        vr = verify_finding_signal(signal, ctx.raw_dir)
        if not vr.ok:
            return ToolResult(
                tool=self.name,
                summary=f"emit_finding: REFUSED — {vr.reason}",
                facts={"accepted": False, "kind": kind, "reason": vr.reason},
                raw_ref="",
                truncated=False,
            )

        primary = vr.response_ref
        split = urlsplit(url)
        ep = self._memory.add_endpoint(
            Endpoint(
                id=self._memory.new_id("ep"),
                ts="",
                method="GET",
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
        return ToolResult(
            tool=self.name,
            summary=f"emit_finding: ACCEPTED draft {f.id} [{family}] — {ev.diff}",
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
