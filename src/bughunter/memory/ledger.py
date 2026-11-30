"""Append-only JSONL ledgers for the external memory (PLAN §7).

Memory is *external* and never reloaded whole into a context. The ledgers are
append-only JSONL files; mutable state (an endpoint gaining a ``tested_for`` entry,
a hypothesis moving to ``confirmed``, a finding moving to ``validated``) is modelled
as a *new record with the same id* — readers fold by id, last record wins.

Hard rule (PLAN §9): no captured raw evidence => no finding. ``add_finding`` refuses
a finding whose evidence was not captured, or whose request/response refs are empty.

Durability (PLAN §S1.5.1): reads tolerate a torn LAST line (``durable.read_jsonl``: an
interrupted append is ignored, a corrupt middle line raises ``ValueError``); every append is
fsync-ed under the dedicated ``<target_dir>/.ledger.lock`` and repairs a torn tail first
(without ``fcntl``: no lock, so no repair — a concurrent writer could be mid-line).
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .durable import append_jsonl, ledger_lock, read_jsonl

_LOG = logging.getLogger("bughunter.memory")


class NoEvidence(ValueError):
    """Raised when a finding is persisted without captured raw evidence."""


def _iso_utc(ts: float) -> str:
    """ISO-8601 UTC with a trailing ``Z`` (never ``+00:00``)."""
    return (
        datetime.fromtimestamp(ts, tz=UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True)
class Endpoint:
    """A discovered request target (PLAN §7 ``endpoints.jsonl``)."""

    id: str
    ts: str
    method: str
    url: str
    host: str
    path: str
    params: list[dict[str, Any]] = field(default_factory=list)
    auth: bool = False
    source: str = ""
    status: int | None = None
    content_type: str = ""
    tested_for: list[str] = field(default_factory=list)
    notes: str = ""

    def to_record(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Endpoint:
        return cls(
            id=record["id"],
            ts=record["ts"],
            method=record["method"],
            url=record["url"],
            host=record["host"],
            path=record["path"],
            params=list(record.get("params", [])),
            auth=bool(record.get("auth", False)),
            source=record.get("source", ""),
            status=record.get("status"),
            content_type=record.get("content_type", ""),
            tested_for=list(record.get("tested_for", [])),
            notes=record.get("notes", ""),
        )


@dataclass(frozen=True)
class Hypothesis:
    """A vulnerability hypothesis against an endpoint (PLAN §7 ``hypotheses.jsonl``)."""

    id: str
    ts: str
    endpoint_id: str
    family: str
    wstg: list[str] = field(default_factory=list)
    state: str = "open"
    rationale: str = ""
    reject_reason: str | None = None
    skill: str = ""
    agent: str = ""
    model_id: str = ""

    def to_record(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Hypothesis:
        return cls(
            id=record["id"],
            ts=record["ts"],
            endpoint_id=record["endpoint_id"],
            family=record["family"],
            wstg=list(record.get("wstg", [])),
            state=record.get("state", "open"),
            rationale=record.get("rationale", ""),
            reject_reason=record.get("reject_reason"),
            skill=record.get("skill", ""),
            agent=record.get("agent", ""),
            model_id=record.get("model_id", ""),
        )


@dataclass(frozen=True)
class Evidence:
    """Captured raw evidence refs + a deterministic diff (PLAN §7/§9)."""

    request_ref: str
    response_ref: str
    diff: str = ""
    captured: bool = False

    def to_record(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Evidence:
        return cls(
            request_ref=record.get("request_ref", ""),
            response_ref=record.get("response_ref", ""),
            diff=record.get("diff", ""),
            captured=bool(record.get("captured", False)),
        )


@dataclass(frozen=True)
class ValidatorVerdict:
    """Independent validator outcome (PLAN §9)."""

    verdict: str
    independent: bool
    model_id: str
    evidence_ref: str

    def to_record(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> ValidatorVerdict:
        return cls(
            verdict=record["verdict"],
            independent=bool(record.get("independent", False)),
            model_id=record.get("model_id", ""),
            evidence_ref=record.get("evidence_ref", ""),
        )


@dataclass(frozen=True)
class Finding:
    """A validated/draft finding (PLAN §7 ``findings.jsonl``)."""

    id: str
    ts: str
    hypothesis_id: str
    title: str
    severity: str
    cwe: list[str]
    wstg: list[str]
    repro_steps: list[str]
    evidence: Evidence
    validator: ValidatorVerdict | None
    status: str

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "hypothesis_id": self.hypothesis_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": list(self.cwe),
            "wstg": list(self.wstg),
            "repro_steps": list(self.repro_steps),
            "evidence": self.evidence.to_record(),
            "validator": self.validator.to_record() if self.validator else None,
            "status": self.status,
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Finding:
        validator_raw = record.get("validator")
        return cls(
            id=record["id"],
            ts=record["ts"],
            hypothesis_id=record["hypothesis_id"],
            title=record["title"],
            severity=record["severity"],
            cwe=list(record.get("cwe", [])),
            wstg=list(record.get("wstg", [])),
            repro_steps=list(record.get("repro_steps", [])),
            evidence=Evidence.from_record(record["evidence"]),
            validator=(
                ValidatorVerdict.from_record(validator_raw)
                if validator_raw
                else None
            ),
            status=record["status"],
        )


def _fold_last_wins(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fold append-only records by ``id``; the last occurrence wins."""
    folded: dict[str, dict[str, Any]] = {}
    for record in records:
        folded[record["id"]] = record
    return list(folded.values())


class Memory:
    """Append-only JSONL facade over the ledgers in a target directory."""

    def __init__(
        self,
        target_dir: Path,
        *,
        clock: Callable[[], float] = time.time,
        rotate_max_bytes: int = 0,
        rotate_backups: int = 3,
    ) -> None:
        self._dir = Path(target_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        # 0 disables size-triggered compaction (the default; tests opt in explicitly).
        self._rotate_max_bytes = rotate_max_bytes
        self._rotate_backups = rotate_backups
        self.endpoints_path = self._dir / "endpoints.jsonl"
        self.hypotheses_path = self._dir / "hypotheses.jsonl"
        self.findings_path = self._dir / "findings.jsonl"

    # -- ids & timestamps --------------------------------------------------

    def now_iso(self) -> str:
        return _iso_utc(self._clock())

    def new_id(self, prefix: str) -> str:
        """A unique, lexicographically sortable id: ``<prefix>_<time><rand>``."""
        micros = int(self._clock() * 1_000_000)
        return f"{prefix}_{micros:016x}{uuid.uuid4().hex[:8]}"

    # -- low-level io ------------------------------------------------------

    def _append(self, path: Path, record: dict[str, Any]) -> None:
        # ONE ledger lock per append, also held for the compaction it may trigger. Without
        # fcntl (held=False) the tail is never repaired: truncating without the lock could
        # cut a concurrent writer's line.
        with ledger_lock(self._dir) as held:
            result = append_jsonl(path, record, repair=held)
            if result != "clean":
                _LOG.warning("%s: interrupted append repaired (%s)", path.name, result)
            if self._rotate_max_bytes and path.stat().st_size >= self._rotate_max_bytes:
                # Correctness-preserving: folds superseded records only (last-wins), so the
                # current state is unchanged. See memory/rotation.py.
                from .rotation import compact_ledger

                compact_ledger(path, backups=self._rotate_backups)

    def compact(self) -> dict[str, Any]:
        """Fold every ledger now (manual maintenance). Returns per-ledger drop counts."""
        from .rotation import compact_ledger

        out: dict[str, Any] = {}
        for path in (self.endpoints_path, self.hypotheses_path, self.findings_path):
            with ledger_lock(self._dir):
                res = compact_ledger(path, backups=self._rotate_backups)
            out[path.name] = res.dropped
        return out

    def _read(self, path: Path) -> list[dict[str, Any]]:
        return read_jsonl(path)

    def _stamp(self, ts: str) -> str:
        return ts if ts else self.now_iso()

    # -- endpoints ---------------------------------------------------------

    def add_endpoint(self, ep: Endpoint) -> Endpoint:
        ep = replace(ep, ts=self._stamp(ep.ts))
        self._append(self.endpoints_path, ep.to_record())
        return ep

    def endpoints(self) -> list[Endpoint]:
        folded = _fold_last_wins(self._read(self.endpoints_path))
        return [Endpoint.from_record(r) for r in folded]

    # -- hypotheses --------------------------------------------------------

    def add_hypothesis(self, h: Hypothesis) -> Hypothesis:
        h = replace(h, ts=self._stamp(h.ts))
        self._append(self.hypotheses_path, h.to_record())
        return h

    def hypotheses(self) -> list[Hypothesis]:
        folded = _fold_last_wins(self._read(self.hypotheses_path))
        return [Hypothesis.from_record(r) for r in folded]

    # -- findings ----------------------------------------------------------

    def add_finding(self, f: Finding) -> Finding:
        """Persist a finding. Refuses one without captured raw evidence (PLAN §9)."""
        ev = f.evidence
        if not ev.captured or not ev.request_ref or not ev.response_ref:
            raise NoEvidence(
                "no captured evidence => no finding: "
                "evidence.captured must be true with non-empty request_ref/response_ref"
            )
        f = replace(f, ts=self._stamp(f.ts))
        self._append(self.findings_path, f.to_record())
        return f

    def findings(self) -> list[Finding]:
        folded = _fold_last_wins(self._read(self.findings_path))
        return [Finding.from_record(r) for r in folded]
