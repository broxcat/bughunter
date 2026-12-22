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

Idempotence (PLAN §BH25, §BH25.13): ``add_finding`` writes a re-emitted concrete instance
(same origin, class, concrete path and method) under the existing finding id (an append, never
a rewrite), so a re-run adds no duplicate finding.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import unquote, urlsplit

from .durable import append_jsonl, ledger_lock, read_jsonl
from .replay import ReplayProof, proven_location, proven_param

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
class SignalVerdict:
    """VA1: attribution of a model signal, judged on the requests as SENT, before any scrub.
    Holds no target or model text: two flags and two fixed labels."""

    attributable: bool
    comparable: bool
    marker_source: str  # "input" | "coincidental" | "" (not established: never persisted)
    reason: str         # one of the fixed labels of tools/proof.py

    @property
    def accepted(self) -> bool:
        return self.attributable and self.comparable and self.marker_source == "input"

    def to_record(self) -> dict[str, Any]:
        return {"attributable": self.attributable, "comparable": self.comparable,
                "marker_source": self.marker_source, "reason": self.reason}

    @classmethod
    def from_record(cls, record: object) -> SignalVerdict | None:
        """TOLERANT: a malformed record => ``None``; a flag is True only when ``is True``."""
        if not isinstance(record, dict):
            return None
        source, reason = record.get("marker_source"), record.get("reason")
        if source not in ("input", "coincidental", "") or not isinstance(reason, str):
            return None
        return cls(record.get("attributable") is True, record.get("comparable") is True,
                   source, reason)


@dataclass(frozen=True)
class Evidence:
    """Captured raw evidence refs + a deterministic diff (PLAN §7/§9)."""

    request_ref: str
    response_ref: str
    diff: str = ""
    captured: bool = False
    replay: ReplayProof | None = None  # RE1: omitted from the record when None
    verifier: SignalVerdict | None = None  # VA1: model path only, omitted when None

    def to_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "request_ref": self.request_ref, "response_ref": self.response_ref,
            "diff": self.diff, "captured": self.captured,
        }
        if self.replay is not None:
            record["replay"] = self.replay.to_record()
        if self.verifier is not None:
            record["verifier"] = self.verifier.to_record()
        return record

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Evidence:
        return cls(
            request_ref=record.get("request_ref", ""),
            response_ref=record.get("response_ref", ""),
            diff=record.get("diff", ""),
            captured=bool(record.get("captured", False)),
            replay=ReplayProof.from_record(record.get("replay")),
            verifier=SignalVerdict.from_record(record.get("verifier")),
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


FINDING_SCHEMA: Final = "bughunter/finding@2"  # v1 = implicit (a record without "schema")


@dataclass(frozen=True)
class Finding:
    """A validated/draft finding (PLAN §7 ``findings.jsonl``).

    BH24 (PLAN §BH24.3): ``origin`` / ``dedup_key`` are computed by ``Memory.add_finding`` at
    emission (never by a caller). A finding without them serialises to the 11 v1 keys, byte
    for byte; with either one set, the record also carries ``"schema": FINDING_SCHEMA``.
    """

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
    origin: str | None = None  # BH24: "scheme://host[:port]" of the target (§BH24.4.1)
    dedup_key: str | None = None  # BH24: host-free class key "bh24:<24 hex>" (§BH24.4.2)

    def to_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {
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
        if self.origin is not None or self.dedup_key is not None:
            record["schema"] = FINDING_SCHEMA
            record["origin"] = self.origin
            record["dedup_key"] = self.dedup_key
        return record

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
            origin=_opt_str(record.get("origin")),
            dedup_key=_opt_str(record.get("dedup_key")),
        )


# === BH24 (PLAN §BH24.4): origin + host-free dedup_key — pure, TOTAL functions ==============
#
# dedup_key = "bh24:" + sha256(canonical JSON ["bh24", 1, "key", family, templated_path,
#             param, signal])[:24]. The host, scheme, port, query and finding id are NOT in it:
# the same class on two mirrors yields the same key. Any future change of the algorithm MUST
# change DEDUP_KEY_PREFIX / DEDUP_KEY_VERSION (a stored key in another format is recomputed).

DEDUP_KEY_PREFIX: Final = "bh24:"
DEDUP_KEY_VERSION: Final = 1
ID_PLACEHOLDER: Final = "{id}"
_DEFAULT_PORTS: Final = {"http": 80, "https": 443}
_DEDUP_KEY_RE: Final = re.compile(r"bh24:[0-9a-f]{24}")
_PARAM_RE: Final = re.compile(r"\s\[([^\[\]]{1,256})\]\s*$")
_SIGNAL_RE: Final = re.compile(r"\b(boolean|error|timing) signal\b")
_DIFF_SIGNAL_KINDS: Final = ("marker_raw_reflection", "boolean_differential", "timing_differential")
_UUID_RE: Final = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX_RE: Final = re.compile(r"[0-9a-f]{8,}")
_TEMPLATE_RE: Final = re.compile(r"\{[^{}/]*\}")


@dataclass(frozen=True)
class FindingIdentity:
    """The BH24 identity of a finding: its origin (``None`` = unresolvable) and class key."""

    origin: str | None
    dedup_key: str


def _str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _opt_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def finding_origin(url: object) -> str | None:
    """RFC 6454 serialisation of ``url``: ``scheme://host`` or ``scheme://host:port``.

    Only http/https; the host is lower-cased (IPv6 rendered ``[addr]``); the default port
    (http 80, https 443) is omitted, any other one kept; an invalid port => ``None``.
    """
    if not isinstance(url, str):
        return None
    try:
        split = urlsplit(url)
        scheme = split.scheme.lower()
        host = split.hostname
        port = split.port
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    shown = f"[{host}]" if ":" in host else host
    if port is None or port == _DEFAULT_PORTS[scheme]:
        return f"{scheme}://{shown}"
    return f"{scheme}://{shown}:{port}"


def _path_segment(segment: str) -> str:
    """One lower-cased path segment, templated (``""`` = dropped)."""
    segment = segment.split(";", 1)[0]
    if not segment:
        return ""
    if (
        (segment.isascii() and segment.isdigit())
        or _UUID_RE.fullmatch(segment)
        or _TEMPLATE_RE.fullmatch(segment)
        or (_HEX_RE.fullmatch(segment) and any(c.isdigit() for c in segment))
    ):
        return ID_PLACEHOLDER
    return segment


def templated_path(path: object) -> str:
    """``/Users/42/Orders/7/`` => ``/users/{id}/orders/{id}`` (PLAN §BH24.4.2(2))."""
    raw = _str(path).split("?", 1)[0].split("#", 1)[0].lower()
    segments = [s for s in (_path_segment(seg) for seg in raw.split("/")) if s]
    return "/" + "/".join(segments)


def title_param(title: object) -> str:
    """The injected parameter: the trailing `` [param]`` of the title, else ``""``."""
    match = _PARAM_RE.search(_str(title))
    return match.group(1).strip() if match else ""


def _unprovable_path(ep_source: object, path: str) -> bool:
    """RE1: ``emit_finding`` masked the path: two such paths may be two resources."""
    return ep_source == "emit_finding" and "[REDACTED" in unquote(path)


def identity_param(title: object, replay: ReplayProof | None) -> str:
    """RE1: the PROVEN param of a model finding wins over the free title; else the title."""
    return proven_param(replay) or title_param(title)


def _endpoint_param_location(params: object, param: str) -> str:
    """BH61 (§BH61.3(c)): the ``in`` recorded on ``params`` for the item named ``param``.

    ``""`` when ``param`` is empty, ``params`` is not a list of name/``in`` dicts, or no item
    matches. READ-ONLY: it only consults the auto-seeded endpoint's own stored param."""
    if not param or not isinstance(params, list):
        return ""
    for item in params:
        if not isinstance(item, dict) or item.get("name") != param:
            continue
        loc = item.get("in")
        if isinstance(loc, str) and loc:
            return loc
    return ""


def signal_type(title: object, repro_steps: object, diff: object) -> str:
    """The signal type, from a CLOSED rule set over persisted fields (PLAN §BH24.4.2(4))."""
    stripped = _str(diff).lstrip()
    kind = next((k for k in _DIFF_SIGNAL_KINDS if stripped.startswith(k + ":")), "")
    if not kind and isinstance(repro_steps, list) and repro_steps:
        match = _SIGNAL_RE.search(_str(repro_steps[0]))
        kind = match.group(1) if match else ""
    if _str(title).lstrip().lower().startswith("second-order "):
        return "second_order:" + kind
    return kind


def family_token(family: object, cwe: object) -> str:
    """The normalised hypothesis family, else a sorted ``cwe:`` fallback, else ``""``."""
    token = _str(family).strip().lower().replace("-", "_")
    if token:
        return token
    items = cwe if isinstance(cwe, list) else []
    cwes = sorted({c.strip().upper() for c in items if isinstance(c, str) and c.strip()})
    return "cwe:" + "+".join(cwes) if cwes else ""


def _key_hash(parts: list[str]) -> str:
    payload = json.dumps(["bh24", DEDUP_KEY_VERSION, *parts], ensure_ascii=True,
                         separators=(",", ":"))
    return DEDUP_KEY_PREFIX + hashlib.sha256(payload.encode("ascii")).hexdigest()[:24]


def dedup_key_of(family: str, path: str, param: str, signal: str) -> str:
    return _key_hash(["key", family, path, param, signal])


def solo_dedup_key(finding_id: object) -> str:
    """A key that merges with nothing (insufficient data: never a merge without proof)."""
    return _key_hash(["solo", str(finding_id)])


def is_dedup_key(value: object) -> bool:
    return isinstance(value, str) and _DEDUP_KEY_RE.fullmatch(value) is not None


def derive_identity(f: Finding, hyp: Hypothesis | None, ep: Endpoint | None) -> FindingIdentity:
    """THE single derivation (emission AND read). Solo when hyp/ep missing or mismatched;
    else origin = finding_origin(ep.url) and the key of PLAN §BH24.4.2 (1)-(5)."""
    if hyp is None or ep is None or hyp.endpoint_id != ep.id:
        return FindingIdentity(origin=None, dedup_key=solo_dedup_key(f.id))
    url = _str(ep.url)
    try:
        raw = urlsplit(url).path
    except ValueError:
        raw = ""
    if not raw:
        raw = _str(ep.path)
    if _unprovable_path(ep.source, raw):
        return FindingIdentity(origin=finding_origin(url), dedup_key=solo_dedup_key(f.id))
    evidence = f.evidence
    key = dedup_key_of(
        family_token(hyp.family, f.cwe),
        templated_path(raw),
        identity_param(f.title, getattr(evidence, "replay", None)),
        signal_type(f.title, f.repro_steps, getattr(evidence, "diff", "")),
    )
    return FindingIdentity(origin=finding_origin(url), dedup_key=key)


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
            self._append_locked(path, record, held)

    def _append_locked(self, path: Path, record: dict[str, Any], held: bool) -> None:
        # The body of ``_append``; MUST be called with ``ledger_lock`` held (BH25: shared by
        # ``add_finding`` so its lookup and its append take ONE lock — it is not re-entrant).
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
        """Persist a finding. Refuses one without captured raw evidence (PLAN §9).

        BH24 (PLAN §BH24.5): a finding without ``dedup_key`` gets its ``origin`` /
        ``dedup_key`` here (the single write point); fail-soft — never a new exception.
        BH25 (PLAN §BH25.3): an EMISSION (new id, draft, no verdict, resolved origin, non-solo
        key) of a class already in the ledger for the SAME origin is written under that
        record's id (an append, last-wins) and the written finding is returned.
        BH25.1 (PLAN §BH25.14): only when that record is the SAME concrete instance too.
        """
        ev = f.evidence
        if not ev.captured or not ev.request_ref or not ev.response_ref:
            raise NoEvidence(
                "no captured evidence => no finding: "
                "evidence.captured must be true with non-empty request_ref/response_ref"
            )
        if f.dedup_key is None:
            ident = self._finding_identity(f)
            f = replace(f, origin=ident.origin, dedup_key=ident.dedup_key)
        f = replace(f, ts=self._stamp(f.ts))
        # Eligibility is decided WITHOUT any read: a transition by id never reads the ledger.
        mergeable = (
            f.status == "draft"
            and f.validator is None
            and isinstance(f.origin, str)
            and bool(f.origin)
            and is_dedup_key(f.dedup_key)
            and f.dedup_key != solo_dedup_key(f.id)
        )
        with ledger_lock(self._dir) as held:
            if mergeable:
                target = self._idempotent_target(f)
                if isinstance(target, Finding):
                    return target  # RE1: a validated finding is left INTACT, nothing written
                if target is not None:
                    f = replace(f, id=target)
            self._append_locked(self.findings_path, f.to_record(), held)
        return f

    def _idempotent_target(self, f: Finding) -> str | Finding | None:
        """PLAN §BH25.3 step 5, §BH25.14: the id an eligible emission is written under, else
        ``None``.

        Called with ``ledger_lock`` held. Folded state (last line per id): ``None`` when
        ``f.id`` is already present (a plain update); else, among the PRE-candidates (same
        stored ``origin`` AND current-format, non-solo ``dedup_key``), the one of the SAME
        concrete instance (``_instance_of``) whose last line is the latest. The hypothesis /
        endpoint ledgers are read only when a pre-candidate exists. The target's status never
        filters. Any read / decode error => ``None`` (never raises).
        """
        try:
            last: dict[str, tuple[int, dict[str, Any]]] = {}
            for index, record in enumerate(self._read(self.findings_path)):
                rid = record.get("id")
                if isinstance(rid, str):
                    last[rid] = (index, record)
            if f.id in last:
                return None
            pre: list[tuple[int, str, dict[str, Any]]] = []
            for rid, (index, record) in last.items():
                key = record.get("dedup_key")
                if (
                    record.get("origin") == f.origin
                    and key == f.dedup_key
                    and is_dedup_key(key)
                    and key != solo_dedup_key(rid)
                ):
                    pre.append((index, rid, record))
            if not pre:
                return None
            hyps = self._last_by_id(self.hypotheses_path)
            eps = self._last_by_id(self.endpoints_path)
            mine = self._instance_of(f.hypothesis_id, f.title, f.evidence.replay, hyps, eps)
            if mine is None:
                return None
            same: list[tuple[int, str, dict[str, Any]]] = []
            for index, rid, record in pre:
                ev = record.get("evidence")
                theirs = self._instance_of(
                    record.get("hypothesis_id"), record.get("title"),
                    ReplayProof.from_record(ev.get("replay")) if isinstance(ev, dict) else None,
                    hyps, eps)
                if theirs == mine:
                    same.append((index, rid, record))
            same.sort(key=lambda c: c[0])
            if not same:
                return None
            if same[-1][2].get("status") == "validated" and self._is_model_path(
                    f.hypothesis_id, hyps, eps):
                return Finding.from_record(same[-1][2])
            if f.evidence.replay is None or not f.evidence.replay.replayable:
                same = [c for c in same if c[2].get("status") != "validated"]
            return same[-1][1] if same else None
        except (ValueError, OSError, KeyError, TypeError, AttributeError):
            return None

    def _last_by_id(self, path: Path) -> dict[str, dict[str, Any]]:
        """``self._read(path)`` folded to the LAST record per str id (non-str ids skipped)."""
        last: dict[str, dict[str, Any]] = {}
        for record in self._read(path):
            rid = record.get("id")
            if isinstance(rid, str):
                last[rid] = record
        return last

    @staticmethod
    def _is_model_path(hyp_id: str, hyps: dict[str, dict[str, Any]],
                       eps: dict[str, dict[str, Any]]) -> bool:
        ep = eps.get(str(hyps.get(hyp_id, {}).get("endpoint_id")), {})
        return ep.get("source") == "emit_finding"

    @staticmethod
    def _instance_of(hyp_id: object, title: object, replay: ReplayProof | None,
                     hyps: dict[str, dict[str, Any]],
                     eps: dict[str, dict[str, Any]]) -> tuple[str, ...] | None:
        """PLAN §BH25.13 ``I(hyp_id, title)``: the concrete instance ``(path, method, param,
        location)`` (RE1) via the hypothesis -> endpoint (last records), EXACT (no case /
        template / slash folding; query and fragment dropped); ``None`` = not provable (a missing
        hypothesis / endpoint, an empty or non-str method, a model-path emission without
        `` [param]`` nor proven param, or with a masked path) => never merged."""
        hyp = hyps.get(hyp_id) if isinstance(hyp_id, str) else None
        ep_id = hyp.get("endpoint_id") if hyp is not None else None
        ep = eps.get(ep_id) if isinstance(ep_id, str) else None
        if ep is None:
            return None
        method = ep.get("method")
        if not isinstance(method, str) or not method:
            return None
        param = identity_param(title, replay)
        if param == "" and ep.get("source") == "emit_finding":
            return None
        try:
            raw = urlsplit(_str(ep.get("url"))).path
        except ValueError:
            raw = ""
        if not raw:
            raw = _str(ep.get("path"))
        path = raw.split("?", 1)[0].split("#", 1)[0]
        if _unprovable_path(ep.get("source"), path):
            return None
        # BH61 (PLAN §BH61.3(c)): the 4th component is the LOCATION. A model finding has a
        # non-empty ``proven_location`` so the ``auto:`` fallback is never consulted (nor for
        # ``source == "emit_finding"``). For a POST probe finding ``proven_location`` is ``""``
        # (PROBE_KINDS carry no proven param), so an auto-seeded probe's location is read off
        # the endpoint's own param as ``auto:<in>`` (disjoint namespace from the model
        # query/form/json values) — a form (POST urlencoded) and a body (POST JSON) variant of
        # the SAME param no longer collide. GET short-circuits to ``""`` (unchanged). The key is
        # NEVER serialised, so existing data (no POST probe body today) ripples nowhere.
        location = ""
        if method != "GET":
            location = proven_location(replay)
            if not location and str(ep.get("source", "")).endswith("_autohunt"):
                loc = _endpoint_param_location(ep.get("params"), param)
                if loc:
                    location = "auto:" + loc
        return path, method, param, location

    def _finding_identity(self, f: Finding) -> FindingIdentity:
        """``derive_identity`` over the hypothesis / endpoint ledgers (last record wins);
        any read / decode error => both unknown => a SOLO key (never raises)."""
        hyp: Hypothesis | None = None
        ep: Endpoint | None = None
        try:
            hyp_record: dict[str, Any] | None = None
            for record in self._read(self.hypotheses_path):
                if record.get("id") == f.hypothesis_id:
                    hyp_record = record
            if hyp_record is not None:
                hyp = Hypothesis.from_record(hyp_record)
                ep_record: dict[str, Any] | None = None
                for record in self._read(self.endpoints_path):
                    if record.get("id") == hyp.endpoint_id:
                        ep_record = record
                if ep_record is not None:
                    ep = Endpoint.from_record(ep_record)
        except (ValueError, OSError, KeyError, TypeError, AttributeError):
            hyp, ep = None, None
        return derive_identity(f, hyp, ep)

    def findings(self) -> list[Finding]:
        folded = _fold_last_wins(self._read(self.findings_path))
        return [Finding.from_record(r) for r in folded]
