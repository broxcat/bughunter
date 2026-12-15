"""Emitters of escalation records (PLAN §S18.5, §S18B.3–§S18B.5).

Tranche 1: the hosts of the candidate leads the routing dropped as out of scope
(``SCOPE_AMBIGUOUS_ASSET``, ``bughunter notebook``). Tranche 2 (S18-B), the auto pass of
``bughunter hunt`` / ``validate`` (``cli._emit_auto_escalations``): a transport-unreachable
origin (``ACCESS_ENV_OR_SECRET_MISSING``), an idor lead without a second test account
(``AUTH_SECOND_ACCOUNT_NEEDED``), an advisory ``business-logic`` lead of medium / high
confidence (``LOGIC_INTENDED_BEHAVIOR_UNCLEAR``) and a pass stopped outside the time window of
``scope.json`` (``SCOPE_AUTOMATION_POLICY_CONFLICT``). Tranche 3 (S18-C): ``cmd_notebook``
emits SCOPE + ACCOUNT + LOGIC in ONE batch (:func:`emit_notebook_escalations`). Tranche 4
(S18-D): the 429 / 503 spike of an origin, counted READ-ONLY by ``tools/http.py``, is recorded
by the CLI hunt / validate through :func:`emit_auto_escalations`
(``RISK_AVAILABILITY_OR_RATE_LIMIT``), without any action.

Recording ONLY: nothing here reads a server signal, changes a behaviour or widens the scope;
every lead stays exactly as the auto pass left it. Identifiers are BUILT from validated parts
(R1–R5): no path, query, fragment, userinfo, param name / value nor rule id ever enters a
record except through the ``lead_key`` fingerprint. The ``*_records`` functions and the lead
projections are pure; :func:`emit_scope_ambiguous` / :func:`emit_auto_escalations` read the
clock once and write through the store, and never raise on an ``OSError`` / ``ValueError``
(the error is reported by its class name only).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from .record import (
    EscalationRecord,
    ReasonCode,
    Resolution,
    Subject,
    Trigger,
    TriggerSource,
    make_record,
    make_resolution,
)
from .store import upsert_many

MAX_SCOPE_RECORDS: Final = 50
SCOPE_RAW_REF: Final = "leads.json"

# --- S18-B (§S18B.5) --------------------------------------------------------------------------
MAX_AUTO_RECORDS: Final = 50  # per emitter, after sort and refusals
ACCOUNT_CLASSES: Final = frozenset({"idor"})
# The advisory class is RECORDING data here (I616, hyp. 769): no probe path derives from it.
LOGIC_CLASSES: Final = frozenset({"business-logic"})
LOGIC_CONFIDENCES: Final = frozenset({"high", "medium"})
LEADS_RAW_REF: Final = "leads.json"
POLICY_RAW_REF: Final = "scope.json"
HUMAN_ACTOR: Final = "human-cli"
# R4: a DNS name / IP, IPv6 brackets, ``:port`` — never ``/ ? # @ = ; & % ! $ ' ( ) * + , ~``.
NETLOC_RE: Final = re.compile(r"[A-Za-z0-9._:\[\]-]{1,253}")
# R3: the exact form of ``Memory.new_id("ep")``.
ENDPOINT_ID_RE: Final = re.compile(r"ep_[0-9a-f]{24}")
# S18-D (§S18D.4): ``trigger.raw_ref`` of an AVAILABILITY record = this prefix + ``/<h>-of-<n>``
# (a MEASURE of the 30 s status window of ``tools/http.py``, not a workspace file; hyp. 801).
AVAIL_RAW_REF_PREFIX: Final = "status-window/30s"


@dataclass(frozen=True)
class ScopeEmit:
    created: int
    unchanged: int
    skipped: int
    error: str | None


EmitResult = ScopeEmit  # S18-B: the same class, the same fields


@dataclass(frozen=True)
class LogicLead:
    """An advisory lead to record: its host, its ``lead_key`` (R2) and an endpoint id (R3)."""

    host: str
    lead_key: str
    endpoint_id: str | None


def _iso_utc(ts: float) -> str:
    """ISO-8601 UTC, milliseconds, trailing ``Z`` (the ledgers' timestamp format)."""
    return (datetime.fromtimestamp(ts, tz=UTC).isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"))


def scope_ambiguous_records(target: str, hosts: Iterable[str],
                            ts: str) -> tuple[tuple[EscalationRecord, ...], int]:
    """One OPEN ``SCOPE_AMBIGUOUS_ASSET`` record per unique host, sorted; a host whose record
    is refused (§S18.2) is left out, then the list is capped at :data:`MAX_SCOPE_RECORDS`.
    The second value counts the hosts NOT recorded (refused + beyond the cap)."""
    records: list[EscalationRecord] = []
    refused = 0
    for host in sorted(set(hosts)):
        try:
            records.append(make_record(
                ReasonCode.SCOPE_AMBIGUOUS_ASSET, target=target, subject=Subject(host=host),
                trigger=Trigger(TriggerSource.notebook, raw_ref=SCOPE_RAW_REF),
                dedup_key=f"scope?:{target}:{host}", ts=ts))
        except ValueError:
            refused += 1
    kept = records[:MAX_SCOPE_RECORDS]
    return tuple(kept), refused + len(records) - len(kept)


def emit_scope_ambiguous(target_dir: Path, target: str, hosts: Iterable[str], *,
                         now: Callable[[], float] = time.time) -> ScopeEmit:
    """Record the ambiguous hosts in ``<target_dir>/escalations.jsonl`` (insert-if-absent).
    EXACTLY one call to ``now``. An ``OSError`` / ``ValueError`` (``StoreError`` included) is
    caught: ``error`` = its class name (never its message), nothing raised, no existing line
    rewritten."""
    skipped = 0
    try:
        records, skipped = scope_ambiguous_records(target, hosts, _iso_utc(now()))
        created, unchanged = upsert_many(target_dir, records)
    except (OSError, ValueError) as exc:
        return ScopeEmit(created=0, unchanged=0, skipped=skipped, error=type(exc).__name__)
    return ScopeEmit(created=created, unchanged=unchanged, skipped=skipped, error=None)


# --- S18-B: identifiers built from validated parts (§S18B.2) ---------------------------------

def _nonempty(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def lead_key(host: str, path: str | None, param: str | None, vuln_class: str,
             signal: str) -> str:
    """R2: ``lk_`` + 24 lowercase hex of the ``leads@1`` identity (host, path, param,
    vuln_class, signal). ``path`` / ``param``: a non-empty string else ``null``; ``signal``: a
    string else ``""``. Path, param and rule id reach a record ONLY through this fingerprint."""
    parts = [host, _nonempty(path), _nonempty(param), vuln_class,
             signal if isinstance(signal, str) else ""]
    canon = json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return "lk_" + hashlib.sha256(canon).hexdigest()[:24]


def _endpoint_id(value: object) -> str | None:
    """R3: the FIRST element of ``endpoint_ids`` of the exact ``ep_<24 hex>`` form, else
    ``None`` (not a list, or no conforming element)."""
    if not isinstance(value, list):
        return None
    for item in value:
        if isinstance(item, str) and ENDPOINT_ID_RE.fullmatch(item) is not None:
            return item
    return None


def _lead_class(entry: object, classes: frozenset[str]) -> dict[object, object] | None:
    """The ``target`` dict of a ``leads.json`` entry whose ``vuln_class`` is in ``classes``
    and whose ``target.host`` is a non-empty string; ``None`` for anything else."""
    if not isinstance(entry, Mapping):
        return None
    vuln_class = entry.get("vuln_class")
    if not isinstance(vuln_class, str) or vuln_class not in classes:
        return None
    tgt = entry.get("target")
    if not isinstance(tgt, dict) or _nonempty(tgt.get("host")) is None:
        return None
    return tgt


def second_identity_present(accounts: object) -> bool:
    """``True`` iff ``accounts`` is a dict declaring a ``victim`` or at least 2
    ``identities``: the second test account EXISTS (reads key presence and a count only,
    never a value)."""
    if not isinstance(accounts, dict):
        return False
    if "victim" in accounts:
        return True
    identities = accounts.get("identities")
    return isinstance(identities, dict) and len(identities) >= 2


def account_hosts(leads: Iterable[Mapping[str, object]]) -> tuple[str, ...]:
    """Unique sorted hosts of the entries of an :data:`ACCOUNT_CLASSES` class."""
    hosts: set[str] = set()
    for entry in leads:
        tgt = _lead_class(entry, ACCOUNT_CLASSES)
        if tgt is not None:
            hosts.add(str(tgt["host"]))
    return tuple(sorted(hosts))


def logic_leads(leads: Iterable[Mapping[str, object]]) -> tuple[LogicLead, ...]:
    """The entries of a :data:`LOGIC_CLASSES` class with a :data:`LOGIC_CONFIDENCES`
    confidence; unique by ``lead_key`` (first kept), sorted by ``(host, lead_key)``."""
    seen: dict[str, LogicLead] = {}
    for entry in leads:
        tgt = _lead_class(entry, LOGIC_CLASSES)
        if tgt is None:
            continue
        confidence = entry.get("confidence")
        if not isinstance(confidence, str) or confidence not in LOGIC_CONFIDENCES:
            continue
        host = str(tgt["host"])
        signal = entry.get("signal")
        key = lead_key(host, _nonempty(tgt.get("path")), _nonempty(tgt.get("param")),
                       str(entry.get("vuln_class")), signal if isinstance(signal, str) else "")
        if key not in seen:
            seen[key] = LogicLead(host=host, lead_key=key,
                                  endpoint_id=_endpoint_id(entry.get("endpoint_ids")))
    return tuple(sorted(seen.values(), key=lambda lead: (lead.host, lead.lead_key)))


# --- S18-B: the four record builders (PURE; §S18B.3) ------------------------------------------

def _unique_strings(values: Iterable[object]) -> tuple[list[str], int]:
    """Unique sorted strings, and the count of non-string values (refused)."""
    strings: set[str] = set()
    refused = 0
    for value in values:
        if isinstance(value, str):
            strings.add(value)
        else:
            refused += 1
    return sorted(strings), refused


def _capped(records: list[EscalationRecord],
            refused: int) -> tuple[tuple[EscalationRecord, ...], int]:
    kept = records[:MAX_AUTO_RECORDS]
    return tuple(kept), refused + len(records) - len(kept)


def _netloc_records(code: ReasonCode, target: str, values: Iterable[object], ts: str,
                    build: Callable[[str], tuple[Subject, Trigger, str]],
                    ) -> tuple[tuple[EscalationRecord, ...], int]:
    """One record per unique sorted NETLOC_RE-valid value; refused + beyond the cap counted."""
    strings, refused = _unique_strings(values)
    records: list[EscalationRecord] = []
    for value in strings:
        if NETLOC_RE.fullmatch(value) is None:
            refused += 1
            continue
        try:
            subject, trigger, dedup_key = build(value)
            records.append(make_record(code, target=target, subject=subject, trigger=trigger,
                                       dedup_key=dedup_key, ts=ts))
        except ValueError:
            refused += 1
    return _capped(records, refused)


def policy_records(target: str, ts: str) -> tuple[tuple[EscalationRecord, ...], int]:
    """POLICY: ONE ``SCOPE_AUTOMATION_POLICY_CONFLICT`` record (``((r,), 0)``), or ``((), 1)``
    when it is refused."""
    try:
        record = make_record(
            ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT, target=target, subject=Subject(),
            trigger=Trigger(TriggerSource.guard, raw_ref=POLICY_RAW_REF),
            dedup_key=f"policy:{target}:window", ts=ts)
    except ValueError:
        return (), 1
    return (record,), 0


def access_records(target: str, origins: Iterable[str],
                   ts: str) -> tuple[tuple[EscalationRecord, ...], int]:
    """ACCESS: one ``ACCESS_ENV_OR_SECRET_MISSING`` record per unique sorted origin
    (``subject.origin`` only, ``trigger`` = probe)."""
    return _netloc_records(
        ReasonCode.ACCESS_ENV_OR_SECRET_MISSING, target, origins, ts,
        lambda origin: (Subject(origin=origin), Trigger(TriggerSource.probe),
                        f"access:{target}:{origin}"))


def account_records(target: str, hosts: Iterable[str],
                    ts: str) -> tuple[tuple[EscalationRecord, ...], int]:
    """ACCOUNT: one ``AUTH_SECOND_ACCOUNT_NEEDED`` record per unique sorted host
    (``subject.host`` only, ``trigger`` = notebook / ``leads.json``)."""
    return _netloc_records(
        ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, target, hosts, ts,
        lambda host: (Subject(host=host),
                      Trigger(TriggerSource.notebook, raw_ref=LEADS_RAW_REF),
                      f"acct2:{target}:{host}"))


def logic_records(target: str, leads: Iterable[LogicLead],
                  ts: str) -> tuple[tuple[EscalationRecord, ...], int]:
    """LOGIC: one ``LOGIC_INTENDED_BEHAVIOR_UNCLEAR`` record per unique ``lead_key`` (first
    kept), sorted by ``(host, lead_key)``; ``subject`` = host, lead_key, endpoint_id."""
    unique: dict[str, LogicLead] = {}
    refused = 0
    for lead in leads:
        if not isinstance(lead, LogicLead):
            refused += 1
        elif lead.lead_key not in unique:
            unique[lead.lead_key] = lead
    records: list[EscalationRecord] = []
    for lead in sorted(unique.values(), key=lambda item: (item.host, item.lead_key)):
        if not isinstance(lead.host, str) or NETLOC_RE.fullmatch(lead.host) is None:
            refused += 1
            continue
        try:
            records.append(make_record(
                ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, target=target,
                subject=Subject(host=lead.host, lead_key=lead.lead_key,
                                endpoint_id=lead.endpoint_id),
                trigger=Trigger(TriggerSource.notebook, raw_ref=LEADS_RAW_REF),
                dedup_key=f"logic:{lead.lead_key}", ts=ts))
        except ValueError:
            refused += 1
    return _capped(records, refused)


def availability_records(target: str, signals: Iterable[object],
                         ts: str) -> tuple[tuple[EscalationRecord, ...], int]:
    """AVAILABILITY (S18-D, §S18D.5): one ``RISK_AVAILABILITY_OR_RATE_LIMIT`` record per
    unique sorted origin of the ``(origin, samples, hits)`` counts aggregated by the read-only
    status window of ``tools/http.py`` (``subject.origin`` only, ``trigger`` = http,
    ``raw_ref`` = :data:`AVAIL_RAW_REF_PREFIX` + ``/<hits>-of-<samples>``, ``seq`` null). The
    FORM is checked (a 3-tuple, a ``str`` origin, ``int`` counts, ``1 <= hits <= samples``),
    never the threshold (the observer is its only authority): a malformed item is refused and
    counted; a duplicate origin is merged (first kept, not counted)."""
    kept: dict[str, tuple[int, int]] = {}
    refused = 0
    for item in signals:
        if not isinstance(item, tuple) or len(item) != 3:
            refused += 1
            continue
        origin, samples, hits = item
        if (not isinstance(origin, str) or isinstance(samples, bool)
                or not isinstance(samples, int) or isinstance(hits, bool)
                or not isinstance(hits, int) or not 1 <= hits <= samples):
            refused += 1
            continue
        kept.setdefault(origin, (samples, hits))
    records: list[EscalationRecord] = []
    for origin in sorted(kept):
        samples, hits = kept[origin]
        if NETLOC_RE.fullmatch(origin) is None:
            refused += 1
            continue
        try:
            records.append(make_record(
                ReasonCode.RISK_AVAILABILITY_OR_RATE_LIMIT, target=target,
                subject=Subject(origin=origin),
                trigger=Trigger(TriggerSource.http,
                                raw_ref=f"{AVAIL_RAW_REF_PREFIX}/{hits}-of-{samples}"),
                dedup_key=f"avail:{target}:{origin}", ts=ts))
        except ValueError:
            refused += 1
    return _capped(records, refused)


# --- S18-B: I/O ------------------------------------------------------------------------------

def emit_auto_escalations(target_dir: Path, target: str, *, origins: Iterable[str] = (),
                          leads: Iterable[Mapping[str, object]] = (), accounts: object = None,
                          window: bool = False, availability: Iterable[object] = (),
                          now: Callable[[], float] = time.time) -> EmitResult | None:
    """Record the candidates of one auto pass (§S18B.5) in ``<target_dir>/escalations.jsonl``
    (insert-if-absent). No candidate => ``None``: no clock read, no store access, no file nor
    lock created. Otherwise EXACTLY one call to ``now`` and ONE :func:`upsert_many` of the
    batch POLICY (iff ``window``), ACCESS, ACCOUNT, LOGIC, AVAILABILITY, in this order. An
    ``OSError`` / ``ValueError`` (``StoreError`` included) is caught: ``error`` = its class
    name (never its message), nothing raised, no existing line rewritten. S18-D (§S18D.5):
    ``availability`` = the ``(origin, samples, hits)`` counts of the read-only status window
    (:func:`availability_records`), LAST in the batch; ``()`` => the S18-B behaviour exactly."""
    origin_list = tuple(origins)
    lead_list = tuple(leads)
    avail_list = tuple(availability)
    hosts = () if second_identity_present(accounts) else account_hosts(lead_list)
    logic = logic_leads(lead_list)
    if not window and not origin_list and not hosts and not logic and not avail_list:
        return None
    skipped = 0
    try:
        ts = _iso_utc(now())
        parts: list[tuple[tuple[EscalationRecord, ...], int]] = (
            [policy_records(target, ts)] if window else [])
        parts += [access_records(target, origin_list, ts), account_records(target, hosts, ts),
                  logic_records(target, logic, ts), availability_records(target, avail_list, ts)]
        batch = [record for records, _ in parts for record in records]
        skipped = sum(count for _, count in parts)
        created, unchanged = upsert_many(target_dir, batch)
    except (OSError, ValueError) as exc:
        return EmitResult(created=0, unchanged=0, skipped=skipped, error=type(exc).__name__)
    return EmitResult(created=created, unchanged=unchanged, skipped=skipped, error=None)


def emit_notebook_escalations(
    target_dir: Path, target: str, *, hosts: Iterable[str] = (),
    leads: Iterable[Mapping[str, object]] = (), accounts: object = None,
    now: Callable[[], float] = time.time,
) -> EmitResult | None:
    """Record the candidates of ONE ``bughunter notebook`` routing (§S18C.3) in
    ``<target_dir>/escalations.jsonl`` (insert-if-absent), built by the SAME pure functions as
    tranches 1 and 2 (same ``dedup_key``): the ambiguous ``hosts`` (SCOPE), the hosts of the
    :data:`ACCOUNT_CLASSES` leads unless :func:`second_identity_present` (ACCOUNT) and the
    :func:`logic_leads` (LOGIC). Never ACCESS nor POLICY (traffic facts: hunt-time only). No
    candidate => ``None``: no clock read, no store access, no file nor lock created. Otherwise
    EXACTLY one call to ``now`` and ONE :func:`upsert_many` of the batch SCOPE, ACCOUNT,
    LOGIC, in this order. An ``OSError`` / ``ValueError`` (``StoreError`` included) is caught:
    ``error`` = its class name (never its message), nothing raised, no existing line
    rewritten."""
    host_list = tuple(hosts)
    lead_list = tuple(leads)
    acct = () if second_identity_present(accounts) else account_hosts(lead_list)
    logic = logic_leads(lead_list)
    if not host_list and not acct and not logic:
        return None
    skipped = 0
    try:
        ts = _iso_utc(now())
        parts = [scope_ambiguous_records(target, host_list, ts),
                 account_records(target, acct, ts), logic_records(target, logic, ts)]
        batch = [record for records, _ in parts for record in records]
        skipped = sum(count for _, count in parts)
        created, unchanged = upsert_many(target_dir, batch)
    except (OSError, ValueError) as exc:
        return EmitResult(created=0, unchanged=0, skipped=skipped, error=type(exc).__name__)
    return EmitResult(created=created, unchanged=unchanged, skipped=skipped, error=None)


def human_resolution(note: str = "", *, now: Callable[[], float] = time.time) -> Resolution:
    """The resolution of a human CLI decision: actor :data:`HUMAN_ACTOR` (never a user, host
    or e-mail name), the note checked and scrubbed by :func:`make_resolution` (``ValueError``
    when refused), EXACTLY one call to ``now``; no file I/O."""
    return make_resolution(HUMAN_ACTOR, note, _iso_utc(now()))
