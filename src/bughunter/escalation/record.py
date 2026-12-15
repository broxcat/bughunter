"""The human-escalation record: frozen schema ``bughunter/escalation@1`` (PLAN §S18.2–§S18.3).

PURE: no I/O, no clock, no network. A record is benign BY CONSTRUCTION: every string is
bounded and charset-checked when the record is built, never stored redacted. IDENTIFIER
fields (``target``, ``subject.host`` / ``origin`` / ``endpoint_id`` / ``lead_key`` /
``finding_id``, ``trigger.raw_ref``, ``dedup_key``): printable ASCII without whitespace
nor ``@`` ``=`` ``;`` ``&`` ``%``, and every segment between ``: / ? #`` must be a fixed
point of the credential scrubber (:func:`bughunter.tools.safety.redact_observation_text`). LABELS
(``identity``, ``actor``) and the resolution ``note`` (one printable line, no character of
:data:`NOTE_REFUSED_CHARS` = ``@``, ``%`` and their NFKC lookalikes, S18-B) must be WHOLE fixed
points.
``ask`` is a fixed text per reason code: no observed value ever enters it. The id
is derived from ``dedup_key`` (no uuid, no clock). Any change of an enum, a JSON key, an
``ASK`` text, ``DEFAULT_PENDING`` or ``SCHEMA`` requires ``bughunter/escalation@2`` (I596).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, TypeVar

from bughunter.tools.safety import redact_observation_text

SCHEMA: Final = "bughunter/escalation@1"
MAX_HOST_CHARS: Final = 253
MAX_REF_CHARS: Final = 256
MAX_NOTE_CHARS: Final = 500
MAX_ASK_CHARS: Final = 200


class Family(StrEnum):
    ACCESS = "ACCESS"
    RISK = "RISK"
    SCOPE = "SCOPE"
    LOGIC = "LOGIC"
    REPORT = "REPORT"


class ReasonCode(StrEnum):
    AUTH_SIGNUP_BLOCKED = "AUTH_SIGNUP_BLOCKED"
    AUTH_SECOND_ACCOUNT_NEEDED = "AUTH_SECOND_ACCOUNT_NEEDED"
    AUTH_MFA_OR_SESSION_EXPIRED = "AUTH_MFA_OR_SESSION_EXPIRED"
    FRICTION_CAPTCHA_OR_WAF_CHALLENGE = "FRICTION_CAPTCHA_OR_WAF_CHALLENGE"
    ACCESS_ENV_OR_SECRET_MISSING = "ACCESS_ENV_OR_SECRET_MISSING"
    RISK_DESTRUCTIVE_OR_SHARED_WRITE = "RISK_DESTRUCTIVE_OR_SHARED_WRITE"
    RISK_HIGH_IMPACT_PROOF = "RISK_HIGH_IMPACT_PROOF"
    RISK_AVAILABILITY_OR_RATE_LIMIT = "RISK_AVAILABILITY_OR_RATE_LIMIT"
    RISK_FINANCIAL_TRANSACTION = "RISK_FINANCIAL_TRANSACTION"
    SCOPE_AMBIGUOUS_ASSET = "SCOPE_AMBIGUOUS_ASSET"
    SCOPE_EXCLUSION_GRAY_ZONE = "SCOPE_EXCLUSION_GRAY_ZONE"
    SCOPE_AUTOMATION_POLICY_CONFLICT = "SCOPE_AUTOMATION_POLICY_CONFLICT"
    LOGIC_INTENDED_BEHAVIOR_UNCLEAR = "LOGIC_INTENDED_BEHAVIOR_UNCLEAR"
    LOGIC_HIGH_COST_DEEP_DIVE = "LOGIC_HIGH_COST_DEEP_DIVE"
    REPORT_PII_OR_TRIAGE_REVIEW = "REPORT_PII_OR_TRIAGE_REVIEW"


class PendingBehavior(StrEnum):
    SKIP_LEAD = "SKIP_LEAD"
    QUARANTINE_ORIGIN = "QUARANTINE_ORIGIN"
    FREEZE_IDENTITY = "FREEZE_IDENTITY"
    PAUSE_TARGET = "PAUSE_TARGET"
    HALT_GLOBAL = "HALT_GLOBAL"
    PASSIVE_ONLY = "PASSIVE_ONLY"
    HOLD_FINDING = "HOLD_FINDING"


class TriggerSource(StrEnum):
    http = "http"
    guard = "guard"
    probe = "probe"
    campaign = "campaign"
    recon = "recon"
    notebook = "notebook"


class State(StrEnum):
    open = "open"
    acked = "acked"
    resolved = "resolved"
    dismissed = "dismissed"


# §S18.3, frozen: (code, family, ask — exact text, pending behaviour while unanswered).
_TABLE: Final[tuple[tuple[ReasonCode, Family, str, PendingBehavior], ...]] = (
    (ReasonCode.AUTH_SIGNUP_BLOCKED, Family.ACCESS,
     "Fournir un compte de test : l'inscription est bloquée", PendingBehavior.PASSIVE_ONLY),
    (ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, Family.ACCESS,
     "Fournir un 2e compte de test (victime) pour le test inter-comptes",
     PendingBehavior.SKIP_LEAD),
    (ReasonCode.AUTH_MFA_OR_SESSION_EXPIRED, Family.ACCESS,
     "Renouveler la session de l'identité de test (MFA ou session expirée)",
     PendingBehavior.FREEZE_IDENTITY),
    (ReasonCode.FRICTION_CAPTCHA_OR_WAF_CHALLENGE, Family.ACCESS,
     "Résoudre le challenge (CAPTCHA / WAF) ou autoriser un contournement",
     PendingBehavior.QUARANTINE_ORIGIN),
    (ReasonCode.ACCESS_ENV_OR_SECRET_MISSING, Family.ACCESS,
     "Fournir l'accès requis (VPN / IP / certificat / en-tête)",
     PendingBehavior.QUARANTINE_ORIGIN),
    (ReasonCode.RISK_DESTRUCTIVE_OR_SHARED_WRITE, Family.RISK,
     "Autoriser l'écriture (action destructive ou donnée partagée) ou l'écarter",
     PendingBehavior.SKIP_LEAD),
    (ReasonCode.RISK_HIGH_IMPACT_PROOF, Family.RISK,
     "Valider avant de poursuivre la preuve à fort impact", PendingBehavior.HOLD_FINDING),
    (ReasonCode.RISK_AVAILABILITY_OR_RATE_LIMIT, Family.RISK,
     "Autoriser la reprise ou un débit supérieur sur cette origine",
     PendingBehavior.QUARANTINE_ORIGIN),
    (ReasonCode.RISK_FINANCIAL_TRANSACTION, Family.RISK,
     "Fournir un staging ou une carte de test (transaction financière)",
     PendingBehavior.SKIP_LEAD),
    (ReasonCode.SCOPE_AMBIGUOUS_ASSET, Family.SCOPE,
     "Trancher le scope : IN_SCOPE (ajouter à scope.json) ou OUT_OF_SCOPE",
     PendingBehavior.SKIP_LEAD),
    (ReasonCode.SCOPE_EXCLUSION_GRAY_ZONE, Family.SCOPE,
     "Confirmer l'éligibilité de cet actif (zone grise des exclusions)",
     PendingBehavior.PASSIVE_ONLY),
    (ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT, Family.SCOPE,
     "Ajuster la config ou passer en manuel (conflit avec la politique d'automatisation)",
     PendingBehavior.PAUSE_TARGET),
    (ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, Family.LOGIC,
     "Comportement voulu ? Confirmer si c'est le fonctionnement prévu",
     PendingBehavior.SKIP_LEAD),
    (ReasonCode.LOGIC_HIGH_COST_DEEP_DIVE, Family.LOGIC,
     "Creuser ou non : approfondissement coûteux à arbitrer", PendingBehavior.SKIP_LEAD),
    (ReasonCode.REPORT_PII_OR_TRIAGE_REVIEW, Family.REPORT,
     "Relecture avant rapport (données personnelles ou triage)", PendingBehavior.HOLD_FINDING),
)
FAMILY_OF: Final[Mapping[ReasonCode, Family]] = {code: fam for code, fam, _, _ in _TABLE}
ASK: Final[Mapping[ReasonCode, str]] = {code: ask for code, _, ask, _ in _TABLE}
DEFAULT_PENDING: Final[Mapping[ReasonCode, PendingBehavior]] = {
    code: pending for code, _, _, pending in _TABLE}

ROOT_KEYS: Final = frozenset({"schema", "id", "ts", "reason_code", "family", "target",
                              "subject", "trigger", "ask", "pending_behavior", "state",
                              "resolution", "dedup_key"})
SUBJECT_KEYS: Final = ("host", "origin", "endpoint_id", "lead_key", "finding_id", "identity")
TRIGGER_KEYS: Final = ("source", "raw_ref", "seq")
RESOLUTION_KEYS: Final = ("actor", "note", "ts")

_VISIBLE: Final = re.compile(r"[\x21-\x7e]+")  # printable ASCII, no whitespace
# userinfo / e-mail, key=value, cookie and query lists, and `%` (percent-encoded `= @ :`)
_REFUSED_CHARS: Final = frozenset("@=;&%")
_SEGMENTS: Final = re.compile(r"[:/?#]")
_LABEL: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_TS: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
# S18-B (§S18B.7, hyp. 773): EXACTLY the NFKC preimages of `@` and `%` (COMMERCIAL AT, SMALL /
# FULLWIDTH COMMERCIAL AT, PERCENT SIGN, SMALL / FULLWIDTH PERCENT SIGN), hard-coded: no
# normalisation is ever applied to a note. Refused in `make_resolution` AND in `Resolution`.
NOTE_REFUSED_CHARS: Final[frozenset[str]] = frozenset(
    {"\u0040", "\ufe6b", "\uff20", "\u0025", "\ufe6a", "\uff05"})
_E = TypeVar("_E", bound=StrEnum)


# --- field checks (ValueError; the message names the field, never echoes the value) ---------

def _fixed_point(field: str, value: str) -> None:
    if redact_observation_text(value) != value:
        raise ValueError(f"{field}: refused (the credential scrubber would alter it)")


def _identifier(field: str, value: object, limit: int) -> str:
    """1 to ``limit`` printable ASCII characters, no whitespace, none of ``@ = ; & %``, and every
    non-empty segment between ``: / ? #`` a fixed point of the scrubber (segment-wise: the
    whole string would read ``scope?:auth.example:h`` as an ``auth`` key and its value)."""
    if not isinstance(value, str):
        raise ValueError(f"{field}: not a string")
    if len(value) > limit or _VISIBLE.fullmatch(value) is None:
        raise ValueError(f"{field}: 1 to {limit} printable ASCII characters, no whitespace")
    if not _REFUSED_CHARS.isdisjoint(value):
        raise ValueError(f"{field}: '@', '=', ';', '&' and '%' are refused")
    for segment in _SEGMENTS.split(value):
        if segment:
            _fixed_point(field, segment)
    return value


def _label(field: str, value: object) -> None:
    if not isinstance(value, str) or _LABEL.fullmatch(value) is None:
        raise ValueError(f"{field}: a label [A-Za-z0-9_.-]{{1,64}}")


def _timestamp(field: str, value: object) -> None:
    if not isinstance(value, str) or _TS.fullmatch(value) is None:
        raise ValueError(f"{field}: ISO-8601 UTC with milliseconds and a trailing Z")


def _relative_ref(field: str, value: object) -> None:
    path = _identifier(field, value, MAX_REF_CHARS)
    if path.startswith("/") or "\\" in path or ".." in path.split("/"):
        raise ValueError(f"{field}: absolute, backslash or '..' segment refused")


# --- the record -----------------------------------------------------------------------------

@dataclass(frozen=True)
class Subject:
    """What the escalation is about; every field optional, bounded, never a secret."""

    host: str | None = None
    origin: str | None = None
    endpoint_id: str | None = None
    lead_key: str | None = None
    finding_id: str | None = None
    identity: str | None = None  # an identity LABEL (e.g. "A"), never a credential

    def __post_init__(self) -> None:
        for name, limit in (("host", MAX_HOST_CHARS), ("origin", MAX_HOST_CHARS),
                            ("endpoint_id", MAX_REF_CHARS), ("lead_key", MAX_REF_CHARS),
                            ("finding_id", MAX_REF_CHARS)):
            value = getattr(self, name)
            if value is not None:
                _identifier(f"subject.{name}", value, limit)
        if self.identity is not None:
            _label("subject.identity", self.identity)
            _fixed_point("subject.identity", self.identity)


@dataclass(frozen=True)
class Trigger:
    """Where the escalation was raised: a source and a bounded ref, never the raw bytes."""

    source: TriggerSource
    raw_ref: str | None = None  # relative to the workspace
    seq: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source, TriggerSource):
            raise ValueError("trigger.source: not a TriggerSource")
        if self.raw_ref is not None:
            _relative_ref("trigger.raw_ref", self.raw_ref)
        if self.seq is not None and (isinstance(self.seq, bool) or not isinstance(self.seq, int)
                                     or self.seq < 0):
            raise ValueError("trigger.seq: an int >= 0")


@dataclass(frozen=True)
class Resolution:
    """The human decision (who, a scrubbed note, when)."""

    actor: str
    note: str
    ts: str

    def __post_init__(self) -> None:
        _label("resolution.actor", self.actor)
        _fixed_point("resolution.actor", self.actor)  # I597: every stored string
        if not isinstance(self.note, str) or len(self.note) > MAX_NOTE_CHARS:
            raise ValueError(f"resolution.note: a string of at most {MAX_NOTE_CHARS} characters")
        if "@" in self.note:
            raise ValueError("resolution.note: '@' refused (e-mail / userinfo)")
        if redact_observation_text(self.note) != self.note:
            raise ValueError("resolution.note: not scrubbed")
        _timestamp("resolution.ts", self.ts)
        # S18-B (§S18B.7): a stored note is one printable line without any character of
        # NOTE_REFUSED_CHARS (a hand-edited file cannot bring back a percent-encoding nor an
        # e-mail lookalike the scrubber never sees).
        if any(c in NOTE_REFUSED_CHARS for c in self.note):
            raise ValueError("resolution.note: '%' refused (percent-encoding)")
        if not self.note.isprintable():
            raise ValueError("resolution.note: one printable line (no control or separator)")


@dataclass(frozen=True)
class EscalationRecord:
    id: str
    ts: str
    reason_code: ReasonCode
    family: Family
    target: str
    subject: Subject
    trigger: Trigger
    ask: str
    pending_behavior: PendingBehavior
    state: State
    resolution: Resolution | None
    dedup_key: str

    def __post_init__(self) -> None:
        for name, cls in (("reason_code", ReasonCode), ("family", Family),
                          ("pending_behavior", PendingBehavior), ("state", State)):
            if not isinstance(getattr(self, name), cls):
                raise ValueError(f"{name}: not a {cls.__name__}")
        if not isinstance(self.subject, Subject) or not isinstance(self.trigger, Trigger):
            raise ValueError("subject / trigger: wrong type")
        if self.resolution is not None and not isinstance(self.resolution, Resolution):
            raise ValueError("resolution: wrong type")
        _timestamp("ts", self.ts)
        _identifier("target", self.target, MAX_HOST_CHARS)
        _identifier("dedup_key", self.dedup_key, MAX_REF_CHARS)
        if self.family != FAMILY_OF[self.reason_code]:
            raise ValueError("family: does not match the reason code")
        if self.ask != ASK[self.reason_code]:
            raise ValueError("ask: not the fixed text of the reason code")
        if self.id != record_id(self.dedup_key):
            raise ValueError("id: not derived from dedup_key")
        if (self.resolution is None) != (self.state is State.open):
            raise ValueError("resolution: set iff the state is not open")


def record_id(dedup_key: str) -> str:
    """Deterministic id: same key => same id across runs and machines (hyp. 748)."""
    return "esc_" + hashlib.sha256(dedup_key.encode()).hexdigest()[:24]


def make_record(reason_code: ReasonCode, *, target: str, subject: Subject, trigger: Trigger,
                dedup_key: str, ts: str,
                pending_behavior: PendingBehavior | None = None) -> EscalationRecord:
    """An OPEN record; family, ask, id and the default pending behaviour derived from the
    code. ``ValueError`` when any field is refused."""
    if not isinstance(reason_code, ReasonCode):
        raise ValueError("reason_code: not a ReasonCode")
    if not isinstance(dedup_key, str):
        raise ValueError("dedup_key: not a string")
    return EscalationRecord(
        id=record_id(dedup_key), ts=ts, reason_code=reason_code,
        family=FAMILY_OF[reason_code], target=target, subject=subject, trigger=trigger,
        ask=ASK[reason_code],
        pending_behavior=(DEFAULT_PENDING[reason_code] if pending_behavior is None
                          else pending_behavior),
        state=State.open, resolution=None, dedup_key=dedup_key)


def make_resolution(actor: str, note: str, ts: str) -> Resolution:
    """A resolution whose note is checked then scrubbed BEFORE it is built (§S18B.7), in this
    order, ``ValueError`` at the first violation (the message names the field, never the
    value): not a string; more than :data:`MAX_NOTE_CHARS` characters (raw note); not one
    printable line (``\\n``, ``\\r``, ``\\t``, control, format, line / paragraph separator,
    U+00A0 refused; ``""`` accepted); a character of :data:`NOTE_REFUSED_CHARS` (``@``, ``%``
    and their NFKC lookalikes: e-mail / userinfo / percent-encoding, the scrubber sees none of
    them, so they are REFUSED, never cleaned). A known secret form
    (``password=…``, ``Bearer …``, ``Cookie: …``, JWT, AWS key, URL query) is then SCRUBBED by
    :func:`redact_observation_text`; the stored note is a WHOLE fixed point."""
    if not isinstance(note, str):
        raise ValueError("resolution.note: not a string")
    if len(note) > MAX_NOTE_CHARS:
        raise ValueError(f"resolution.note: at most {MAX_NOTE_CHARS} characters")
    if not note.isprintable():
        raise ValueError("resolution.note: one printable line (no control or separator)")
    if any(c in NOTE_REFUSED_CHARS for c in note):
        raise ValueError("resolution.note: '@' and '%' are refused")
    return Resolution(actor=actor, note=redact_observation_text(note), ts=ts)


# --- JSON (strict) --------------------------------------------------------------------------

def to_json_dict(rec: EscalationRecord) -> dict[str, Any]:
    """The JSON object of ``rec``: always the 13 root keys, the 6 subject keys, the 3 trigger
    keys; ``resolution`` is ``null`` or its 3 keys."""
    res = rec.resolution
    return {
        "schema": SCHEMA,
        "id": rec.id,
        "ts": rec.ts,
        "reason_code": rec.reason_code.value,
        "family": rec.family.value,
        "target": rec.target,
        "subject": {name: getattr(rec.subject, name) for name in SUBJECT_KEYS},
        "trigger": {"source": rec.trigger.source.value, "raw_ref": rec.trigger.raw_ref,
                    "seq": rec.trigger.seq},
        "ask": rec.ask,
        "pending_behavior": rec.pending_behavior.value,
        "state": rec.state.value,
        "resolution": (None if res is None
                       else {"actor": res.actor, "note": res.note, "ts": res.ts}),
        "dedup_key": rec.dedup_key,
    }


def _object(field: str, value: object, keys: frozenset[str] | tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{field}: not a JSON object")
    if set(value) != set(keys):
        raise ValueError(f"{field}: keys must be exactly {sorted(keys)}")
    return value


def _enum(field: str, cls: type[_E], value: object) -> _E:
    if not isinstance(value, str):
        raise ValueError(f"{field}: not a string")
    try:
        return cls(value)
    except ValueError:
        raise ValueError(f"{field}: unknown value") from None


def from_json_dict(obj: object) -> EscalationRecord:
    """The STRICT inverse of :func:`to_json_dict`: another schema, an unknown or missing key
    (at any level), a wrong type, an unknown enum value or a violated invariant =>
    ``ValueError``."""
    root = _object("record", obj, ROOT_KEYS)
    if root["schema"] != SCHEMA:
        raise ValueError(f"schema: not {SCHEMA}")
    subj = _object("subject", root["subject"], SUBJECT_KEYS)
    trig = _object("trigger", root["trigger"], TRIGGER_KEYS)
    raw_res = root["resolution"]
    resolution: Resolution | None = None
    if raw_res is not None:
        res = _object("resolution", raw_res, RESOLUTION_KEYS)
        resolution = Resolution(actor=res["actor"], note=res["note"], ts=res["ts"])
    return EscalationRecord(
        id=root["id"], ts=root["ts"],
        reason_code=_enum("reason_code", ReasonCode, root["reason_code"]),
        family=_enum("family", Family, root["family"]),
        target=root["target"],
        subject=Subject(**{name: subj[name] for name in SUBJECT_KEYS}),
        trigger=Trigger(source=_enum("trigger.source", TriggerSource, trig["source"]),
                        raw_ref=trig["raw_ref"], seq=trig["seq"]),
        ask=root["ask"],
        pending_behavior=_enum("pending_behavior", PendingBehavior, root["pending_behavior"]),
        state=_enum("state", State, root["state"]),
        resolution=resolution, dedup_key=root["dedup_key"])
