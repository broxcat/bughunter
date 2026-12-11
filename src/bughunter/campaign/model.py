"""Campaign work-queue model (PLAN §S1.4, FIGÉ v1.12).

Pure data: literals, bounds and frozen dataclasses for the semi-autonomous campaign
queue, plus their deterministic JSONL/JSON (de)serialisation. Nothing here performs I/O,
reads a clock or talks to a model. ``WorkItem`` validates its own structural invariants
on construction (kind/status/family consistency, feedback caps) so an invalid item can
never be built — neither in code nor by ``from_record`` on a hand-edited ledger line.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, cast, get_args

from bughunter.agents.base import MAX_STEPS_CAP as MAX_STEPS_CAP  # S2-5; next to MAX_ATTEMPTS_CAP
from bughunter.llm.routing import ROUTABLE_PHASES, RoutablePhase
from bughunter.llm.routing import Phase as Phase  # moved to llm/routing (S2-1); re-exported
from bughunter.orchestrator.pipeline import Family
from bughunter.orchestrator.verticals import LEAD_KEY_VERSIONS, LeadKeyVersion

Kind = Literal["asset", "endpoint"]
Status = Literal[
    "to_recon", "to_hunt", "to_validate", "confirmed", "discarded", "needs_human", "done"
]
Gate = Literal["after_recon", "before_hunt", "before_report"]
Actor = Literal["engine", "human"]
CampaignState = Literal["running", "paused", "blocked", "capped", "done", "error", "abandoned"]
DropReason = Literal["OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "CAP_ITEMS"]
CheckpointState = Literal["pending", "decided"]
# S4-8 (§S4.16.5, D5): opt-in per-gate checkpoints, FROZEN at `campaign run`. "campaign" (the
# default, §S1.9 unchanged) = at most ONE pending checkpoint per campaign; "per_gate" = at most
# one pending checkpoint PER GATE (the engine keeps running approved items meanwhile).
Gating = Literal["campaign", "per_gate"]
GATINGS: tuple[str, ...] = ("campaign", "per_gate")

TERMINAL: frozenset[Status] = frozenset({"confirmed", "discarded", "done"})
ASSET_STATUSES: frozenset[Status] = frozenset({"to_recon", "done", "discarded", "needs_human"})
ENDPOINT_STATUSES: frozenset[Status] = frozenset(
    {"to_hunt", "to_validate", "confirmed", "discarded", "needs_human"}
)
FEEDBACK_MAX_ENTRIES = 4
FEEDBACK_MAX_CHARS = 240
NOTE_MAX_CHARS = 200
CANDIDATE_MAX_CHARS = 200  # DroppedCandidate.candidate / .detail cap (§S1.4)
DEFAULT_GATES: frozenset[Gate] = frozenset({"after_recon", "before_hunt", "before_report"})
MAX_ATTEMPTS_CAP = 10  # upper bound of CampaignConfig/WorkItem.max_attempts (v1.12.2)

# Event / reason vocabulary of a Transition record. ``transitions.Event`` is the typed
# source of truth for the 11 events (a test pins the equality; no import cycle here).
TRANSITION_EVENTS: frozenset[str] = frozenset({
    "RECON_DONE", "RECON_FAILED", "HUNT_POSITIVE", "HUNT_NEGATIVE", "HUNT_UNPROBED",
    "VALIDATE_CONFIRMED", "VALIDATE_REJECTED", "VALIDATE_UNPROBED", "WITHDRAWN",
    "HUMAN_REQUEUE", "HUMAN_DISCARD",
})
CREATION_EVENTS: frozenset[str] = frozenset({"CREATED", "IMPORTED"})
EXHAUSTED_REASONS: frozenset[str] = frozenset(
    {"EXHAUSTED_NEGATIVE", "EXHAUSTED_DISPUTED", "EXHAUSTED_UNPROBED", "EXHAUSTED_RECON"}
)
WITHDRAW_REASONS: frozenset[str] = frozenset({"SCOPE_REVOKED", "CONFIG_REMOVED"})
# v1.13 (S1.5-3, §S1.5.3): an unprobed attempt whose subtask ran out of ReAct steps. Item-level
# reasons of rows 5/8 ONLY (no new edge, no new exit code): STEP_BUDGET while attempts remain,
# EXHAUSTED_STEP_BUDGET once exhausted (keeps "EXHAUSTED_* <=> exhausted").
STEP_BUDGET_REASONS: frozenset[str] = frozenset({"STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"})
# v1.15 (S2-6, §S2.7): an unprobed attempt whose EVERY tool call was refused by the scope
# guard. Same rows 5/8, same rules as STEP_BUDGET_REASONS (no new edge, no new exit code).
SCOPE_REFUSED_REASONS: frozenset[str] = frozenset({"SCOPE_REFUSED", "EXHAUSTED_SCOPE_REFUSED"})
# v1.18 (S2.5-2, §H.2(d)): an unprobed attempt whose every tool call was refused by the scope
# guard AFTER >= 1 request had been sent (e.g. a rate limit hit mid-probe). Same rows 5/8.
PARTIAL_REFUSED_REASONS: frozenset[str] = frozenset(
    {"PARTIAL_REFUSED", "EXHAUSTED_PARTIAL_REFUSED"}
)
UNPROBED_EVENTS: frozenset[str] = frozenset({"HUNT_UNPROBED", "VALIDATE_UNPROBED"})
ASSET_SOURCES: frozenset[str] = frozenset({"scope", "recon"})
ENDPOINT_SOURCES: frozenset[str] = frozenset({"config", "import"})
_FIXED_APPROVERS: frozenset[str] = frozenset({"human", "scope", "auto:no-gate", "import"})

_KINDS: frozenset[str] = frozenset(get_args(Kind))
_STATUSES: frozenset[str] = frozenset(get_args(Status))
_GATES: frozenset[str] = frozenset(get_args(Gate))
_ACTORS: frozenset[str] = frozenset(get_args(Actor))
_FAMILIES: frozenset[str] = frozenset(get_args(Family))
_CAMPAIGN_STATES: frozenset[str] = frozenset(get_args(CampaignState))
_DROP_REASONS: frozenset[str] = frozenset(get_args(DropReason))
_CHECKPOINT_STATES: frozenset[str] = frozenset(get_args(CheckpointState))


def is_valid_approver(approver: object) -> bool:
    """``ck_…`` | ``human`` | ``scope`` | ``auto:no-gate`` | ``import`` (PLAN §S1.4)."""
    if not isinstance(approver, str):
        return False
    return approver in _FIXED_APPROVERS or (approver.startswith("ck_") and len(approver) > 3)


def _status(value: object) -> Status:
    if value not in _STATUSES:
        raise ValueError(f"unknown status: {value!r}")
    return cast(Status, value)


def _exact_str_tuple(value: object, what: str) -> None:
    """In-memory fields must be a real ``tuple`` of str (a bare ``str`` would split)."""
    if not isinstance(value, tuple) or not all(isinstance(v, str) for v in value):
        raise TypeError(f"{what} must be a tuple of str, not {type(value).__name__}")


def _str_tuple(value: object, what: str) -> tuple[str, ...]:
    """A JSON list/tuple of str -> tuple. A bare ``str`` is REFUSED (it would split)."""
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{what} must be a sequence of str, not {type(value).__name__}")
    if not all(isinstance(v, str) for v in value):
        raise TypeError(f"{what} must contain only str")
    return tuple(value)


def _opt_str(value: object, what: str) -> str | None:
    if value is None or isinstance(value, str):
        return value
    raise TypeError(f"{what} must be str or null")


@dataclass(frozen=True)
class Transition:
    """The last state change of an item (history = successive JSONL lines)."""

    src: Status | None               # None = creation
    dst: Status
    event: str                       # Event, or "CREATED" / "IMPORTED"
    reason: str                      # = event, or EXHAUSTED_*, SCOPE_REVOKED, CONFIG_REMOVED,
                                     # or (rows 5/8 only) STEP_BUDGET / EXHAUSTED_STEP_BUDGET
                                     # / SCOPE_REFUSED / EXHAUSTED_SCOPE_REFUSED
                                     # / PARTIAL_REFUSED / EXHAUSTED_PARTIAL_REFUSED
    actor: Actor
    step: int                        # meta.iterations at transition time
    note: str = ""                   # human only; scrubbed + capped

    def __post_init__(self) -> None:
        if self.src is not None:
            _status(self.src)
        _status(self.dst)
        if self.actor not in _ACTORS:
            raise ValueError(f"unknown actor: {self.actor!r}")
        if isinstance(self.step, bool) or not isinstance(self.step, int) or self.step < 0:
            raise ValueError("step must be an int >= 0")
        if len(self.note) > NOTE_MAX_CHARS:
            raise ValueError(f"note longer than {NOTE_MAX_CHARS} chars")
        if self.src is None:
            if self.event not in CREATION_EVENTS or self.reason != self.event:
                raise ValueError("a creation transition is CREATED/IMPORTED with reason=event")
        else:
            if self.event not in TRANSITION_EVENTS:
                raise ValueError(f"unknown transition event: {self.event!r}")
            allowed = {self.event} | EXHAUSTED_REASONS
            if self.event in UNPROBED_EVENTS:
                allowed |= STEP_BUDGET_REASONS | SCOPE_REFUSED_REASONS | PARTIAL_REFUSED_REASONS
            if self.event == "WITHDRAWN":
                allowed = set(WITHDRAW_REASONS)
            if self.reason not in allowed:
                raise ValueError(f"reason {self.reason!r} invalid for {self.event}")

    def to_record(self) -> dict[str, Any]:
        return {
            "src": self.src, "dst": self.dst, "event": self.event, "reason": self.reason,
            "actor": self.actor, "step": self.step, "note": self.note,
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Transition:
        src = record.get("src")
        return cls(
            src=None if src is None else _status(src),
            dst=_status(record["dst"]),
            event=str(record["event"]),
            reason=str(record["reason"]),
            actor=cast(Actor, record["actor"]),
            step=record["step"],
            note=str(record.get("note", "")),
        )


@dataclass(frozen=True)
class WorkItem:
    """One unit of campaign work: an asset to recon, or a lead (endpoint x family)."""

    id: str                          # "wi_…" (same generator as Memory.new_id)
    ts: str                          # "" => stamped by the store
    campaign_id: str
    kind: Kind
    key: str                         # asset: normalised asset / origin ; endpoint: Lead.key
    ref_id: str                      # asset: = key ; endpoint: "ep_…"
    family: Family | None            # None iff kind == "asset"
    status: Status
    attempts: int = 0
    max_attempts: int = 2            # copied from the config at creation
    finding_id: str | None = None    # current draft/validated (endpoint)
    approved_by: str | None = None   # "ck_…" | "human" | "scope" | "auto:no-gate" | "import"
    priority: int | None = None      # surface rank (0 = first) ; None = unranked
    source: str = ""                 # scope | recon | config | import
    feedback: tuple[str, ...] = ()   # ≤ FEEDBACK_MAX_ENTRIES, each ≤ FEEDBACK_MAX_CHARS
    last: Transition | None = None   # full history = successive JSONL lines

    def __post_init__(self) -> None:
        if self.kind not in _KINDS:
            raise ValueError(f"unknown kind: {self.kind!r}")
        _status(self.status)
        allowed = ASSET_STATUSES if self.kind == "asset" else ENDPOINT_STATUSES
        if self.status not in allowed:
            raise ValueError(f"status {self.status!r} is not valid for a {self.kind} item")
        if self.kind == "asset":
            if self.family is not None:
                raise ValueError("an asset item has no family")
            if self.ref_id != self.key:
                raise ValueError("an asset item's ref_id must equal its key")
        elif self.family not in _FAMILIES:
            raise ValueError(f"an endpoint item needs a known family, got {self.family!r}")
        if not self.id or not self.key or not self.ref_id or not self.campaign_id:
            raise ValueError("id, key, ref_id and campaign_id must be non-empty")
        for name in ("attempts", "max_attempts"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be an int >= 0")
        if not 1 <= self.max_attempts <= MAX_ATTEMPTS_CAP:
            raise ValueError(f"max_attempts must be in 1..{MAX_ATTEMPTS_CAP}")
        sources = ASSET_SOURCES if self.kind == "asset" else ENDPOINT_SOURCES
        if self.source not in sources:
            raise ValueError(f"source {self.source!r} is not valid for a {self.kind} item")
        if self.approved_by is not None and not is_valid_approver(self.approved_by):
            raise ValueError(f"invalid approver: {self.approved_by!r}")
        _exact_str_tuple(self.feedback, "feedback")
        feedback = self.feedback
        if len(feedback) > FEEDBACK_MAX_ENTRIES:
            raise ValueError(f"more than {FEEDBACK_MAX_ENTRIES} feedback entries")
        if any(len(entry) > FEEDBACK_MAX_CHARS for entry in feedback):
            raise ValueError(f"feedback entry longer than {FEEDBACK_MAX_CHARS} chars")
        if self.last is not None and self.last.dst != self.status:
            raise ValueError("last.dst must equal status")

    def to_record(self) -> dict[str, Any]:
        return {
            "type": "work_item",
            "id": self.id, "ts": self.ts, "campaign_id": self.campaign_id,
            "kind": self.kind, "key": self.key, "ref_id": self.ref_id,
            "family": self.family, "status": self.status, "attempts": self.attempts,
            "max_attempts": self.max_attempts, "finding_id": self.finding_id,
            "approved_by": self.approved_by, "priority": self.priority,
            "source": self.source, "feedback": list(self.feedback),
            "last": self.last.to_record() if self.last is not None else None,
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> WorkItem:
        if record.get("type") != "work_item":
            raise ValueError("not a work_item record")
        last_raw = record.get("last")
        priority = record.get("priority")
        if priority is not None and (isinstance(priority, bool) or not isinstance(priority, int)):
            raise TypeError("priority must be int or null")
        return cls(
            id=str(record["id"]),
            ts=str(record.get("ts", "")),
            campaign_id=str(record["campaign_id"]),
            kind=cast(Kind, record["kind"]),
            key=str(record["key"]),
            ref_id=str(record["ref_id"]),
            family=cast("Family | None", record.get("family")),
            status=_status(record["status"]),
            attempts=record.get("attempts", 0),
            max_attempts=record.get("max_attempts", 2),
            finding_id=_opt_str(record.get("finding_id"), "finding_id"),
            approved_by=_opt_str(record.get("approved_by"), "approved_by"),
            priority=priority,
            source=str(record.get("source", "")),
            feedback=_str_tuple(record.get("feedback", []), "feedback"),
            last=Transition.from_record(last_raw) if last_raw is not None else None,
        )


@dataclass(frozen=True)
class DroppedCandidate:
    """A candidate refused at admission (never a WorkItem) — traced for audit."""

    id: str                          # "dr_…"
    ts: str
    campaign_id: str
    candidate: str                   # safe_observation_url(...) then capped at 200
    source: str                      # recon | config | import | scope | (S3) burp
    reason: DropReason
    detail: str = ""

    def __post_init__(self) -> None:
        if self.reason not in _DROP_REASONS:
            raise ValueError(f"unknown drop reason: {self.reason!r}")
        if len(self.candidate) > CANDIDATE_MAX_CHARS or len(self.detail) > CANDIDATE_MAX_CHARS:
            raise ValueError(f"candidate/detail longer than {CANDIDATE_MAX_CHARS} chars")

    def to_record(self) -> dict[str, Any]:
        return {
            "type": "dropped", "id": self.id, "ts": self.ts, "campaign_id": self.campaign_id,
            "candidate": self.candidate, "source": self.source, "reason": self.reason,
            "detail": self.detail,
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> DroppedCandidate:
        if record.get("type") != "dropped":
            raise ValueError("not a dropped record")
        return cls(
            id=str(record["id"]), ts=str(record.get("ts", "")),
            campaign_id=str(record["campaign_id"]), candidate=str(record["candidate"]),
            source=str(record["source"]), reason=cast(DropReason, record["reason"]),
            detail=str(record.get("detail", "")),
        )


@dataclass(frozen=True)
class Checkpoint:
    """A human gate: a frozen, ordered list of items awaiting a decision."""

    id: str                          # "ck_…"
    ts: str
    campaign_id: str
    gate: Gate
    state: CheckpointState
    item_ids: tuple[str, ...]        # FROZEN order: CLI selectors "#1".."#n"
    approved_ids: tuple[str, ...] = ()
    rejected_ids: tuple[str, ...] = ()
    note: str = ""
    decided_ts: str | None = None

    def __post_init__(self) -> None:
        if self.gate not in _GATES:
            raise ValueError(f"unknown gate: {self.gate!r}")
        if self.state not in _CHECKPOINT_STATES:
            raise ValueError(f"unknown checkpoint state: {self.state!r}")
        for name in ("item_ids", "approved_ids", "rejected_ids"):
            _exact_str_tuple(getattr(self, name), name)
        if len(self.note) > NOTE_MAX_CHARS:
            raise ValueError(f"note longer than {NOTE_MAX_CHARS} chars")
        items, approved, rejected = set(self.item_ids), set(self.approved_ids), set(
            self.rejected_ids
        )
        if len(items) != len(self.item_ids):
            raise ValueError("item_ids must be unique")
        if not approved <= items or not rejected <= items or approved & rejected:
            raise ValueError("approved_ids/rejected_ids must be disjoint subsets of item_ids")
        if self.state == "decided":
            if self.decided_ts is None:
                raise ValueError("a decided checkpoint needs decided_ts")
            if approved | rejected != items:
                raise ValueError("a decided checkpoint decides every item")
        elif approved or rejected or self.decided_ts is not None:
            raise ValueError("a pending checkpoint carries no decision")

    def to_record(self) -> dict[str, Any]:
        return {
            "type": "checkpoint", "id": self.id, "ts": self.ts,
            "campaign_id": self.campaign_id, "gate": self.gate, "state": self.state,
            "item_ids": list(self.item_ids), "approved_ids": list(self.approved_ids),
            "rejected_ids": list(self.rejected_ids), "note": self.note,
            "decided_ts": self.decided_ts,
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> Checkpoint:
        if record.get("type") != "checkpoint":
            raise ValueError("not a checkpoint record")
        return cls(
            id=str(record["id"]), ts=str(record.get("ts", "")),
            campaign_id=str(record["campaign_id"]), gate=cast(Gate, record["gate"]),
            state=cast(CheckpointState, record["state"]),
            item_ids=_str_tuple(record.get("item_ids", []), "item_ids"),
            approved_ids=_str_tuple(record.get("approved_ids", []), "approved_ids"),
            rejected_ids=_str_tuple(record.get("rejected_ids", []), "rejected_ids"),
            note=str(record.get("note", "")),
            decided_ts=_opt_str(record.get("decided_ts"), "decided_ts"),
        )


@dataclass(frozen=True)
class CampaignConfig:
    """Campaign configuration, FROZEN at ``campaign run`` (resume refuses any change)."""

    gates: frozenset[Gate] = DEFAULT_GATES
    max_attempts: int = 2
    max_iterations: int = 200
    max_items: int = 500
    families: tuple[Family, ...] = ()  # () = every family configured in accounts.json
    surface: bool = True
    skip_recon: bool = False
    retest: bool = False             # also re-enqueue already-tested leads
    enable_mutation: bool = False
    enable_timing: bool = False
    enable_second_order: bool = False
    max_steps: int = 6
    gating: Gating = "campaign"      # S4-8 (§S4.16.5): field ADDED LAST, frozen at `run`

    def to_record(self) -> dict[str, Any]:
        """The ``campaign.json`` form: ``gating`` is OMITTED at its default ("campaign"), so a
        default campaign's file stays byte-identical to a pre-S4-8 one (D5)."""
        record: dict[str, Any] = {
            "gates": sorted(self.gates), "max_attempts": self.max_attempts,
            "max_iterations": self.max_iterations, "max_items": self.max_items,
            "families": list(self.families), "surface": self.surface,
            "skip_recon": self.skip_recon, "retest": self.retest,
            "enable_mutation": self.enable_mutation, "enable_timing": self.enable_timing,
            "enable_second_order": self.enable_second_order, "max_steps": self.max_steps,
        }
        if self.gating != "campaign":
            record["gating"] = self.gating
        return record

    def full_record(self) -> dict[str, Any]:
        """Every key, ``gating`` ALWAYS included (the comparison form of ``resume``)."""
        return self.to_record() | {"gating": self.gating}

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> CampaignConfig:
        unknown = set(record) - set(cls().full_record())  # J2: "gating" is a known key
        if unknown:
            raise ValueError(f"unknown config key(s): {sorted(unknown)}")
        gating = record.get("gating", "campaign")
        if not isinstance(gating, str):
            raise TypeError("gating must be a str")
        if gating not in GATINGS:
            raise ValueError(f"unknown gating: {gating!r} (one of {', '.join(GATINGS)})")
        gates = _str_tuple(record.get("gates", sorted(DEFAULT_GATES)), "gates")
        families = _str_tuple(record.get("families", []), "families")
        bools = ("surface", "skip_recon", "retest", "enable_mutation", "enable_timing",
                 "enable_second_order")
        defaults = cls()
        values: dict[str, Any] = {}
        for name in bools:
            raw = record.get(name, getattr(defaults, name))
            if not isinstance(raw, bool):
                raise TypeError(f"{name} must be a bool")
            values[name] = raw
        for name in ("max_attempts", "max_iterations", "max_items", "max_steps"):
            raw = record.get(name, getattr(defaults, name))
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise TypeError(f"{name} must be an int")
            values[name] = raw
        config = cls(
            gates=frozenset(cast("tuple[Gate, ...]", gates)),
            families=cast("tuple[Family, ...]", families),
            gating=cast(Gating, gating),
            **values,
        )
        validate_config(config)
        return config


def validate_config(config: CampaignConfig) -> None:
    """``ValueError``: mutation or second-order without ``before_hunt`` (an empty gate set
    included), bounds ≤ 0, ``max_attempts > MAX_ATTEMPTS_CAP``, ``max_steps > MAX_STEPS_CAP``
    (S2-5: also replayed by ``from_record``, so a frozen ``campaign.json`` beyond the cap is
    unreadable), unknown gate/family."""
    unknown_gates = set(config.gates) - _GATES
    if unknown_gates:
        raise ValueError(f"unknown gate(s): {sorted(unknown_gates)}")
    if config.gating not in GATINGS:  # S4-8: a hand-built config too (from_record checks first)
        raise ValueError(f"unknown gating: {config.gating!r}")
    unknown_families = set(config.families) - _FAMILIES
    if unknown_families:
        raise ValueError(f"unknown family(ies): {sorted(unknown_families)}")
    for name in ("max_attempts", "max_iterations", "max_items", "max_steps"):
        value = getattr(config, name)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive int, got {value!r}")
    if config.max_attempts > MAX_ATTEMPTS_CAP:
        raise ValueError(f"max_attempts must be <= {MAX_ATTEMPTS_CAP}")
    if config.max_steps > MAX_STEPS_CAP:
        raise ValueError(f"max_steps must be <= {MAX_STEPS_CAP}")
    # Both write server state (csrf; the second-order sqli setter) => a human decides on the
    # lot before any hunt: before_hunt is mandatory, so `--gates none` is refused (v1.12.2).
    for flag in ("enable_mutation", "enable_second_order"):
        if getattr(config, flag) and not config.gates:
            raise ValueError(f"{flag} refuses an empty gate set (--gates none)")
        if getattr(config, flag) and "before_hunt" not in config.gates:
            raise ValueError(f"{flag} requires the before_hunt gate")


@dataclass(frozen=True)
class CampaignMeta:
    """``campaign.json``: identity, frozen config and run state of a campaign."""

    id: str                          # "cp_…"
    target: str
    created_ts: str
    config: CampaignConfig
    state: CampaignState
    iterations: int = 0
    card_id: str = ""                # S1: --model card ; S2: routing id
    reports: tuple[str, ...] = ()    # paths relative to bughunter_<t>/
    last_exit: int | None = None
    # v1.13 (S1.5-2, §S1.5.2): Lead.key format frozen for the WHOLE campaign — absent from an
    # older campaign.json => 1; new_campaign sets CURRENT_LEAD_KEY_VERSION; never changed after.
    lead_key_version: LeadKeyVersion = 1
    # v1.15 (S2-3, §S2.5): phase -> card id frozen for the campaign. () <=> card_id on the three
    # phases (ONE representation; campaign.json then has no "routing" key, byte-identical to a
    # pre-S2 file); otherwise TOTAL on ROUTABLE_PHASES, in that order, and not all == card_id.
    routing: tuple[tuple[RoutablePhase, str], ...] = ()

    def __post_init__(self) -> None:
        # Validated on EVERY construction (not only from_record): a bool, another int or a
        # str can never become a campaign's frozen key format.
        version: object = self.lead_key_version
        if (isinstance(version, bool) or not isinstance(version, int)
                or version not in LEAD_KEY_VERSIONS):
            raise ValueError(f"unknown lead_key_version: {version!r}")
        if not isinstance(self.routing, tuple):
            raise TypeError(f"routing must be a tuple, not {type(self.routing).__name__}")
        if self.routing:
            _check_routing(self.routing, "routing")
            if all(card == self.card_id for _, card in self.routing):
                raise ValueError("routing equal to card_id on every phase must be () "
                                 "(one representation)")

    def to_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "id": self.id, "target": self.target, "created_ts": self.created_ts,
            "config": self.config.to_record(), "state": self.state,
            "iterations": self.iterations, "card_id": self.card_id,
            "reports": list(self.reports), "last_exit": self.last_exit,
            "lead_key_version": self.lead_key_version,
        }
        if self.routing:  # written only when non-empty: a single-card campaign.json unchanged
            record["routing"] = dict(self.routing)
        return record

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> CampaignMeta:
        state = record["state"]
        if state not in _CAMPAIGN_STATES:
            raise ValueError(f"unknown campaign state: {state!r}")
        iterations = record.get("iterations", 0)
        if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 0:
            raise ValueError("iterations must be an int >= 0")
        last_exit = record.get("last_exit")
        bad_exit = isinstance(last_exit, bool) or not isinstance(last_exit, int)
        if last_exit is not None and bad_exit:
            raise TypeError("last_exit must be int or null")
        key_version = record.get("lead_key_version", 1)  # checked by __post_init__
        routing: tuple[tuple[RoutablePhase, str], ...] = ()
        if "routing" in record:  # absent => () ; present => a TOTAL mapping (never {} / null)
            routing = _routing_from_record(record["routing"], "routing")
        return cls(
            id=str(record["id"]), target=str(record["target"]),
            created_ts=str(record["created_ts"]),
            config=CampaignConfig.from_record(record["config"]),
            state=cast(CampaignState, state), iterations=iterations,
            card_id=str(record.get("card_id", "")),
            reports=_str_tuple(record.get("reports", []), "reports"),
            last_exit=last_exit, lead_key_version=key_version, routing=routing,
        )


# --- S2-3 (§S2.5): frozen routing + card-use history --------------------------------------

def _check_routing(routing: object, what: str) -> None:
    """A TOTAL routing: ``((phase, card_id), …)`` over ROUTABLE_PHASES, in that order, with
    non-empty str ids."""
    if not isinstance(routing, tuple) or not all(
        isinstance(e, tuple) and len(e) == 2 and isinstance(e[0], str) and isinstance(e[1], str)
        for e in routing
    ):
        raise TypeError(f"{what} must be a tuple of (phase, card_id) str pairs")
    phases = tuple(phase for phase, _ in routing)
    if phases != ROUTABLE_PHASES:
        raise ValueError(f"{what} must map exactly {', '.join(ROUTABLE_PHASES)} in that order, "
                         f"got {list(phases)}")
    if any(not card for _, card in routing):
        raise ValueError(f"{what}: empty card id")


def _routing_from_record(raw: object, what: str) -> tuple[tuple[RoutablePhase, str], ...]:
    """JSON ``{phase: card_id}`` (TOTAL) -> the canonical ordered tuple."""
    if not isinstance(raw, dict):
        raise TypeError(f"{what} must be a JSON object {{phase: card_id}}")
    if set(raw) != set(ROUTABLE_PHASES):
        raise ValueError(f"{what} must map exactly {', '.join(ROUTABLE_PHASES)}, "
                         f"got {sorted(map(str, raw))}")
    out = tuple((phase, raw[phase]) for phase in ROUTABLE_PHASES)
    _check_routing(out, what)
    return out


def _canonical_routing(
    card_id: str, routing: Mapping[RoutablePhase, str] | None
) -> tuple[tuple[RoutablePhase, str], ...]:
    """The ONE stored form of a campaign routing: ``()`` for None or ``card_id`` on every
    phase; otherwise the TOTAL ordered tuple (``ValueError``/``TypeError`` if not total)."""
    if routing is None:
        return ()
    if set(routing) != set(ROUTABLE_PHASES):
        raise ValueError(f"a campaign routing maps exactly {', '.join(ROUTABLE_PHASES)}, "
                         f"got {sorted(routing)}")
    out = tuple((phase, routing[phase]) for phase in ROUTABLE_PHASES)
    _check_routing(out, "routing")
    return () if all(card == card_id for _, card in out) else out


def effective_routing(meta: CampaignMeta) -> dict[RoutablePhase, str] | None:
    """``meta.routing`` if non-empty; else ``card_id`` on the three phases; else ``None``
    (a forged meta without any card)."""
    if meta.routing:
        return dict(meta.routing)
    if meta.card_id:
        return dict.fromkeys(ROUTABLE_PHASES, meta.card_id)
    return None


CardUseEvent = Literal["run", "resume", "reroute"]
_CARD_USE_EVENTS: frozenset[str] = frozenset(get_args(CardUseEvent))
_CARD_USE_KEYS: frozenset[str] = frozenset(
    {"type", "campaign_id", "ts", "event", "iteration", "routing", "run_ids", "sources"}
)


def _distinct_ids(routing: tuple[tuple[RoutablePhase, str], ...]) -> list[str]:
    """Card ids of a routing, first appearance in ROUTABLE_PHASES order (= distinct())."""
    return list(dict.fromkeys(card for _, card in routing))


def _check_pairs(pairs: object, what: str) -> list[str]:
    if not isinstance(pairs, tuple) or not all(
        isinstance(e, tuple) and len(e) == 2 and isinstance(e[0], str) and isinstance(e[1], str)
        and e[0] and e[1] for e in pairs
    ):
        raise TypeError(f"{what} must be a tuple of non-empty (card_id, value) str pairs")
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError(f"{what}: duplicate card id")
    return keys


def _pairs_from_record(raw: object, order: list[str], what: str) -> tuple[tuple[str, str], ...]:
    """JSON ``{card_id: str}`` -> pairs in the routing's distinct order (sort_keys-proof)."""
    if not isinstance(raw, dict):
        raise TypeError(f"{what} must be a JSON object {{card_id: str}}")
    unknown = set(raw) - set(order)
    if unknown:
        raise ValueError(f"{what}: card id(s) not in the routing: {sorted(map(str, unknown))}")
    return tuple((card, raw[card]) for card in order if card in raw)


@dataclass(frozen=True)
class CardUse:
    """One line of ``bughunter_<t>/campaign_cards.jsonl``: the cards ONE run/resume used."""

    campaign_id: str
    ts: str                          # "" => stamped by the store
    event: CardUseEvent
    iteration: int                   # meta.iterations when the execution started
    routing: tuple[tuple[RoutablePhase, str], ...]   # TOTAL, single card too (THIS execution)
    run_ids: tuple[tuple[str, str], ...]             # (card_id, logger run_id), one per card
    sources: tuple[tuple[str, str], ...] = ()        # (card_id, resolved path) — hint ONLY

    def __post_init__(self) -> None:
        if not isinstance(self.campaign_id, str) or not self.campaign_id:
            raise ValueError("campaign_id must be a non-empty str")
        if not isinstance(self.ts, str):
            raise TypeError("ts must be a str")
        if self.event not in _CARD_USE_EVENTS:
            raise ValueError(f"unknown card-use event: {self.event!r}")
        it: object = self.iteration
        if isinstance(it, bool) or not isinstance(it, int) or it < 0:
            raise ValueError("iteration must be an int >= 0")
        _check_routing(self.routing, "routing")
        order = _distinct_ids(self.routing)
        if _check_pairs(self.run_ids, "run_ids") != order:
            raise ValueError(f"run_ids must map exactly the routed cards {order}, in order")
        sources = _check_pairs(self.sources, "sources")
        if sources != [card for card in order if card in sources]:
            raise ValueError(f"sources must be a subset of the routed cards {order}, in order")

    def to_record(self) -> dict[str, Any]:
        return {
            "type": "card_use", "campaign_id": self.campaign_id, "ts": self.ts,
            "event": self.event, "iteration": self.iteration, "routing": dict(self.routing),
            "run_ids": dict(self.run_ids), "sources": dict(self.sources),
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> CardUse:
        if record.get("type") != "card_use":
            raise ValueError("not a card_use record")
        unknown = set(record) - _CARD_USE_KEYS
        if unknown:
            raise ValueError(f"unknown card_use key(s): {sorted(unknown)}")
        for name in ("campaign_id", "ts", "event"):
            if not isinstance(record.get(name), str):
                raise TypeError(f"{name} must be a str")
        iteration = record.get("iteration")
        if isinstance(iteration, bool) or not isinstance(iteration, int):
            raise TypeError("iteration must be an int")
        routing = _routing_from_record(record.get("routing"), "routing")
        order = _distinct_ids(routing)
        run_ids = _pairs_from_record(record.get("run_ids"), order, "run_ids")
        sources = _pairs_from_record(record.get("sources", {}), order, "sources")
        return cls(
            campaign_id=record["campaign_id"], ts=record["ts"],
            event=cast(CardUseEvent, record["event"]), iteration=iteration,
            routing=routing, run_ids=run_ids, sources=sources,
        )
