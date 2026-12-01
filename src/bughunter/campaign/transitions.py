"""Campaign state machine (PLAN §S1.6, FIGÉ v1.12) — a PURE function.

``transition`` maps (item, event) to the next item following the frozen 12-row table and
raises :class:`IllegalTransition` for anything else. It performs no I/O and reads no clock
(``ts`` is reset to ``""``; the store stamps it). Feedback goes through
:func:`campaign.feedback.push_feedback` (scrubbed, capped, last N kept).

Convergence: every engine event either moves the item strictly forward or increments
``attempts``; the only back edge (row 7) increments too; ``attempts`` is reset ONLY by
``HUMAN_REQUEUE``. Exhaustion = ``attempts >= max_attempts`` after the increment.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Literal, get_args

from bughunter.memory import Finding
from bughunter.tools.safety import redact_observation_text

from .feedback import push_feedback
from .model import (
    FEEDBACK_MAX_ENTRIES,
    NOTE_MAX_CHARS,
    TERMINAL,
    UNPROBED_EVENTS,
    WITHDRAW_REASONS,
    Actor,
    Status,
    Transition,
    WorkItem,
    is_valid_approver,
)

Event = Literal[
    "RECON_DONE", "RECON_FAILED", "HUNT_POSITIVE", "HUNT_NEGATIVE", "HUNT_UNPROBED",
    "VALIDATE_CONFIRMED", "VALIDATE_REJECTED", "VALIDATE_UNPROBED", "WITHDRAWN",
    "HUMAN_REQUEUE", "HUMAN_DISCARD",
]
EVENTS: frozenset[str] = frozenset(get_args(Event))
HUMAN_EVENTS: frozenset[str] = frozenset({"HUMAN_REQUEUE", "HUMAN_DISCARD"})

# The static edge set of the frozen table, EXHAUSTED destinations included:
# (src, event, actor, dst). ``transition`` never produces an edge outside it, and the
# store refuses any update whose ``(last.src, last.event, last.actor, status)`` is not in it.
LEGAL_EDGES: frozenset[tuple[Status, Event, Actor, Status]] = frozenset({
    ("to_recon", "RECON_DONE", "engine", "done"),                         # 1
    ("to_recon", "RECON_FAILED", "engine", "to_recon"),                   # 2
    ("to_recon", "RECON_FAILED", "engine", "needs_human"),
    ("to_hunt", "HUNT_POSITIVE", "engine", "to_validate"),                # 3
    ("to_hunt", "HUNT_NEGATIVE", "engine", "to_hunt"),                    # 4
    ("to_hunt", "HUNT_NEGATIVE", "engine", "discarded"),
    ("to_hunt", "HUNT_UNPROBED", "engine", "to_hunt"),                    # 5
    ("to_hunt", "HUNT_UNPROBED", "engine", "needs_human"),
    ("to_validate", "VALIDATE_CONFIRMED", "engine", "confirmed"),         # 6
    ("to_validate", "VALIDATE_REJECTED", "engine", "to_hunt"),            # 7
    ("to_validate", "VALIDATE_REJECTED", "engine", "needs_human"),
    ("to_validate", "VALIDATE_UNPROBED", "engine", "to_validate"),        # 8
    ("to_validate", "VALIDATE_UNPROBED", "engine", "needs_human"),
    ("to_recon", "WITHDRAWN", "engine", "discarded"),                     # 9
    ("to_hunt", "WITHDRAWN", "engine", "discarded"),
    ("to_validate", "WITHDRAWN", "engine", "discarded"),
    ("needs_human", "HUMAN_REQUEUE", "human", "to_recon"),                # 10
    ("needs_human", "HUMAN_REQUEUE", "human", "to_hunt"),
    ("to_recon", "HUMAN_DISCARD", "human", "discarded"),                  # 11
    ("to_hunt", "HUMAN_DISCARD", "human", "discarded"),
    ("to_validate", "HUMAN_DISCARD", "human", "discarded"),
    ("needs_human", "HUMAN_DISCARD", "human", "discarded"),
})
# Events that increment ``attempts`` and their (exhausted destination, reason).
EXHAUSTION: dict[str, tuple[Status, str]] = {
    "RECON_FAILED": ("needs_human", "EXHAUSTED_RECON"),
    "HUNT_NEGATIVE": ("discarded", "EXHAUSTED_NEGATIVE"),
    "HUNT_UNPROBED": ("needs_human", "EXHAUSTED_UNPROBED"),
    "VALIDATE_REJECTED": ("needs_human", "EXHAUSTED_DISPUTED"),
    "VALIDATE_UNPROBED": ("needs_human", "EXHAUSTED_UNPROBED"),
}
# Events that push ONE feedback entry (RECON_FAILED: optional), and finding_id effects.
FEEDBACK_EVENTS: frozenset[str] = frozenset({"HUNT_NEGATIVE", "HUNT_UNPROBED",
                                             "VALIDATE_REJECTED"})
CLEARS_FINDING: frozenset[str] = frozenset({"VALIDATE_REJECTED", "HUMAN_REQUEUE"})
# Engine dispatch rows 1-5: only ever on an approved item.
_DISPATCH_EVENTS: frozenset[str] = frozenset(
    {"RECON_DONE", "RECON_FAILED", "HUNT_POSITIVE", "HUNT_NEGATIVE", "HUNT_UNPROBED"}
)

class IllegalTransition(ValueError):
    """Raised for any (status, event, actor, guard) combination absent from the table."""


def is_confirmable(finding: Finding) -> bool:
    """§9 / I8: ``validated`` + CONFIRMED verdict + ``independent`` + non-empty ``evidence_ref``."""
    v = finding.validator
    return (
        finding.status == "validated"
        and v is not None
        and v.verdict == "CONFIRMED"
        and v.independent is True
        and bool(v.evidence_ref)
    )


def _is_capturable_draft(finding: Finding) -> bool:
    ev = finding.evidence
    return (
        finding.status == "draft"
        and ev.captured is True
        and bool(ev.request_ref)
        and bool(ev.response_ref)
    )


def _scrub_note(note: str) -> str:
    return redact_observation_text(note)[:NOTE_MAX_CHARS]


# Caller-supplied causes of an unprobed attempt (rows 5/8 only) -> (reason, exhausted reason).
_UNPROBED_CAUSES: dict[str, tuple[str, str]] = {
    "STEP_BUDGET": ("STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"),        # v1.13, §S1.5.3
    "SCOPE_REFUSED": ("SCOPE_REFUSED", "EXHAUSTED_SCOPE_REFUSED"),  # v1.15, S2-6 §S2.7
    "PARTIAL_REFUSED": ("PARTIAL_REFUSED", "EXHAUSTED_PARTIAL_REFUSED"),  # v1.18, §H.2(d)
}


def _unprobed_reasons(event: str, reason: str | None) -> tuple[str, str]:
    """(reason while attempts remain, reason once exhausted) of rows 5/8 (only used there;
    a WITHDRAWN reason is not a cause)."""
    return _UNPROBED_CAUSES.get(reason or "", (event, "EXHAUSTED_UNPROBED"))


def transition(
    item: WorkItem,
    event: Event,
    *,
    actor: Actor,
    step: int,
    finding: Finding | None = None,
    feedback: str | None = None,
    reason: str | None = None,
    note: str = "",
) -> WorkItem:
    """Apply ``event`` to ``item`` (PURE). Any row absent from the table => IllegalTransition."""
    if event not in EVENTS:
        raise IllegalTransition(f"unknown event: {event!r}")
    if actor not in ("engine", "human"):
        raise IllegalTransition(f"unknown actor: {actor!r}")
    src = item.status
    if src in TERMINAL:
        raise IllegalTransition(f"{src} is terminal: {event} refused")
    human_event = event in HUMAN_EVENTS
    if human_event and actor != "human":
        raise IllegalTransition(f"{event} requires actor='human'")
    if not human_event and actor != "engine":
        raise IllegalTransition(f"{event} requires actor='engine'")
    if not human_event and note:
        raise IllegalTransition("a note is for human decisions only")
    if isinstance(step, bool) or not isinstance(step, int) or step < 0:
        raise IllegalTransition("step must be an int >= 0")
    if feedback is not None and not isinstance(feedback, str):
        raise IllegalTransition("feedback must be ONE str entry")
    # Caller-supplied reason (v1.13): WITHDRAWN => a withdraw reason (row 9); rows 5/8 =>
    # None, "STEP_BUDGET" (the step budget ran out, §S1.5.3), "SCOPE_REFUSED" (every tool
    # call refused by the scope guard, S2-6 §S2.7) or "PARTIAL_REFUSED" (every call refused,
    # >= 1 after requests were sent, S2.5-2 §H.2(d)); any other event => None.
    if reason is not None and event != "WITHDRAWN" and not (
        event in UNPROBED_EVENTS and reason in _UNPROBED_CAUSES
    ):
        raise IllegalTransition(f"{event} takes no caller-supplied reason {reason!r}")
    unprobed_reason, unprobed_exhausted = _unprobed_reasons(event, reason)

    takes_finding = event in ("HUNT_POSITIVE", "VALIDATE_CONFIRMED", "VALIDATE_REJECTED",
                              "VALIDATE_UNPROBED")
    takes_feedback = event in ("RECON_FAILED", "HUNT_NEGATIVE", "HUNT_UNPROBED",
                               "VALIDATE_REJECTED")
    if finding is not None and not takes_finding:
        raise IllegalTransition(f"{event} takes no finding")
    if feedback is not None and not takes_feedback:
        raise IllegalTransition(f"{event} takes no feedback")

    attempts = item.attempts
    finding_id = item.finding_id
    approved_by = item.approved_by
    entries = item.feedback
    exhausted_dst: Status | None = None
    exhausted_reason = ""
    dst: Status
    out_reason: str = event

    def bump(to_exhausted: Status, why: str) -> None:
        nonlocal attempts, exhausted_dst, exhausted_reason
        attempts += 1
        exhausted_dst, exhausted_reason = to_exhausted, why

    def need_approval() -> None:
        if item.approved_by is None:
            raise IllegalTransition(f"{event} on an unapproved item")

    def need_feedback() -> str:
        if feedback is None or not feedback.strip():
            raise IllegalTransition(f"{event} requires feedback")
        return feedback

    def need_current(f: Finding | None) -> Finding:
        if f is None:
            raise IllegalTransition(f"{event} requires the finding")
        if item.finding_id is None or f.id != item.finding_id:
            raise IllegalTransition(f"{event}: finding is not the item's current finding")
        return f

    if src == "to_recon" and event == "RECON_DONE":                      # row 1
        need_approval()
        dst = "done"
    elif src == "to_recon" and event == "RECON_FAILED":                  # row 2
        need_approval()
        if feedback is not None:
            entries = push_feedback(entries, feedback)
        dst = "to_recon"
        bump("needs_human", "EXHAUSTED_RECON")
    elif src == "to_hunt" and event == "HUNT_POSITIVE":                  # row 3
        need_approval()
        if finding is None or not _is_capturable_draft(finding):
            raise IllegalTransition("HUNT_POSITIVE requires a draft with captured evidence")
        finding_id = finding.id
        dst = "to_validate"
    elif src == "to_hunt" and event == "HUNT_NEGATIVE":                  # row 4
        need_approval()
        entries = push_feedback(entries, need_feedback())
        dst = "to_hunt"
        bump("discarded", "EXHAUSTED_NEGATIVE")
    elif src == "to_hunt" and event == "HUNT_UNPROBED":                  # row 5
        need_approval()
        entries = push_feedback(entries, need_feedback())
        dst = "to_hunt"
        out_reason = unprobed_reason
        bump("needs_human", unprobed_exhausted)
    elif src == "to_validate" and event == "VALIDATE_CONFIRMED":         # row 6
        if not is_confirmable(need_current(finding)):
            raise IllegalTransition(
                "VALIDATE_CONFIRMED requires validated + CONFIRMED + independent + evidence_ref"
            )
        dst = "confirmed"
    elif src == "to_validate" and event == "VALIDATE_REJECTED":          # row 7
        if need_current(finding).status != "retracted":
            raise IllegalTransition("VALIDATE_REJECTED requires a retracted finding")
        entries = push_feedback(entries, need_feedback())
        finding_id = None
        dst = "to_hunt"
        bump("needs_human", "EXHAUSTED_DISPUTED")
    elif src == "to_validate" and event == "VALIDATE_UNPROBED":          # row 8
        if need_current(finding).status != "draft":
            raise IllegalTransition("VALIDATE_UNPROBED requires the finding to still be draft")
        dst = "to_validate"
        out_reason = unprobed_reason
        bump("needs_human", unprobed_exhausted)
    elif src in ("to_recon", "to_hunt", "to_validate") and event == "WITHDRAWN":  # row 9
        if reason not in WITHDRAW_REASONS:
            raise IllegalTransition(f"WITHDRAWN requires reason in {sorted(WITHDRAW_REASONS)}")
        out_reason = reason
        dst = "discarded"
    elif src == "needs_human" and event == "HUMAN_REQUEUE":              # row 10
        dst = "to_recon" if item.kind == "asset" else "to_hunt"
        approved_by = "human"
        finding_id = None
        attempts = 0
    elif src in ("to_recon", "to_hunt", "to_validate", "needs_human") and (
        event == "HUMAN_DISCARD"
    ):                                                                   # row 11
        dst = "discarded"
    else:
        raise IllegalTransition(f"no transition for {src} --{event}-->")

    if exhausted_dst is not None and attempts >= item.max_attempts:
        dst = exhausted_dst
        out_reason = exhausted_reason
    if (src, event, actor, dst) not in LEGAL_EDGES:  # defence in depth: table and edges agree
        raise IllegalTransition(f"edge {src} --{event}/{actor}--> {dst} is not in LEGAL_EDGES")

    last = Transition(
        src=src, dst=dst, event=event, reason=out_reason, actor=actor, step=step,
        note=_scrub_note(note) if note else "",
    )
    return replace(
        item, ts="", status=dst, attempts=attempts, finding_id=finding_id,
        approved_by=approved_by, feedback=entries, last=last,
    )


# Statuses on which a FIRST approval (None -> valid approver) may be recorded. ``to_validate``
# (PLAN amendment after S1b-2): an imported draft of a ``mutating`` vertical is gated at
# ``before_hunt`` before its replay; the store cannot know ``mutating`` and an approval only
# ever adds gating, so it is accepted for any vertical.
_APPROVABLE: frozenset[Status] = frozenset({"to_recon", "to_hunt", "to_validate"})


def with_approval(item: WorkItem, approver: str) -> WorkItem:
    """Record a first approval on a ``to_recon``/``to_hunt``/``to_validate`` item (status
    unchanged)."""
    if item.status not in _APPROVABLE:
        raise IllegalTransition(f"cannot approve an item in {item.status}")
    if item.approved_by is not None:
        raise IllegalTransition(f"item already approved by {item.approved_by}")
    if not is_valid_approver(approver):
        raise IllegalTransition(f"invalid approver: {approver!r}")
    return replace(item, ts="", approved_by=approver)


def initial_lead_status(
    *, tested: bool, last_finding: Finding | None, retest: bool
) -> tuple[Status, str | None, str] | None:
    """Initial (status, finding_id, "CREATED"|"IMPORTED") of a lead, or None (not admitted).

    untested => to_hunt ; tested + last finding draft => to_validate ; tested + last finding
    confirmable (validated & independent & CONFIRMED & evidence_ref, the SAME predicate as
    row 6 / I8) => confirmed (IMPORTED) ; tested otherwise => None (to_hunt if ``retest``).
    """
    if not tested:
        return ("to_hunt", None, "CREATED")
    if last_finding is not None:
        if last_finding.status == "draft":
            return ("to_validate", last_finding.id, "CREATED")
        if is_confirmable(last_finding):
            return ("confirmed", last_finding.id, "IMPORTED")
    if retest:
        return ("to_hunt", None, "CREATED")
    return None


def _pushed(previous: tuple[str, ...], new: tuple[str, ...]) -> bool:
    """``new`` is ``previous`` plus exactly ONE appended entry, last N kept."""
    return bool(new) and new == (*previous, new[-1])[-FEEDBACK_MAX_ENTRIES:]


def check_successor(previous: WorkItem, item: WorkItem) -> None:
    """``ValueError`` unless ``item`` is a legal update of the stored ``previous`` (PURE).

    Same state (``last`` unchanged): only ``ts``, ``priority`` and a first approval
    (``None`` -> a ``ck_…`` checkpoint id, on an :data:`_APPROVABLE` status) may change;
    the store additionally requires that checkpoint to be decided and to approve the item.
    Transition: ``(last.src, last.event, last.actor, status)`` is in :data:`LEGAL_EDGES`
    from the stored status, ``attempts`` = previous + bump (0 for HUMAN_REQUEUE) with the exhausted
    destination iff ``attempts >= max_attempts``, and feedback / ``finding_id`` /
    ``approved_by`` / ``priority`` follow the row. A replay built from a stale copy fails.
    """
    def same(*names: str) -> None:
        for name in names:
            if getattr(previous, name) != getattr(item, name):
                raise ValueError(f"work item {item.id}: {name} may not change here")

    same("id", "campaign_id", "kind", "key", "ref_id", "family", "source", "max_attempts")
    if item.last == previous.last:
        same("status", "attempts", "finding_id", "feedback")
        if item.approved_by != previous.approved_by and not (
            previous.approved_by is None
            and previous.status in _APPROVABLE
            and is_valid_approver(item.approved_by)
            and str(item.approved_by).startswith("ck_")   # a checkpoint decision, only
        ):
            raise ValueError(f"work item {item.id}: approved_by may only be set once")
        return

    last = item.last
    if last is None or last.src != previous.status:
        raise ValueError(f"work item {item.id}: stale update (not from {previous.status})")
    if (last.src, last.event, last.actor, item.status) not in LEGAL_EDGES:
        raise ValueError(f"work item {item.id}: illegal edge {last.src} --{last.event}--> "
                         f"{item.status}")
    if previous.last is not None and last.step < previous.last.step:
        raise ValueError(f"work item {item.id}: step went backwards")
    same("priority")
    event = last.event
    if event in _DISPATCH_EVENTS and previous.approved_by is None:     # rows 1-5
        raise ValueError(f"work item {item.id}: {event} on an unapproved item")
    if event.startswith("VALIDATE_") and previous.finding_id is None:   # rows 6-8 (I8)
        raise ValueError(f"work item {item.id}: {event} without a current finding")
    if event == "HUMAN_REQUEUE":
        expected_attempts = 0
    elif event in EXHAUSTION:
        expected_attempts = previous.attempts + 1
    else:
        expected_attempts = previous.attempts
    if item.attempts != expected_attempts:
        raise ValueError(f"work item {item.id}: attempts must be {expected_attempts}")
    if event in EXHAUSTION:
        exhausted_dst, why = EXHAUSTION[event]
        exhausted = item.attempts >= item.max_attempts
        if (item.status == exhausted_dst) != exhausted:
            raise ValueError(f"work item {item.id}: exhaustion does not match attempts")
        expected = {why if exhausted else event}
        if event in UNPROBED_EVENTS:  # rows 5/8 also accept a cause (§S1.5.3, S2-6)
            expected |= {exhausted_why if exhausted else why_now
                         for why_now, exhausted_why in _UNPROBED_CAUSES.values()}
        if last.reason not in expected:
            raise ValueError(f"work item {item.id}: reason must be one of {sorted(expected)}")
    elif event == "WITHDRAWN":
        if last.reason not in WITHDRAW_REASONS:
            raise ValueError(f"work item {item.id}: WITHDRAWN needs a withdraw reason")
    elif last.reason != event:
        raise ValueError(f"work item {item.id}: reason must be {event}")
    if event in FEEDBACK_EVENTS or (event == "RECON_FAILED" and item.feedback != previous.feedback):
        if not _pushed(previous.feedback, item.feedback):
            raise ValueError(f"work item {item.id}: feedback must append ONE entry")
    else:
        same("feedback")
    if event in CLEARS_FINDING:
        if item.finding_id is not None:
            raise ValueError(f"work item {item.id}: {event} clears finding_id")
    elif event == "HUNT_POSITIVE":
        if not item.finding_id:
            raise ValueError(f"work item {item.id}: HUNT_POSITIVE sets finding_id")
    else:
        same("finding_id")
    if event == "HUMAN_REQUEUE":
        if item.approved_by != "human":
            raise ValueError(f"work item {item.id}: HUMAN_REQUEUE sets approved_by='human'")
    else:
        same("approved_by")
