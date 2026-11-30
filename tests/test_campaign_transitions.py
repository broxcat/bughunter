"""S1b-1 — PURE campaign state machine (PLAN §S1.6, §S1.13 I7/I8, §S1.14).

The full 12-row table: every legal row, then EVERY (status, event, actor) combination not
in the table generated and asserted to raise. Exhaustion, convergence bound, I7
(needs_human only left by a human command), I8 (confirmed needs a validated, independent
finding with an evidence_ref), ``with_approval``, ``initial_lead_status`` and purity.
No ledger, no network: inert placeholder ids only.
"""

from __future__ import annotations

import ast
import builtins
import os
import socket
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, get_args

import pytest

from bughunter.campaign.model import (
    ASSET_STATUSES,
    ENDPOINT_STATUSES,
    TRANSITION_EVENTS,
    WorkItem,
)
from bughunter.campaign.transitions import (
    LEGAL_EDGES,
    Event,
    IllegalTransition,
    initial_lead_status,
    transition,
    with_approval,
)
from bughunter.memory import Evidence, Finding, ValidatorVerdict

EVENTS: tuple[str, ...] = get_args(Event)
ENGINE_EVENTS = tuple(e for e in EVENTS if not e.startswith("HUMAN_"))


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign unit test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _finding(
    status: str = "draft", *, fid: str = "fd_1", captured: bool = True, refs: bool = True,
    verdict: str | None = None, independent: bool = True, evidence_ref: str = "raw/v.txt",
) -> Finding:
    validator = (
        ValidatorVerdict(verdict=verdict, independent=independent, model_id="m",
                         evidence_ref=evidence_ref)
        if verdict is not None else None
    )
    ref = "raw/r.txt" if refs else ""
    return Finding(
        id=fid, ts="", hypothesis_id="hy_1", title="t", severity="HIGH", cwe=[], wstg=[],
        repro_steps=[], evidence=Evidence(request_ref=ref, response_ref=ref, captured=captured),
        validator=validator, status=status,
    )


CONFIRMED = _finding("validated", verdict="CONFIRMED")
RETRACTED = _finding("retracted", verdict="REJECTED")
DRAFT = _finding("draft")


def _item(status: str, *, kind: str | None = None, **kw: Any) -> WorkItem:
    if kind is None:
        kind = "asset" if status in ("to_recon", "done") else "endpoint"
    base: dict[str, Any] = {
        "id": "wi_1", "ts": "", "campaign_id": "cp_1", "kind": kind,
        "key": "https://app.example/" if kind == "asset" else "idor:GET:/r/{id}:id",
        "ref_id": "https://app.example/" if kind == "asset" else "ep_1",
        "family": None if kind == "asset" else "idor", "status": status,
        "approved_by": "ck_1", "max_attempts": 2,
        "finding_id": "fd_1" if status == "to_validate" else None,
        "source": "recon" if kind == "asset" else "config",
    }
    base.update(kw)
    return WorkItem(**base)


def _kwargs(event: str) -> dict[str, Any]:
    """Arguments that SATISFY the row's guards, so only the table decides legality."""
    return {
        "RECON_FAILED": {"feedback": "ConnectionError"},
        "HUNT_POSITIVE": {"finding": DRAFT},
        "HUNT_NEGATIVE": {"feedback": "fb"},
        "HUNT_UNPROBED": {"feedback": "fb"},
        "VALIDATE_CONFIRMED": {"finding": CONFIRMED},
        "VALIDATE_REJECTED": {"finding": RETRACTED, "feedback": "fb"},
        "VALIDATE_UNPROBED": {"finding": DRAFT},
        "WITHDRAWN": {"reason": "SCOPE_REVOKED"},
    }.get(event, {})


# (row, src, event, actor) -> (dst, attempts after, from attempts=0, max_attempts=2)
LEGAL: dict[tuple[str, str, str], tuple[int, str, int]] = {
    ("to_recon", "RECON_DONE", "engine"): (1, "done", 0),
    ("to_recon", "RECON_FAILED", "engine"): (2, "to_recon", 1),
    ("to_hunt", "HUNT_POSITIVE", "engine"): (3, "to_validate", 0),
    ("to_hunt", "HUNT_NEGATIVE", "engine"): (4, "to_hunt", 1),
    ("to_hunt", "HUNT_UNPROBED", "engine"): (5, "to_hunt", 1),
    ("to_validate", "VALIDATE_CONFIRMED", "engine"): (6, "confirmed", 0),
    ("to_validate", "VALIDATE_REJECTED", "engine"): (7, "to_hunt", 1),
    ("to_validate", "VALIDATE_UNPROBED", "engine"): (8, "to_validate", 1),
    ("to_recon", "WITHDRAWN", "engine"): (9, "discarded", 0),
    ("to_hunt", "WITHDRAWN", "engine"): (9, "discarded", 0),
    ("to_validate", "WITHDRAWN", "engine"): (9, "discarded", 0),
    ("needs_human", "HUMAN_REQUEUE", "human"): (10, "to_hunt", 0),
    ("to_recon", "HUMAN_DISCARD", "human"): (11, "discarded", 0),
    ("to_hunt", "HUMAN_DISCARD", "human"): (11, "discarded", 0),
    ("to_validate", "HUMAN_DISCARD", "human"): (11, "discarded", 0),
    ("needs_human", "HUMAN_DISCARD", "human"): (11, "discarded", 0),
}


@pytest.mark.parametrize(("src", "event", "actor"), sorted(LEGAL))
def test_every_legal_row(src: str, event: str, actor: str) -> None:
    _row, dst, attempts = LEGAL[(src, event, actor)]
    item = _item(src)
    out = transition(item, event, actor=actor, step=3, **_kwargs(event))  # type: ignore[arg-type]
    assert (out.status, out.attempts) == (dst, attempts)
    assert out.last is not None and out.ts == ""
    assert (out.last.src, out.last.dst, out.last.event, out.last.actor, out.last.step) == (
        src, dst, event, actor, 3
    )
    expected_reason = "SCOPE_REVOKED" if event == "WITHDRAWN" else event
    assert out.last.reason == expected_reason
    # identity is never touched by a transition
    assert (out.id, out.key, out.ref_id, out.kind, out.family) == (
        item.id, item.key, item.ref_id, item.kind, item.family
    )


def _all_combos() -> list[tuple[str, str, str]]:
    combos = []
    for status in sorted(ASSET_STATUSES | ENDPOINT_STATUSES):
        for event in EVENTS:
            for actor in ("engine", "human"):
                combos.append((status, event, actor))
    return combos


ILLEGAL = [c for c in _all_combos() if c not in LEGAL]


def test_generated_illegal_set_is_complete() -> None:
    # 7 statuses x 11 events x 2 actors; minus the 16 legal (src, event, actor) triples.
    assert len(ILLEGAL) == 7 * 11 * 2 - 16


@pytest.mark.parametrize(("status", "event", "actor"), ILLEGAL)
def test_every_illegal_combination_raises(status: str, event: str, actor: str) -> None:
    item = _item(status, finding_id="fd_1")
    with pytest.raises(IllegalTransition):
        transition(item, event, actor=actor, step=1, **_kwargs(event))  # type: ignore[arg-type]


def test_requeue_of_an_asset_goes_back_to_recon() -> None:
    item = _item("needs_human", kind="asset", attempts=2, approved_by=None)
    out = transition(item, "HUMAN_REQUEUE", actor="human", step=4, note="retry")
    assert (out.status, out.attempts, out.approved_by) == ("to_recon", 0, "human")


def test_requeue_resets_attempts_finding_and_approval_and_scrubs_note() -> None:
    item = _item("needs_human", attempts=2, finding_id="fd_9", approved_by="ck_1")
    out = transition(item, "HUMAN_REQUEUE", actor="human", step=4,
                     note="token Bearer abcdefghijklmnop1234 " + "x" * 400)
    assert (out.status, out.attempts, out.finding_id, out.approved_by) == (
        "to_hunt", 0, None, "human"
    )
    assert out.last is not None
    assert "abcdefghijklmnop1234" not in out.last.note
    assert len(out.last.note) <= 200


@pytest.mark.parametrize("event", ["RECON_DONE", "RECON_FAILED"])
def test_recon_requires_approval(event: str) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_recon", approved_by=None), event, actor="engine", step=0,
                   **_kwargs(event))  # type: ignore[arg-type]


@pytest.mark.parametrize("event", ["HUNT_POSITIVE", "HUNT_NEGATIVE", "HUNT_UNPROBED"])
def test_hunt_requires_approval(event: str) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_hunt", approved_by=None), event, actor="engine", step=0,
                   **_kwargs(event))  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [
    None,
    _finding("draft", captured=False),
    _finding("draft", refs=False),
    _finding("validated", verdict="CONFIRMED"),
])
def test_hunt_positive_requires_captured_draft(bad: Finding | None) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_hunt"), "HUNT_POSITIVE", actor="engine", step=0, finding=bad)


def test_hunt_positive_sets_finding_id_and_keeps_feedback() -> None:
    item = _item("to_hunt", feedback=("a1 HUNT_NEGATIVE idor: ; hint: x",))
    out = transition(item, "HUNT_POSITIVE", actor="engine", step=1,
                     finding=_finding(fid="fd_new"))
    assert out.finding_id == "fd_new" and out.feedback == item.feedback


@pytest.mark.parametrize("event", ["HUNT_NEGATIVE", "HUNT_UNPROBED"])
def test_negative_and_unprobed_require_feedback(event: str) -> None:
    for fb in (None, "  "):
        with pytest.raises(IllegalTransition):
            transition(_item("to_hunt"), event, actor="engine", step=0, feedback=fb)  # type: ignore[arg-type]


# --- I8: confirmed requires validated + independent + CONFIRMED + evidence_ref ---------

@pytest.mark.parametrize("fake", [
    _finding("validated", verdict="CONFIRMED", independent=False),
    _finding("draft", verdict="CONFIRMED"),
    _finding("validated", verdict="CONFIRMED", evidence_ref=""),
    _finding("validated", verdict="REJECTED"),
    _finding("validated"),                                    # no validator verdict at all
    _finding("validated", verdict="CONFIRMED", fid="fd_other"),  # not the item's finding
], ids=["not-independent", "draft", "no-evidence-ref", "rejected-verdict", "no-validator",
        "other-finding"])
def test_i8_fake_confirmation_is_illegal(fake: Finding) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_validate"), "VALIDATE_CONFIRMED", actor="engine", step=0,
                   finding=fake)


def test_validate_rejected_requires_retracted_current_finding_and_feedback() -> None:
    item = _item("to_validate")
    for bad in (DRAFT, CONFIRMED, _finding("retracted", fid="fd_other")):
        with pytest.raises(IllegalTransition):
            transition(item, "VALIDATE_REJECTED", actor="engine", step=0, finding=bad,
                       feedback="fb")
    with pytest.raises(IllegalTransition):
        transition(item, "VALIDATE_REJECTED", actor="engine", step=0, finding=RETRACTED)
    out = transition(item, "VALIDATE_REJECTED", actor="engine", step=0, finding=RETRACTED,
                     feedback="fb")
    assert out.finding_id is None and out.feedback == ("fb",)


def test_validate_unprobed_requires_draft() -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_validate"), "VALIDATE_UNPROBED", actor="engine", step=0,
                   finding=RETRACTED)


@pytest.mark.parametrize("reason", [None, "", "EXHAUSTED_NEGATIVE", "whatever"])
def test_withdrawn_requires_a_withdraw_reason(reason: str | None) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_hunt"), "WITHDRAWN", actor="engine", step=0, reason=reason)


def test_withdrawn_config_removed_is_recorded() -> None:
    out = transition(_item("to_validate"), "WITHDRAWN", actor="engine", step=2,
                     reason="CONFIG_REMOVED")
    assert out.last is not None and out.last.reason == "CONFIG_REMOVED"


def test_extra_arguments_are_refused() -> None:
    with pytest.raises(IllegalTransition):  # feedback is unchanged on a positive hunt
        transition(_item("to_hunt"), "HUNT_POSITIVE", actor="engine", step=0, finding=DRAFT,
                   feedback="x")
    with pytest.raises(IllegalTransition):  # only WITHDRAWN takes a caller reason
        transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=0, feedback="x",
                   reason="EXHAUSTED_NEGATIVE")
    with pytest.raises(IllegalTransition):  # notes are for humans
        transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=0, feedback="x",
                   note="n")


# --- exhaustion -------------------------------------------------------------------

EXHAUSTION = [
    ("to_recon", "RECON_FAILED", "needs_human", "EXHAUSTED_RECON"),
    ("to_hunt", "HUNT_NEGATIVE", "discarded", "EXHAUSTED_NEGATIVE"),
    ("to_hunt", "HUNT_UNPROBED", "needs_human", "EXHAUSTED_UNPROBED"),
    ("to_validate", "VALIDATE_UNPROBED", "needs_human", "EXHAUSTED_UNPROBED"),
]


@pytest.mark.parametrize(("src", "event", "exhausted", "why"), EXHAUSTION)
def test_exhaustion_after_max_attempts(src: str, event: str, exhausted: str, why: str) -> None:
    item = _item(src, max_attempts=2)
    first = transition(item, event, actor="engine", step=1, **_kwargs(event))  # type: ignore[arg-type]
    assert (first.status, first.attempts, first.last.reason) == (src, 1, event)  # type: ignore[union-attr]
    second = transition(first, event, actor="engine", step=2, **_kwargs(event))  # type: ignore[arg-type]
    assert (second.status, second.attempts) == (exhausted, 2)
    assert second.last is not None and second.last.reason == why


def test_disputed_exhaustion_and_convergence_bound() -> None:
    """Adversarial: hunter always positive, validator always rejects => needs_human after
    EXACTLY max_attempts rejections, within 2*max_attempts engine transitions."""
    max_attempts = 3
    item = _item("to_hunt", max_attempts=max_attempts)
    steps = 0
    rejections = 0
    while item.status not in ("needs_human", "discarded", "confirmed"):
        steps += 1
        assert steps <= 2 * max_attempts, "no convergence"
        if item.status == "to_hunt":
            item = transition(item, "HUNT_POSITIVE", actor="engine", step=steps,
                              finding=_finding(fid=f"fd_{steps}"))
        else:
            rejections += 1
            item = transition(item, "VALIDATE_REJECTED", actor="engine", step=steps,
                              finding=_finding("retracted", fid=item.finding_id or ""),
                              feedback=f"a{rejections} rejected")
    assert item.status == "needs_human" and rejections == max_attempts
    assert steps == 2 * max_attempts
    assert item.last is not None and item.last.reason == "EXHAUSTED_DISPUTED"
    assert item.finding_id is None                      # row 7 clears it even when exhausted
    assert item.feedback == tuple(f"a{i} rejected" for i in range(1, max_attempts + 1))


def test_feedback_keeps_only_the_last_four() -> None:
    item = _item("to_hunt", max_attempts=10)
    for i in range(6):
        item = transition(item, "HUNT_NEGATIVE", actor="engine", step=i, feedback=f"e{i}")
    assert item.feedback == ("e2", "e3", "e4", "e5")


# --- I7: needs_human ----------------------------------------------------------------

@pytest.mark.parametrize("event", ENGINE_EVENTS)
def test_i7_no_engine_event_leaves_needs_human(event: str) -> None:
    item = _item("needs_human", finding_id="fd_1")
    with pytest.raises(IllegalTransition):
        transition(item, event, actor="engine", step=0, **_kwargs(event))  # type: ignore[arg-type]


@pytest.mark.parametrize("status", sorted(ENDPOINT_STATUSES - {"confirmed", "discarded"}))
@pytest.mark.parametrize("event", ["HUMAN_REQUEUE", "HUMAN_DISCARD"])
def test_i7_human_event_by_engine_raises(status: str, event: str) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item(status), event, actor="engine", step=0)  # type: ignore[arg-type]


# --- with_approval ------------------------------------------------------------------

@pytest.mark.parametrize("status", ["to_recon", "to_hunt", "to_validate"])
def test_with_approval_sets_approver_only(status: str) -> None:
    item = _item(status, approved_by=None)
    out = with_approval(item, "ck_abc")
    assert out.approved_by == "ck_abc"
    assert replace(out, approved_by=None) == item


def test_with_approval_refusals() -> None:
    with pytest.raises(IllegalTransition):
        with_approval(_item("to_hunt", approved_by="ck_1"), "ck_2")       # already approved
    with pytest.raises(IllegalTransition):
        with_approval(_item("to_validate", approved_by="ck_1"), "ck_2")   # already approved
    for status in ("needs_human", "confirmed", "discarded", "done"):
        with pytest.raises(IllegalTransition):
            with_approval(_item(status, approved_by=None), "ck_2")
    for bad in ("", "ck_", "root", "auto"):
        with pytest.raises(IllegalTransition):
            with_approval(_item("to_hunt", approved_by=None), bad)


# --- initial_lead_status ------------------------------------------------------------

@pytest.mark.parametrize(("tested", "last", "retest", "expected"), [
    (False, None, False, ("to_hunt", None, "CREATED")),
    (False, CONFIRMED, False, ("to_hunt", None, "CREATED")),
    (True, DRAFT, False, ("to_validate", "fd_1", "CREATED")),
    (True, DRAFT, True, ("to_validate", "fd_1", "CREATED")),
    (True, CONFIRMED, False, ("confirmed", "fd_1", "IMPORTED")),
    (True, CONFIRMED, True, ("confirmed", "fd_1", "IMPORTED")),
    (True, _finding("validated", verdict="CONFIRMED", independent=False), False, None),
    (True, _finding("validated", verdict="CONFIRMED", independent=False), True,
     ("to_hunt", None, "CREATED")),
    (True, RETRACTED, False, None),
    (True, RETRACTED, True, ("to_hunt", None, "CREATED")),
    (True, None, False, None),
    (True, None, True, ("to_hunt", None, "CREATED")),
])
def test_initial_lead_status(
    tested: bool, last: Finding | None, retest: bool, expected: object
) -> None:
    assert initial_lead_status(tested=tested, last_finding=last, retest=retest) == expected


# --- purity -------------------------------------------------------------------------

def test_transition_is_pure(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("I/O or clock inside a pure transition")

    for target, name in ((builtins, "open"), (os, "open"), (time, "time"),
                         (time, "monotonic"), (time, "time_ns"), (socket, "socket")):
        monkeypatch.setattr(target, name, boom)

    def run() -> list[WorkItem]:
        a = _item("to_hunt")
        b = transition(a, "HUNT_NEGATIVE", actor="engine", step=1, feedback="f")
        c = transition(b, "HUNT_POSITIVE", actor="engine", step=2, finding=DRAFT)
        d = transition(c, "VALIDATE_CONFIRMED", actor="engine", step=3, finding=CONFIRMED)
        e = with_approval(_item("to_recon", approved_by=None), "scope")
        return [b, c, d, e]

    first, second = run(), run()
    assert first == second
    assert all(i.ts == "" for i in first)


def test_transitions_module_imports_no_io() -> None:
    import bughunter.campaign.transitions as mod

    tree = ast.parse(Path(mod.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0] if node.level == 0
                         else f".{node.module}")
    forbidden = {"os", "io", "time", "socket", "pathlib", "random", "uuid", "datetime",
                 "subprocess", "shutil", "httpx", ".store"}
    assert not imported & forbidden


# --- LEGAL_EDGES (v1.12.3) ----------------------------------------------------------

def test_legal_edges_are_exactly_what_transition_can_produce() -> None:
    produced: set[tuple[str, str, str, str]] = set()
    for kind in ("asset", "endpoint"):
        statuses = ASSET_STATUSES if kind == "asset" else ENDPOINT_STATUSES
        for status in statuses:
            for max_attempts in (1, 2):              # 1 => exhausted on the first bump
                item = _item(status, kind=kind, max_attempts=max_attempts, finding_id="fd_1")
                for event in EVENTS:
                    for actor in ("engine", "human"):
                        try:
                            out = transition(item, event, actor=actor, step=1,  # type: ignore[arg-type]
                                             **_kwargs(event))
                        except IllegalTransition:
                            continue
                        produced.add((status, event, actor, out.status))
    assert produced == set(LEGAL_EDGES)
    assert len(LEGAL_EDGES) == 22


def test_model_event_vocabulary_matches_event() -> None:
    assert frozenset(EVENTS) == TRANSITION_EVENTS


# --- argument validation (BLOCK 4) ----------------------------------------------------

def test_finding_on_a_row_without_one_is_refused() -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=0, feedback="f",
                   finding=DRAFT)


@pytest.mark.parametrize("bad", [("x",), 3, b"x"])
def test_non_str_feedback_is_refused(bad: object) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=0,
                   feedback=bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [-1, True, "1", 1.0])
def test_bad_step_is_refused(bad: object) -> None:
    with pytest.raises(IllegalTransition):
        transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=bad,  # type: ignore[arg-type]
                   feedback="f")


def test_recon_failed_pushes_its_optional_feedback() -> None:
    item = _item("to_recon", max_attempts=3)
    out = transition(item, "RECON_FAILED", actor="engine", step=1, feedback="ConnectionError")
    assert out.feedback == ("ConnectionError",)
    again = transition(out, "RECON_FAILED", actor="engine", step=2)
    assert again.feedback == ("ConnectionError",) and again.attempts == 2


def test_transition_records_are_built_only_by_transitions_and_admission() -> None:
    """The engine can only persist what transition() (or admission, for creation) built."""
    import bughunter

    root = Path(bughunter.__file__).parent
    builders: set[str] = set()
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (isinstance(func, ast.Name) and func.id == "Transition") or (
                isinstance(func, ast.Attribute) and func.attr == "Transition"
            ):
                builders.add(rel)
            if (isinstance(func, ast.Attribute) and func.attr == "from_record"
                    and isinstance(func.value, ast.Name) and func.value.id == "Transition"):
                builders.add(f"{rel}:from_record")
    assert builders <= {"campaign/transitions.py", "campaign/admission.py",
                        "campaign/model.py:from_record"}
    assert {"campaign/transitions.py", "campaign/admission.py"} <= builders
