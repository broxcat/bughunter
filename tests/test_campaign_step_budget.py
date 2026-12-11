"""S1.5-3 — the ``STEP_BUDGET`` item reason (PLAN §S1.5.3, §S1.5.5 I27).

A campaign subtask that runs out of ReAct steps without a probe result takes the EXISTING
unprobed path (rows 5/8: +1 attempt, retry, exhaustion => ``needs_human`` / exit 11) with the
item reason ``STEP_BUDGET`` (``EXHAUSTED_STEP_BUDGET`` once exhausted) and, for a hunt, the
fixed hint ``CAUSE_HINTS["STEP_BUDGET"]``. No new edge, no new exit code.

Covers: the pure table (``transition(reason=…)``, ``Transition``, ``check_successor``), the
feedback (``derive_feedback(cause=…)`` for every couple, ``push_feedback`` verbatim), the
engine (scripted ``FakeVertical`` outcomes; the frozen ``max_steps`` always passed), the
read-only ``status``/``review`` rendering, and — user-visible — ``campaign run --max-steps N``
through ``cli.main`` with the REAL idor vertical (``hunt_idor_one``) and a scripted model that
never finishes: every subtask makes exactly N provider calls, then STEP_BUDGET feedback, then
``needs_human`` (exit 11) and ``step budget reached``. Hermetic: placeholder hosts, no
payload, socket refused (I9), the HTTP transport is a counting mock that is never reached.
"""

from __future__ import annotations

import json
import socket
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast, get_args

import httpx
import pytest

from _campaign_fakes import FakeVertical, World, digest, world
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CAP,
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_NEEDS_HUMAN,
    CampaignConfig,
    CampaignStore,
    IllegalTransition,
    Transition,
    WorkItem,
    decide,
    derive_feedback,
    push_feedback,
    transition,
)
from bughunter.campaign.feedback import _UNPROBED_HINT, CAUSE_HINTS, HINTS, _derived_parts
from bughunter.campaign.model import (
    EXHAUSTED_REASONS,
    FEEDBACK_MAX_CHARS,
    MAX_ATTEMPTS_CAP,
    STEP_BUDGET_REASONS,
    TRANSITION_EVENTS,
    UNPROBED_EVENTS,
)
from bughunter.campaign.transitions import EXHAUSTION, LEGAL_EDGES, check_successor
from bughunter.cli import main
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.orchestrator.pipeline import FactsDigest, Family, HuntOutcome, ValidateOutcome
from bughunter.orchestrator.verticals import Lead
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient
from test_campaign_transitions import DRAFT, LEGAL, _item, _kwargs

FAMILIES: tuple[Family, ...] = get_args(Family)
CAUSE = CAUSE_HINTS["STEP_BUDGET"]
NO_GATES: frozenset[Any] = frozenset()
_CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a step-budget campaign test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def cfg(**kw: Any) -> CampaignConfig:
    base: dict[str, Any] = {"surface": False, "skip_recon": True, "gates": NO_GATES}
    return CampaignConfig(**(base | kw))


# --- frozen vocabulary --------------------------------------------------------------------

def test_new_literals_and_unchanged_table() -> None:
    assert {"STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"} == set(STEP_BUDGET_REASONS)
    assert {"HUNT_UNPROBED", "VALIDATE_UNPROBED"} == set(UNPROBED_EVENTS)
    assert {"EXHAUSTED_NEGATIVE", "EXHAUSTED_DISPUTED", "EXHAUSTED_UNPROBED",
            "EXHAUSTED_RECON"} == set(EXHAUSTED_REASONS)
    assert len(LEGAL_EDGES) == 22
    assert EXHAUSTION["HUNT_UNPROBED"] == ("needs_human", "EXHAUSTED_UNPROBED")
    assert EXHAUSTION["VALIDATE_UNPROBED"] == ("needs_human", "EXHAUSTED_UNPROBED")
    assert set(HINTS) == {"HUNT_NEGATIVE", "VALIDATE_REJECTED", "HUNT_UNPROBED",
                          "VALIDATE_UNPROBED"}
    assert HINTS["HUNT_UNPROBED"] == HINTS["VALIDATE_UNPROBED"] == _UNPROBED_HINT
    assert CAUSE_HINTS == {"STEP_BUDGET": "the step budget ran out before any probe result; "
                                          "call the probe tool in your first step, then finish",
                           "PARTIAL_REFUSED": "some requests were sent before a refusal (e.g. "
                                              "rate limit); retry later"}
    assert EXIT_NEEDS_HUMAN == 11


# --- transition(reason=…) -----------------------------------------------------------------

@pytest.mark.parametrize(("src", "event", "fb"), [
    ("to_hunt", "HUNT_UNPROBED", {"feedback": "fb"}),
    ("to_validate", "VALIDATE_UNPROBED", {"finding": DRAFT}),
])
def test_rows_5_and_8_take_step_budget_and_exhaust_to_its_own_reason(
    src: str, event: Any, fb: dict[str, Any]
) -> None:
    first = transition(_item(src), event, actor="engine", step=1, reason="STEP_BUDGET", **fb)
    assert first.last is not None
    assert (first.status, first.attempts, first.last.reason) == (src, 1, "STEP_BUDGET")
    second = transition(first, event, actor="engine", step=2, reason="STEP_BUDGET", **fb)
    assert second.last is not None
    assert (second.status, second.attempts, second.last.reason) == (
        "needs_human", 2, "EXHAUSTED_STEP_BUDGET")
    plain = transition(_item(src), event, actor="engine", step=1, **fb)    # reason=None
    # Same row effects (attempts, feedback, finding_id, destination) — only the reason differs.
    assert replace(plain, last=None) == replace(first, last=None)
    assert plain.last is not None and plain.last.reason == event
    exhausted_plain = transition(plain, event, actor="engine", step=2, **fb)
    assert exhausted_plain.last is not None
    assert exhausted_plain.last.reason == "EXHAUSTED_UNPROBED"
    assert replace(exhausted_plain, last=None) == replace(second, last=None)
    if event == "HUNT_UNPROBED":
        assert second.feedback == ("fb", "fb")             # feedback still pushed when exhausted
    else:
        assert second.feedback == () and second.finding_id == "fd_1"


@pytest.mark.parametrize(("src", "event", "actor"),
                         sorted(k for k in LEGAL if k[1] not in UNPROBED_EVENTS))
def test_step_budget_reason_on_any_other_row_is_illegal(src: str, event: str, actor: str) -> None:
    kwargs = _kwargs(event)
    item = _item(src, attempts=1 if src == "needs_human" else 0)
    transition(item, event, actor=actor, step=1, **kwargs)  # type: ignore[arg-type] # control
    kwargs["reason"] = "STEP_BUDGET"
    with pytest.raises(IllegalTransition):
        transition(item, event, actor=actor, step=1, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("event", sorted(UNPROBED_EVENTS))
@pytest.mark.parametrize("reason", ["EXHAUSTED_STEP_BUDGET", "EXHAUSTED_UNPROBED", "HUNT_UNPROBED",
                                    "VALIDATE_UNPROBED", "SCOPE_REVOKED", "step_budget", ""])
def test_unprobed_rows_accept_only_none_or_step_budget(event: Any, reason: str) -> None:
    src = "to_hunt" if event == "HUNT_UNPROBED" else "to_validate"
    with pytest.raises(IllegalTransition):
        transition(_item(src), event, actor="engine", step=1, reason=reason, **_kwargs(event))


# --- Transition.__post_init__ / from_record ----------------------------------------------

def _t(event: str, reason: str, *, src: Any = "to_hunt", dst: Any = "to_hunt") -> Transition:
    return Transition(src=src, dst=dst, event=event, reason=reason, actor="engine", step=1)


@pytest.mark.parametrize("reason", sorted(STEP_BUDGET_REASONS))
@pytest.mark.parametrize("event", sorted(TRANSITION_EVENTS))
def test_transition_accepts_step_budget_reasons_only_on_unprobed_events(
    event: str, reason: str
) -> None:
    if event in UNPROBED_EVENTS:
        t = _t(event, reason)
        assert Transition.from_record(t.to_record()) == t
        return
    with pytest.raises(ValueError, match="invalid"):
        _t(event, reason)
    valid = "SCOPE_REVOKED" if event == "WITHDRAWN" else event
    record = _t(event, valid).to_record() | {"reason": reason}
    with pytest.raises(ValueError, match="invalid"):
        Transition.from_record(record)


@pytest.mark.parametrize("reason", sorted(STEP_BUDGET_REASONS))
def test_a_creation_line_never_carries_a_step_budget_reason(reason: str) -> None:
    with pytest.raises(ValueError):
        Transition(src=None, dst="to_hunt", event="CREATED", reason=reason, actor="engine",
                   step=0)


def test_a_stored_line_with_step_budget_on_another_event_is_refused() -> None:
    good = transition(_item("to_hunt"), "HUNT_NEGATIVE", actor="engine", step=1, feedback="fb")
    record = good.to_record()
    record["last"]["reason"] = "STEP_BUDGET"
    with pytest.raises(ValueError, match="invalid"):
        WorkItem.from_record(record)


# --- check_successor ----------------------------------------------------------------------

def _forge_reason(item: WorkItem, reason: str) -> WorkItem:
    """Bypass Transition validation (a hand-edited / replayed line): check_successor alone."""
    assert item.last is not None
    last = replace(item.last)
    object.__setattr__(last, "reason", reason)
    forged = replace(item)
    object.__setattr__(forged, "last", last)
    return forged


@pytest.mark.parametrize(("src", "event", "fb"), [
    ("to_hunt", "HUNT_UNPROBED", {"feedback": "fb"}),
    ("to_validate", "VALIDATE_UNPROBED", {"finding": DRAFT}),
])
def test_check_successor_ties_the_step_budget_reason_to_exhaustion(
    src: str, event: Any, fb: dict[str, Any]
) -> None:
    for attempts in (0, 1):                     # max_attempts=2: 0 -> retry, 1 -> exhausted
        prev = _item(src, attempts=attempts)
        out = transition(prev, event, actor="engine", step=1, reason="STEP_BUDGET", **fb)
        check_successor(prev, out)                                       # legal
        plain = transition(prev, event, actor="engine", step=1, **fb)
        check_successor(prev, plain)                                     # still legal
        exhausted = attempts == 1
        wrong = "STEP_BUDGET" if exhausted else "EXHAUSTED_STEP_BUDGET"
        with pytest.raises(ValueError, match="reason"):
            check_successor(prev, _forge_reason(out, wrong))
        with pytest.raises(ValueError, match="reason"):                 # the other cause too
            check_successor(prev, _forge_reason(
                out, "EXHAUSTED_UNPROBED" if not exhausted else event))


@pytest.mark.parametrize(("src", "event", "actor"),
                         sorted(k for k in LEGAL if k[1] not in UNPROBED_EVENTS))
@pytest.mark.parametrize("reason", sorted(STEP_BUDGET_REASONS))
def test_check_successor_refuses_step_budget_outside_rows_5_and_8(
    src: str, event: str, actor: str, reason: str
) -> None:
    for attempts in (0, 1):
        prev = _item(src, attempts=attempts if src != "needs_human" else 1)
        out = transition(prev, event, actor=actor, step=1,  # type: ignore[arg-type]
                         **_kwargs(event))
        check_successor(prev, out)                                       # control: legal
        with pytest.raises(ValueError):
            check_successor(prev, _forge_reason(out, reason))


def test_the_store_refuses_a_step_budget_reason_inconsistent_with_exhaustion(
    tmp_path: Path,
) -> None:
    g = world(tmp_path, [FakeVertical("idor")], config=cfg(gates=frozenset({"before_hunt"})))
    r = g.run()
    with g.store.lock():
        decide(g.store, g.meta(), str(r.pending_checkpoint), approve="all")
    (fresh,) = g.items()                                   # approved, to_hunt, attempts 0
    good = transition(fresh, "HUNT_UNPROBED", actor="engine", step=1, feedback="fb",
                      reason="STEP_BUDGET")
    with g.store.lock():
        with pytest.raises(ValueError, match="reason"):
            g.store.put(_forge_reason(good, "EXHAUSTED_STEP_BUDGET"))
        stored = g.store.put(good)
    assert stored.last is not None and stored.last.reason == "STEP_BUDGET"


# --- feedback -----------------------------------------------------------------------------

@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("event", sorted(UNPROBED_EVENTS))
def test_derive_feedback_with_cause_swaps_in_the_fixed_cause_hint(
    event: Any, family: Family
) -> None:
    unprobed = digest(family, probed=False)
    out = derive_feedback(event, unprobed, attempt=1, cause="STEP_BUDGET")
    assert out == f"a1 {event} {family}: ; hint: {CAUSE}"
    assert derive_feedback(event, unprobed, attempt=1) == (
        f"a1 {event} {family}: ; hint: {HINTS[event]}")                 # cause=None unchanged
    worst = derive_feedback(event, unprobed, attempt=MAX_ATTEMPTS_CAP, cause="STEP_BUDGET")
    assert worst.endswith(f"; hint: {CAUSE}") and len(worst) <= FEEDBACK_MAX_CHARS


def test_every_cause_couple_fits_with_the_frozen_margin() -> None:
    """Worst ``prefix + "…" + hint`` over every (cause, unprobed event, family) = 147 chars
    (hint of 100) — a margin of >= 93 under the 240 cap (PLAN §S1.5.3).

    S10-B2: the worst case moved from 146 to 147 because the new ``path_traversal`` family
    name (14 chars) is 1 longer than ``open_redirect`` (13); the entry still fits the 240 cap
    with 93 chars to spare (hints are never truncated)."""
    worst = 0
    for cause, hint in CAUSE_HINTS.items():
        assert len(hint) <= 100
        for event in UNPROBED_EVENTS:
            for family in FAMILIES:
                d = FactsDigest(family, probed=False, signal=False, fields=())
                entry = derive_feedback(event, d, attempt=MAX_ATTEMPTS_CAP,  # type: ignore[arg-type]
                                        cause=cause)  # type: ignore[arg-type]
                worst = max(worst, len(entry) + len("…"))
    assert worst == 147 and FEEDBACK_MAX_CHARS - worst >= 93


@pytest.mark.parametrize("event", ["HUNT_NEGATIVE", "VALIDATE_REJECTED", "HUNT_POSITIVE",
                                   "RECON_FAILED", "WITHDRAWN"])
def test_cause_only_with_an_unprobed_event(event: Any) -> None:
    probed = event in ("HUNT_NEGATIVE", "VALIDATE_REJECTED")
    d = digest("idor", probed=probed)
    with pytest.raises(ValueError):
        derive_feedback(event, d, attempt=1, cause="STEP_BUDGET")


def test_unknown_cause_is_refused() -> None:
    with pytest.raises(ValueError, match="cause"):
        derive_feedback("HUNT_UNPROBED", digest("idor", probed=False), attempt=1,
                        cause=cast(Any, "TIMEOUT"))


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("event", sorted(UNPROBED_EVENTS))
def test_push_feedback_keeps_a_cause_hinted_entry_verbatim(event: Any, family: Family) -> None:
    entry = derive_feedback(event, digest(family, probed=False), attempt=2, cause="STEP_BUDGET")
    assert push_feedback(("x",), entry) == ("x", entry)
    assert _derived_parts(entry) is not None


@pytest.mark.parametrize("event", sorted(UNPROBED_EVENTS))
def test_a_cause_hinted_entry_keeps_its_fixed_head_even_for_csrf(event: Any) -> None:
    """Only a fully re-validated derived entry keeps its head verbatim: scrubbed WHOLE, the
    ``csrf: `` head would read as a CSRF-token key and redact the k=v section."""
    d = FactsDigest("csrf", probed=False, signal=False, fields=(("confirmed", "true"),))
    entry = derive_feedback(event, d, attempt=1, cause="STEP_BUDGET")
    assert entry == f"a1 {event} csrf: confirmed=true; hint: {CAUSE}"
    assert push_feedback((), entry) == (entry,)


def test_a_cause_hint_on_a_probed_event_is_not_a_derived_entry() -> None:
    forged = f"a1 HUNT_NEGATIVE csrf: confirmed=true; hint: {CAUSE}"
    assert _derived_parts(forged) is None
    (kept,) = push_feedback((), forged)
    assert kept != forged and "[REDACTED]" in kept                  # scrubbed whole


# --- engine -------------------------------------------------------------------------------

@dataclass
class BudgetVertical(FakeVertical):
    """``FakeVertical`` + the outcome kind ``"budget"`` (unprobed, step budget exhausted) for
    hunts and validates; records the ``max_steps`` the engine passes."""

    hunt_budgets: list[Any] = field(default_factory=list)
    validate_budgets: list[Any] = field(default_factory=list)

    def hunt(self, deps: Any, lead: Lead, feedback: Any, *,
             max_steps: int | None = None) -> HuntOutcome:
        self.hunt_budgets.append(max_steps)
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.hunt_calls if p == path)
        if self._next(self.hunts, path, n, "negative") != "budget":
            return super().hunt(deps, lead, feedback, max_steps=max_steps)
        self.hunt_calls.append((path, tuple(feedback)))
        return HuntOutcome(lead.endpoint.id, self.family, probed=False, positive=False,
                           hypothesis=None, finding=None,
                           digest=digest(self.family, probed=False), step_budget_exhausted=True)

    def validate(self, deps: Any, lead: Lead, finding: Any, *, persist_unprobed: bool,
                 max_steps: int | None = None) -> ValidateOutcome:
        self.validate_budgets.append(max_steps)
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.validate_calls if p == path)
        if self._next(self.validates, path, n, "confirm") != "budget":
            return super().validate(deps, lead, finding, persist_unprobed=persist_unprobed,
                                    max_steps=max_steps)
        self.validate_calls.append((path, finding))
        return ValidateOutcome(finding.id, self.family, probed=False, confirmed=False,
                               finding=None, digest=digest(self.family, probed=False),
                               step_budget_exhausted=True)


def reasons(w: World, event: str) -> list[str]:
    lines = w.store.campaign_path.read_text(encoding="utf-8").splitlines()
    return [rec["last"]["reason"] for rec in map(json.loads, lines)
            if rec.get("last") and rec["last"]["event"] == event]


def test_engine_hunt_step_budget_then_exhaustion_needs_human_exit_11(tmp_path: Path) -> None:
    v = BudgetVertical("idor", hunts={"/a": ["budget"]})
    w = world(tmp_path, [v], config=cfg(max_steps=3, max_attempts=2))
    r = w.run()
    item = w.item(":/a:")
    assert (r.exit_code, r.state) == (EXIT_NEEDS_HUMAN, "blocked")
    assert (item.status, item.attempts, item.last.reason) == (
        "needs_human", 2, "EXHAUSTED_STEP_BUDGET")
    assert reasons(w, "HUNT_UNPROBED") == ["STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"]
    first = f"a1 HUNT_UNPROBED idor: ; hint: {CAUSE}"
    assert item.feedback == (first, f"a2 HUNT_UNPROBED idor: ; hint: {CAUSE}")
    assert v.hunt_calls == [("/a", ()), ("/a", (first,))]       # the retry got the hint
    assert v.hunt_budgets == [3, 3]                              # config.max_steps, always


def test_engine_reason_describes_the_last_attempt(tmp_path: Path) -> None:
    v = BudgetVertical("idor", paths=("/a", "/b"),
                       hunts={"/a": ["unprobed", "budget"], "/b": ["budget", "unprobed"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    a, b = w.item(":/a:"), w.item(":/b:")
    assert a.last.reason == "EXHAUSTED_STEP_BUDGET" and b.last.reason == "EXHAUSTED_UNPROBED"
    assert a.feedback == (f"a1 HUNT_UNPROBED idor: ; hint: {_UNPROBED_HINT}",
                          f"a2 HUNT_UNPROBED idor: ; hint: {CAUSE}")
    assert b.feedback == (f"a1 HUNT_UNPROBED idor: ; hint: {CAUSE}",
                          f"a2 HUNT_UNPROBED idor: ; hint: {_UNPROBED_HINT}")


def test_engine_step_budget_retry_can_still_succeed(tmp_path: Path) -> None:
    v = BudgetVertical("idor", hunts={"/a": ["budget", "positive"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    assert w.run().exit_code == EXIT_DONE
    assert w.item(":/a:").status == "confirmed"
    assert reasons(w, "HUNT_UNPROBED") == ["STEP_BUDGET"]
    assert v.hunt_budgets == [6, 6] and v.validate_budgets == [6]    # the default config


def test_engine_validate_step_budget_without_feedback(tmp_path: Path) -> None:
    v = BudgetVertical("idor", hunts={"/a": ["positive"]}, validates={"/a": ["budget"]})
    w = world(tmp_path, [v], config=cfg(max_steps=2, max_attempts=2))
    r = w.run()
    item = w.item(":/a:")
    assert r.exit_code == EXIT_NEEDS_HUMAN
    assert (item.status, item.last.reason, item.feedback) == (
        "needs_human", "EXHAUSTED_STEP_BUDGET", ())
    assert reasons(w, "VALIDATE_UNPROBED") == ["STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"]
    finding = {f.id: f for f in w.memory.findings()}[str(item.finding_id)]
    assert finding.status == "draft"                       # an unprobed draft stays a draft
    assert v.validate_budgets == [2, 2] and v.hunt_budgets == [2]


def test_engine_unprobed_without_budget_exhaustion_keeps_todays_reason(tmp_path: Path) -> None:
    v = BudgetVertical("idor", hunts={"/a": ["unprobed"]}, validates={"/a": ["unprobed"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=1))
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    item = w.item(":/a:")
    assert item.last.reason == "EXHAUSTED_UNPROBED"
    assert item.feedback == (f"a1 HUNT_UNPROBED idor: ; hint: {_UNPROBED_HINT}",)


# --- status / review rendering (read-only CLI) --------------------------------------------

def two_items(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> World:
    """idor runs out of steps, cmdi is plainly unprobed (target ``t`` under the state dir)."""
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    verticals = [BudgetVertical("idor", hunts={"/a": ["budget"]}),
                 BudgetVertical("cmdi", hunts={"/a": ["unprobed"]})]
    return world(tmp_path, verticals, config=cfg(max_steps=3, **kw))


def test_status_shows_needs_human_reasons_and_step_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = two_items(tmp_path, monkeypatch, max_attempts=1)
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    idor, cmdi = w.item("idor:"), w.item("cmdi:")
    capsys.readouterr()
    assert main(["campaign", "status", "t"]) == EXIT_DONE
    out = capsys.readouterr().out.splitlines()
    assert (f"  needs_human: {idor.id} (EXHAUSTED_STEP_BUDGET) — step budget reached "
            "(max_steps=3)") in out
    assert f"  needs_human: {cmdi.id} (EXHAUSTED_UNPROBED)" in out
    assert "  step budget reached: 1 item(s)" in out
    assert main(["campaign", "status", "t", "--json"]) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert payload["needs_human_reasons"] == {idor.id: "EXHAUSTED_STEP_BUDGET",
                                              cmdi.id: "EXHAUSTED_UNPROBED"}
    assert payload["step_budget"] == [idor.id]
    assert sorted(payload["needs_human"]) == sorted([idor.id, cmdi.id])


def test_status_counts_a_step_budget_item_of_any_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = two_items(tmp_path, monkeypatch, max_attempts=3, max_iterations=2)
    assert w.run().exit_code == EXIT_CAP
    idor = w.item("idor:")
    assert (idor.status, idor.last.reason) == ("to_hunt", "STEP_BUDGET")
    capsys.readouterr()
    assert main(["campaign", "status", "t"]) == EXIT_DONE
    out = capsys.readouterr().out
    assert "  step budget reached: 1 item(s)" in out and "needs_human:" not in out
    assert main(["campaign", "status", "t", "--json"]) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert payload["step_budget"] == [idor.id] and payload["needs_human_reasons"] == {}


def test_status_without_step_budget_prints_no_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    w = world(tmp_path, [BudgetVertical("idor", hunts={"/a": ["unprobed"]})],
              config=cfg(max_attempts=1))
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    capsys.readouterr()
    assert main(["campaign", "status", "t"]) == EXIT_DONE
    out = capsys.readouterr().out
    assert "step budget" not in out and "(EXHAUSTED_UNPROBED)" in out


def test_review_shows_last_reason_and_the_step_budget_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    w = two_items(tmp_path, monkeypatch, max_attempts=1, gates=frozenset({"before_hunt"}))
    r = w.run()
    assert r.exit_code == EXIT_CHECKPOINT and r.pending_checkpoint is not None
    ck_id = r.pending_checkpoint
    with w.store.lock():
        decide(w.store, w.meta(), ck_id, approve="all")
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    idor, cmdi = w.item("idor:"), w.item("cmdi:")
    capsys.readouterr()
    assert main(["campaign", "review", "t", ck_id, "--json"]) == EXIT_DONE
    rows = {row["id"]: row for row in json.loads(capsys.readouterr().out)["items"]}
    assert rows[idor.id]["last_reason"] == "EXHAUSTED_STEP_BUDGET"
    assert rows[cmdi.id]["last_reason"] == "EXHAUSTED_UNPROBED"
    assert rows[idor.id]["feedback"] == [f"a1 HUNT_UNPROBED idor: ; hint: {CAUSE}"]
    assert main(["campaign", "review", "t", ck_id]) == EXIT_DONE
    text = capsys.readouterr().out.splitlines()
    assert text.count("    last: EXHAUSTED_STEP_BUDGET — step budget reached") == 1
    assert not any("EXHAUSTED_UNPROBED" in line for line in text)
    assert f"    feedback: a1 HUNT_UNPROBED idor: ; hint: {CAUSE}" in text


# --- user-visible: `campaign run --max-steps N` bounds every subtask (real idor vertical) ---

TARGET = "shop.example"


class NeverFinishes:
    """The model keeps calling a tool that does not exist: never ``final``, never a probe,
    no request. Every completion request is recorded."""

    def __init__(self) -> None:
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": {"tool": "noop_tool", "args": {}}}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None)

    @staticmethod
    def _text(req: CompletionRequest) -> str:
        return "\n".join(m.content for m in req.messages)

    def subtasks(self) -> list[list[str]]:
        """Requests grouped per subtask: a subtask's FIRST request has no observation."""
        groups: list[list[str]] = []
        for req in self.requests:
            fresh = not any(m.role == "user" and m.content.startswith("OBSERVATION:")
                            for m in req.messages)
            if fresh:
                groups.append([])
            groups[-1].append(self._text(req))
        return groups


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


@dataclass
class CliRig:
    brain: NeverFinishes
    http_requests: list[str]


@pytest.fixture
def cli_rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliRig:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    rig = CliRig(NeverFinishes(), [])

    def handle(request: httpx.Request) -> httpx.Response:
        rig.http_requests.append(str(request.url))
        return httpx.Response(404)

    transport = httpx.MockTransport(handle)
    monkeypatch.setattr(cli, "make_provider", lambda card: rig.brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    monkeypatch.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
        scope.assets, ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100)))
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [TARGET], "exclusions": []}),
                                     encoding="utf-8")
    assert config.scope_path(TARGET) == tdir / "scope.json"
    accounts = {"attacker": "alice", "victim": "bob",
                "identities": {"alice": {"X-Test-User": "alice"},
                               "bob": {"X-Test-User": "bob"}},
                "id_map": {"/c/{id}": [1, 2]}}
    (tdir / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    return rig


@pytest.mark.parametrize(("flag", "budget"), [(["--max-steps", "2"], 2),
                                               (["--max-steps", "4"], 4), ([], 6)])
def test_cli_max_steps_bounds_every_campaign_subtask(
    cli_rig: CliRig, capsys: pytest.CaptureFixture[str], flag: list[str], budget: int
) -> None:
    code = main(["--model", _CARD, "campaign", "run", TARGET, "--skip-recon", "--no-surface",
                 "--gates", "none", *flag])
    assert code == EXIT_NEEDS_HUMAN
    subtasks = cli_rig.brain.subtasks()
    # max_attempts=2 (default): two hunt subtasks of EXACTLY `budget` provider calls each.
    assert [len(s) for s in subtasks] == [budget, budget]
    assert cli_rig.http_requests == []                      # nothing was ever probed
    # The retry carries the dedicated step-budget hint; the first attempt does not.
    assert CAUSE not in subtasks[0][0] and CAUSE in subtasks[1][0]
    store = CampaignStore(config.target_dir(TARGET))
    meta = store.load_meta()
    assert meta is not None and meta.config.max_steps == budget
    (item,) = store.items(meta.id)
    assert (item.status, item.attempts, item.last.reason if item.last else None) == (
        "needs_human", 2, "EXHAUSTED_STEP_BUDGET")
    assert item.feedback[0] == f"a1 HUNT_UNPROBED idor: ; hint: {CAUSE}"
    capsys.readouterr()
    assert main(["campaign", "status", TARGET]) == EXIT_DONE
    out = capsys.readouterr().out
    assert (f"needs_human: {item.id} (EXHAUSTED_STEP_BUDGET) — step budget reached "
            f"(max_steps={budget})") in out
    assert "step budget reached: 1 item(s)" in out
