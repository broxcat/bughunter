"""S4-3 — the runner's PURE decisions (PLAN « Incrément S4 » §S4.4.7, v1.20.3).

* eligibility: every rule of « Éligibilité », one at a time (each flip forbids the launch);
  deterministic round robin (``last_run_ts`` then name) under the concurrency cap;
  ``reserve_need`` (hyp. 148); unreadable reqcap => ``cap_state`` once (hyp. 146);
  ``budget_ok`` false without ``HALT`` => ``write_halt`` + ``budget_halted`` (hyp. 147);
  a target kill => ``kill_engaged`` once per engagement (hyp. 152); a missing human gate =>
  ``usage`` suspension; a pending checkpoint reported once per fingerprint;
* I70: same snapshot => same plan; inputs never mutated;
* I75: ``on_exit`` on every row of the exit-code table (resumption events included);
* purity: ``runner/plan.py`` imports nothing that does I/O and calls no clock.
"""

from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from _runner_rig import no_network, no_popen
from bughunter.campaign import DEFAULT_GATES
from bughunter.runner.config import parse_runner_config
from bughunter.runner.plan import (
    CampaignView,
    Snapshot,
    TargetState,
    on_exit,
    plan_tick,
    reserve_need,
)

NOW = 1_700_000_000.0
SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> None:
    no_network(monkeypatch)
    no_popen(monkeypatch)


def cfg(targets: tuple[str, ...] = ("a.example",), **over: Any) -> Any:
    doc: dict[str, Any] = {"version": 1, "runner_label": "r", "dispatch_reserve": 6,
                           "recon_reserve": 30, "error_backoff_s": [10, 20, 40],
                           "max_consecutive_errors": 3, "locked_backoff_s": 120,
                           "targets": [{"target": t, "model": "c.yaml"} for t in targets]}
    doc.update(over)
    return parse_runner_config(doc, source=Path("/etc/runner.yaml"))


def view(target: str = "a.example", **over: Any) -> CampaignView:
    base = CampaignView(target=target, campaign_id="cp_1", state="paused", last_exit=None,
                        iterations=3, max_iterations=200, gates=DEFAULT_GATES, pending=None,
                        needs_human=0, confirmed=1, readable=True, fingerprint="fp-1")
    return replace(base, **over)


def snap(names: tuple[str, ...] = ("a.example",), **over: Any) -> Snapshot:
    base = Snapshot(now=NOW, views={t: view(t) for t in names},
                    targets={t: TargetState() for t in names}, running=frozenset(),
                    kill=None, halted=None, stop=False, headroom={t: 1200 for t in names},
                    in_window={t: True for t in names}, budget_ok=True)
    return replace(base, **over)


def a_view(**over: Any) -> dict[str, CampaignView]:
    return {"a.example": view(**over)}


def a_state(**over: Any) -> dict[str, TargetState]:
    return {"a.example": TargetState(**over)}


# --- eligibility --------------------------------------------------------------------------

def test_the_base_snapshot_launches_the_target() -> None:
    plan = plan_tick(cfg(), snap())
    assert plan.spawn == ("a.example",)
    assert plan.targets["a.example"].last_run_ts == NOW
    assert plan.events == () and plan.write_halt is False


INELIGIBLE: list[tuple[str, dict[str, Any]]] = [
    ("global kill", {"kill": "/s/.runner/KILL"}),
    ("target kill", {"target_kill": frozenset({"a.example"})}),
    ("budget HALT", {"halted": "/s/.runner/HALT"}),
    ("stop", {"stop": True}),
    ("already running", {"running": frozenset({"a.example"})}),
    ("unreadable meta", {"views": a_view(readable=False)}),
    ("no view", {"views": {}}),
    ("done", {"views": a_view(state="done")}),
    ("abandoned", {"views": a_view(state="abandoned")}),
    ("gate missing: after_recon", {"views": a_view(gates=DEFAULT_GATES - {"after_recon"})}),
    ("gate missing: before_hunt", {"views": a_view(gates=DEFAULT_GATES - {"before_hunt"})}),
    ("gate missing: before_report",
     {"views": a_view(gates=DEFAULT_GATES - {"before_report"})}),
    ("pending checkpoint", {"views": a_view(pending=("ck_1", "after_recon", 2))}),
    ("suspended errors", {"targets": a_state(suspended="errors")}),
    ("suspended usage", {"targets": a_state(suspended="usage")}),
    ("suspended cap_state", {"targets": a_state(suspended="cap_state")}),
    ("backoff", {"targets": a_state(next_eligible_ts=NOW + 1)}),
    ("outside window", {"in_window": {"a.example": False}}),
    ("window unknown", {"in_window": {}}),
    ("headroom < dispatch_reserve", {"headroom": {"a.example": 5}}),
    ("headroom unreadable", {"headroom": {"a.example": None}}),
    ("recon next: headroom < recon_reserve",
     {"views": a_view(recon_next=True), "headroom": {"a.example": 29}}),
    ("budget exhausted", {"budget_ok": False}),
    ("waiting 10, same fingerprint",
     {"targets": a_state(last_exit=10, wait_fingerprint="fp-1")}),
    ("waiting 11, same fingerprint",
     {"targets": a_state(last_exit=11, wait_fingerprint="fp-1")}),
    ("waiting 12, same fingerprint",
     {"targets": a_state(last_exit=12, wait_fingerprint="fp-1")}),
]


@pytest.mark.parametrize(("why", "over"), INELIGIBLE, ids=[w for w, _ in INELIGIBLE])
def test_each_rule_forbids_the_launch(why: str, over: dict[str, Any]) -> None:
    assert plan_tick(cfg(), snap(**over)).spawn == ()


def test_a_waiting_target_runs_again_once_its_fingerprint_changed() -> None:
    for code in (10, 11, 12):
        st = a_state(last_exit=code, wait_fingerprint="fp-0")      # a human acted since
        assert plan_tick(cfg(), snap(targets=st)).spawn == ("a.example",)
    # other last exits ignore the fingerprint
    assert plan_tick(cfg(), snap(targets=a_state(last_exit=13, wait_fingerprint="fp-1"))
                     ).spawn == ("a.example",)


def test_backoff_ends_exactly_at_next_eligible_ts() -> None:
    assert plan_tick(cfg(), snap(targets=a_state(next_eligible_ts=NOW))).spawn == ("a.example",)


def test_reserve_need_is_the_max_for_a_recon() -> None:
    c = cfg()
    assert reserve_need(c, view()) == 6
    assert reserve_need(c, view(recon_next=True)) == 30
    big = cfg(dispatch_reserve=50, recon_reserve=20)
    assert reserve_need(big, view(recon_next=True)) == 50           # max(), hyp. 148
    room = snap(views=a_view(recon_next=True), headroom={"a.example": 30})
    assert plan_tick(c, room).spawn == ("a.example",)


def test_round_robin_and_the_concurrency_cap() -> None:
    names = ("c.example", "a.example", "b.example")
    c = cfg(names, max_concurrent_campaigns=2)
    states = {"a.example": TargetState(last_run_ts=NOW - 5), "b.example": TargetState(),
              "c.example": TargetState()}
    plan = plan_tick(c, snap(names, targets=states))
    assert plan.spawn == ("b.example", "c.example")       # oldest last_run_ts, then name
    busy = plan_tick(c, snap(names, targets=states, running=frozenset({"b.example"})))
    assert busy.spawn == ("c.example",)                   # one slot left
    full = plan_tick(c, snap(names, running=frozenset({"a.example", "b.example"})))
    assert full.spawn == ()


def test_unreadable_reqcap_suspends_once_without_launch() -> None:
    plan = plan_tick(cfg(), snap(headroom={"a.example": None}))
    assert plan.spawn == ()
    assert plan.targets["a.example"].suspended == "cap_state"
    (event,) = plan.events
    assert (event.event, event.level, event.detail) == ("target_suspended", "critical",
                                                        "cap_state")
    again = plan_tick(cfg(), snap(headroom={"a.example": None}, targets=plan.targets))
    assert again.events == () and again.spawn == ()


def test_budget_exhausted_without_halt_writes_it_once() -> None:
    plan = plan_tick(cfg(), snap(budget_ok=False))
    assert plan.write_halt is True and plan.spawn == ()
    assert [e.event for e in plan.events] == ["budget_halted"]
    halted = plan_tick(cfg(), snap(budget_ok=False, halted="/s/.runner/HALT"))
    assert halted.write_halt is False and halted.events == () and halted.spawn == ()


def test_a_target_kill_is_reported_once_per_engagement_and_spares_others() -> None:
    names = ("a.example", "b.example")
    c = cfg(names, max_concurrent_campaigns=2)
    plan = plan_tick(c, snap(names, target_kill=frozenset({"a.example"})))
    assert plan.spawn == ("b.example",)                           # the others go on
    assert [(e.event, e.target) for e in plan.events] == [("kill_engaged", "a.example")]
    assert plan.targets["a.example"].kill_noted is True
    again = plan_tick(c, snap(names, target_kill=frozenset({"a.example"}),
                              targets=plan.targets, running=frozenset({"b.example"})))
    assert again.events == ()
    lifted = plan_tick(c, snap(names, targets=again.targets, running=frozenset({"b.example"})))
    assert lifted.targets["a.example"].kill_noted is False
    assert lifted.spawn == ("a.example",)
    rearmed = plan_tick(c, snap(names, target_kill=frozenset({"a.example"}),
                                targets=lifted.targets))
    assert [e.event for e in rearmed.events] == ["kill_engaged"]


def test_a_missing_gate_suspends_the_target_usage() -> None:
    plan = plan_tick(cfg(), snap(views=a_view(gates=DEFAULT_GATES - {"before_report"})))
    assert plan.targets["a.example"].suspended == "usage" and plan.spawn == ()
    assert [e.detail for e in plan.events] == ["usage"]
    done = plan_tick(cfg(), snap(views=a_view(state="done", gates=frozenset())))
    assert done.events == () and done.targets["a.example"].suspended is None


def test_a_pending_checkpoint_is_reported_once_per_fingerprint() -> None:
    pend = a_view(pending=("ck_9", "before_hunt", 4))
    plan = plan_tick(cfg(), snap(views=pend))
    (event,) = plan.events
    assert (event.event, event.checkpoint_id, event.gate, event.counts, event.dedup) == (
        "checkpoint_pending", "ck_9", "before_hunt", {"items": 4}, "ck:ck_9")
    assert plan.spawn == ()
    assert plan_tick(cfg(), snap(views=pend, targets=plan.targets)).events == ()


@pytest.mark.parametrize(("last", "event"), [(15, "rate_cap_resumed"), (17, "window_resumed"),
                                             (10, "checkpoint_decided")])
def test_relaunches_after_a_pause_are_reported(last: int, event: str) -> None:
    plan = plan_tick(cfg(), snap(targets=a_state(last_exit=last, wait_fingerprint="old")))
    assert plan.spawn == ("a.example",)
    assert [e.event for e in plan.events] == [event]


def test_plan_tick_is_deterministic_and_never_mutates_its_input() -> None:
    names = ("a.example", "b.example", "c.example")
    s = snap(names, targets={"a.example": TargetState(last_exit=11, wait_fingerprint="x"),
                             "b.example": TargetState(last_run_ts=NOW - 9),
                             "c.example": TargetState()},
             headroom={"a.example": 9, "b.example": None, "c.example": 900},
             target_kill=frozenset({"c.example"}))
    before = (dict(s.targets), dict(s.headroom))
    c = cfg(names, max_concurrent_campaigns=3)
    assert plan_tick(c, s) == plan_tick(c, s)
    assert (dict(s.targets), dict(s.headroom)) == before


# --- I75: the exit-code table -------------------------------------------------------------

def _exit(code: int, st: TargetState | None = None, *, free_ts: float | None = None,
          signalled: bool = False, **v: Any) -> tuple[TargetState, list[tuple[str, Any]]]:
    new, events = on_exit(cfg(), "a.example", code, view(**v), st or TargetState(), NOW,
                          free_ts=free_ts, signalled=signalled)
    assert new.last_exit == code
    return new, [(e.event, e.level) for e in events]


def test_exit_0_done() -> None:
    new, events = _exit(0, TargetState(consecutive_errors=2))
    assert events == [("campaign_done", "info")] and new.consecutive_errors == 0


@pytest.mark.parametrize("code", [1, 3, 99, -9, -15, -10])
def test_exit_error_codes_and_signals_back_off(code: int) -> None:
    new, events = _exit(code)
    assert events == [("child_error", "warn")]
    assert new.consecutive_errors == 1 and new.next_eligible_ts == NOW + 10
    second, _ = _exit(code, new)
    assert second.next_eligible_ts == NOW + 20                  # error_backoff_s[min(k, len-1)]
    third, events = _exit(code, second)
    assert third.suspended == "errors"                          # max_consecutive_errors = 3
    assert events == [("child_error", "warn"), ("target_suspended", "critical")]
    fourth, _ = _exit(code, replace(third, suspended=None))
    assert fourth.next_eligible_ts == NOW + 40                  # the last step repeats


def test_exit_2_suspends_usage() -> None:
    new, events = _exit(2)
    assert new.suspended == "usage" and events == [("target_suspended", "critical")]


@pytest.mark.parametrize(("code", "event"), [(10, "checkpoint_pending"), (11, "needs_human"),
                                             (12, "campaign_capped")])
def test_exits_10_11_12_wait_for_a_human(code: int, event: str) -> None:
    new, events = _exit(code, TargetState(consecutive_errors=2), fingerprint="fp-7",
                        pending=("ck_1", "after_recon", 1) if code == 10 else None)
    assert new.wait_fingerprint == "fp-7" and new.consecutive_errors == 0
    assert [e for e, _ in events] == [event]


def test_exit_11_and_10_carry_their_dedup_keys() -> None:
    _, events = on_exit(cfg(), "a.example", 11, view(fingerprint="fp-3", needs_human=2),
                        TargetState(), NOW)
    assert events[0].dedup == "nh:a.example:fp-3" and events[0].counts == {"needs_human": 2}
    _, events = on_exit(cfg(), "a.example", 10, view(pending=("ck_5", "before_hunt", 3)),
                        TargetState(), NOW)
    assert events[0].dedup == "ck:ck_5"


def test_exit_13_backs_off_by_the_lock_delay_silently() -> None:
    new, events = _exit(13, TargetState(consecutive_errors=1))
    assert new.next_eligible_ts == NOW + 120 and events == [] and new.consecutive_errors == 1


def test_exit_14_counts_nothing_and_says_nothing() -> None:
    new, events = _exit(14, TargetState(consecutive_errors=1))
    assert events == [] and new.consecutive_errors == 1 and new.suspended is None


def test_exit_15_waits_for_free_room_or_suspends_cap_state() -> None:
    new, events = _exit(15, free_ts=NOW + 777)
    assert new.next_eligible_ts == NOW + 777 and events == [("rate_cap_paused", "info")]
    new, events = _exit(15, free_ts=None)
    assert new.suspended == "cap_state" and events == [("target_suspended", "critical")]


def test_exit_16_reports_the_budget_halt() -> None:
    new, events = _exit(16)
    assert events == [("budget_halted", "critical")] and new.suspended is None


def test_exit_17_retries_now_behind_the_window_gate() -> None:
    new, events = _exit(17, TargetState(next_eligible_ts=NOW + 99))
    assert new.next_eligible_ts == NOW and events == [("window_paused", "info")]
    plan = plan_tick(cfg(), snap(targets={"a.example": new}, in_window={"a.example": False}))
    assert plan.spawn == ()
    plan = plan_tick(cfg(), snap(targets={"a.example": new}))
    assert plan.spawn == ("a.example",) and [e.event for e in plan.events] == ["window_resumed"]


def test_exit_130_is_expected_only_when_the_runner_signalled_it() -> None:
    new, events = _exit(130, TargetState(consecutive_errors=1), signalled=True)
    assert events == [] and new.consecutive_errors == 1 and new.next_eligible_ts == NOW
    new, events = _exit(130, TargetState(consecutive_errors=1), signalled=False)
    assert events == [("child_error", "warn")] and new.consecutive_errors == 2


def test_signalled_changes_nothing_but_130() -> None:
    for code in (1, -10, -15, 0, 11, 15):
        a = on_exit(cfg(), "a.example", code, view(), TargetState(), NOW, free_ts=NOW,
                    signalled=True)
        b = on_exit(cfg(), "a.example", code, view(), TargetState(), NOW, free_ts=NOW)
        assert a == b, code


# --- purity -------------------------------------------------------------------------------

def test_plan_module_is_pure() -> None:
    tree = ast.parse((SRC / "runner" / "plan.py").read_text(encoding="utf-8"))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            modules.add("." * node.level + (node.module or ""))
    assert modules <= {"__future__", "collections.abc", "dataclasses", "typing",
                       "bughunter.campaign", ".config", ".events"}, modules
    calls = {ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    assert not {c for c in calls if c.split(".")[0] in {"open", "os", "time", "Path"}}, calls
