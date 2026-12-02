"""The runner's decisions — PURE (S4-3, PLAN « Incrément S4 » §S4.4.7).

No I/O, no clock, no randomness: :func:`plan_tick` and :func:`on_exit` are deterministic
functions of their arguments (I70), which the supervisor (``runner/supervisor.py``) feeds
with read-only snapshots and whose results it persists. Nothing here approves, decides,
requeues or discards anything: a target waiting on a human is relaunched only once its
campaign fingerprint changed (a human acted, hyp. 133) and a pending checkpoint is never
eligible (I68) — except, S4-8, a ``gating: per_gate`` campaign that still has work outside
its pending checkpoints (the checkpoints stay pending: only a human decides them).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Literal

from bughunter.campaign import CampaignState, Gate, Gating

from .config import UNATTENDED_REQUIRED_GATES, RunnerConfig
from .events import Event, EventType

Suspension = Literal["errors", "usage", "cap_state", "journal"]
SUSPENSIONS: frozenset[str] = frozenset({"errors", "usage", "cap_state", "journal"})

# Child exit codes (engine §S1.12 + S4 14..20); the runner never imports the engine's CLI.
EXIT_DONE, EXIT_ERROR, EXIT_USAGE = 0, 1, 2
EXIT_CHECKPOINT, EXIT_NEEDS_HUMAN, EXIT_CAP, EXIT_LOCKED = 10, 11, 12, 13
EXIT_KILLED, EXIT_RATE_CAP, EXIT_BUDGET, EXIT_OUTSIDE_WINDOW = 14, 15, 16, 17
EXIT_INTERRUPTED = 130
EXIT_JOURNAL = 18   # S4-6: the child's request journal is unwritable (a human releases it)
EXIT_COST = 20      # S4-9a: the optional monetary cap (HALT, like 16; a human releases it)
EXIT_LLM_STOP = 19  # S4-9c: the LLM stop (a human lifts it; recon still launches; no HALT)
WAITING_ON_HUMAN: frozenset[int] = frozenset({EXIT_CHECKPOINT, EXIT_NEEDS_HUMAN, EXIT_CAP})
FINISHED: frozenset[str] = frozenset({"done", "abandoned"})
# A relaunch after these exits is reported (Q4: automatic resumptions are ALWAYS notified).
_RESUMED: Mapping[int, EventType] = {EXIT_RATE_CAP: "rate_cap_resumed",
                                     EXIT_OUTSIDE_WINDOW: "window_resumed",
                                     EXIT_CHECKPOINT: "checkpoint_decided",
                                     EXIT_LLM_STOP: "llm_resumed"}


@dataclass(frozen=True)
class CampaignView:
    """Read-only snapshot of one target's campaign (no lock, like ``campaign status``)."""

    target: str
    campaign_id: str | None
    state: CampaignState | None
    last_exit: int | None
    iterations: int
    max_iterations: int
    gates: frozenset[Gate]
    pending: tuple[str, Gate, int] | None          # (ck_id, gate, n items)
    needs_human: int
    confirmed: int
    readable: bool
    fingerprint: str
    recon_next: bool = False
    # S4-8 (§S4.16.5): EVERY pending checkpoint (sorted by id; ``pending`` is the first), the
    # frozen gating, and ``may_progress`` (work outside the pending checkpoints, over-approx.)
    pendings: tuple[tuple[str, Gate, int], ...] = ()
    gating: Gating = "campaign"
    dispatchable: bool = False


@dataclass(frozen=True)
class TargetState:
    """The runner's memory of a target (``runner.json``; a cache, rebuilt when lost)."""

    last_exit: int | None = None
    consecutive_errors: int = 0
    next_eligible_ts: float = 0.0
    suspended: str | None = None
    wait_fingerprint: str | None = None
    last_run_ts: float = 0.0
    kill_noted: bool = False    # (v1.20.3, hyp. 152) kill_engaged emitted for the target flag


@dataclass(frozen=True)
class Snapshot:
    now: float
    views: Mapping[str, CampaignView]
    targets: Mapping[str, TargetState]
    running: frozenset[str]
    kill: str | None                     # the GLOBAL kill-switch (engaged path) or None
    halted: str | None                   # the budget HALT (engaged) or None
    stop: bool
    headroom: Mapping[str, int | None]   # None => the target's reqcap is unreadable
    in_window: Mapping[str, bool]
    budget_ok: bool                      # meter.admit(0); unreadable meter => False
    target_kill: frozenset[str] = frozenset()   # (v1.20.3) targets whose OWN flag is set
    cost_ok: bool = True                 # S4-9a: no cap, or one more call may fit; unreadable: no
    cost_counts: Mapping[str, int] | None = None   # what a cost halt reports (None: unreadable)
    llm_stop: frozenset[str] = frozenset()   # S4-9c: targets whose LLM stop is engaged


@dataclass(frozen=True)
class TickPlan:
    spawn: tuple[str, ...]
    events: tuple[Event, ...]
    targets: Mapping[str, TargetState]
    write_halt: bool = False
    halt_kind: str = "TOKEN_BUDGET"      # the cause written in HALT (S4-9a: or "COST_BUDGET")


def reserve_need(cfg: RunnerConfig, view: CampaignView) -> int:
    """Hourly headroom the next dispatch needs (hyp. 148): an asset's recon needs
    ``max(dispatch_reserve, recon_reserve)``, anything else ``dispatch_reserve``."""
    if view.recon_next:
        return max(cfg.dispatch_reserve, cfg.recon_reserve)
    return cfg.dispatch_reserve


def _suspend(st: TargetState, target: str, reason: Suspension, now: float,
             view: CampaignView | None) -> tuple[TargetState, Event]:
    return replace(st, suspended=reason), Event(
        "target_suspended", now, target=target, detail=reason,
        campaign_id=view.campaign_id if view is not None else None)


def _pending_event(target: str, view: CampaignView, now: float) -> tuple[Event, ...]:
    """One ``checkpoint_pending`` per pending checkpoint (S4-8: several under ``per_gate``),
    each de-duplicated by its own ``ck:<id>`` key."""
    if view.pending is None:
        return ()
    return tuple(
        Event("checkpoint_pending", now, target=target, campaign_id=view.campaign_id,
              checkpoint_id=ck_id, gate=gate, counts={"items": n}, dedup=f"ck:{ck_id}")
        for ck_id, gate, n in (view.pendings or (view.pending,)))


def _eligible(cfg: RunnerConfig, snap: Snapshot, target: str, st: TargetState,
              view: CampaignView | None) -> bool:
    """Every rule of §S4.4.7 « Éligibilité » except the concurrency cap (counted by the
    caller) and the halts common to every target (checked once by the caller)."""
    if view is None or not view.readable or view.state in FINISHED:
        return False
    if not view.gates >= UNATTENDED_REQUIRED_GATES:
        return False
    if view.pending is not None and not (view.gating == "per_gate" and view.dispatchable):
        return False   # S4-8: only a per_gate campaign with work outside its pendings runs
    if target in snap.running or target in snap.target_kill or st.suspended is not None:
        return False
    if target in snap.llm_stop and not view.recon_next:
        return False   # S4-9c: under the LLM stop only a recon may be launched
    if snap.now < st.next_eligible_ts or not snap.in_window.get(target, False):
        return False
    room = snap.headroom.get(target, 0)
    if room is None or room < reserve_need(cfg, view):
        return False
    return not (st.last_exit in WAITING_ON_HUMAN and view.fingerprint == st.wait_fingerprint)


def plan_tick(cfg: RunnerConfig, snap: Snapshot) -> TickPlan:
    """What to launch now, what to report, the new target states. PURE and deterministic."""
    now = snap.now
    targets: dict[str, TargetState] = {
        t.target: snap.targets.get(t.target, TargetState()) for t in cfg.targets}
    events: list[Event] = []
    write_halt, halt_kind = False, "TOKEN_BUDGET"
    if snap.kill is not None or snap.stop:
        return TickPlan((), (), targets)
    if not snap.budget_ok and snap.halted is None:
        write_halt = True
        events.append(Event("budget_halted", now, detail="token budget exhausted or unreadable"))
    elif not snap.cost_ok and snap.halted is None:   # S4-9a: the token budget comes first
        write_halt, halt_kind = True, "COST_BUDGET"
        events.append(Event("budget_halted", now, counts=snap.cost_counts,
                            detail="cost cap reached or unreadable"))
    halted = snap.halted is not None or write_halt
    for tc in cfg.targets:
        t = tc.target
        st, view = targets[t], snap.views.get(t)
        if t in snap.headroom and snap.headroom[t] is None and st.suspended is None:
            st, event = _suspend(st, t, "cap_state", now, view)
            events.append(event)
        elif (view is not None and view.readable and view.state not in FINISHED
              and not view.gates >= UNATTENDED_REQUIRED_GATES and st.suspended is None):
            st, event = _suspend(st, t, "usage", now, view)   # A6/Q10: a human gate is missing
            events.append(event)
        if t in snap.target_kill and not st.kill_noted:   # once per engagement
            st = replace(st, kill_noted=True)
            events.append(Event("kill_engaged", now, target=t,
                                campaign_id=view.campaign_id if view is not None else None))
        elif t not in snap.target_kill and st.kill_noted:
            st = replace(st, kill_noted=False)
        if (view is not None and view.readable and view.pending is not None
                and view.fingerprint != st.wait_fingerprint
                and not (view.gating == "per_gate" and view.dispatchable)):
            # a pending checkpoint seen for the first time (also one opened by an attended
            # run): reported once — the fingerprint is remembered, the de-dup key ck:<id>
            # keeps the notification unique across restarts. S4-8 (v1.22.13): a per_gate
            # campaign with work outside its pending checkpoints is NOT remembered here (that
            # would consume the human's action): it is launched, and its exit 10 reports the
            # pending checkpoints (on_exit, de-duplicated by ck:<id>)
            st = replace(st, wait_fingerprint=view.fingerprint)
            pending = _pending_event(t, view, now)
            assert pending
            events.extend(pending)
        targets[t] = st
    spawn: list[str] = []
    if not halted:
        order = sorted((t.target for t in cfg.targets),
                       key=lambda name: (targets[name].last_run_ts, name))
        free = cfg.max_concurrent_campaigns - len(snap.running)
        for t in order:
            if len(spawn) >= free:
                break
            st, view = targets[t], snap.views.get(t)
            if not _eligible(cfg, snap, t, st, view):
                continue
            assert view is not None
            spawn.append(t)
            targets[t] = replace(st, last_run_ts=now)
            resumed = _RESUMED.get(st.last_exit) if st.last_exit is not None else None
            if resumed == "llm_resumed" and t in snap.llm_stop:
                resumed = None   # a recon launched UNDER the stop resumes nothing
            if resumed is not None:
                events.append(Event(resumed, now, target=t, campaign_id=view.campaign_id))
    return TickPlan(tuple(spawn), tuple(events), targets, write_halt=write_halt,
                    halt_kind=halt_kind)


def on_exit(cfg: RunnerConfig, target: str, code: int, view: CampaignView, st: TargetState,
            now: float, *, free_ts: float | None = None, signalled: bool = False,
            cost_counts: Mapping[str, int] | None = None) -> tuple[TargetState, tuple[Event, ...]]:
    """The runner's reaction to a child's exit ``code`` (§S4.4.7 table, I75). PURE.

    ``free_ts``: ``HourlyCap.next_free_ts(reserve_need(cfg, view))`` computed by the
    supervisor (``None``: unreadable cap), read for 15 only. ``signalled`` (v1.20.3): the
    runner itself sent this child a drain/stop — a 130 is then expected, not an error.
    ``cost_counts`` (S4-9a): what a 20 reports (``None``: no meter here, or unreadable)."""
    cid = view.campaign_id
    done = replace(st, last_exit=code)
    progress = replace(done, consecutive_errors=0)
    if code == EXIT_DONE:
        return progress, (Event("campaign_done", now, target=target, campaign_id=cid,
                                counts={"confirmed": view.confirmed}, exit=code),)
    if code == EXIT_USAGE:
        new, event = _suspend(done, target, "usage", now, view)
        return new, (replace(event, exit=code),)
    if code == EXIT_CHECKPOINT:
        waiting = replace(progress, wait_fingerprint=view.fingerprint)
        return waiting, _pending_event(target, view, now)
    if code == EXIT_NEEDS_HUMAN:
        return replace(progress, wait_fingerprint=view.fingerprint), (Event(
            "needs_human", now, target=target, campaign_id=cid,
            counts={"needs_human": view.needs_human}, exit=code,
            dedup=f"nh:{target}:{view.fingerprint}"),)
    if code == EXIT_CAP:
        return replace(progress, wait_fingerprint=view.fingerprint), (Event(
            "campaign_capped", now, target=target, campaign_id=cid,
            counts={"iterations": view.iterations, "max_iterations": view.max_iterations},
            exit=code),)
    if code == EXIT_LOCKED:
        return replace(done, next_eligible_ts=now + cfg.locked_backoff_s), ()
    if code == EXIT_KILLED:   # v1.20.3: the supervisor re-reads the flags (global => 14)
        return done, ()
    if code == EXIT_RATE_CAP:
        if free_ts is None:
            new, event = _suspend(progress, target, "cap_state", now, view)
            return new, (replace(event, exit=code),)
        return replace(progress, next_eligible_ts=free_ts), (Event(
            "rate_cap_paused", now, target=target, campaign_id=cid, exit=code),)
    if code == EXIT_BUDGET:
        return progress, (Event("budget_halted", now, target=target, campaign_id=cid,
                                exit=code),)
    if code == EXIT_COST:   # S4-9a: same reaction as 16, its own cause
        return progress, (Event("budget_halted", now, target=target, campaign_id=cid,
                                counts=cost_counts, exit=code),)
    if code == EXIT_LLM_STOP:   # S4-9c: no HALT, no suspension; the backoff bounds a relaunch
        # loop when only the child sees the flag (another variable, a flickering flag)
        return replace(progress, next_eligible_ts=now + cfg.locked_backoff_s), (Event(
            "llm_stopped", now, target=target, campaign_id=cid, exit=code),)
    if code == EXIT_OUTSIDE_WINDOW:  # v1.20.3: eligibility waits on Snapshot.in_window
        return replace(progress, next_eligible_ts=now), (Event(
            "window_paused", now, target=target, campaign_id=cid, exit=code),)
    if code == EXIT_JOURNAL:   # S4-6: suspended until `runner release --target` (human)
        new, event = _suspend(done, target, "journal", now, view)
        return new, (replace(event, exit=code),)
    if code == EXIT_INTERRUPTED and signalled:
        return replace(done, next_eligible_ts=now), ()
    # 1, any other code, a signal (negative), an unexpected 130 (hyp. 150: no special case)
    backoff = cfg.error_backoff_s[min(st.consecutive_errors, len(cfg.error_backoff_s) - 1)]
    errors = st.consecutive_errors + 1
    new = replace(done, consecutive_errors=errors, next_eligible_ts=now + backoff)
    events: list[Event] = [Event("child_error", now, target=target, campaign_id=cid,
                                 exit=code)]
    if errors >= cfg.max_consecutive_errors:
        new, event = _suspend(new, target, "errors", now, view)
        events.append(event)
    return new, tuple(events)


__all__ = [
    "EXIT_BUDGET", "EXIT_CAP", "EXIT_CHECKPOINT", "EXIT_COST", "EXIT_DONE", "EXIT_ERROR",
    "EXIT_INTERRUPTED", "EXIT_JOURNAL", "EXIT_KILLED", "EXIT_LLM_STOP", "EXIT_LOCKED",
    "EXIT_NEEDS_HUMAN", "EXIT_OUTSIDE_WINDOW", "EXIT_RATE_CAP", "EXIT_USAGE", "FINISHED",
    "SUSPENSIONS", "WAITING_ON_HUMAN", "CampaignView", "Snapshot", "Suspension", "TargetState",
    "TickPlan", "on_exit", "plan_tick", "reserve_need",
]
