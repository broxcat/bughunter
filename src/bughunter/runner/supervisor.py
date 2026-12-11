"""The unattended runner's supervisor loop (S4-3, PLAN « Incrément S4 » §S4.4.7, v1.20.3).

``bughunter runner run`` launches CHILD processes ``python -m bughunter <cards> campaign
resume <t> --unattended --runner-config <abs>`` (hyp. 116, 131) — never a thread, never a
campaign of its own. Everything it needs from the outside world is injected
(:class:`RunnerDeps`: clock, sleep, process launcher, notifier, signal installation, campaign
views), so the tests drive it without any real child, signal or sleep.

Safety rules encoded here:

* it never approves, decides, requeues, discards, opens a checkpoint nor writes a campaign
  file (AST-checked, I68): its only writes are under ``<runner_state_root>/.runner/``
  (``runner.json``, ``events.jsonl`` via :mod:`.events`, ``HALT``, its locks) and the
  removal of a consumed ``STOP``;
* its caps are READ only: ``HourlyCap.headroom/next_free_ts``, ``TokenMeter.admit`` and
  (S4-9a, only under a cost cap) ``CostMeter.admit/usage`` — never ``try_consume``/``charge``/
  ``record`` nor a reservation;
* a stop/pause is persisted (``HALT``, ``runner.json``, journal) BEFORE any notification,
  and a failed notification blocks nothing (I71);
* kill-switch paths come from ``config.default_halts(t).kill.paths`` (the very source of the
  children: globals = ``paths[:-1]``, the target's = ``paths[-1]``); only a GLOBAL kill stops
  the runner (14), a target's flag only drops that target (v1.20.3). The LLM stop (S4-9c,
  ``default_halts(t).llm``) never stops the runner: a stopped target is launched for an
  approved recon only;
* its stderr (journald) carries no data (S4-10b): fixed texts, exception types, an unexpected
  error's errno and place (``diagnostics``), the lock's ``strerror``, the default path of
  ``runner.lock`` — never an exception's text, a kill path, a target (the notifications carry
  the alias).
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from bughunter import config
from bughunter.diagnostics import describe
from bughunter.memory.durable import atomic_write_text
from bughunter.security import (
    CostMeter,
    HourlyCap,
    KillSwitch,
    ScopeGuard,
    StopFlag,
    TokenMeter,
    budget_halt_engaged,
    budget_halt_path,
    cost_meter_path,
    hourly_cap_path,
    load_scope,
    token_meter_path,
)
from bughunter.security.cost import PICO_PER_MICRO, micro_ceil

from .config import RunnerConfig, TargetConfig
from .events import Event, EventLog, events_path
from .notify import (
    NOTIFY_MAX_RETRIES,
    NOTIFY_SEND_BUDGET_S,
    FanoutNotifier,
    Notifier,
    aliases,
    build_notifier,
    dispatch_local,
    dispatch_safely,
    notification_payload,
)
from .plan import (
    EXIT_BUDGET,
    EXIT_COST,
    EXIT_ERROR,
    EXIT_RATE_CAP,
    CampaignView,
    Snapshot,
    TargetState,
    on_exit,
    plan_tick,
    reserve_need,
)
from .state import (
    RunnerLock,
    RunnerState,
    consume_stop,
    load_runner_state,
    merge_targets,
    runner_dir,
    runner_lock_path,
    save_runner_state,
    state_lock,
    stop_requested,
)
from .views import read_view, unreadable_view

RUNNER_OK, RUNNER_ERROR, RUNNER_USAGE, RUNNER_LOCKED, RUNNER_KILLED = 0, 1, 2, 13, 14
_SLICE_S = 1.0  # sleeps are cut in slices <= 1 s that test the stop flag


class ChildHandle(Protocol):
    pid: int

    def poll(self) -> int | None: ...   # exit code (signal => negative) or None

    def signal(self, sig: int) -> None: ...


class Spawner(Protocol):
    def start(self, argv: Sequence[str], env: Mapping[str, str]) -> ChildHandle: ...


@dataclass(frozen=True)
class RunnerDeps:
    """Everything injected (hermetic tests, §S4.4.12)."""

    clock: Callable[[], float]
    sleep: Callable[[float], None]
    spawn: Spawner
    notifier: Notifier
    install_signals: Callable[[StopFlag], None]
    read_view: Callable[[str], CampaignView]


class _PopenChild:
    def __init__(self, proc: Any) -> None:
        self._proc = proc
        self.pid: int = int(proc.pid)

    def poll(self) -> int | None:
        code = self._proc.poll()
        return None if code is None else int(code)

    def signal(self, sig: int) -> None:
        with suppress(ProcessLookupError):  # already gone: the next poll reaps it
            self._proc.send_signal(sig)


_CARD_FLAGS = ("--model", "--routing")
_RESUME_TAIL = ("--unattended", "--runner-config")


def check_child_argv(argv: Sequence[str]) -> None:
    """``ValueError`` unless ``argv`` is EXACTLY ``[sys.executable, -m, bughunter,
    --model|--routing, <card>, campaign, resume, <target>, --unattended, --runner-config,
    <cfg>]`` — the only
    command the runner may ever start (never an approval, a decision, an --extend…)."""
    args = list(argv)
    if (len(args) != 11 or not all(isinstance(a, str) and a for a in args)
            or args[0] != sys.executable
            or args[1:3] != ["-m", "bughunter"] or args[3] not in _CARD_FLAGS
            or args[5:7] != ["campaign", "resume"] or args[7].startswith("-")
            or tuple(args[8:10]) != _RESUME_TAIL or args[4].startswith("-")
            or args[10].startswith("-")):
        raise ValueError("refused: the runner only starts `campaign resume <t> --unattended`")


class PopenSpawner:
    """The real launcher: ``stdin=DEVNULL``, stdout/stderr inherited (journald), the given
    environment only. ``popen`` is injectable (tests never start a real child); it refuses
    any argv but the unattended resume (:func:`check_child_argv`)."""

    def __init__(self, popen: Callable[..., Any] | None = None) -> None:
        self._popen_override = popen

    def start(self, argv: Sequence[str], env: Mapping[str, str]) -> ChildHandle:
        check_child_argv(argv)
        self._popen = (self._popen_override if self._popen_override is not None
                       else subprocess.Popen)
        proc = self._popen(list(argv), env=dict(env), stdin=subprocess.DEVNULL,
                           close_fds=True)
        return _PopenChild(proc)


def install_runner_signals(stop: StopFlag) -> None:
    """SIGTERM/SIGINT => stop, SIGUSR1 => drain, SIGHUP ignored (the handlers only flip a
    flag and never raise, hyp. 126)."""

    def on_stop(signum: int, frame: object) -> None:
        stop.request_stop()

    def on_drain(signum: int, frame: object) -> None:
        stop.request_drain()

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)
    signal.signal(signal.SIGUSR1, on_drain)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)


def child_argv(cfg: RunnerConfig, target: TargetConfig, *,
               executable: str | None = None) -> list[str]:
    """``[python, -m, bughunter, <cards>, campaign, resume, <t>, --unattended,
    --runner-config, <abs>]`` (§S4.4.7): the same interpreter, no PATH lookup."""
    if target.model is not None:
        cards = ["--model", str(target.model.absolute())]
    else:
        assert target.routing is not None
        cards = ["--routing", str(target.routing.absolute())]
    return [executable or sys.executable, "-m", "bughunter", *cards, "campaign", "resume",
            target.target, "--unattended", "--runner-config", str(cfg.source.absolute())]


def child_env(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """The child's environment: a copy of ``os.environ`` (or ``base``). A set, non-empty
    ``BUGHUNTER_STATE_DIR`` is made ABSOLUTE; otherwise NOTHING is injected nor removed (an
    empty value stays as is). The child inherits the CWD (workspace) and ``HOME`` /
    ``XDG_STATE_HOME`` (runner root), so it resolves exactly the runner's roots (S5.2)."""
    env = dict(os.environ if base is None else base)
    value = env.get(config.STATE_DIR_ENV)
    if value:
        env[config.STATE_DIR_ENV] = str(Path(value).absolute())
    return env


def default_deps(cfg: RunnerConfig) -> RunnerDeps:
    return RunnerDeps(clock=time.time, sleep=time.sleep, spawn=PopenSpawner(),
                      notifier=build_notifier(cfg), install_signals=install_runner_signals,
                      read_view=read_view)


def _write_budget_halt(state_root: Path, now: float, kind: str = "TOKEN_BUDGET") -> None:
    """Pose ``HALT`` (atomic) — the ONLY creation site of the budget halt (I66). ``kind`` is
    the cause, for the human only (no code reads the file)."""
    path = budget_halt_path(state_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps({"kind": kind, "ts": now}) + "\n")


@dataclass
class _Child:
    handle: ChildHandle
    started: float
    drained_at: float | None = None
    termed: bool = False
    signalled: bool = False      # the runner sent it a drain/stop: a 130 is expected

    def send(self, sig: int) -> None:
        self.signalled = True
        self.handle.signal(sig)


@dataclass
class _Supervisor:
    cfg: RunnerConfig
    deps: RunnerDeps
    root: Path
    stop: StopFlag = field(default_factory=StopFlag)
    children: dict[str, _Child] = field(default_factory=dict)
    state: RunnerState = field(default_factory=RunnerState)
    retries: list[tuple[dict[str, object], int, Event]] = field(default_factory=list)
    memory_halt: bool = False          # HALT could not be written: launch nothing more
    pending_events: list[Event] = field(default_factory=list)   # isolation reports
    isolated: set[tuple[str, str]] = field(default_factory=set)   # (what, target) reported

    def __post_init__(self) -> None:
        cfg, clock = self.cfg, self.deps.clock
        halts = {t.target: config.default_halts(t.target) for t in cfg.targets}
        kill_paths = {t: source.kill.paths for t, source in halts.items()}
        self.llm_stop = {t: source.llm for t, source in halts.items()}   # S4-9c
        first = kill_paths[cfg.targets[0].target]
        self.global_kill = KillSwitch(first[:-1])
        self.target_kill = {t: KillSwitch((paths[-1],)) for t, paths in kill_paths.items()}
        self.caps = {t.target: HourlyCap(
            hourly_cap_path(self.root, config.safe_target_name(t.target)),
            limit=t.requests_per_hour, clock=clock) for t in cfg.targets}
        self.meter = TokenMeter(token_meter_path(self.root),
                                max_tokens=cfg.budget.tokens_per_24h,
                                max_calls=cfg.budget.llm_calls_per_24h, clock=clock)
        cap = cfg.budget.cost
        self.cost = None if cap is None else CostMeter(   # S4-9a: no cap => never built
            cost_meter_path(self.root), cap=cap.cap, currency=cap.currency, clock=clock)
        self.log = EventLog(events_path(runner_dir(self.root)),
                            max_bytes=cfg.logs.events_max_bytes, keep=cfg.logs.events_keep)
        self.alias_of = aliases(cfg)
        self.by_name = {t.target: t for t in cfg.targets}

    # -- persistence (under state.lock) ---------------------------------------------------

    def _reload(self) -> None:
        """Adopt ``runner.json`` (a ``runner release`` may have changed it); unreadable =>
        keep the in-memory state (the next save repairs the cache)."""
        try:
            disk = load_runner_state(self.root)
        except ValueError:
            disk = None
        if disk is not None:
            self.state.targets = merge_targets(self.by_name, disk)
            self.state.notified = disk.notified
        else:
            self.state.targets = merge_targets(self.by_name, self.state)

    def _commit(self, now: float, events: Sequence[Event]) -> list[Event]:
        """Persist ``runner.json`` then journal EVERY event; returns what to notify — the
        de-dup keys (``ck:``/``nh:``, persisted with ``runner.json``) filter notifications
        only (v1.20.3). The caller holds the state lock."""
        events = [*self.pending_events, *events]
        self.pending_events.clear()
        notify = [e for e in events if e.event != "notify_failed"
                  and (e.dedup is None or self.state.remember(e.dedup))]
        self.state.heartbeat_ts = now
        self.state.running = sorted(self.children)
        self.state.memory_halt = self.memory_halt
        save_runner_state(self.root, self.state)
        for event in events:
            self.log.append(event)
        return notify

    def _notify(self, now: float, events: Sequence[Event]) -> None:
        """AFTER persistence: send; failures are journaled and retried at the next ticks
        (at most NOTIFY_MAX_RETRIES times); nothing ever raises out of here. BOUNDED (S4-5,
        §S4.16.3, v1.22.6 §S4.16.15.A): once NOTIFY_SEND_BUDGET_S elapsed in this call, a
        fan-out payload gets its journald line only (``dispatch_local``, same call) and its
        network channels go back to ``retries`` with the count unchanged; ``[log]`` alone or
        another notifier is never budgeted."""
        queue = [*self.retries, *((notification_payload(
            e, runner=self.cfg.runner_label, alias_of=self.alias_of), 0, e) for e in events)]
        self.retries = []
        failures: list[Event] = []
        started = self.deps.clock()
        budgeted = isinstance(self.deps.notifier, FanoutNotifier)  # [log] / fakes: never
        for payload, tries, event in queue:
            if budgeted and self.deps.clock() - started >= NOTIFY_SEND_BUDGET_S:
                error = dispatch_local(self.deps.notifier, payload)  # journald, SAME call
                if error is not None:
                    failures.append(Event("notify_failed", now, target=event.target,
                                          detail=error))
                self.retries.append((payload, tries, event))     # network deferred, count kept
                continue
            error = dispatch_safely(self.deps.notifier, payload)
            if error is None:
                continue
            failures.append(Event("notify_failed", now, target=event.target, detail=error))
            if tries < NOTIFY_MAX_RETRIES:
                self.retries.append((payload, tries + 1, event))
        if failures:
            with state_lock(self.root):
                for failure in failures:
                    self.log.append(failure)

    def _record(self, now: float, events: Sequence[Event]) -> None:
        with state_lock(self.root):
            self._reload()
            sent = self._commit(now, events)
        self._notify(now, sent)

    # -- snapshot (read-only) ---------------------------------------------------------------

    def _headroom(self, target: str) -> int | None:
        try:
            return self.caps[target].headroom()
        except (ValueError, OSError):
            return None

    def _free_ts(self, target: str, view: CampaignView) -> float | None:
        try:
            return self.caps[target].next_free_ts(reserve_need(self.cfg, view))
        except (ValueError, OSError):
            return None

    def _budget_ok(self) -> bool:
        try:
            return self.meter.admit(1)   # one more call must fit: no launch exactly at the cap
        except (ValueError, OSError):
            return False

    def _cost_ok(self) -> bool:
        """S4-9a: no cost cap, or at least one more pico-unit fits (unreadable => ``False``)."""
        if self.cost is None:
            return True
        try:
            return self.cost.admit(1)
        except (ValueError, OSError):
            return False

    def _cost_counts(self) -> dict[str, int] | None:
        """What a cost halt reports (micro-units, spent = settled + reserved, rounded UP);
        ``None`` without a cost cap or when its meter is unreadable."""
        if self.cost is None:
            return None
        try:
            spent = self.cost.usage()
        except (ValueError, OSError):
            return None
        return {"cost_used_micro": micro_ceil(spent.used + spent.reserved),
                "cost_cap_micro": self.cost.cap // PICO_PER_MICRO}

    def _in_window(self, target: str) -> bool:
        """In-memory guard on the target's ``scope.json`` windows; unreadable scope => True
        (the child then refuses with 2 and the target is suspended « usage », v1.20.3)."""
        try:
            scope = load_scope(config.scope_path(target))
            guard = ScopeGuard(scope.assets, config.build_policy(scope), clock=self.deps.clock)
            return guard.within_window()
        except (ValueError, OSError):
            return True

    def _isolated(self, what: str, target: str, exc: Exception) -> None:
        """One target's state could not be read: it is skipped this tick, reported ONCE
        (until it reads fine again), and never stops the runner."""
        if (what, target) not in self.isolated:
            self.isolated.add((what, target))
            self.pending_events.append(Event(
                "target_suspended", self.deps.clock(), severity="warn", target=target,
                detail=f"{what} unreadable this tick (not suspended; {type(exc).__name__})"))

    def _view(self, target: str) -> CampaignView:
        try:
            view = self.deps.read_view(target)
        except Exception as exc:  # noqa: BLE001 - per-target isolation
            self._isolated("campaign", target, exc)
            return unreadable_view(target)
        self.isolated -= {("campaign", target)}
        return view

    def _window(self, target: str) -> bool:
        try:
            inside = self._in_window(target)
        except Exception as exc:  # noqa: BLE001 - per-target isolation
            self._isolated("window", target, exc)
            return False
        self.isolated -= {("window", target)}
        return inside

    def _snapshot(self, now: float) -> Snapshot:
        names = [t.target for t in self.cfg.targets]
        if self.memory_halt:
            halted: str | None = "budget halt (in memory: HALT could not be written)"
        elif budget_halt_engaged(self.root):
            halted = str(budget_halt_path(self.root))
        else:
            halted = None
        views = {t: self._view(t) for t in names}
        windows = {t: self._window(t) for t in names}
        cost_ok = self._cost_ok()
        return Snapshot(
            now=now, views=views, targets=dict(self.state.targets),
            running=frozenset(self.children), kill=None, halted=halted, stop=False,
            headroom={t: self._headroom(t) for t in names}, in_window=windows,
            budget_ok=self._budget_ok(),
            target_kill=frozenset(t for t in names if self.target_kill[t].engaged()),
            cost_ok=cost_ok, cost_counts=None if cost_ok else self._cost_counts(),
            llm_stop=frozenset(t for t in names if self._llm_stopped(t)))

    def _llm_stopped(self, target: str) -> bool:
        """S4-9c: the target's LLM stop (global or its own) is engaged (``lstat`` only); it
        never stops the runner — it only keeps the target to its recon launches."""
        flag = self.llm_stop[target]
        return flag is not None and flag.engaged() is not None

    # -- children -----------------------------------------------------------------------------

    def _reap(self, now: float) -> tuple[list[Event], str | None]:
        """``on_exit`` for every finished child; the HALT cause when one exited 16
        (``TOKEN_BUDGET``, first) or 20 (``COST_BUDGET``), else ``None``."""
        events: list[Event] = []
        budget: str | None = None
        for target in sorted(self.children):
            child = self.children[target]
            code = child.handle.poll()
            if code is None:
                continue
            del self.children[target]
            view = self._view(target)
            free = self._free_ts(target, view) if code == EXIT_RATE_CAP else None
            st, evs = on_exit(self.cfg, target, code, view, self.state.targets[target], now,
                              free_ts=free, signalled=child.signalled,
                              cost_counts=self._cost_counts() if code == EXIT_COST else None)
            self.state.targets[target] = st
            events.extend(evs)
            if code == EXIT_BUDGET:
                budget = "TOKEN_BUDGET"
            elif code == EXIT_COST and budget is None:
                budget = "COST_BUDGET"
        return events, budget

    def _supervise_runtime(self, now: float) -> None:
        """Past ``max_child_runtime_s``: SIGUSR1 (drain), then SIGTERM after
        ``drain_grace_s``."""
        for child in self.children.values():
            if child.drained_at is None:
                if now - child.started >= self.cfg.max_child_runtime_s:
                    child.drained_at = now
                    child.send(signal.SIGUSR1)
            elif not child.termed and now - child.drained_at >= self.cfg.drain_grace_s:
                child.termed = True
                child.send(signal.SIGTERM)

    def _halt_budget(self, now: float, kind: str = "TOKEN_BUDGET") -> None:
        """Pose ``HALT``; if it cannot be written, THIS process still launches nothing more
        (in-memory halt) — the human releases the budget, then restarts the runner."""
        if self.memory_halt or budget_halt_engaged(self.root):
            return
        try:
            if kind == "TOKEN_BUDGET":
                _write_budget_halt(self.root, now)
            else:
                _write_budget_halt(self.root, now, kind)
        except OSError as exc:
            self.memory_halt = True
            print(f"runner: cannot write the budget halt ({type(exc).__name__}); this runner "
                  "launches nothing more until it is restarted after `bughunter runner "
                  "release --budget`", file=sys.stderr)

    def _reap_and_commit(self) -> None:
        """Reap finished children under the state lock (reload first: a release is never
        overwritten), persist + journal their exits, then notify."""
        now = self.deps.clock()
        with state_lock(self.root):
            self._reload()
            alive = len(self.children)
            reaped, budget = self._reap(now)
            if budget is not None:
                self._halt_budget(now, budget)
            sent = self._commit(now, reaped) if len(self.children) != alive else []
        self._notify(now, sent)

    def _wait_children(self, grace: float) -> None:
        """Wait <= ``grace`` (clock AND slept time bounded) for the children, SIGKILL the
        rest; the exit of each one reaped is persisted."""
        deadline = self.deps.clock() + grace
        slept = 0.0
        while self.children:
            self._reap_and_commit()
            if not self.children:
                break
            remaining = min(deadline - self.deps.clock(), grace - slept)
            if remaining <= 0:
                break
            step = min(_SLICE_S, remaining)
            self.deps.sleep(step)
            slept += step
        for child in self.children.values():
            child.send(signal.SIGKILL)
        self._reap_and_commit()
        self.children.clear()  # SIGKILL-ed: the kernel releases their campaign locks

    def _shutdown(self, sig: int, now: float, events: list[Event], code: int, *,
                  stop_file: bool = False, pending: Sequence[Event] = ()) -> int:
        """SIGTERM the children, wait <= ``stop_grace_s``, SIGKILL the rest; ``STOP`` (when it
        triggered the stop) is removed only THEN (hyp. 155: a runner killed meanwhile stops
        again at its next start); a failed removal is reported, the exit code is kept.
        Order (v1.22.7, §S4.16.15.E.2): signals, THEN persistence, THEN every notification —
        ``pending`` = the tick's events already persisted, whose notification waited."""
        for child in self.children.values():
            child.send(sig)                              # 1. signals
        with state_lock(self.root):   # the stop/kill is persisted before anything else
            self._reload()
            sent = self._commit(now, events)             # 2. kill_engaged persisted
        self._notify(now, [*sent, *pending])             # 3. then everything left to notify
        self._wait_children(self.cfg.stop_grace_s)
        detail = None
        if stop_file:
            try:
                consume_stop(self.root)
            except OSError as exc:
                detail = f"STOP file not removed ({type(exc).__name__})"
                print(f"runner: cannot remove the STOP request ({type(exc).__name__}); the "
                      "next start stops again", file=sys.stderr)
        self._record(self.deps.clock(), [Event("runner_stopped", self.deps.clock(), exit=code,
                                               detail=detail)])
        return code

    def terminate_children(self) -> None:
        """Best effort on an unexpected error: SIGTERM every live child (never raises)."""
        for child in self.children.values():
            with suppress(Exception):
                child.handle.signal(signal.SIGTERM)

    def _spawn(self, now: float, names: Sequence[str]) -> None:
        failures: list[Event] = []
        for target in names:
            argv = child_argv(self.cfg, self.by_name[target])
            try:
                handle = self.deps.spawn.start(argv, child_env())
            except Exception as exc:  # noqa: BLE001 - a launch failure is a child error
                print(f"runner: cannot launch a child ({type(exc).__name__})", file=sys.stderr)
                view = self._view(target)
                st, evs = on_exit(self.cfg, target, EXIT_ERROR, view,
                                  self.state.targets[target], now)
                self.state.targets[target] = st
                failures.extend(evs)
                continue
            self.children[target] = _Child(handle, started=now)
        if failures:
            failed = {e.target for e in failures if e.target is not None}
            kept = {t: self.state.targets[t] for t in failed}
            with state_lock(self.root):
                self._reload()
                self.state.targets.update(kept)   # the launch failures' new states
                sent = self._commit(now, failures)
            self._notify(now, sent)

    # -- the loop -------------------------------------------------------------------------------

    def tick(self, *, plan: bool) -> int | None:
        """One tick (§S4.4.7 steps 1-6); an exit code when the runner must stop."""
        now = self.deps.clock()
        with state_lock(self.root):
            self._reload()
            events, budget = self._reap(now)
            if budget is not None:
                self._halt_budget(now, budget)
            stop_file = stop_requested(self.root)
            stopping = self.stop.stop or stop_file
            kill = self.global_kill.engaged()
            if stopping or kill is not None:
                sent = self._commit(now, events)
            else:
                self._supervise_runtime(now)
                spawn: tuple[str, ...] = ()
                if plan and not self.stop.drain:
                    decided = plan_tick(self.cfg, self._snapshot(now))
                    if decided.write_halt:
                        self._halt_budget(now, decided.halt_kind)
                    self.state.targets = dict(decided.targets)
                    events.extend(decided.events)
                    spawn = decided.spawn
                sent = self._commit(now, events)
        if kill is not None:
            return self._shutdown(signal.SIGTERM, now, [Event(
                "kill_engaged", now, detail=str(kill))], RUNNER_KILLED, pending=sent)
        if stopping:
            return self._shutdown(signal.SIGTERM, now, [], RUNNER_OK, stop_file=stop_file,
                                  pending=sent)
        if self.stop.drain:
            for child in self.children.values():
                if not child.signalled:
                    child.send(signal.SIGUSR1)
            self._notify(now, sent)                      # AFTER the drain signals
            if not self.children:
                self._record(now, [Event("runner_stopped", now, exit=RUNNER_OK)])
                return RUNNER_OK
            return None
        self._notify(now, sent)
        self._spawn(now, spawn)
        return None

    def sleep_until_next_tick(self) -> None:
        slept = 0.0
        while slept < self.cfg.poll_interval_s and not self.stop.stop:
            step = min(_SLICE_S, self.cfg.poll_interval_s - slept)
            self.deps.sleep(step)
            slept += step

    def run(self, once: bool) -> int:
        now = self.deps.clock()
        with state_lock(self.root):
            try:
                loaded = load_runner_state(self.root)
            except ValueError:
                loaded = None
            self.state = loaded if loaded is not None else RunnerState()
            self.state.targets = merge_targets(self.by_name, loaded)
        kill = self.global_kill.engaged()
        if kill is not None:   # zero launch (§S4.4.7 start-up)
            self._record(now, [Event("kill_engaged", now, detail=str(kill))])
            print("runner: kill-switch engaged; nothing launched", file=sys.stderr)
            return RUNNER_KILLED
        self.deps.install_signals(self.stop)
        self.state.label, self.state.pid, self.state.started_ts = (
            self.cfg.runner_label, os.getpid(), now)
        self._record(now, [Event("runner_started", now)])
        first = True
        while True:
            code = self.tick(plan=first or not once)
            first = False
            if code is not None:
                return code
            if once and not self.children:
                self._record(self.deps.clock(), [Event("runner_stopped", self.deps.clock(),
                                                       exit=RUNNER_OK)])
                return RUNNER_OK
            self.sleep_until_next_tick()


def run_runner(cfg: RunnerConfig, deps: RunnerDeps, *, once: bool = False) -> int:
    """The runner (§S4.4.7). The config was validated by the caller (2); then the runner
    lock (13, nothing written), then the kill-switch (14, zero launch). Exit codes: 0 clean
    stop (signal, ``STOP``, ``--once`` done), 1 unexpected error, 13, 14."""
    root = config.runner_state_root().absolute()
    try:
        lock = RunnerLock.acquire(root)
    except OSError as exc:
        print(f"runner: cannot take {runner_lock_path(root)} ({type(exc).__name__}: "
              f"{exc.strerror or ''})", file=sys.stderr)
        return RUNNER_ERROR
    if lock is None:
        print(f"runner: another runner holds {runner_lock_path(root)} (exit "
              f"{RUNNER_LOCKED}); nothing written", file=sys.stderr)
        return RUNNER_LOCKED
    supervisor: _Supervisor | None = None
    try:
        supervisor = _Supervisor(cfg, deps, root)
        return supervisor.run(once)
    except Exception as exc:  # noqa: BLE001 - systemd restarts on 1 (Restart=on-failure)
        print(f"runner: unexpected error ({describe(exc)})", file=sys.stderr)
        if supervisor is not None:
            supervisor.terminate_children()
        return RUNNER_ERROR
    finally:
        lock.release()


__all__ = [
    "RUNNER_ERROR", "RUNNER_KILLED", "RUNNER_LOCKED", "RUNNER_OK", "RUNNER_USAGE",
    "ChildHandle", "PopenSpawner", "RunnerDeps", "Spawner", "TargetState", "check_child_argv",
    "child_argv",
    "child_env", "default_deps", "install_runner_signals", "run_runner",
]
