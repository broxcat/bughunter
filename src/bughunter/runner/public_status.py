"""What the read-only MCP tool ``runner_status`` may say (S4-9b, PLAN §S4.18.4).

The reader is an EXTERNAL model, so every string is an injection channel: the only strings ever
sent are the closed enumerations of this module, the configured target ALIASES and the configured
currency. Everything else is an integer in ``0..2^53``, a boolean or ``null`` — never a target
name, host, URL, path, id, label, finding, error text, variable or card. ``null`` means
"unreadable" (or "none"): an unreadable counter is never shown as ``0``, and a total one of whose
sources is unreadable is ``null`` too (hyp. 304) — a configured target WITHOUT a campaign counts 0.
:func:`validate_public_status` (a recursive whitelist) runs in production before EVERY reply, and
any failure becomes the fixed "unavailable" reply of ``mcp/tools.py``.

READ-ONLY by construction: no lock, no write, no repair, no network, no model call, no kill or
halt change. It uses the readers of `runner status` only; before each read it checks (``lstat``)
that the file is absent, or REGULAR and at most :data:`PUBLIC_MAX_FILE_BYTES` — a FIFO, a link, a
directory or a huge file is "unreadable" and never blocks the server.

``mcp/**`` never imports this module: the CLI hands it over as a ``Callable[[], str]``.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, get_args

from bughunter import config
from bughunter.campaign import CampaignState, Gate
from bughunter.security import (
    CostMeter,
    HourlyCap,
    KillSwitch,
    TokenMeter,
    budget_halt_engaged,
    cost_meter_path,
    hourly_cap_path,
    token_meter_path,
)
from bughunter.security.cost import PICO_PER_MICRO, micro_ceil, valid_currency

from .config import CostCap, RunnerConfig, TargetConfig
from .plan import EXIT_CAP, SUSPENSIONS, WAITING_ON_HUMAN, CampaignView, TargetState
from .state import RunnerState, load_runner_state, runner_state_path, stop_requested
from .views import pending_checkpoints, read_view, unreadable_view

PUBLIC_STATUS_VERSION = 1
PUBLIC_MAX_TARGETS = 32
PUBLIC_MAX_BYTES = 16384
PUBLIC_MAX_FILE_BYTES = 16 * 1024 * 1024   # parsing a forged JSON takes ~28 times its size
PUBLIC_CACHE_S = 5.0
KNOWN_EXITS = frozenset({0, 1, 2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 130})

_MAX_INT = 2**53
_RUNNER_STATES = frozenset({"alive", "stale", "never", "unreadable"})
_BUDGET_STATES = frozenset({"ok", "exhausted", "unreadable"})
_CAMPAIGN_STATES: frozenset[str] = frozenset(get_args(CampaignState))
_GATES: tuple[str, ...] = get_args(Gate)


# --------------------------------------------------------------------------- reading


def _count(value: float) -> int | None:
    """``value`` truncated to an integer; ``None`` outside ``0..2^53``."""
    number = int(value)
    return number if 0 <= number <= _MAX_INT else None


def _readable(path: Path) -> bool:
    """``path`` may be read: absent, or a REGULAR file of a bounded size (``lstat`` only:
    nothing is followed nor opened). Any other failure than "absent" => not readable."""
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(found.st_mode) and found.st_size <= PUBLIC_MAX_FILE_BYTES


def _runner_state(state_root: Path) -> tuple[RunnerState | None, bool]:
    """``runner.json`` (``None``: absent or unreadable) and whether it could be read."""
    try:
        if not _readable(runner_state_path(state_root)):
            return None, False
        return load_runner_state(state_root), True
    except Exception:  # noqa: BLE001 - also OverflowError (an integer too large for a float)
        return None, False


def _runner(cfg: RunnerConfig, state: RunnerState | None, readable: bool, now: float
            ) -> dict[str, Any]:
    name, age = "never" if readable else "unreadable", None
    if state is not None and state.heartbeat_ts:
        seconds = max(0.0, now - state.heartbeat_ts)
        name = "alive" if seconds <= 3 * cfg.poll_interval_s else "stale"
        age = _count(seconds)
    return {
        "state": name, "heartbeat_age_s": age,
        "running": None if state is None else sum(
            1 for tc in cfg.targets if tc.target in state.running),
        "memory_halt": None if state is None else state.memory_halt,
    }


def _halts(cfg: RunnerConfig, state_root: Path) -> dict[str, Any]:
    source = config.default_halts(cfg.targets[0].target)
    assert source.llm is not None
    return {
        "kill_global": KillSwitch(source.kill.paths[:-1]).engaged() is not None,
        "llm_stop_global": KillSwitch(source.llm.paths[:-1]).engaged() is not None,
        "budget_halt": budget_halt_engaged(state_root),
        "stop_requested": stop_requested(state_root),
    }


def _model_budget(cfg: RunnerConfig, state_root: Path, now: float
                  ) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(budget.tokens, budget.calls)`` from ONE reading of the meter."""
    top_tokens, top_calls = cfg.budget.tokens_per_24h, cfg.budget.llm_calls_per_24h
    path = token_meter_path(state_root)
    try:
        if not _readable(path):
            raise ValueError("not a bounded regular file")
        used = TokenMeter(path, max_tokens=top_tokens, max_calls=top_calls,
                          clock=lambda: now).usage()
    except Exception:  # noqa: BLE001 - whatever the cause: unreadable
        return ({"state": "unreadable", "used": None, "max": _count(top_tokens), "margin": None},
                {"used": None, "max": _count(top_calls), "margin": None, "estimated": None})
    full = used.tokens + 1 > top_tokens or used.calls + 1 > top_calls    # = not admit(1)
    return ({"state": "exhausted" if full else "ok", "used": _count(used.tokens),
             "max": _count(top_tokens), "margin": _count(max(0, top_tokens - used.tokens))},
            {"used": _count(used.calls), "max": _count(top_calls),
             "margin": _count(max(0, top_calls - used.calls)),
             "estimated": _count(used.estimated_calls)})


def _cost_budget(cap: CostCap, state_root: Path, now: float) -> dict[str, Any]:
    """``budget.cost``: spent = settled + reserved, rounded UP (like `runner status`)."""
    cap_micro = cap.cap // PICO_PER_MICRO
    path = cost_meter_path(state_root)
    try:
        if not _readable(path):
            raise ValueError("not a bounded regular file")
        usage = CostMeter(path, cap=cap.cap, currency=cap.currency, clock=lambda: now).usage()
    except Exception:  # noqa: BLE001 - whatever the cause: unreadable
        return {"state": "unreadable", "used_micro": None, "cap_micro": _count(cap_micro),
                "margin_micro": None, "currency": cap.currency}
    spent = usage.used + usage.reserved
    used_micro = micro_ceil(spent)
    return {"state": "exhausted" if spent + 1 > cap.cap else "ok",
            "used_micro": _count(used_micro), "cap_micro": _count(cap_micro),
            "margin_micro": _count(max(0, cap_micro - used_micro)), "currency": cap.currency}


def _campaign_files_ok(target: str) -> bool:
    tdir = config.target_dir(target)
    return (_readable(tdir / "campaign.json") and _readable(tdir / "campaign.jsonl")
            and _readable(tdir / "checkpoints.jsonl"))


def _age(ts: str, now: float) -> float | None:
    try:
        return max(0.0, now - datetime.fromisoformat(ts).timestamp())
    except (ValueError, TypeError, OverflowError):
        return None


def _absent(target: str) -> bool:
    """No campaign at all for ``target`` (a certain 0), unlike one that cannot be read."""
    try:
        os.lstat(config.target_dir(target) / "campaign.json")
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        pass
    return False


def _campaign(target: str, now: float) -> tuple[CampaignView, list[float]]:
    """The view of ``target``'s campaign and the ages of its pending checkpoints (the valid
    ones only). Anything unexpected (a ``RecursionError`` included) => unreadable, for this
    target only."""
    try:
        if not _campaign_files_ok(target):
            return unreadable_view(target), []
        view = read_view(target)
        if not view.pendings or not _campaign_files_ok(target):
            return view, []
        ages = [_age(ck.ts, now) for ck in pending_checkpoints(target)]
    except Exception:  # noqa: BLE001 - one unreadable campaign never hides the others
        return unreadable_view(target), []
    return view, [age for age in ages if age is not None]


class _Review:
    """The totals over ALL the configured targets (the omitted ones included). A total is
    ``null`` as soon as ONE of its sources is unreadable: a partial sum would claim that
    nothing more waits for a human."""

    def __init__(self, state_readable: bool) -> None:
        self._state_readable = state_readable
        self._campaigns_readable = True
        self._ages_complete = True
        self._ages: list[float] = []
        self._checkpoints = self._needs_human = self._capped = self._suspended = 0

    def add(self, view: CampaignView, absent: bool, ages: list[float], st: TargetState | None
            ) -> None:
        self._campaigns_readable &= view.readable or absent
        self._ages_complete &= len(ages) == len(view.pendings)
        self._ages += ages
        self._checkpoints += len(view.pendings)
        self._needs_human += view.needs_human
        self._capped += view.state == "capped" or (st is not None and st.last_exit == EXIT_CAP)
        self._suspended += st is not None and st.suspended is not None

    def totals(self) -> dict[str, Any]:
        campaigns, state = self._campaigns_readable, self._state_readable
        oldest = max(self._ages) if self._ages and campaigns and self._ages_complete else None
        return {"checkpoints": _count(self._checkpoints) if campaigns else None,
                "needs_human": _count(self._needs_human) if campaigns else None,
                "capped": _count(self._capped) if campaigns and state else None,
                "suspended": _count(self._suspended) if state else None,
                "oldest_checkpoint_age_s": None if oldest is None else _count(oldest)}


def _margin(tc: TargetConfig, state_root: Path, now: float) -> int | None:
    path = hourly_cap_path(state_root, config.safe_target_name(tc.target))
    try:
        if not _readable(path):
            return None
        return _count(HourlyCap(path, limit=tc.requests_per_hour, clock=lambda: now).headroom())
    except Exception:  # noqa: BLE001 - whatever the cause: unreadable
        return None


def _target(tc: TargetConfig, view: CampaignView, st: TargetState | None, running: bool,
            state_root: Path, now: float) -> dict[str, Any]:
    halts = config.default_halts(tc.target)
    assert halts.llm is not None
    ok = view.readable
    return {
        "alias": tc.alias, "requests_per_hour": _count(tc.requests_per_hour), "readable": ok,
        "campaign_state": view.state if ok else None,
        "iterations": _count(view.iterations) if ok else None,
        "max_iterations": _count(view.max_iterations) if ok else None,
        "needs_human": _count(view.needs_human) if ok else None,
        "last_exit": view.last_exit if ok and view.last_exit in KNOWN_EXITS else None,
        "pending": {gate: sum(1 for _id, g, _n in view.pendings if g == gate)
                    for gate in _GATES} if ok else None,
        "requests_margin": _margin(tc, state_root, now),
        "kill": KillSwitch(halts.kill.paths[-1:]).engaged() is not None,
        "llm_stop": KillSwitch(halts.llm.paths[-1:]).engaged() is not None,
        "running": None if st is None else running,
        "suspended": None if st is None else st.suspended,
        "consecutive_errors": None if st is None else _count(st.consecutive_errors),
        "next_eligible_ts": None if st is None else _count(st.next_eligible_ts),
        "waiting_on_human": None if st is None or not ok else (
            st.last_exit in WAITING_ON_HUMAN and view.fingerprint == st.wait_fingerprint),
    }


def public_status(cfg: RunnerConfig, *, state_root: Path, now: float) -> dict[str, Any]:
    """The document of ``runner_status``: every configured target counts in ``review`` and in
    ``runner.running``; the first :data:`PUBLIC_MAX_TARGETS` are listed, in config order."""
    state, readable = _runner_state(state_root)
    review = _Review(readable)
    targets: list[dict[str, Any]] = []
    for tc in cfg.targets:
        st = None if state is None else state.targets.get(tc.target, TargetState())
        absent = _absent(tc.target)
        view, ages = _campaign(tc.target, now)
        review.add(view, absent, ages, st)
        if len(targets) < PUBLIC_MAX_TARGETS:
            running = state is not None and tc.target in state.running
            targets.append(_target(tc, view, st, running, state_root, now))
    tokens, calls = _model_budget(cfg, state_root, now)
    cap = cfg.budget.cost
    return {
        "v": PUBLIC_STATUS_VERSION, "generated_ts": _count(now),
        "targets_total": len(cfg.targets), "targets_omitted": len(cfg.targets) - len(targets),
        "runner": _runner(cfg, state, readable, now),
        "halts": _halts(cfg, state_root),
        "budget": {"tokens": tokens, "calls": calls,
                   "cost": None if cap is None else _cost_budget(cap, state_root, now)},
        "review": review.totals(),
        "targets": targets,
    }


# --------------------------------------------------------------------------- whitelist

_Check = Callable[[object], bool]


def _is_int(value: object) -> bool:
    return type(value) is int and 0 <= value <= _MAX_INT


def _is_bool(value: object) -> bool:
    return type(value) is bool


def _one_of(allowed: frozenset[str]) -> _Check:
    return lambda value: type(value) is str and value in allowed


def _or_null(check: _Check) -> _Check:
    return lambda value: value is None or check(value)


def _is_version(value: object) -> bool:
    return type(value) is int and value == PUBLIC_STATUS_VERSION


def _is_exit(value: object) -> bool:
    return type(value) is int and value in KNOWN_EXITS


def _is_currency(value: object) -> bool:
    return type(value) is str and valid_currency(value)


def _object(**fields: _Check) -> _Check:
    """A ``dict`` with EXACTLY these keys, each value accepted by its check."""
    return lambda value: (type(value) is dict and all(type(k) is str for k in value)
                          and value.keys() == fields.keys()
                          and all(check(value[key]) for key, check in fields.items()))


_INT, _BOOL = _or_null(_is_int), _or_null(_is_bool)

_RUNNER = _object(state=_one_of(_RUNNER_STATES), heartbeat_age_s=_INT, running=_INT,
                  memory_halt=_BOOL)
_HALTS = _object(kill_global=_is_bool, llm_stop_global=_is_bool, budget_halt=_is_bool,
                 stop_requested=_is_bool)
_BUDGET = _object(
    tokens=_object(state=_one_of(_BUDGET_STATES), used=_INT, max=_INT, margin=_INT),
    calls=_object(used=_INT, max=_INT, margin=_INT, estimated=_INT),
    cost=_or_null(_object(state=_one_of(_BUDGET_STATES), used_micro=_INT, cap_micro=_INT,
                          margin_micro=_INT, currency=_is_currency)))
_REVIEW = _object(checkpoints=_INT, needs_human=_INT, capped=_INT, suspended=_INT,
                  oldest_checkpoint_age_s=_INT)
_PENDING = _object(**{gate: _is_int for gate in _GATES})


def validate_public_status(doc: object, aliases: frozenset[str]) -> None:
    """Recursive whitelist: EXACT keys, EXACT types (``type() is``: never a ``bool`` for an
    integer, never a float), closed strings. ``ValueError`` (a fixed text) otherwise."""
    target = _object(
        alias=_one_of(aliases), requests_per_hour=_INT, readable=_is_bool,
        campaign_state=_or_null(_one_of(_CAMPAIGN_STATES)), iterations=_INT,
        max_iterations=_INT, needs_human=_INT, last_exit=_or_null(_is_exit),
        pending=_or_null(_PENDING), requests_margin=_INT, kill=_is_bool, llm_stop=_is_bool,
        running=_BOOL, suspended=_or_null(_one_of(SUSPENSIONS)), consecutive_errors=_INT,
        next_eligible_ts=_INT, waiting_on_human=_BOOL)

    def targets(value: object) -> bool:
        return (type(value) is list and len(value) <= PUBLIC_MAX_TARGETS
                and all(target(entry) for entry in value)
                and len({entry["alias"] for entry in value}) == len(value))

    whole = _object(v=_is_version, generated_ts=_is_int, targets_total=_is_int,
                    targets_omitted=_is_int, runner=_RUNNER, halts=_HALTS, budget=_BUDGET,
                    review=_REVIEW, targets=targets)
    if (not whole(doc) or not isinstance(doc, dict)
            or doc["targets_total"] != doc["targets_omitted"] + len(doc["targets"])):
        raise ValueError("public status: unexpected content")


def render_public_status(doc: Mapping[str, Any]) -> str:
    """Compact sorted ASCII JSON of at most :data:`PUBLIC_MAX_BYTES`: the last targets are
    dropped (and counted in ``targets_omitted``) while it is larger; never a cut document."""
    targets = list(doc["targets"])
    while True:
        text = json.dumps({**doc, "targets": targets,
                           "targets_omitted": doc["targets_total"] - len(targets)},
                          ensure_ascii=True, allow_nan=False, sort_keys=True,
                          separators=(",", ":"))
        if len(text) <= PUBLIC_MAX_BYTES:
            return text
        if not targets:
            raise ValueError("public status: too large")
        targets.pop()


# --------------------------------------------------------------------------- alias, source


def alias_names_target(alias: str, target: str) -> bool:
    """``alias`` would name ``target``, in either direction (lower case, ``[a-z0-9]`` only): it
    contains a segment of at least 4 characters of the target name, or the whole compacted name
    (>= 4); or, without its final digits, it is a part of at least 4 characters of that compacted
    name. The default form ``t<n>`` is always accepted (hyp. 309)."""
    if re.fullmatch(r"t[1-9][0-9]{0,2}", alias):
        return False
    compact = re.sub(r"[^a-z0-9]", "", alias.lower())
    segments = re.split(r"[^a-z0-9]+", target.lower())
    name = "".join(segments)
    if any(len(part) >= 4 and part in compact for part in [*segments, name]):
        return True
    core = compact.rstrip("0123456789")
    return len(core) >= 4 and core in name


class PublicStatusSource:
    """``() -> str``: the rendered reply, computed at most once per :data:`PUBLIC_CACHE_S`
    (a client cannot make the server re-read the state in a tight loop). A failure raises and
    is never cached; a monotonic clock that went back recomputes."""

    def __init__(self, cfg: RunnerConfig, clock: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self._cfg = cfg
        self._clock = clock
        self._monotonic = monotonic
        self._aliases = frozenset(tc.alias for tc in cfg.targets)
        self._cached: tuple[float, str] | None = None

    def __call__(self) -> str:
        if self._cached is not None:
            if 0 <= self._monotonic() - self._cached[0] < PUBLIC_CACHE_S:
                return self._cached[1]
            self._cached = None
        doc = public_status(self._cfg, state_root=config.runner_state_root(), now=self._clock())
        validate_public_status(doc, self._aliases)
        text = render_public_status(doc)
        self._cached = (self._monotonic(), text)
        return text


__all__ = [
    "KNOWN_EXITS", "PUBLIC_CACHE_S", "PUBLIC_MAX_BYTES", "PUBLIC_MAX_FILE_BYTES",
    "PUBLIC_MAX_TARGETS", "PUBLIC_STATUS_VERSION", "PublicStatusSource", "alias_names_target",
    "public_status", "render_public_status", "validate_public_status",
]
