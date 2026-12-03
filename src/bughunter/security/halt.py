"""Halt primitives — kill-switch and stop request (PLAN « Incrément S4 » §S4.4.2, S4-1).

A :class:`Halt` is NOT an error and NOT a scope refusal: it derives from ``BaseException``
(hyp. 117) so it crosses the ``except (ValueError, RuntimeError, …)`` of the ReAct loop and
the ``except Exception`` of the campaign engine untouched — it never becomes a
``scope_denied`` step and never costs an item an attempt. The engine turns it into
``paused`` + ``HALT_EXIT[kind]``; ``cli.main`` turns it into an exit code.

The kill-switch is a FLAG FILE: present (in the ``lstat`` sense) = engaged. Its paths are
re-checked on EVERY call (no cache), and any error other than "does not exist" engages it
(fail closed). Nothing here creates, writes, renames or removes a kill path: engaging and
lifting are human-only (``bughunter runner kill|unkill`` or ``touch``/``rm``, I63).
The LLM stop (S4-9c) is a second, INDEPENDENT set of such flags (``KILL_LLM``) that only stops
what the model drives (:meth:`HaltSource.check_llm`); neither ever engages the other.

Unattended caps (S4-2, §S4.4.5): :class:`HourlyCap` (per-target requests in a SLIDING hour)
and :class:`TokenMeter` (global model tokens + calls over a rolling 24 h) are shared by every
process of a state root through files under ``<state_root>/.runner/`` (``capstore``: flock
on a sibling lock file + atomic replace; an unreadable file is a ``ValueError`` — fail closed).
Only unattended processes construct them (attended commands never do: I76); constructing one
touches nothing on disk.

No dependency on ``campaign/``, ``runner/``, ``llm/`` or ``orchestrator/``.
"""

from __future__ import annotations

import math
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal, get_args

from . import capstore
from .cost import CostMeter

HaltKind = Literal["KILL_SWITCH", "STOP_REQUESTED", "RATE_CAP", "TOKEN_BUDGET", "OUTSIDE_WINDOW",
                   "JOURNAL_UNAVAILABLE", "COST_BUDGET", "LLM_STOP"]
HALT_KINDS: tuple[HaltKind, ...] = get_args(HaltKind)

# Exit code of each halt (§S4.4.10): every one leaves the campaign ``paused``.
# JOURNAL_UNAVAILABLE (S4-6, §S4.16.2): the unattended per-request journal cannot be written
# (fail closed: no request is sent without its record).
# COST_BUDGET (S4-9a, §S4.18.2): the optional monetary cap is reached, or its meter unusable.
# LLM_STOP (S4-9c, §S4.18.3): a human stopped the model-driven loop (recon, gates go on).
HALT_EXIT: Mapping[HaltKind, int] = MappingProxyType({
    "KILL_SWITCH": 14, "RATE_CAP": 15, "TOKEN_BUDGET": 16, "OUTSIDE_WINDOW": 17,
    "STOP_REQUESTED": 130, "JOURNAL_UNAVAILABLE": 18,
    "COST_BUDGET": 20, "LLM_STOP": 19,
})

KILL_FILE_ENV = "BUGHUNTER_KILL_FILE"  # an EXTRA global flag (never replaces the default)
RUNNER_DIRNAME = ".runner"
KILL_FILENAME = "KILL"
LLM_KILL_FILE_ENV = "BUGHUNTER_LLM_KILL_FILE"  # S4-9c: an EXTRA global LLM-stop flag
LLM_KILL_FILENAME = "KILL_LLM"  # S4-9c: <state_root>/.runner/KILL_LLM, <state_root>/<t>/KILL_LLM
REQCAP_DIRNAME = "reqcap"       # S4-2: <state_root>/.runner/reqcap/<safe_target>.json
METER_FILENAME = "meter.json"   # S4-2: <state_root>/.runner/meter.json
COST_FILENAME = "cost.json"     # S4-9a: <state_root>/.runner/cost.json
HALT_FILENAME = "HALT"          # S4-3: <state_root>/.runner/HALT (global budget halt)


class Halt(BaseException):  # NOT Exception (hyp. 117): never swallowed as an error
    """Stop the current outbound action NOW. ``detail`` never carries target content (a
    kill-switch path, a fixed phrase)."""

    kind: HaltKind
    detail: str

    def __init__(self, kind: HaltKind, detail: str = "") -> None:
        if kind not in HALT_EXIT:
            raise ValueError(f"unknown halt kind: {kind!r}")
        super().__init__(kind, detail)
        self.kind = kind
        self.detail = detail

    def __str__(self) -> str:
        return f"{self.kind}: {self.detail}" if self.detail else self.kind


def global_kill_path(state_root: Path) -> Path:
    """The default global flag ``<state_root>/.runner/KILL`` (always checked)."""
    return state_root / RUNNER_DIRNAME / KILL_FILENAME


def env_kill_path() -> Path | None:
    """``$BUGHUNTER_KILL_FILE`` when set and non-empty, else ``None``."""
    extra = os.environ.get(KILL_FILE_ENV, "")
    return Path(extra) if extra else None


def global_kill_paths(state_root: Path) -> tuple[Path, ...]:
    """Every global flag: the default one, PLUS ``$BUGHUNTER_KILL_FILE`` when set (coordinator
    decision A2, PLAN v1.20.1): the variable ADDS a flag, it never replaces the default — a
    ``runner kill`` run without the variable still stops a process that has it, and vice
    versa."""
    default = global_kill_path(state_root)
    extra = env_kill_path()
    return (default,) if extra is None or extra == default else (default, extra)


def target_kill_path(target_dir: Path) -> Path:
    """``<state_root>/<t>/KILL`` (``target_dir`` is ``config.target_dir(t)``)."""
    return target_dir / KILL_FILENAME


def env_llm_kill_path() -> Path | None:
    """``$BUGHUNTER_LLM_KILL_FILE`` when set and non-empty, else ``None`` (S4-9c)."""
    extra = os.environ.get(LLM_KILL_FILE_ENV, "")
    return Path(extra) if extra else None


def global_llm_kill_paths(state_root: Path) -> tuple[Path, ...]:
    """Every global LLM-stop flag (S4-9c): ``<state_root>/.runner/KILL_LLM`` PLUS
    ``$BUGHUNTER_LLM_KILL_FILE`` when set (it ADDS a flag, never replaces the default)."""
    default = state_root / RUNNER_DIRNAME / LLM_KILL_FILENAME
    extra = env_llm_kill_path()
    return (default,) if extra is None or extra == default else (default, extra)


def target_llm_kill_path(target_dir: Path) -> Path:
    """``<state_root>/<t>/KILL_LLM`` (S4-9c; ``target_dir`` is ``config.target_dir(t)``)."""
    return target_dir / LLM_KILL_FILENAME


def _flag_spot(path: Path) -> tuple[str, str]:
    """Where a flag really is: its parent RESOLVED (links, ``..``), its own name never."""
    return os.path.realpath(path.parent), path.name


def flag_alias(path: Path, *, state_root: Path, llm: bool) -> bool:
    """``path`` — a flag of the LLM stop (``llm``) or of the kill-switch — is really ANOTHER
    stop's flag (S4-9c, v1.25.7): the other family's file name directly under a directory of
    the state root, the budget ``HALT``, or the other family's variable; or it has no usable
    name. Reads only (links of the parents); double mounts and case-insensitive file systems
    are out of reach."""
    spot = parent, name = _flag_spot(path)
    if name in ("", ".."):
        return True
    root, runner = os.path.realpath(state_root), os.path.realpath(state_root / RUNNER_DIRNAME)
    if name == (KILL_FILENAME if llm else LLM_KILL_FILENAME) and (
            parent == runner
            or root in (os.path.dirname(parent), os.path.realpath(path.parent.parent))):
        return True
    if spot == (runner, HALT_FILENAME):
        return True
    other = os.environ.get(KILL_FILE_ENV if llm else LLM_KILL_FILE_ENV, "")
    return bool(other) and spot == _flag_spot(Path(other))


def flag_label(path: Path, *, state_root: Path, llm: bool) -> str:
    """How an error message names a flag (S4-10b): the path of the DEFAULT global flag (hyp. 319),
    ``$NAME`` for a variable's (its own family's first), else ``target flag`` — never the path of
    a target or of a variable. Paths are only compared: no disk access, and never an exception
    (it is called in the kill loop, for a path that already failed)."""
    try:
        default = state_root / RUNNER_DIRNAME / (LLM_KILL_FILENAME if llm else KILL_FILENAME)
        if path == default:
            return str(default)
        names = (KILL_FILE_ENV, LLM_KILL_FILE_ENV)
        for name in reversed(names) if llm else names:
            value = os.environ.get(name, "")
            if value and path == Path(value):
                return f"${name}"
    except Exception:  # noqa: BLE001, S110 - a label never prevents the next path
        pass
    return "target flag"


def hourly_cap_path(state_root: Path, safe_target: str) -> Path:
    """``<state_root>/.runner/reqcap/<safe_target>.json`` (``config.safe_target_name``)."""
    return state_root / RUNNER_DIRNAME / REQCAP_DIRNAME / f"{safe_target}.json"


def token_meter_path(state_root: Path) -> Path:
    """``<state_root>/.runner/meter.json`` (ONE meter per state root: the global budget)."""
    return state_root / RUNNER_DIRNAME / METER_FILENAME


def cost_meter_path(state_root: Path) -> Path:
    """``<state_root>/.runner/cost.json`` (S4-9a: ONE cost meter per state root)."""
    return state_root / RUNNER_DIRNAME / COST_FILENAME


def budget_halt_path(state_root: Path) -> Path:
    """``<state_root>/.runner/HALT``: the global budget halt (S4-3, hyp. 147). Created by the
    runner supervisor ONLY, removed by ``bughunter runner release --budget`` ONLY."""
    return state_root / RUNNER_DIRNAME / HALT_FILENAME


def budget_halt_engaged(state_root: Path) -> bool:
    """The budget halt exists (``os.lstat`` only, same rule as :meth:`KillSwitch.engaged`):
    absent / ``ENOTDIR`` => ``False``; any other failure => ``True`` (fail closed). Writes
    nothing."""
    try:
        os.lstat(budget_halt_path(state_root))
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError):
        return True
    return True


@dataclass(frozen=True)
class KillSwitch:
    """The kill flag files (global, target). Read-only: ``lstat`` only, never a write."""

    paths: tuple[Path, ...]

    def __post_init__(self) -> None:
        if not self.paths:
            raise ValueError("a KillSwitch needs at least one path")

    def engaged(self) -> Path | None:
        """The first engaged path, or ``None``. ``os.lstat`` of EVERY path on EVERY call:
        anything that exists (file, directory, link — even dangling) engages; only
        ``FileNotFoundError``/``NotADirectoryError`` mean "absent"; any other failure
        (EACCES, EIO, an unrepresentable path…) engages it (fail closed)."""
        for path in self.paths:
            try:
                os.lstat(path)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except (OSError, ValueError):
                return path
            return path
        return None


class StopFlag:
    """In-memory stop/drain request, set by signal handlers (installed in S4-2/S4-3).

    The setters only flip a boolean: they never raise and are idempotent, so a handler
    can never interrupt a durable write with an exception (hyp. 126)."""

    __slots__ = ("_drain", "_stop")

    def __init__(self) -> None:
        self._stop = False
        self._drain = False

    def request_stop(self) -> None:  # SIGTERM
        self._stop = True

    def request_drain(self) -> None:  # SIGUSR1
        self._drain = True

    @property
    def stop(self) -> bool:
        return self._stop

    @property
    def drain(self) -> bool:
        """Stop at the next dispatch boundary; a stop implies a drain."""
        return self._drain or self._stop


def _count(n: object, *, minimum: int) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or n < minimum:
        raise ValueError(f"expected an integer >= {minimum}")
    return n


def _positive(x: object, what: str) -> float:
    if isinstance(x, bool) or not isinstance(x, int | float) or not math.isfinite(x) or x <= 0:
        raise ValueError(f"{what} must be a finite number > 0")
    return float(x)


def _timestamp(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ValueError(f"{name}: unexpected content (fail closed)")
    return float(value)


def _tally(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name}: unexpected content (fail closed)")
    return value


class HourlyCap:
    """Requests of ONE target in a SLIDING window (default 3600 s), persisted and shared by
    every process (``path`` = :func:`hourly_cap_path`).

    Document ``{"v": 1, "events": [ts, …]}`` (sorted, pruned to the window). An event counts
    while ``ts > now - window_s``. Writes hold a flock on the sibling ``<safe_target>.lock``
    and replace the file atomically; reads take no lock and create nothing. An unreadable
    file raises ``ValueError`` (fail closed: the caller halts)."""

    def __init__(self, path: Path, *, limit: int, window_s: float = 3600.0,
                 clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.limit = _count(limit, minimum=1)
        self.window_s = _positive(window_s, "window_s")
        self.clock = clock  # public: the recon launcher times a tool with the SAME clock
        self._lock = path.with_suffix(".lock")

    def _now(self) -> float:
        return float(self.clock())

    def _events(self, now: float) -> list[float]:
        data = capstore.read_json(self.path)
        if data is None:
            return []
        if (not isinstance(data, dict) or set(data) != {"v", "events"} or data["v"] != 1
                or not isinstance(data["events"], list)):
            raise ValueError(f"{self.path.name}: unexpected content (fail closed)")
        cutoff = now - self.window_s
        return sorted(t for t in (_timestamp(v, self.path.name) for v in data["events"])
                      if t > cutoff)

    def _save(self, events: list[float]) -> None:
        capstore.write_json(self.path, {"v": 1, "events": sorted(events)})

    def try_consume(self, n: int = 1) -> bool:
        """Take ``n`` places now, or nothing at all (``False``: the cap is reached)."""
        _count(n, minimum=1)
        with capstore.locked(self._lock):
            now = self._now()
            events = self._events(now)
            if len(events) + n > self.limit:
                return False
            self._save([*events, *([now] * n)])
            return True

    def charge(self, n: int) -> None:
        """Book ``n`` places after the fact (a recon tool's estimated requests): never
        refused, may exceed the limit (the overshoot is bounded by ONE asset's recon)."""
        if _count(n, minimum=0) == 0:
            return
        with capstore.locked(self._lock):
            now = self._now()
            self._save([*self._events(now), *([now] * n)])

    def headroom(self) -> int:
        """Places free right now (read-only)."""
        return max(0, self.limit - len(self._events(self._now())))

    def next_free_ts(self, n: int = 1) -> float:
        """The instant ``n`` places will be free (``now`` if they already are)."""
        if _count(n, minimum=1) > self.limit:
            raise ValueError("more places than the cap allows")
        now = self._now()
        events = self._events(now)
        excess = len(events) + n - self.limit
        return now if excess <= 0 else events[excess - 1] + self.window_s


@dataclass(frozen=True)
class MeterUsage:
    """What the meter holds over its window (``estimated_calls``: calls whose usage the
    server did not report, booked at the worst-case reserve)."""

    tokens: int
    calls: int
    estimated_calls: int
    window_s: float


class TokenMeter:
    """GLOBAL model tokens + calls over a rolling window (default 24 h), persisted and shared
    by every process of a state root (``path`` = :func:`token_meter_path`).

    Document ``{"v": 1, "buckets": {"<minute_epoch>": [tokens, calls, estimated]}}``; a
    bucket counts until its END leaves the window (conservative rounding). Same discipline as
    :class:`HourlyCap` (sibling ``meter.lock``, atomic replace, unreadable => ``ValueError``)."""

    def __init__(self, path: Path, *, max_tokens: int, max_calls: int,
                 window_s: float = 86400.0, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.max_tokens = _count(max_tokens, minimum=1)
        self.max_calls = _count(max_calls, minimum=1)
        self.window_s = _positive(window_s, "window_s")
        self.clock = clock
        self._lock = path.with_suffix(".lock")

    def _buckets(self, now: float) -> dict[int, tuple[int, int, int]]:
        data = capstore.read_json(self.path)
        if data is None:
            return {}
        name = self.path.name
        if (not isinstance(data, dict) or set(data) != {"v", "buckets"} or data["v"] != 1
                or not isinstance(data["buckets"], dict)):
            raise ValueError(f"{name}: unexpected content (fail closed)")
        horizon = now - self.window_s
        out: dict[int, tuple[int, int, int]] = {}
        for key, value in data["buckets"].items():
            try:
                minute = int(key)
            except ValueError:
                raise ValueError(f"{name}: unexpected content (fail closed)") from None
            if str(minute) != key or not isinstance(value, list) or len(value) != 3:
                raise ValueError(f"{name}: unexpected content (fail closed)")
            tokens, calls, estimated = (_tally(v, name) for v in value)
            if (minute + 1) * 60 > horizon:  # the bucket's END is still inside the window
                out[minute] = (tokens, calls, estimated)
        return out

    def usage(self) -> MeterUsage:
        """Totals over the window (read-only)."""
        buckets = self._buckets(float(self.clock())).values()
        return MeterUsage(tokens=sum(b[0] for b in buckets), calls=sum(b[1] for b in buckets),
                          estimated_calls=sum(b[2] for b in buckets), window_s=self.window_s)

    def admit(self, reserve_tokens: int) -> bool:
        """One more call fits, with ``reserve_tokens`` (its worst case); consumes nothing."""
        _count(reserve_tokens, minimum=0)
        used = self.usage()
        return (used.tokens + reserve_tokens <= self.max_tokens
                and used.calls + 1 <= self.max_calls)

    def record(self, prompt: int, completion: int, *, estimated: bool) -> None:
        """Book one call (its tokens) in the current minute's bucket."""
        tokens = _count(prompt, minimum=0) + _count(completion, minimum=0)
        with capstore.locked(self._lock):
            now = float(self.clock())
            buckets = self._buckets(now)
            minute = math.floor(now / 60)
            t, c, e = buckets.get(minute, (0, 0, 0))
            buckets[minute] = (t + tokens, c + 1, e + int(bool(estimated)))
            capstore.write_json(self.path, {"v": 1, "buckets": {
                str(m): list(b) for m, b in sorted(buckets.items())}})


@dataclass
class HaltSource:
    """What a process checks before each outbound action. Attended commands get the
    kill-switch and the LLM stop only (``config.build_guard``); ``stop``, ``hourly`` and
    ``meter`` are set by unattended processes only (S4-2), ``cost`` only under a configured cost
    cap (S4-9a)."""

    kill: KillSwitch
    stop: StopFlag | None = None
    window_halts: bool = False  # campaign: OUTSIDE_TIME_WINDOW => Halt, not a refusal
    hourly: HourlyCap | None = None  # S4-2: the guard consumes it LAST in check_url
    meter: TokenMeter | None = None  # S4-2: HaltingProvider admits/records every model call
    cost: CostMeter | None = None  # S4-9a: HaltingProvider reserves/settles every model call
    llm: KillSwitch | None = None  # S4-9c: the LLM stop (the model-driven loop only)

    def check_kill(self) -> None:
        """``Halt(KILL_SWITCH)`` when a kill flag is engaged; NOTHING else, never a stop request
        (S4-10a: a result already obtained survives a SIGTERM, never a kill)."""
        engaged = self.kill.engaged()
        if engaged is not None:
            raise Halt("KILL_SWITCH", str(engaged))

    def check(self) -> None:
        """``Halt(KILL_SWITCH)``, then ``Halt(STOP_REQUESTED)``; nothing else."""
        self.check_kill()
        if self.stop is not None and self.stop.stop:
            raise Halt("STOP_REQUESTED", "stop requested")

    def check_llm(self) -> None:
        """S4-9c, before anything the model drives. LLM stop not engaged (or none) => NOTHING;
        engaged => :meth:`check` first (kill and stop win), then ``Halt(LLM_STOP)``."""
        engaged = self.llm.engaged() if self.llm is not None else None
        if engaged is not None:
            self.check()
            raise Halt("LLM_STOP", str(engaged))


__all__ = [
    "COST_FILENAME", "HALT_EXIT", "HALT_FILENAME", "HALT_KINDS", "KILL_FILENAME",
    "KILL_FILE_ENV", "LLM_KILL_FILENAME", "LLM_KILL_FILE_ENV", "METER_FILENAME",
    "REQCAP_DIRNAME", "RUNNER_DIRNAME", "Halt", "HaltKind", "HaltSource", "HourlyCap",
    "KillSwitch", "MeterUsage", "StopFlag", "TokenMeter", "budget_halt_engaged",
    "budget_halt_path", "cost_meter_path", "env_kill_path", "env_llm_kill_path", "flag_alias",
    "flag_label", "global_kill_path", "global_kill_paths", "global_llm_kill_paths",
    "hourly_cap_path", "target_kill_path", "target_llm_kill_path", "token_meter_path",
]
