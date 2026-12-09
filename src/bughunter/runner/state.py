"""Runner files under ``<runner_state_root>/.runner/`` (S4-3, PLAN « Incrément S4 » §S4.4.7,
v1.20.3; root moved by S5).

* ``runner.lock`` — ``flock(LOCK_EX|LOCK_NB)`` held by THE runner for its lifetime (one per
  state root; held elsewhere => exit 13, nothing written).
* ``state.lock`` — (v1.20.3) short ``flock(LOCK_EX)`` held for every read-modify-write of
  ``runner.json`` and every journal append, by the runner's tick AND by ``runner release``:
  a release works while a runner is live (the next tick reloads ``runner.json``).
* ``runner.json`` — a CACHE (lost => rebuilt from the campaign files; at worst one repeated
  notification): heartbeat, per-target :class:`~.plan.TargetState`, de-dup keys (LRU 1000),
  the children alive at the last tick. Atomic replace (``atomic_write_text``).
* ``STOP`` — a stop request (``runner stop``); the runner consumes it when it acts on it.

Every path comes from a helper here that never writes (the kill-switch AST rule of I63 is
about functions that both name ``.runner`` and write). ``HALT`` is ``security.halt``'s.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from bughunter.memory.durable import atomic_write_text
from bughunter.security import capstore
from bughunter.security.halt import RUNNER_DIRNAME

from .plan import SUSPENSIONS, TargetState

try:  # flock is POSIX-only; without it the runner refuses to start (exit 2)
    import fcntl

    _HAVE_FCNTL = True
except ImportError:  # pragma: no cover - non-POSIX
    _HAVE_FCNTL = False

RUNNER_LOCK_FILENAME = "runner.lock"
RUNNER_STATE_FILENAME = "runner.json"
STATE_LOCK_FILENAME = "state.lock"
STOP_FILENAME = "STOP"
RUNNER_STATE_VERSION = 1
NOTIFIED_MAX = 1000


def runner_dir(state_root: Path) -> Path:
    """``<state_root>/.runner`` (pure path)."""
    return state_root / RUNNER_DIRNAME


def runner_lock_path(state_root: Path) -> Path:
    return runner_dir(state_root) / RUNNER_LOCK_FILENAME


def runner_state_path(state_root: Path) -> Path:
    return runner_dir(state_root) / RUNNER_STATE_FILENAME


def state_lock_path(state_root: Path) -> Path:
    return runner_dir(state_root) / STATE_LOCK_FILENAME


def stop_path(state_root: Path) -> Path:
    return runner_dir(state_root) / STOP_FILENAME


@dataclass
class RunnerState:
    """The content of ``runner.json``."""

    label: str = ""
    pid: int = 0
    started_ts: float = 0.0
    heartbeat_ts: float = 0.0
    targets: dict[str, TargetState] = field(default_factory=dict)
    notified: list[str] = field(default_factory=list)       # de-dup keys, oldest first
    running: list[str] = field(default_factory=list)        # targets with a live child
    memory_halt: bool = False   # HALT could not be written: this runner launches nothing

    def remember(self, key: str) -> bool:
        """Record a de-dup key; ``False`` when it was already known (drop the event)."""
        if key in self.notified:
            return False
        self.notified.append(key)
        del self.notified[:-NOTIFIED_MAX]
        return True

    def to_record(self) -> dict[str, Any]:
        return {
            "v": RUNNER_STATE_VERSION, "label": self.label, "pid": self.pid,
            "started_ts": self.started_ts, "heartbeat_ts": self.heartbeat_ts,
            "targets": {t: asdict(s) for t, s in sorted(self.targets.items())},
            "notified": list(self.notified), "running": sorted(self.running),
            "memory_halt": self.memory_halt,
        }


def _number(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ValueError(f"runner.json: {what} must be a finite number")
    return float(value)


def _opt_str(value: object, what: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise ValueError(f"runner.json: {what} must be a string or null")
    return value


def _target_state(raw: object) -> TargetState:
    if not isinstance(raw, dict) or set(raw) != set(asdict(TargetState())):
        raise ValueError("runner.json: bad target state")
    last_exit, errors = raw["last_exit"], raw["consecutive_errors"]
    if last_exit is not None and (isinstance(last_exit, bool) or not isinstance(last_exit, int)):
        raise ValueError("runner.json: last_exit must be an int or null")
    if isinstance(errors, bool) or not isinstance(errors, int) or errors < 0:
        raise ValueError("runner.json: consecutive_errors must be an int >= 0")
    if not isinstance(raw["kill_noted"], bool):
        raise ValueError("runner.json: kill_noted must be a bool")
    suspended = _opt_str(raw["suspended"], "suspended")
    if suspended is not None and suspended not in SUSPENSIONS:
        raise ValueError("runner.json: unknown suspension")
    return TargetState(
        last_exit=last_exit, consecutive_errors=errors,
        next_eligible_ts=_number(raw["next_eligible_ts"], "next_eligible_ts"),
        suspended=suspended, wait_fingerprint=_opt_str(raw["wait_fingerprint"], "fingerprint"),
        last_run_ts=_number(raw["last_run_ts"], "last_run_ts"), kill_noted=raw["kill_noted"])


def parse_runner_state(data: object) -> RunnerState:
    """Strict reading of a ``runner.json`` document (``ValueError`` otherwise)."""
    keys = {"v", "label", "pid", "started_ts", "heartbeat_ts", "targets", "notified", "running",
            "memory_halt"}
    if not isinstance(data, dict) or set(data) != keys or data["v"] != RUNNER_STATE_VERSION:
        raise ValueError("runner.json: unexpected content")
    targets, notified, running = data["targets"], data["notified"], data["running"]
    pid = data["pid"]
    if (not isinstance(targets, dict) or not isinstance(notified, list)
            or not isinstance(running, list) or not isinstance(data["label"], str)
            or isinstance(pid, bool) or not isinstance(pid, int)
            or not isinstance(data["memory_halt"], bool)
            or any(not isinstance(k, str) for k in [*targets, *notified, *running])):
        raise ValueError("runner.json: unexpected content")
    return RunnerState(
        label=data["label"], pid=pid, started_ts=_number(data["started_ts"], "started_ts"),
        heartbeat_ts=_number(data["heartbeat_ts"], "heartbeat_ts"),
        targets={t: _target_state(s) for t, s in targets.items()},
        notified=list(notified)[-NOTIFIED_MAX:], running=list(running),
        memory_halt=data["memory_halt"])


def load_runner_state(state_root: Path) -> RunnerState | None:
    """``runner.json`` (``None`` when absent; ``ValueError`` when unreadable). Reads only."""
    data = capstore.read_json(runner_state_path(state_root))
    return None if data is None else parse_runner_state(data)


def save_runner_state(state_root: Path, state: RunnerState) -> None:
    """Atomic replace of ``runner.json`` (the caller holds :func:`state_lock`)."""
    path = runner_state_path(state_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(state.to_record(), sort_keys=True, indent=1) + "\n")


@contextmanager
def state_lock(state_root: Path) -> Iterator[None]:
    """Hold ``state.lock`` (blocking ``flock``) around a ``runner.json`` update or a journal
    append (v1.20.3)."""
    with capstore.locked(state_lock_path(state_root)):
        yield


class RunnerLock:
    """``runner.lock``: ONE runner per state root, held for the runner's whole life."""

    def __init__(self, fd: int) -> None:
        self._fd: int | None = fd

    @classmethod
    def acquire(cls, state_root: Path) -> RunnerLock | None:
        """The lock, or ``None`` when another runner holds it (nothing written then: the
        directory and the lock file already exist)."""
        if not _HAVE_FCNTL:  # pragma: no cover - non-POSIX
            raise RuntimeError("the runner needs POSIX flock")
        path = runner_lock_path(state_root)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return None
        return cls(fd)

    def release(self) -> None:
        if self._fd is not None:
            os.close(self._fd)  # closing releases the flock
            self._fd = None


def stop_requested(state_root: Path) -> bool:
    """A ``STOP`` request exists (``lstat`` only; an unreadable one counts: stopping is
    the safe side)."""
    try:
        os.lstat(stop_path(state_root))
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return True


def write_stop(state_root: Path, ts: float) -> None:
    """Pose ``STOP`` (``runner stop``): atomic, idempotent."""
    path = stop_path(state_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps({"ts": ts}) + "\n")


def consume_stop(state_root: Path) -> None:
    """The runner acted on ``STOP``: remove it once the children are stopped (v1.20.3,
    hyp. 155); an absent file is fine, any other failure raises ``OSError``."""
    with suppress(FileNotFoundError, NotADirectoryError):
        os.unlink(stop_path(state_root))


def merge_targets(names: Mapping[str, object], state: RunnerState | None
                  ) -> dict[str, TargetState]:
    """The persisted state of each configured target (default for a new one)."""
    known = state.targets if state is not None else {}
    return {name: known.get(name, TargetState()) for name in names}


__all__ = [
    "NOTIFIED_MAX", "RUNNER_LOCK_FILENAME", "RUNNER_STATE_FILENAME", "RUNNER_STATE_VERSION",
    "STATE_LOCK_FILENAME", "STOP_FILENAME", "RunnerLock", "RunnerState", "consume_stop",
    "load_runner_state", "merge_targets", "parse_runner_state", "runner_dir",
    "runner_lock_path", "runner_state_path", "save_runner_state", "state_lock",
    "state_lock_path", "stop_path", "stop_requested", "write_stop",
]
