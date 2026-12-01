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

No dependency on ``campaign/``, ``runner/``, ``llm/`` or ``orchestrator/``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal, get_args

HaltKind = Literal["KILL_SWITCH", "STOP_REQUESTED", "RATE_CAP", "TOKEN_BUDGET", "OUTSIDE_WINDOW"]
HALT_KINDS: tuple[HaltKind, ...] = get_args(HaltKind)

# Exit code of each halt (§S4.4.10): every one leaves the campaign ``paused``.
HALT_EXIT: Mapping[HaltKind, int] = MappingProxyType({
    "KILL_SWITCH": 14, "RATE_CAP": 15, "TOKEN_BUDGET": 16, "OUTSIDE_WINDOW": 17,
    "STOP_REQUESTED": 130,
})

KILL_FILE_ENV = "BUGHUNTER_KILL_FILE"  # an EXTRA global flag (never replaces the default)
RUNNER_DIRNAME = ".runner"
KILL_FILENAME = "KILL"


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


@dataclass
class HaltSource:
    """What a process checks before each outbound action. Attended commands get the
    kill-switch only (``config.build_guard``); ``stop`` is set by unattended processes.
    (S4-2 adds ``hourly`` and ``meter``.)"""

    kill: KillSwitch
    stop: StopFlag | None = None
    window_halts: bool = False  # campaign: OUTSIDE_TIME_WINDOW => Halt, not a refusal

    def check(self) -> None:
        """``Halt(KILL_SWITCH)``, then ``Halt(STOP_REQUESTED)``; nothing else."""
        engaged = self.kill.engaged()
        if engaged is not None:
            raise Halt("KILL_SWITCH", str(engaged))
        if self.stop is not None and self.stop.stop:
            raise Halt("STOP_REQUESTED", "stop requested")


__all__ = [
    "HALT_EXIT", "HALT_KINDS", "KILL_FILENAME", "KILL_FILE_ENV", "RUNNER_DIRNAME", "Halt",
    "HaltKind", "HaltSource", "KillSwitch", "StopFlag", "env_kill_path", "global_kill_path",
    "global_kill_paths", "target_kill_path",
]
