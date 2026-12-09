"""Runner events and their journal (S4-3, PLAN « Incrément S4 » §S4.4.8).

An :class:`Event` is pure data (built by the PURE planner, ``runner/plan.py``). The journal
``<runner_state_root>/.runner/events.jsonl`` is written by THIS module only (:class:`EventLog`,
I72), under the runner's state lock: one durable append per record
(``memory.durable.append_jsonl``, a torn tail is repaired before the next append), rotated by
SIZE by the writer itself (``events.jsonl`` -> ``.1`` -> … -> ``.<keep>``; no logrotate
daemon, hyp. 129).

Record schema (exact): ``{"v": 1, "ts", "event", "severity"}`` plus, when set, ``target``,
``campaign_id``, ``checkpoint_id``, ``gate``, ``counts`` (``{str: int}``), ``exit``,
``detail``. ``detail`` and ``target`` are LOCAL only: a notification never carries them
(``runner/notify.py``, I71).
"""

from __future__ import annotations

import json
import math
import os
import re
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, get_args

from bughunter.memory.durable import append_jsonl, read_jsonl

EventType = Literal[
    "runner_started", "runner_stopped", "kill_engaged", "checkpoint_pending",
    "checkpoint_decided", "needs_human", "campaign_done", "campaign_capped",
    "rate_cap_paused", "rate_cap_resumed", "window_paused", "window_resumed",
    "budget_halted", "budget_released", "child_error", "target_suspended", "notify_failed",
    "target_released", "llm_stopped", "llm_resumed",
]
Severity = Literal["info", "warn", "critical"]

EVENT_TYPES: frozenset[str] = frozenset(get_args(EventType))
SEVERITIES: frozenset[str] = frozenset(get_args(Severity))
EVENT_VERSION = 1
EVENTS_FILENAME = "events.jsonl"

# The default severity of each event type (§S4.4.7 table).
SEVERITY: Mapping[EventType, Severity] = MappingProxyType({
    "runner_started": "info", "runner_stopped": "info", "kill_engaged": "critical",
    "checkpoint_pending": "info", "checkpoint_decided": "info", "needs_human": "warn",
    "campaign_done": "info", "campaign_capped": "warn", "rate_cap_paused": "info",
    "rate_cap_resumed": "info", "window_paused": "info", "window_resumed": "info",
    "budget_halted": "critical", "budget_released": "info", "child_error": "warn",
    "target_suspended": "critical", "notify_failed": "warn", "target_released": "info",
    "llm_stopped": "warn", "llm_resumed": "info",
})

_GENERATED_ID = re.compile(r"(cp|ck)_[0-9a-f]{24}")   # CampaignStore.new_id


def generated_id(value: object, prefix: str) -> str | None:
    """``value`` when it is an id EXACTLY as the campaign store generates it (``cp_…`` a campaign,
    ``ck_…`` a checkpoint), else ``None`` (S4-10b, hyp. 330): the ids are read from files a shell
    can edit, and a forged one is free text."""
    if (isinstance(value, str) and _GENERATED_ID.fullmatch(value) is not None
            and value.startswith(f"{prefix}_")):
        return value
    return None


_OPTIONAL = ("target", "campaign_id", "checkpoint_id", "gate", "counts", "exit", "detail")
_REQUIRED = ("v", "ts", "event", "severity")


@dataclass(frozen=True)
class Event:
    """One runner event. ``dedup`` (never journaled) is the at-least-once de-duplication key
    (``ck:<id>``, ``nh:<t>:<fingerprint>``): the supervisor journals and notifies a keyed
    event once (keys kept, LRU, in ``runner.json``)."""

    event: EventType
    ts: float
    severity: Severity | None = None          # None => SEVERITY[event]
    target: str | None = None
    campaign_id: str | None = None
    checkpoint_id: str | None = None
    gate: str | None = None
    counts: Mapping[str, int] | None = None
    exit: int | None = None
    detail: str | None = None
    dedup: str | None = None

    def __post_init__(self) -> None:
        if self.event not in EVENT_TYPES:
            raise ValueError(f"unknown runner event {self.event!r}")
        if self.severity is not None and self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")

    @property
    def level(self) -> Severity:
        return self.severity if self.severity is not None else SEVERITY[self.event]

    def to_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {"v": EVENT_VERSION, "ts": self.ts, "event": self.event,
                                  "severity": self.level}
        optional: dict[str, Any] = {   # explicit fields: no reflection in runner code (B1)
            "target": self.target, "campaign_id": self.campaign_id,
            "checkpoint_id": self.checkpoint_id, "gate": self.gate,
            "counts": dict(self.counts) if self.counts is not None else None,
            "exit": self.exit, "detail": self.detail}
        record.update((k, v) for k, v in optional.items() if v is not None)
        return record


def validate_record(record: Mapping[str, Any]) -> None:
    """``ValueError`` unless ``record`` follows the journal schema EXACTLY."""
    keys = set(record)
    if not set(_REQUIRED) <= keys or not keys <= set(_REQUIRED) | set(_OPTIONAL):
        raise ValueError("event record: unexpected keys")
    ts = record["ts"]
    if (record["v"] != EVENT_VERSION or isinstance(ts, bool)
            or not isinstance(ts, int | float) or not math.isfinite(ts)):
        raise ValueError("event record: bad v/ts")
    if record["event"] not in EVENT_TYPES or record["severity"] not in SEVERITIES:
        raise ValueError("event record: bad event/severity")
    for name in ("target", "campaign_id", "checkpoint_id", "gate", "detail"):
        if name in record and not isinstance(record[name], str):
            raise ValueError(f"event record: {name} must be a string")
    if "exit" in record and (isinstance(record["exit"], bool)
                             or not isinstance(record["exit"], int)):
        raise ValueError("event record: exit must be an int")
    if "counts" in record:
        counts = record["counts"]
        if not isinstance(counts, dict) or any(
                not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int)
                for k, v in counts.items()):
            raise ValueError("event record: counts must map str to int")


def events_path(runner_dir: Path) -> Path:
    """``<runner_dir>/events.jsonl`` (pure path, writes nothing)."""
    return runner_dir / EVENTS_FILENAME


class EventLog:
    """The size-rotated journal. Callers hold the runner state lock (one writer at a time)."""

    def __init__(self, path: Path, *, max_bytes: int, keep: int) -> None:
        if max_bytes <= 0 or keep <= 0:
            raise ValueError("max_bytes and keep must be > 0")
        self.path = path
        self.max_bytes = max_bytes
        self.keep = keep

    def rotated(self, index: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{index}")

    def _rotate(self) -> None:
        """``.<i>`` -> ``.<i+1>`` (the replace drops the old ``.<keep>``), live -> ``.1``."""
        for index in range(self.keep - 1, 0, -1):
            with suppress(FileNotFoundError):
                os.replace(self.rotated(index), self.rotated(index + 1))
        os.replace(self.path, self.rotated(1))

    def append(self, event: Event) -> None:
        record = event.to_record()
        validate_record(record)
        line_size = len(_line(record))
        try:
            size = os.stat(self.path).st_size
        except FileNotFoundError:
            size = 0
        if size and size + line_size > self.max_bytes:
            self._rotate()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        append_jsonl(self.path, record, repair=True)

    def read(self) -> list[dict[str, Any]]:
        """The live file's records (a torn last line is skipped)."""
        return read_jsonl(self.path)


def _line(record: Mapping[str, Any]) -> bytes:
    """The exact bytes ``append_jsonl`` writes for ``record``."""
    return (json.dumps(dict(record), ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


__all__ = [
    "EVENTS_FILENAME", "EVENT_TYPES", "EVENT_VERSION", "SEVERITIES", "SEVERITY", "Event",
    "EventLog", "EventType", "Severity", "events_path", "generated_id", "validate_record",
]
