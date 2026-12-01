"""Runner notifications (S4-3, PLAN « Incrément S4 » §S4.4.8): log only in this slice.

A notification is the HUMAN channel: it is outbound only and carries ids and counts, never
target data. :func:`notification_payload` builds it from an :class:`~.events.Event` with a
FIXED key set (:data:`PAYLOAD_KEYS`): ``runner`` is the configured label, ``alias`` the
configured alias of the target — never its name, a URL, a host, a finding title, a note, a
feedback, a path, a secret, nor ``Event.detail`` / ``Halt.detail`` (which may hold a
kill-switch path, hyp. 141). :func:`dispatch_safely` never raises and is called only AFTER
the stop/pause it reports was persisted (§S4.4.1 rule 5). ``webhook`` (S4-5) and ``email``
(S4-7) do not exist yet: no HTTP client is ever built here.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from typing import Protocol

from .config import RunnerConfig
from .events import Event

NOTIFY_LOGGER = "bughunter.runner.notify"
NOTIFY_MAX_RETRIES = 3   # coordinator decision (PLAN v1.20.3): a code constant, not config
PAYLOAD_VERSION = 1
PAYLOAD_KEYS: tuple[str, ...] = ("v", "event", "severity", "ts", "runner", "alias",
                                 "campaign_id", "checkpoint_id", "gate", "counts", "exit")


class Notifier(Protocol):
    def send(self, payload: Mapping[str, object]) -> None: ...


class LogNotifier:
    """The default notifier: one JSON line on the ``bughunter.runner.notify`` logger
    (stderr / journald)."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self.logger = logger if logger is not None else logging.getLogger(NOTIFY_LOGGER)

    def send(self, payload: Mapping[str, object]) -> None:
        self.logger.warning("notify %s", json.dumps(dict(payload), sort_keys=True))


def build_notifier(cfg: RunnerConfig) -> Notifier:
    """The configured channels; this slice only knows ``log`` (the config refuses others)."""
    if set(cfg.notify.channels) != {"log"}:
        raise ValueError("only the log notifier exists in this slice")
    return LogNotifier()


def aliases(cfg: RunnerConfig) -> dict[str, str]:
    """Target name -> its configured alias (the only target identifier a payload carries)."""
    return {t.target: t.alias for t in cfg.targets}


def notification_payload(event: Event, *, runner: str,
                         alias_of: Mapping[str, str]) -> dict[str, object]:
    """The payload of ``event``: EXACTLY :data:`PAYLOAD_KEYS` (absent values are ``None``).
    An unconfigured target gets no alias at all (``None``): its name never leaks."""
    return {
        "v": PAYLOAD_VERSION, "event": event.event, "severity": event.level, "ts": event.ts,
        "runner": runner,
        "alias": alias_of.get(event.target) if event.target is not None else None,
        "campaign_id": event.campaign_id, "checkpoint_id": event.checkpoint_id,
        "gate": event.gate,
        "counts": dict(event.counts) if event.counts is not None else None,
        "exit": event.exit,
    }


def dispatch_safely(notifier: Notifier, payload: Mapping[str, object]) -> str | None:
    """Send ``payload``; ``None`` on success, else the exception TYPE name (never its message,
    never raised: a failed notification blocks nothing)."""
    try:
        notifier.send(payload)
    except Exception as exc:  # noqa: BLE001 - any notifier failure is non-blocking
        return type(exc).__name__
    return None


__all__ = [
    "NOTIFY_LOGGER", "NOTIFY_MAX_RETRIES", "PAYLOAD_KEYS", "PAYLOAD_VERSION", "LogNotifier",
    "Notifier", "aliases", "build_notifier", "dispatch_safely", "notification_payload",
]
