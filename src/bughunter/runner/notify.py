"""Runner notifications (S4-3, PLAN « Incrément S4 » §S4.4.8; S4-5 webhook, §S4.16.3).

A notification is the HUMAN channel: it is outbound only and carries ids and counts, never
target data. :func:`notification_payload` builds it from an :class:`~.events.Event` with a
FIXED key set (:data:`PAYLOAD_KEYS`): ``runner`` is the configured label, ``alias`` the
configured alias of the target — never its name, a URL, a host, a finding title, a note, a
feedback, a path, a secret, nor ``Event.detail`` / ``Halt.detail`` (which may hold a
kill-switch path, hyp. 141). :func:`dispatch_safely` never raises and is called only AFTER
the stop/pause it reports was persisted (§S4.4.1 rule 5).

S4-5: every channel receives the SAME payload. ``[log]`` alone (the default) =>
:class:`LogNotifier`, exactly as before, and the network module is not even imported;
otherwise :class:`FanoutNotifier` sends to ``log`` then the network channels (in the
configured order) and remembers, per payload, which channel already delivered it: a retry
re-sends only to the channels that failed (never the log twice). The network code lives in
``runner/channels.py`` (imported lazily, relative, from :func:`build_notifier`): this module
builds no HTTP client itself. The supervisor bounds each notify call
(:data:`NOTIFY_SEND_BUDGET_S`).
"""

from __future__ import annotations

import json
import logging
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from typing import Protocol

from .config import RunnerConfig, RunnerConfigError
from .events import Event, generated_id

NOTIFY_LOGGER = "bughunter.runner.notify"
NOTIFY_MAX_RETRIES = 3   # coordinator decision (PLAN v1.20.3): a code constant, not config
PAYLOAD_VERSION = 1
PAYLOAD_KEYS: tuple[str, ...] = ("v", "event", "severity", "ts", "runner", "alias",
                                 "campaign_id", "checkpoint_id", "gate", "counts", "exit")
NOTIFY_SEND_BUDGET_S = 10.0   # S4-5: max time to START sends within one supervisor notify call
NOTIFY_DELIVERED_MAX = 1000   # S4-5: (payload, channel) deliveries remembered (LRU)


class Notifier(Protocol):
    def send(self, payload: Mapping[str, object]) -> None: ...


class LogNotifier:
    """The default notifier: one JSON line on the ``bughunter.runner.notify`` logger
    (stderr / journald)."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self.logger = logger if logger is not None else logging.getLogger(NOTIFY_LOGGER)

    def send(self, payload: Mapping[str, object]) -> None:
        self.logger.warning("notify %s", json.dumps(dict(payload), sort_keys=True))


class NotifyDeliveryError(RuntimeError):
    """One or more channels failed for one payload. ``failed`` = ``((channel, TypeName),
    …)``; ``str(exc)`` = ``"channel:Type,…"`` (never an exception message)."""

    def __init__(self, failed: Sequence[tuple[str, str]]) -> None:
        self.failed: tuple[tuple[str, str], ...] = tuple(failed)
        super().__init__(",".join(f"{channel}:{kind}" for channel, kind in self.failed))


def _failure_label(exc: Exception) -> str:
    """The exception TYPE name — or, for a channel's own ``ChannelError``, its message, which
    is by construction a type name or ``HTTP status <n>`` (re-checked: else the type name)."""
    name = type(exc).__name__
    text = str(exc) if name == "ChannelError" else ""
    status = text.removeprefix("HTTP status ")
    if text.isascii() and (
            (text.isidentifier() and len(text) <= 64)
            or (status != text and status.isdigit() and 1 <= len(status) <= 3)):
        return text
    return name


class FanoutNotifier:
    """Send one payload to every channel, in order — ``("log", LogNotifier())`` FIRST (v1.22.6,
    §S4.16.15.A: journald never waits for a network channel); a channel that already
    delivered THIS payload (canonical JSON) is skipped (a supervisor retry reaches only the
    failed ones); any failure => :class:`NotifyDeliveryError` after every channel was tried.
    ``closers`` release the network clients (:meth:`close`)."""

    def __init__(self, channels: Sequence[tuple[str, Notifier]],
                 closers: Sequence[Callable[[], None]] = ()) -> None:
        self._channels: tuple[tuple[str, Notifier], ...] = tuple(channels)
        names = [name for name, _ in self._channels]
        if (not self._channels or names[0] != "log"
                or not isinstance(self._channels[0][1], LogNotifier)
                or len(set(names)) != len(names)):
            raise ValueError("a fan-out starts with ('log', LogNotifier()) and names each "
                             "channel once")
        self._closers: tuple[Callable[[], None], ...] = tuple(closers)
        self._delivered: OrderedDict[tuple[str, str], None] = OrderedDict()

    def _seen(self, key: tuple[str, str]) -> bool:
        if key in self._delivered:
            self._delivered.move_to_end(key)
            return True
        return False

    def _remember(self, key: tuple[str, str]) -> None:
        self._delivered[key] = None
        while len(self._delivered) > NOTIFY_DELIVERED_MAX:
            self._delivered.popitem(last=False)

    def send(self, payload: Mapping[str, object]) -> None:
        canonical = json.dumps(dict(payload), sort_keys=True)
        failed: list[tuple[str, str]] = []
        for name, notifier in self._channels:
            key = (canonical, name)
            if self._seen(key):
                continue
            try:
                notifier.send(payload)
            except Exception as exc:  # noqa: BLE001 - one channel never stops the others
                failed.append((name, _failure_label(exc)))
                continue
            self._remember(key)
        if failed:
            raise NotifyDeliveryError(failed)

    def send_local(self, payload: Mapping[str, object]) -> None:
        """The ``log`` channel ONLY, remembered as delivered (a later :meth:`send` of the same
        payload does not repeat it); failure => ``NotifyDeliveryError((("log", label),))``."""
        name, log = self._channels[0]
        key = (json.dumps(dict(payload), sort_keys=True), name)
        if self._seen(key):
            return
        try:
            log.send(payload)
        except Exception as exc:  # noqa: BLE001 - reported as a delivery failure
            raise NotifyDeliveryError(((name, _failure_label(exc)),)) from None
        self._remember(key)

    def close(self) -> None:
        """Call every closer; any exception is suppressed (never blocks an exit)."""
        for closer in self._closers:
            try:  # noqa: SIM105 - no contextlib here (level-0 imports are pinned)
                closer()
            except Exception:  # noqa: BLE001 - closing is best effort
                pass


def build_notifier(cfg: RunnerConfig, environ: Mapping[str, str] | None = None) -> Notifier:
    """The configured channels. ``[log]`` => :class:`LogNotifier` (exact type; nothing read,
    nothing imported); else a :class:`FanoutNotifier` over ``log`` + the network channels in
    the order of ``notify.channels``, their secrets resolved from ``environ`` (``None`` =>
    ``os.environ``). A client that cannot be built => :class:`RunnerConfigError` naming the
    channel and the exception TYPE only (exit 2 at ``runner run``)."""
    if cfg.notify.channels == ("log",):
        return LogNotifier()
    from . import channels as net  # lazy: only when a network channel is configured

    resolved = net.resolve_channels(cfg, environ)
    built: list[tuple[str, Notifier]] = [("log", LogNotifier())]   # FIRST, whatever the order
    closers: list[Callable[[], None]] = []
    for name in cfg.notify.channels:
        if name == "log":
            continue
        if name == "webhook":
            webhook = cfg.notify.webhook
            if webhook is None or resolved.webhook_url is None:
                raise RunnerConfigError("notify.channels: the webhook channel has no section")
            try:
                hook = net.WebhookNotifier(
                    resolved.webhook_url, token=resolved.webhook_token,
                    timeout_s=webhook.timeout_s, ca_file=webhook.ca_file)
            except (OSError, ValueError) as exc:   # ssl.SSLError is an OSError
                raise RunnerConfigError(
                    f"notify.webhook: cannot build the client ({type(exc).__name__})") from None
            built.append(("webhook", hook))
            closers.append(hook.close)
        elif name == "email":
            email = cfg.notify.email
            if email is None:
                raise RunnerConfigError("notify.channels: the email channel has no section")
            try:                # no I/O here: one SMTP connection per send, nothing to close
                mailer = net.EmailNotifier(email, username=resolved.smtp_user,
                                           password=resolved.smtp_password,
                                           runner=cfg.runner_label)
            except (OSError, ValueError) as exc:
                raise RunnerConfigError(
                    f"notify.email: cannot build the client ({type(exc).__name__})") from None
            built.append(("email", mailer))
        else:
            raise RunnerConfigError(f"notify.channels: unknown channel {name!r}")
    return FanoutNotifier(built, closers)


def close_notifier(notifier: Notifier) -> None:
    """Release the network clients of a :class:`FanoutNotifier`; anything else: nothing."""
    if isinstance(notifier, FanoutNotifier):
        notifier.close()


def aliases(cfg: RunnerConfig) -> dict[str, str]:
    """Target name -> its configured alias (the only target identifier a payload carries)."""
    return {t.target: t.alias for t in cfg.targets}


def notification_payload(event: Event, *, runner: str,
                         alias_of: Mapping[str, str]) -> dict[str, object]:
    """The payload of ``event``: EXACTLY :data:`PAYLOAD_KEYS` (absent values are ``None``).
    An unconfigured target gets no alias at all (``None``): its name never leaks; nor does an id
    that is not of the generated form (S4-10b: the journal and the de-duplication keep it raw)."""
    return {
        "v": PAYLOAD_VERSION, "event": event.event, "severity": event.level, "ts": event.ts,
        "runner": runner,
        "alias": alias_of.get(event.target) if event.target is not None else None,
        "campaign_id": generated_id(event.campaign_id, "cp"),
        "checkpoint_id": generated_id(event.checkpoint_id, "ck"),
        "gate": event.gate,
        "counts": dict(event.counts) if event.counts is not None else None,
        "exit": event.exit,
    }


def dispatch_safely(notifier: Notifier, payload: Mapping[str, object]) -> str | None:
    """Send ``payload``; ``None`` on success, else the exception TYPE name (never its message,
    never raised: a failed notification blocks nothing). A fan-out failure gives
    ``"channel:Type,…"`` (e.g. ``"webhook:ConnectTimeout"``)."""
    try:
        notifier.send(payload)
    except NotifyDeliveryError as exc:
        return str(exc)
    except Exception as exc:  # noqa: BLE001 - any notifier failure is non-blocking
        return type(exc).__name__
    return None


def dispatch_local(notifier: Notifier, payload: Mapping[str, object]) -> str | None:
    """Like :func:`dispatch_safely` through :meth:`FanoutNotifier.send_local` (the journald
    line only); never raises. A notifier that is not a fan-out is local already."""
    if not isinstance(notifier, FanoutNotifier):
        return dispatch_safely(notifier, payload)
    try:
        notifier.send_local(payload)
    except NotifyDeliveryError as exc:
        return str(exc)
    except Exception as exc:  # noqa: BLE001 - never raised
        return type(exc).__name__
    return None


__all__ = [
    "NOTIFY_DELIVERED_MAX", "NOTIFY_LOGGER", "NOTIFY_MAX_RETRIES", "NOTIFY_SEND_BUDGET_S",
    "PAYLOAD_KEYS", "PAYLOAD_VERSION", "FanoutNotifier", "LogNotifier", "NotifyDeliveryError",
    "Notifier", "aliases", "build_notifier", "close_notifier", "dispatch_local",
    "dispatch_safely", "notification_payload",
]
