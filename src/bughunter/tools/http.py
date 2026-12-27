"""Scope-guarded HTTP client — the ONLY outbound network path.

Two non-negotiables (PLAN §5/§6, correctif n°3):
- Refuses to emit unless ``ScopeGuard.check_url`` returns an allowing Decision.
- Never auto-follows a 3xx (``follow_redirects=False``). A ``Location`` is returned
  in the response; following it requires a new call that re-runs ``check_redirect``.
Mandatory identification headers (User-Agent + program headers) are forced on every
request via ``guard.identify``.
A HALTING refusal (kill-switch, stop request…; ``guard.is_halt``) raises
:class:`~bughunter.security.halt.Halt` instead of ``ScopeViolation`` (S4-1, §S4.4.4): it is
not a scope refusal, and nothing is counted or sent.
Per-request journal (S4-6, §S4.16.2): when the guard carries an ``audit`` (unattended child
only) every request presented here is journaled — a refusal / halt BEFORE today's exception,
an allowed request by a DURABLE write-ahead record BEFORE the counter and the transport, then
its outcome (status, or the exception TYPE name). ``audit is None`` runs today's code.
S16 (§S16.3): an OPT-IN, SCOPED wait mode (:meth:`HttpClient.rate_limit_waiting`, OFF by
default) re-presents the SAME request after one limiter window when the guard answers
``RATE_LIMITED``, at most ``max_waits`` times per request; the guard re-checks the full gate on
every attempt and only the FINAL decision is journaled. OFF => today's ``request()`` exactly.

S18-D (§S18D.3): a READ-ONLY count of the statuses of the REAL responses, per origin (a sliding
window of 30 s, :class:`AvailabilityObserver`, fed once per response just before ``request()``
returns, at the instant already read for it); nothing here acts on it nor writes anything. The
CLI reads :attr:`HttpClient.availability_signals`.

S18-E (§S18E.3): a client ARMED by the CLI ``hunt`` / ``validate`` command
(:meth:`HttpClient.arm_availability_breaker`) refuses, BEFORE anything is paced, checked, counted
or sent, every request to an origin the observer has signalled, until the end of the command
(:class:`OriginQuarantined`); only a global halt (kill-switch, stop) wins over it. The quarantine
lives in memory in that one client: a new command starts clean. Opt-out:
``BUGHUNTER_AVAIL_BREAKER=0`` (exact value) leaves the client unarmed — observation unchanged.
Nothing is written.

BH72 (§BH72.3): one request, from its connection to the last byte of its body, lasts at most
``config.http_timeout_seconds()``, however slowly the server answers (``timeout`` bounds each
wait only). Past it httpcore raises ITS OWN timeout, an ordinary transport error. The pacing and
the RATE_LIMITED waits are not counted; name resolution is not bounded, nor is a TLS exchange that
drips behind an ``https://`` proxy.

BH72 (§BH72.13): the certificate of every server is verified as usual, except for the https
origins whose asset has a ``tls`` in ``scope.json``: each has a client of its own, which no request
to another host or port ever uses. Nothing here turns the verification off for all origins.
"""

from __future__ import annotations

import ipaddress
import math
import os
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Final, NamedTuple
from urllib.parse import urlsplit

import httpcore
import httpx

from bughunter import config
from bughunter.security import Decision, ScopeGuard, halt_for
from bughunter.security.policy import TestCategory
from bughunter.security.scope import TlsTrust
from bughunter.security.scope_guard import RateLimiter

from .base import ScopeViolation, SentRequest


@dataclass
class HttpResponse:
    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    url: str
    location: str | None
    elapsed_ms: int
    # Every ``Set-Cookie`` header verbatim (NOT collapsed like ``headers``, which keeps only the
    # last value for a repeated name). Needed to carry session continuity across a request pair —
    # e.g. a second-order setter that establishes/regenerates the session the reader must reuse.
    set_cookies: list[str] = field(default_factory=list)
    # RE1: the request as the caller asked for it (before ``identify``); in memory only.
    sent: SentRequest | None = field(default=None, repr=False)


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


# --- S18-D (§S18D.3): read-only availability observation --------------------------------------
AVAIL_WINDOW_S: Final = 30  # sliding window (seconds), strict keep-rule ``e > t - window``
AVAIL_MIN_SAMPLES: Final = 8  # no signal on fewer responses (never on "1 of 2")
AVAIL_RATE_PERCENT: Final = 15  # signal iff hits * 100 > 15 * samples (integers, strict)
AVAIL_STATUSES: Final = frozenset({429, 503})  # the ONLY statuses counted as hits
AVAIL_MAX_ORIGINS: Final = 64  # origins tracked at once, and signals kept
AVAIL_MAX_SAMPLES: Final = 1024  # most recent samples kept per window
AVAIL_BREAKER_ENV: Final = "BUGHUNTER_AVAIL_BREAKER"  # S18-E: exactly "0" leaves a client unarmed


class AvailabilitySignal(NamedTuple):
    """One origin whose window crossed the threshold: the counts of the FIRST crossing (a
    ``tuple[str, int, int]``, immutable)."""

    origin: str
    samples: int
    hits: int


def _origin(url: object) -> str | None:
    """``host[:port]`` of ``url`` (the ``autohunt._netloc`` form, re-implemented): lowercase
    host, IPv6 bracketed, the port only when explicit; never userinfo, path, query nor
    fragment. ``None`` for a non-``str``, an unparsable URL or an empty host."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    shown = f"[{host}]" if ":" in host else host
    return f"{shown}:{port}" if port is not None else shown


class AvailabilityObserver:
    """PURE per-origin sliding window of response statuses (S18-D, §S18D.3): no I/O, no clock,
    no sleep, never raises. Every observed response is a SAMPLE; only :data:`AVAIL_STATUSES`
    are HITS. An origin crossing the threshold is signalled ONCE (counts frozen at the first
    crossing, its window released); a signal is never removed nor changed. The observer itself
    never skips, delays nor refuses a request; an ARMED :class:`HttpClient` refuses the
    signalled origins (S18-E)."""

    def __init__(self) -> None:
        self._windows: dict[str, list[tuple[float, bool]]] = {}
        self._signals: dict[str, AvailabilitySignal] = {}

    def observe(self, url: object, status: object, t: object) -> None:
        """Count one response of ``status`` from the origin of ``url`` at instant ``t``. A
        degenerate input (no origin, non-``int`` / ``bool`` status, non-finite / non-number /
        ``bool`` instant) is IGNORED: no sample, no state change."""
        origin = _origin(url)
        if origin is None:
            return
        if isinstance(status, bool) or not isinstance(status, int):
            return
        if isinstance(t, bool) or not isinstance(t, int | float):
            return
        try:
            tf = float(t)
        except OverflowError:
            return
        if not math.isfinite(tf):
            return
        if origin in self._signals:  # monotone: frozen at the first crossing
            return
        cutoff = tf - AVAIL_WINDOW_S
        if origin not in self._windows and len(self._windows) >= AVAIL_MAX_ORIGINS:
            for known in [o for o, w in self._windows.items() if all(e <= cutoff for e, _ in w)]:
                del self._windows[known]  # only windows EMPTY at ``tf`` are forgotten
            if len(self._windows) >= AVAIL_MAX_ORIGINS:
                return
        window = [*self._windows.get(origin, ()), (tf, status in AVAIL_STATUSES)]
        window = [entry for entry in window if entry[0] > cutoff][-AVAIL_MAX_SAMPLES:]
        self._windows[origin] = window
        samples = len(window)
        hits = sum(1 for _, hit in window if hit)
        if (samples >= AVAIL_MIN_SAMPLES and hits * 100 > AVAIL_RATE_PERCENT * samples
                and len(self._signals) < AVAIL_MAX_ORIGINS):
            self._signals[origin] = AvailabilitySignal(origin, samples, hits)
            del self._windows[origin]

    @property
    def signals(self) -> tuple[AvailabilitySignal, ...]:
        """The signals, sorted by origin (never shrinks)."""
        return tuple(self._signals[origin] for origin in sorted(self._signals))


class OriginQuarantined(ScopeViolation):
    """S18-E (§S18E.3): a LOCAL refusal to emit — the request's origin crossed the S18-D 429/503
    threshold earlier in this command and the client is armed; NOTHING was sent. A
    :class:`ScopeViolation` (reason ``ORIGIN_QUARANTINED``), never a ``Halt`` nor a transport
    error; its ``detail`` carries the origin (netloc) ONLY — never a path, query, userinfo,
    fragment, header or body."""

    def __init__(self, origin: str) -> None:
        self.origin = origin
        super().__init__(Decision(
            False, "ORIGIN_QUARANTINED",
            f"origin {origin} quarantined for the rest of this command after a 429/503 "
            "spike; request not sent"))


# --- BH72 (§BH72.3): the total time of one request ---------------------------------------------
_REQUEST = threading.local()  # .ends: when THIS thread's current request must be over


def _left(timeout: float | None) -> float:
    """``timeout`` (one wait), cut to what the current request has left; never 0: "do not wait"."""
    ends: float = getattr(_REQUEST, "ends", math.inf)
    return min(1e6 if timeout is None else timeout, max(ends - time.monotonic(), 0.001))


def _check_time(late: type[httpcore.TimeoutException]) -> None:
    """Data that is always ready never times out: the limit is also read before every wait."""
    if time.monotonic() >= getattr(_REQUEST, "ends", math.inf):
        raise late("total time of one request exceeded")


class _BoundedStream(httpcore.NetworkStream):
    """A connection whose waits end with the request that uses it."""

    def __init__(self, own: httpcore.NetworkStream) -> None:
        self._own = own

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        _check_time(httpcore.ReadTimeout)
        return self._own.read(max_bytes, _left(timeout))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        _check_time(httpcore.WriteTimeout)
        self._own.write(buffer, _left(timeout))

    def close(self) -> None:
        self._own.close()

    def start_tls(self, ssl_context: ssl.SSLContext, server_hostname: str | None = None,
                  timeout: float | None = None) -> httpcore.NetworkStream:
        stream = self._own.start_tls(ssl_context, server_hostname, _left(timeout))
        if isinstance(ssl_context, _PinnedContext):  # before the first byte of the request
            shown = stream.get_extra_info("ssl_object")
            if shown is None or shown.getpeercert(True) != ssl_context.certificate:
                stream.close()
                raise httpcore.ConnectError(
                    "the server's certificate is not the one scope.json gives")
        return _BoundedStream(stream)

    def get_extra_info(self, info: str) -> Any:
        return self._own.get_extra_info(info)


class _BoundedBackend(httpcore.SyncBackend):
    """httpcore's own backend, its connections bounded."""

    def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                    local_address: str | None = None,
                    socket_options: Iterable[Any] | None = None) -> httpcore.NetworkStream:
        """httpcore gives ``timeout`` to EACH address of ``host``: here one address at a time."""
        try:
            found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        failed: Exception = httpcore.ConnectError("getaddrinfo returned no address")
        for *_, address in found:
            try:
                return _BoundedStream(super().connect_tcp(
                    str(address[0]), port, timeout=_left(timeout),
                    local_address=local_address, socket_options=socket_options))
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                failed = exc
            _check_time(httpcore.ConnectTimeout)
        raise failed


def _bounded(client: httpx.Client) -> httpx.Client:
    """``client`` with the bounded backend. PRIVATE names of httpx and httpcore, on this one
    client (httpx has no public way to pass a backend and keep the proxies of the environment);
    one that is gone raises here, before any request. A transport that is not httpx's own (tests)
    waits for no network."""
    for transport in (client._transport, *client._mounts.values()):
        if (isinstance(transport, httpx.HTTPTransport)
                and type(transport._pool._network_backend) is httpcore.SyncBackend):
            transport._pool._network_backend = _BoundedBackend()
    return client


# --- BH72 (§BH72.13): the TLS trust the operator gives to ONE origin ----------------------------
_NO_CHECK_TIME: Final = 0x200000  # OpenSSL X509_V_FLAG_NO_CHECK_TIME, which ``ssl`` does not name


class _PinnedContext(ssl.SSLContext):
    """Trusts ONE certificate, the one the server must present: neither its name nor its dates
    are read, the operator vouches for that very certificate (``_BoundedStream.start_tls``)."""

    certificate: bytes = b""


def _trusting(trust: TlsTrust, timeout: float) -> httpx.Client:
    """A client that judges certificates by ``trust``, for the one origin it is given to."""
    verify: ssl.SSLContext | bool
    if trust.kind == "insecure":
        verify = False
    else:  # these certificates only, never the usual authorities; an empty set raises here
        verify = (_PinnedContext if trust.kind == "cert" else ssl.SSLContext)(
            ssl.PROTOCOL_TLS_CLIENT)  # chain, name and dates verified
        verify.load_verify_locations(cadata=b"".join(trust.certificates))
        if isinstance(verify, _PinnedContext):
            (verify.certificate,) = trust.certificates
            verify.check_hostname = False
            verify.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN | _NO_CHECK_TIME
    return _bounded(httpx.Client(follow_redirects=False, timeout=timeout, verify=verify))


class _ByOrigin:
    """``own`` for every request, except to the https origins of ``trusted``: each has its own
    client, so its own connections and cookies. The origin is read as httpx reads it to connect."""

    def __init__(self, own: httpx.Client, trusted: dict[tuple[str, int], httpx.Client]) -> None:
        self._own = own
        self._trusted = trusted

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        target = httpx.URL(url)
        host = target.raw_host.decode("ascii")
        if ":" in host:
            host = str(ipaddress.ip_address(host))
        client = self._own
        if target.scheme == "https":
            port = 443 if target.port is None else target.port
            client = self._trusted.get((host, port), self._own)
        return client.request(method, url, **kwargs)

    def close(self) -> None:
        for client in (self._own, *self._trusted.values()):
            client.close()


def _by_origin(own: httpx.Client, trusts: Iterable[TlsTrust | None],
               timeout: float) -> httpx.Client | _ByOrigin:
    """``own`` itself when no origin has a trust of its own."""
    trusted = {(t.host, t.port): _trusting(t, timeout) for t in trusts if t is not None}
    return _ByOrigin(own, trusted) if trusted else own


class HttpClient:
    """Minimal HTTP client that cannot send an un-checked request."""

    _breaker: bool = False  # S18-E: unarmed by default; set (True only) by arm_availability_breaker
    _quarantine_exempt: bool = False  # S18-E (§S18E.15): set only inside quarantine_exempt()

    def __init__(
        self,
        guard: ScopeGuard,
        *,
        client: httpx.Client | None = None,
        timeout: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._guard = guard
        self._owned = client is None
        self._max_seconds = config.http_timeout_seconds()  # BH72: refused before any request
        self._client = _by_origin(
            _bounded(client or httpx.Client(follow_redirects=False, timeout=timeout)),
            (a.tls for a in guard.assets) if client is None else (), timeout)
        self._sent = 0
        # S-RATE-1: self-pace under the SAME budget the guard's RateLimiter enforces, so this
        # client never presents a request the guard would DENY with RATE_LIMITED. Reuse the
        # guard's own rps->(max_events, window_s) derivation (no path => in-memory; we only read
        # its two fields, never call .allow()).
        self._clock = clock
        self._sleep = sleep
        budget = RateLimiter.from_policy(self._guard.policy)
        self._pace_max = budget.max_events
        self._pace_window = budget.window_s
        self._pace_events: list[float] = []
        # S16 (§S16.3): per-request RATE_LIMITED wait budget (0 = OFF, today's behaviour) set
        # only inside ``rate_limit_waiting``; and the MONOTONIC count of waits performed.
        self._rl_max_waits = 0
        self._rl_waits = 0
        # S18-D (§S18D.3): read-only status count per origin; nothing acts on it.
        self._availability = AvailabilityObserver()

    @property
    def sent_count(self) -> int:
        """MONOTONIC number of requests HANDED to the transport by THIS client since it was
        built (never reset, never decremented; PLAN §H.2(a)). Counted after the guard allowed
        the request and ``identify`` ran, immediately before the transport call: a guard
        refusal does not count; a transport error (connect, timeout, protocol) already counted
        ("maybe sent", hyp. 104). ``get`` goes through ``request``."""
        return self._sent

    @property
    def rate_limit_waits(self) -> int:
        """MONOTONIC number of ``RATE_LIMITED`` waits PERFORMED by this client since it was
        built (S16, §S16.3; never reset, never decremented — same style as ``sent_count``)."""
        return self._rl_waits

    @property
    def availability_signals(self) -> tuple[AvailabilitySignal, ...]:
        """S18-D (§S18D.3): the origins whose REAL responses crossed the 429 / 503 threshold,
        sorted by origin; MONOTONIC for the life of the client, readable after ``close()``.
        The observer never acts; an ARMED client (S18-E) refuses these origins
        (:attr:`quarantined_origins`)."""
        return self._availability.signals

    def arm_availability_breaker(self) -> bool:
        """S18-E (§S18E.3): arm THIS client's availability breaker, unless the environment
        variable ``BUGHUNTER_AVAIL_BREAKER`` is EXACTLY ``"0"`` (read once, here; any other value,
        absence included, arms). MONOTONIC: never disarms. Returns whether the client is armed."""
        if os.environ.get(AVAIL_BREAKER_ENV) != "0":
            self._breaker = True
        return self._breaker

    @property
    def quarantined_origins(self) -> tuple[str, ...]:
        """S18-E (§S18E.3): the origins this client refuses — those of
        :attr:`availability_signals` when armed (sorted, MONOTONIC), else ``()``."""
        if not self._breaker:
            return ()
        return tuple(signal.origin for signal in self.availability_signals)

    @contextmanager
    def rate_limit_waiting(self, max_waits: int) -> Iterator[None]:
        """S16 (§S16.3): for the duration of the block, a request the guard refuses with
        ``RATE_LIMITED`` sleeps ONE limiter window and is re-checked (full gate), at most
        ``max_waits`` times PER REQUEST; any other refusal is never waited. The previous budget
        is restored on exit (normal, exception or ``Halt``); nesting: the inner block wins.
        ``max_waits`` must be a non-negative ``int`` (not ``bool``), else ``ValueError`` before
        any state change."""
        if isinstance(max_waits, bool) or not isinstance(max_waits, int) or max_waits < 0:
            raise ValueError(f"max_waits must be a non-negative int, got {max_waits!r}")
        previous = self._rl_max_waits
        self._rl_max_waits = max_waits
        try:
            yield
        finally:
            self._rl_max_waits = previous

    @contextmanager
    def quarantine_exempt(self) -> Iterator[None]:
        """S18-E (§S18E.15): for the duration of the block, the availability-quarantine gate
        refuses nothing — ONLY that gate is skipped: pacing, the guard's ``check_url`` (halts,
        scope, exclusions, category, rate limit, hourly cap), the S16 wait, identity, journal,
        counter and observation apply unchanged. Reserved for the RESTORE that undoes a state
        change the same probe run has just made (``csrf_probe``). The previous state is restored
        on exit (normal, exception or ``Halt``); nesting is allowed. No clock, no sleep, no I/O;
        an unarmed client is unaffected."""
        previous = self._quarantine_exempt
        self._quarantine_exempt = True
        try:
            yield
        finally:
            self._quarantine_exempt = previous

    def _quarantine_gate(
        self, method: str, url: str, category: TestCategory, mutating: bool,
    ) -> None:
        """S18-E (§S18E.3): refuse a request to a quarantined origin BEFORE anything else (no
        pacing, no guard event, no wait, no count, no transport). Unarmed, inside
        :meth:`quarantine_exempt`, no signalled origin, or another origin => returns with no
        observable effect. A global halt (the NON-consuming ``check_halt``) wins; the refusal is
        journaled when a journal exists."""
        if not self._breaker or self._quarantine_exempt:
            return
        quarantined = self.quarantined_origins
        if not quarantined:
            return
        origin = _origin(url)
        if origin is None or origin not in quarantined:
            return
        halted = self._guard.check_halt()  # kill-switch / stop only: consumes nothing, no clock
        audit = self._guard.audit
        if not halted.allow:
            if audit is not None:
                audit.refused(method=method, url=url, category=category, mutating=mutating,
                              reason=halted.reason, halt=True)
            raise halt_for(halted)
        if audit is not None:
            audit.refused(method=method, url=url, category=category, mutating=mutating,
                          reason="ORIGIN_QUARANTINED", halt=False)
        raise OriginQuarantined(origin)

    def _pace(self) -> None:
        """S-RATE-1: mirror the guard's sliding window, but BLOCK instead of DENY.

        Same strict keep-rule (``t > now - window_s``) and same saturation threshold
        (``len >= max_events``) as ``RateLimiter._decide``, so a request is only presented to
        the guard once this client's own window has room — in-process, the pacer alone never
        makes the guard answer RATE_LIMITED. It cannot see what is outside this process (other
        writers of a shared ``.ratelimit``, wall/monotonic drift): that residual RATE_LIMITED is
        still raised, or absorbed under the opt-in S16 wait mode (``rate_limit_waiting``).
        A non-full window (the first request, and any burst of ``<= max_events``) sleeps ZERO
        times; only a saturated window sleeps.
        """
        now = self._clock()
        cutoff = now - self._pace_window
        self._pace_events[:] = [t for t in self._pace_events if t > cutoff]
        if len(self._pace_events) >= self._pace_max:
            wait = self._pace_events[0] + self._pace_window - now
            if wait > 0:
                self._sleep(wait)
            now = self._clock()
            cutoff = now - self._pace_window
            self._pace_events[:] = [t for t in self._pace_events if t > cutoff]
        self._pace_events.append(now)

    def request(
        self,
        method: str,
        url: str,
        category: TestCategory,
        *,
        headers: dict[str, str] | None = None,
        mutating: bool = False,
        content: bytes | None = None,
    ) -> HttpResponse:
        self._quarantine_gate(method, url, category, mutating)  # S18-E: before ANYTHING else
        self._pace()  # S-RATE-1: right after the S18-E gate — before the guard, journal, counter.
        audit = self._guard.audit  # S4-6: the unattended journal; None => today's code path
        decision = self._guard.check_url(url, category, mutating=mutating)
        # S16 (§S16.3): wait mode only (max_waits > 0). A RATE_LIMITED refusal sleeps ONE window
        # and the guard re-checks the FULL gate (halts first); absorbed refusals are not
        # journaled. Any other reason, or the budget spent => exactly today's path below.
        used = 0
        while (not decision.allow and decision.reason == "RATE_LIMITED"
               and used < self._rl_max_waits):
            self._sleep(self._pace_window)
            used += 1
            self._rl_waits += 1
            self._pace_events[-1] = self._clock()  # _pace stamped THIS request; it sends later
            decision = self._guard.check_url(url, category, mutating=mutating)
        if not decision.allow:
            halting = self._guard.is_halt(decision)
            if audit is not None:  # journaled, then EXACTLY today's exception (never blocked)
                audit.refused(method=method, url=url, category=category, mutating=mutating,
                              reason=decision.reason, halt=halting)
            if halting:  # BEFORE the counter: nothing is sent
                raise halt_for(decision)
            raise ScopeViolation(decision)
        sent_headers = self._guard.identify(headers or {})
        # S4-6 write-ahead: the durable `send` record BEFORE the counter and the transport
        # (Halt(JOURNAL_UNAVAILABLE) => nothing sent, sent_count unchanged).
        seq = (audit.before_send(method=method, url=url, category=category, mutating=mutating)
               if audit is not None else 0)
        started = time.monotonic()
        # S2.5-2: counted BEFORE the transport call (a transport error = "maybe sent").
        self._sent += 1
        _REQUEST.ends = started + self._max_seconds  # BH72: connection and whole answer
        try:
            # follow_redirects forced False per-request, regardless of how the client was built.
            resp = self._client.request(
                method, url, headers=sent_headers, content=content, follow_redirects=False
            )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            location = resp.headers.get("location")
            response = HttpResponse(
                status=resp.status_code,
                reason=resp.reason_phrase,
                headers={k: v for k, v in resp.headers.items()},
                body=resp.content,
                url=str(resp.request.url),
                location=location,
                elapsed_ms=elapsed_ms,
                # split_commas defaults False so a cookie with a comma'd Expires date stays
                # intact.
                set_cookies=list(resp.headers.get_list("set-cookie")),
                sent=SentRequest(method, url, dict(headers or {}), content),
            )
        except BaseException as exc:  # journaled (type name only), then re-raised UNCHANGED
            if audit is not None:
                audit.after_send(seq, status=None, error=type(exc).__name__,
                                 elapsed_ms=_elapsed_ms(started))
            raise
        finally:
            _REQUEST.ends = math.inf
        if audit is not None:
            audit.after_send(seq, status=response.status, error=None,
                             elapsed_ms=max(0, elapsed_ms))
        self._availability.observe(url, response.status, started)  # S18-D: after a response
        return response

    def get(
        self,
        url: str,
        category: TestCategory,
        *,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        return self.request("GET", url, category, headers=headers, mutating=False)

    def close(self) -> None:
        if self._owned:
            self._client.close()

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
