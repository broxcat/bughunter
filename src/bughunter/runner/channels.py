"""Network notification channels (S4-5, PLAN « Incrément S4 » §S4.16.3) — the ONLY module of
``runner/**`` that imports ``httpx`` / ``ssl`` (hyp. 202). It writes no file.

* Secrets come from environment variables only (``notify.webhook.url_env`` /
  ``token_env``): :func:`resolve_channels` reads them at START-UP (a missing variable fails
  before anything is written); their VALUES never appear in a message, an event, a log or an
  exception — only the variable NAME, and exception TYPE names (errors raised ``from None``).
* :func:`check_webhook_url` (pure): ASCII only (an IDN host in punycode); ``https``;
  ``http`` only to a LITERAL loopback or Tailscale IP (``127.0.0.0/8``, ``::1``,
  ``100.64.0.0/10``, ``fd7a:115c:a1e0::/48``); never
  userinfo, a fragment, a control character or a space; never a literal IP in ``0.0.0.0/8``,
  ``169.254.0.0/16``, ``fe80::/10`` or ``::`` (metadata / link-local), whatever the scheme.
* :class:`WebhookNotifier` is a PINNED client (the Burp MCP transport pattern): one POST to
  EXACTLY the configured URL per notification, ``follow_redirects=False``,
  ``trust_env=False`` (no proxy variable, no ``.netrc``), bounded timeouts, cookies cleared,
  a fixed header set, a canonical JSON body of EXACTLY the payload keys (<= 4096 bytes, never
  truncated), a response read bounded by 4096 bytes plus one transport read; a non-2xx
  (a 3xx included: never followed) is a :class:`ChannelError`.
* A notification endpoint is never a target: it never goes through the scope guard, and a
  config whose endpoint lies inside a target's scope is refused at start-up (``cli``).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
import ssl
import stat
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .config import RunnerConfig, RunnerConfigError
from .notify import PAYLOAD_KEYS

__all__ = [
    "NOTIFY_USER_AGENT", "WEBHOOK_MAX_BODY", "WEBHOOK_MAX_RESPONSE", "WEBHOOK_MAX_URL",
    "ChannelError", "ResolvedChannels", "WebhookNotifier", "canonical_host", "check_host_form",
    "check_webhook_url", "embedded_addresses", "resolve_channels",
]

WEBHOOK_MAX_BODY = 4096
WEBHOOK_MAX_RESPONSE = 4096
WEBHOOK_MAX_URL = 2048
NOTIFY_USER_AGENT = "bughunter-runner"

_TOKEN = re.compile(r"[\x21-\x7e]{1,4096}")       # visible ASCII: no header injection
_HTTP_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128", "100.64.0.0/10", "fd7a:115c:a1e0::/48"))   # D2: loopback, Tailscale
_REFUSED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "169.254.0.0/16", "fe80::/10", "::/128"))
_FRAMING = frozenset({"host", "content-length"})   # set by httpx from the URL and the body
_monotonic = time.monotonic                        # seam for the response-read deadline
# httpx logs every request line (URL included) at INFO, httpcore the host at DEBUG: a record
# naming a webhook endpoint or secret is dropped AT its logger (before any handler), whatever
# logging level an operator configures — the URL is a secret (§S4.16.1 rule 5).
_LIBRARY_LOGGERS = ("httpx", "httpcore.connection", "httpcore.http11", "httpcore.http2",
                    "httpcore.proxy", "httpcore.socks")


class _SecretFilter(logging.Filter):
    def __init__(self) -> None:
        super().__init__()
        self.secrets: set[str] = set()

    def filter(self, record: logging.LogRecord) -> bool:
        if not self.secrets:
            return True
        try:
            text = record.getMessage()
        except Exception:  # noqa: BLE001 - an unformattable record is dropped, never shown
            return False
        return not any(secret in text for secret in self.secrets)


_SECRET_FILTER = _SecretFilter()


def _hide_from_library_logs(*secrets: str | None) -> None:
    _SECRET_FILTER.secrets.update(s for s in secrets if s)
    for name in _LIBRARY_LOGGERS:
        logger = logging.getLogger(name)
        if _SECRET_FILTER not in logger.filters:
            logger.addFilter(_SECRET_FILTER)


class ChannelError(RuntimeError):
    """A channel failed. Its message is an exception TYPE name or ``HTTP status <n>`` ONLY
    (an httpx message holds the URL — a secret)."""


@dataclass(frozen=True)
class ResolvedChannels:
    """The secrets of the configured channels, resolved from the environment at start-up.
    The values are never journaled (``repr=False``: not even in a traceback's locals)."""

    webhook_url: str | None = field(repr=False)
    webhook_token: str | None = field(repr=False)
    smtp_user: str | None = field(repr=False)        # S4-7a
    smtp_password: str | None = field(repr=False)    # S4-7a

    def endpoint_hosts(self, cfg: RunnerConfig) -> tuple[tuple[str, str], ...]:
        """``((role, host), …)`` of the configured network endpoints (none for ``[log]``)."""
        hosts: list[tuple[str, str]] = []
        if "webhook" in cfg.notify.channels and self.webhook_url is not None:
            host = urlsplit(self.webhook_url).hostname
            if host:
                hosts.append(("webhook endpoint", host))
        return tuple(hosts)


def _literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


_NUMERIC_LABEL = re.compile(r"[0-9]+|0[xX][0-9A-Fa-f]*")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def canonical_host(host: str) -> str:
    """Comparison form: lower case, ONE trailing dot removed (v1.22.7, §S4.16.15.E.1)."""
    host = host.lower()
    return host[:-1] if host.endswith(".") else host


def embedded_addresses(ip: ipaddress.IPv4Address | ipaddress.IPv6Address
                       ) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """``ip`` + the IPv4 it embeds: ``ipv4_mapped``, ``sixtofour``, NAT64 ``64:ff9b::/96``."""
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        out += [v4 for v4 in (ip.ipv4_mapped, ip.sixtofour) if v4 is not None]
        if ip in _NAT64:
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return tuple(out)


def check_host_form(host: str, what: str
                    ) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """``RunnerConfigError`` unless a CANONICAL literal IP (``ipaddress.ip_address``) or a DNS
    name that does not "end in a number" (WHATWG: last label all digits or ``0x…``); never a
    trailing dot. Returns the IP when literal. (A resolver reads ``2852039166`` or
    ``0xa9fea9fe`` as ``169.254.169.254``: such forms are refused, never interpreted.)"""
    if host.endswith("."):
        raise RunnerConfigError(f"{what}: the host must not end with '.'")
    ip = _literal_ip(host)
    if ip is not None:
        return ip
    if _NUMERIC_LABEL.fullmatch(host.rsplit(".", 1)[-1]):
        raise RunnerConfigError(f"{what}: non-canonical numeric host (write an IPv4 as a.b.c.d)")
    return None


def check_webhook_url(url: str) -> str:
    """``url`` itself when it is an acceptable webhook endpoint (module rules), else a
    :class:`RunnerConfigError` that never contains the URL. PURE: no DNS, no I/O."""
    if not isinstance(url, str) or not url or len(url) > WEBHOOK_MAX_URL:
        raise RunnerConfigError(f"the webhook URL must be 1..{WEBHOOK_MAX_URL} characters")
    if not url.isascii():   # v1.22.6 (hyp. 229): httpx logs the ENCODED form, the filter
        raise RunnerConfigError(   # compares strings — an IDN host would escape it
            "the webhook URL must be ASCII (write an IDN host in punycode)")
    if any(ord(c) <= 0x20 or 0x7f <= ord(c) <= 0x9f or c.isspace() for c in url):
        raise RunnerConfigError("the webhook URL must not contain a control character or a space")
    try:
        split = urlsplit(url)
        host, _port = split.hostname, split.port     # .port: ValueError when out of range
    except ValueError:
        raise RunnerConfigError("the webhook URL is not a valid URL") from None
    if "@" in split.netloc:
        raise RunnerConfigError("the webhook URL must not carry userinfo")
    if "#" in url:
        raise RunnerConfigError("the webhook URL must not carry a fragment")
    if not host:
        raise RunnerConfigError("the webhook URL has no host")
    ip = check_host_form(host, "the webhook URL")      # v1.22.7: before any other host rule
    if ip is not None and any(addr in net for addr in embedded_addresses(ip)
                              for net in _REFUSED_NETWORKS):
        raise RunnerConfigError(
            "the webhook URL points to an unspecified or link-local address (refused)")
    scheme = split.scheme.lower()
    if scheme == "https":
        return url
    if scheme == "http":
        if ip is not None and any(ip in net for net in _HTTP_NETWORKS):
            return url
        raise RunnerConfigError(
            "the webhook URL must use https (http only to a LITERAL loopback or Tailscale IP)")
    raise RunnerConfigError("the webhook URL must use https")


def _secret(environ: Mapping[str, str], key: str, name: str) -> str:
    value = environ.get(name, "")
    if not value:
        raise RunnerConfigError(f"notify.webhook.{key}: ${name} is not set")
    return value


def _check_ca_file(path: Path) -> None:
    """A regular, readable file — a link is NOT followed (``lstat``)."""
    try:
        mode = os.lstat(path).st_mode
    except OSError as exc:
        raise RunnerConfigError(
            f"notify.webhook.ca_file: cannot inspect it ({type(exc).__name__})") from None
    if not stat.S_ISREG(mode):
        raise RunnerConfigError("notify.webhook.ca_file must be a regular file (not a link)")
    if not os.access(path, os.R_OK):
        raise RunnerConfigError("notify.webhook.ca_file is not readable")


def resolve_channels(cfg: RunnerConfig,
                     environ: Mapping[str, str] | None = None) -> ResolvedChannels:
    """Resolve the configured channels' secrets (``environ`` ``None`` => ``os.environ``).
    ``[log]`` alone => everything ``None`` and NOTHING is read (no variable, no file)."""
    webhook = cfg.notify.webhook
    if "webhook" not in cfg.notify.channels or webhook is None:
        return ResolvedChannels(None, None, None, None)
    env: Mapping[str, str] = os.environ if environ is None else environ
    raw_url = _secret(env, "url_env", webhook.url_env)
    try:
        url = check_webhook_url(raw_url)
    except RunnerConfigError as exc:
        raise RunnerConfigError(f"notify.webhook.url_env: ${webhook.url_env}: {exc}") from None
    token: str | None = None
    if webhook.token_env is not None:
        token = _secret(env, "token_env", webhook.token_env)
        if _TOKEN.fullmatch(token) is None:
            raise RunnerConfigError(
                f"notify.webhook.token_env: ${webhook.token_env} must be 1..4096 visible "
                "ASCII characters")
    if webhook.ca_file is not None:
        _check_ca_file(webhook.ca_file)
    return ResolvedChannels(url, token, None, None)


class WebhookNotifier:
    """POST the payload as canonical JSON to EXACTLY ``url`` (module rules)."""

    def __init__(self, url: str, *, token: str | None, timeout_s: float,
                 ca_file: Path | None = None, client: httpx.Client | None = None) -> None:
        self._url = check_webhook_url(url)              # re-checked here (defence in depth)
        if token is not None and _TOKEN.fullmatch(token) is None:
            raise ValueError("webhook token must be 1..4096 visible ASCII characters")
        _hide_from_library_logs(self._url, urlsplit(self._url).hostname, token)
        if (isinstance(timeout_s, bool) or not isinstance(timeout_s, int | float)
                or not math.isfinite(timeout_s) or timeout_s <= 0):
            raise ValueError("webhook timeout must be a finite number of seconds > 0")
        self._timeout_s = float(timeout_s)
        if client is None:
            client = httpx.Client(
                follow_redirects=False, trust_env=False,
                timeout=httpx.Timeout(self._timeout_s),
                verify=(ssl.create_default_context(cafile=str(ca_file))
                        if ca_file is not None else True))
        elif client.follow_redirects or client.trust_env:
            raise ValueError("the webhook client must have follow_redirects=False and "
                             "trust_env=False")
        self._client = client
        headers = {"Content-Type": "application/json", "Accept-Encoding": "identity",
                   "User-Agent": NOTIFY_USER_AGENT}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        self._headers = headers

    def send(self, payload: Mapping[str, object]) -> None:
        if set(payload) != set(PAYLOAD_KEYS):
            raise ValueError("a notification carries exactly the payload keys")
        body = json.dumps(dict(payload), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("ascii")
        if len(body) > WEBHOOK_MAX_BODY:
            raise ValueError(f"notification body larger than {WEBHOOK_MAX_BODY} bytes")
        # defence in depth: the EXACT header set below already drops any `cookie` header
        # (a mutant removing this line is equivalent, PLAN §S4.16.15.E.3)
        self._client.cookies.clear()          # nothing the endpoint sets is ever echoed
        try:
            request = self._client.build_request("POST", self._url, content=body,
                                                 headers=self._headers)
            allowed = _FRAMING | {n.lower() for n in self._headers}
            for name in [n for n in request.headers if n.lower() not in allowed]:
                del request.headers[name]     # no client default (Accept, Connection…)
            response = self._client.send(request, stream=True, follow_redirects=False)
        except (httpx.HTTPError, httpx.InvalidURL, httpx.StreamError, OSError) as exc:
            raise ChannelError(type(exc).__name__) from None
        try:
            self._drain(response)
        finally:
            response.close()
        if not 200 <= response.status_code <= 299:
            raise ChannelError(f"HTTP status {int(response.status_code)}")

    def _drain(self, response: httpx.Response) -> None:
        """Reads raw chunks until at least :data:`WEBHOOK_MAX_RESPONSE` bytes were received or
        the channel timeout elapsed, then abandons the rest: memory is bounded by
        :data:`WEBHOOK_MAX_RESPONSE` plus ONE transport read (<= 64 KiB); a lying
        ``Content-Length`` changes nothing."""
        if response.is_stream_consumed:   # already in memory (an in-process transport)
            return
        deadline = _monotonic() + self._timeout_s
        received = 0
        try:
            for chunk in response.iter_raw():
                received += len(chunk)
                if received >= WEBHOOK_MAX_RESPONSE or _monotonic() > deadline:
                    break
        except (httpx.HTTPError, httpx.StreamError, OSError) as exc:
            raise ChannelError(type(exc).__name__) from None

    def close(self) -> None:
        self._client.close()
