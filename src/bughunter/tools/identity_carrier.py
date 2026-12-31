"""identity_carrier — the ONE door through which an accounts.json identity leaves bughunter.

BH73 (PLAN §BH73.5). The model-path hunter's eyes (``http_fetch`` / ``http_probe``) are, by
default, identity-less: a GET/POST is byte-identical to the pre-BH73 build. Under a DOUBLE
opt-in — the ``bughunter hunt --as <label>`` flag AND a ``model_hunt_identities`` declaration in
``accounts.json`` — those eyes may carry ONE ``accounts.json`` identity (by LABEL), and ONLY to
the EXACT origins the operator declared that ARE in scope.

Invariants (PLAN §BH73.4):
- the header travels ONLY to ``(scheme, host, port)`` origins in ``allowed`` (declared ∩ scope);
  never out of scope, never to another origin, never to another identity;
- a cookie an origin SETS goes back to that exact origin only (PLAN §BH73.12): the cookie jar of
  the shared client, which follows cookie rules (any port, ``Domain=``, https to http), is closed
  and the carrier keeps one jar per origin instead;
- the scope ALWAYS wins: a declared origin out of scope is dropped at resolution, never carried;
- ONE identity is active per command, so cross-identity leakage is structural (there is no
  second identity in the carrier to leak);
- the raw token lives ONLY in a header value posted at the client boundary — never in a tool's
  ``args`` nor a trajectory (identities are LABELS; AGENTS.md);
- a page that SHOWS the identity's value does not teach it to the model, which could write it in
  a URL to any origin: ``shown`` masks it in what the eyes return (PLAN §BH73.14).

Every OTHER tool goes through the same predicate, with or without ``--as`` (PLAN §BH73.13). The
runtime's store is an :class:`IdentityGate`: it knows where each label is declared, and lends
identities to CONFINED probes only. Each ``run`` of a confined probe gets a lease of its own, a
store and a client in one: once a label is read, every request of that run is judged by
``_allows``, whatever headers it has, and refused (:class:`IdentityWithheld`) when the origin is
not declared for ALL the labels read.

``parse_identities`` is the ONE place where ``accounts.json`` becomes identities (PLAN §BH75):
``--as``, the verticals, ``validate``, the campaigns, MCP and xbow all read the same headers. What
is wrong with their shape is said on stderr by ``announce_identities``, once per command.

This module is low-level: it imports the tool contract from ``tools.base``, the guard's types from
``bughunter.security``, ``urlsplit``, and, for cookies only, ``httpx`` and ``DefaultCookiePolicy``.
It opens no connection: a lease hands its requests to the ``HttpClient`` it was given. It does NOT
import ``tools.http`` nor any vuln/escalation module at module load: ``close_cookie_jars`` imports
``_ByOrigin`` LOCALLY, and so does ``model_hunt_eyes`` with ``HttpFetch`` / ``HttpProbe``
(``http_fetch`` imports this module, so a module-level import would be circular).
"""

from __future__ import annotations

import base64
import contextlib
import html
import ipaddress
import re
import sys
from bisect import bisect_right
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from http.cookiejar import DefaultCookiePolicy
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, cast
from urllib.parse import unquote, urlsplit

import httpx

from bughunter.security import Decision, ScopeGuard, TestCategory

from .base import Identity, RunCtx, ScopeViolation, SessionStore, Tool, ToolResult

if TYPE_CHECKING:  # pragma: no cover - typing only (no tools.http at module load)
    from .http import HttpClient, HttpResponse

OriginKey = tuple[str, str, int]  # (scheme, host, port) — port ALWAYS explicit (443/80)

# Fixed refusal messages (S4-10b): no label value, no origin value, no secret.
_UNKNOWN_LABEL: Final = "--as: unknown identity label (not declared in accounts.json 'identities')"
_NO_DECLARATION: Final = (
    "--as: this identity declares no origin in accounts.json 'model_hunt_identities'"
)
_BAD_ORIGIN: Final = "--as: a declared 'model_hunt_identities' origin is not an http(s) URL"
# Printed after a count of declared origins the scope left out (PLAN §BH82.2): fixed too.
_PATH_HINT: Final = (
    "hint: when the scope covers only a path, a bare origin is out of scope: "
    "declare the path, e.g. https://host:port/path/")


class IdentityOptInError(ValueError):
    """Opt-in ``--as`` unusable (unknown label, no declared origin, malformed origin). Its message
    is FIXED, carries no value nor secret (S4-10b); the CLI maps it to exit 2."""


def _origin_key(url: str) -> OriginKey | None:
    """``(scheme, host, port)`` of an ``http(s)`` ``url`` — scheme and effective port included
    (443/80 default), host lowercased, IPv6 reduced to its canonical form (mirror of
    ``http._ByOrigin`` / ``http._origin``). ``None`` when ``url`` is not a well-formed ``http(s)``
    URL, or holds an ASCII control character ANYWHERE (fail-closed, PLAN §BH73.11).
    The path/query/fragment/userinfo never enter the key (the scope decides the path
    separately, PLAN §BH73.3(4))."""
    # On the RAW string, before ``urlsplit``: it silently drops tab/LF/CR (and leading C0), so
    # the key would be the one of ANOTHER string than ``url``.
    if any(ch < " " or ch == "\x7f" for ch in url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return None
    host = host.lower()
    with contextlib.suppress(ValueError):  # a registered name (not an IP literal) stays as-is
        host = str(ipaddress.ip_address(host))
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _allows(url: str, allowed: frozenset[OriginKey]) -> bool:
    """THE predicate: may an identity whose allowed origins are ``allowed`` go to ``url``? Used by
    ``IdentityCarrier.headers_for`` AND by the gate's leases, by nothing else (PLAN §BH73.13)."""
    return _origin_key(url) in allowed


def _root_url(key: OriginKey) -> str:
    """``scheme://host[:port]/`` of an origin key — the origin ROOT handed to ``covers_url`` for
    the scope decision (PLAN §BH73.2). IPv6 host is bracketed."""
    scheme, host, port = key
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}:{port}/"


def _in_scope(origin: str, key: OriginKey, covers_url: Callable[[str], bool]) -> bool:
    """Is the declared ``origin`` in scope? Its root, or its own path when the scope covers only
    part of the origin (``https://h/app/``). The scope still judges the path of each request."""
    root = _root_url(key)
    return covers_url(root) or covers_url(root[:-1] + urlsplit(origin).path)


def _cookie_name(pair: str) -> str:
    """The name in one ``name=value`` pair of a ``Cookie`` header (case-sensitive)."""
    return pair.partition("=")[0].strip()


MASKED: Final = "<REDACTED:identity>"
MASK_MIN: Final = 8  # a shorter value is not masked: it would blank ordinary words of the page
SHOWN_MAX: Final = 320 * 1024  # bytes of a body kept for the model: more than any reader shows
SHOWN_CUT: Final = 64 * 1024  # at most this much of them is given up at the end of a longer body
RECEIVED_MAX: Final = 256  # cookie values remembered PER ORIGIN, the latest: a site may set more
# Headers an identity may set that hold no secret: masking them would only blur the page.
_ORDINARY: Final = re.compile(
    r"accept(-.*)?|cache-control|connection|content-type|dnt|host|origin|pragma|priority|referer|"
    r"sec-.*|te|upgrade-insecure-requests|user-agent|x-requested-with", re.IGNORECASE)
# ONE character of a page in a usual escaping (URL, HTML, JavaScript); a NUL is UTF-16 for ASCII.
_ESCAPED: Final = re.compile(
    r"(?:%[89A-Fa-f][0-9A-Fa-f])+|%[0-7][0-9A-Fa-f]"
    r"|&(?:#[0-9]{1,7};?|#[xX][0-9A-Fa-f]{1,6};?|[A-Za-z]{2,8};)"
    r"|\\u[dD][89abAB][0-9A-Fa-f]{2}\\u[dD][c-fC-F][0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}|\\x[0-9A-Fa-f]{2}|\\[^\w\s]|\\[nrt]|\x00+")
_ESCAPED_TIMES: Final = 4  # escapings on top of each other: JSON in HTML in a URL...
_ESCAPED_LENGTH: Final = 32  # more than one character takes in the usual ones


def _unescaped(match: re.Match[str]) -> str:
    text = match[0]
    if text[0] == "\x00":
        return ""
    if text[0] == "%":
        return unquote(text)
    if text[0] == "&":
        return html.unescape(text)
    if len(text) == 12 and text[6] == "\\":  # a surrogate pair: one character
        return chr(0x10000 + ((int(text[2:6], 16) - 0xD800) << 10) + int(text[8:], 16) - 0xDC00)
    if text[1] in "ux":
        code = int(text[2:].strip("{}"), 16)
        return chr(code) if code <= 0x10FFFF else text
    return {"n": "\n", "r": "\r", "t": "\t"}.get(text[1], text[1])


def _lower(text: str) -> str:
    """``text`` in lower case, character for character (a few would become two)."""
    low = text.lower()
    return low if len(low) == len(text) else "".join(
        c.lower() if len(c.lower()) == 1 else c for c in text)


def _found(text: str, values: Iterable[str]) -> Iterator[tuple[int, int]]:
    low = _lower(text)
    for value in values:
        at = low.find(value)
        while at >= 0:
            yield at, at + len(value)
            at = low.find(value, at + len(value))


class _Unescaped:
    """``text`` with one layer of escaping removed, and where each character came from."""

    def __init__(self, text: str) -> None:
        plain: list[str] = []
        self._begins: list[int] = []
        self._pieces: list[tuple[int, int]] = []  # (begin, end) in ``text``; end 0: one for one
        length = last = 0
        for match in (*_ESCAPED.finditer(text), None):
            start = len(text) if match is None else match.start()
            for shown, begin, end in ((text[last:start], last, 0),
                                      ("", 0, 0) if match is None else
                                      (_unescaped(match), start, match.end())):
                if shown:
                    plain.append(shown)
                    self._begins.append(length)
                    self._pieces.append((begin, end))
                    length += len(shown)
            last = start if match is None else match.end()
        self.text = "".join(plain)

    def origin(self, start: int, stop: int) -> tuple[int, int]:
        """The span of the escaped text that ``text[start:stop]`` came from."""
        (begin, _), (_, end) = self._one(start), self._one(stop - 1)
        return begin, end

    def _one(self, index: int) -> tuple[int, int]:
        n = bisect_right(self._begins, index) - 1
        begin, end = self._pieces[n]
        at = begin + index - self._begins[n]
        return (begin, end) if end else (at, at + 1)


def _plain(text: str) -> str:
    for _ in range(_ESCAPED_TIMES):
        text = _ESCAPED.sub(_unescaped, text)
    return text


def _masked(text: str, values: Collection[str]) -> str:
    """``text`` with ``MASKED`` wherever one of ``values`` is written, as it is or with any of its
    characters escaped (``_ESCAPED``), up to ``_ESCAPED_TIMES`` times. The rest does not move."""
    hidden = bytearray(len(text))  # one mark per character: its size owes nothing to the page
    layers: list[_Unescaped] = []
    layer = text
    while True:
        for start, stop in _found(layer, values):
            for one in reversed(layers):
                start, stop = one.origin(start, stop)
            hidden[start:stop] = b"\x01" * (stop - start)
        if len(layers) == _ESCAPED_TIMES or not _ESCAPED.search(layer):
            break
        layers.append(_Unescaped(layer))
        layer = layers[-1].text
    kept, last = [], 0
    while (start := hidden.find(1, last)) >= 0:
        kept += [text[last:start], MASKED]
        last = hidden.find(0, start)
        if last < 0:
            return "".join(kept)
    return "".join([*kept, text[last:]])


def _cookie_value(pair: str) -> str:
    return pair.partition("=")[2].strip().strip('"')


def _header_secrets(headers: Mapping[str, str]) -> set[str]:
    """The values worth hiding in identity ``headers``: each cookie, each word of any other header
    (``Bearer <token>``, ``token="<token>"``), and what a ``Basic`` word stands for."""
    found: set[str] = set()
    for name, value in headers.items():
        if name.lower() == "cookie":
            found |= {_cookie_value(pair) for pair in value.split(";")}
        elif not _ORDINARY.fullmatch(name):
            words = [word for word in re.split(r"[\s,;]+", value) if word]
            found |= {value.strip(), *words, *map(_cookie_value, words)}
            if len(words) == 2 and words[0].lower() == "basic":
                with contextlib.suppress(ValueError):
                    clear = base64.b64decode(words[1]).decode("utf-8")
                    found |= {clear, clear.partition(":")[2]}
    return found


def _written(secret: str) -> set[str]:
    """``secret`` itself, without its escapings, or in base64 as a whole; ready for ``_masked``."""
    forms = {secret, secret.rstrip("="), secret.replace(" ", "+")}
    for _ in range(_ESCAPED_TIMES):
        secret = _ESCAPED.sub(_unescaped, secret)
        forms.add(secret)
    forms |= {f(form.encode("utf-8", "replace")).decode().rstrip("=") for form in tuple(forms)
              for f in (base64.b64encode, base64.urlsafe_b64encode)}
    return {_lower(form) for form in forms if len(form) >= MASK_MIN}


def _forms(secrets: Iterable[str]) -> set[str]:
    return {form for secret in secrets for form in _written(secret)}


@contextlib.contextmanager
def withhold_error_text(when: Callable[[], bool]) -> Iterator[None]:
    """The text of a transport error may quote what the server answered, and so the identity it
    was sent: the same error, with a FIXED text. One raised before any answer is kept."""
    try:
        yield
    except (httpx.TimeoutException, httpx.ConnectError):
        raise
    except httpx.RequestError as exc:
        if not when():
            raise
        raise type(exc)("text withheld: the server had been sent an identity") from None


def close_cookie_jars(http: HttpClient) -> None:
    """Empty and close the cookie jar of EVERY httpx client of ``http``, for good. Idempotent. It
    reads private names of ``tools.http``: one that is gone raises here, before any request."""
    from .http import _ByOrigin

    shared = http._client
    every = ([shared._own, *shared._trusted.values()] if isinstance(shared, _ByOrigin)
             else [shared])
    for client in every:
        # Both are needed: the policy stops new cookies, but httpx copies the jar WITHOUT its
        # policy on each request, so a cookie already there would still be sent.
        client.cookies.clear()
        client.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=()))


@dataclass(frozen=True)
class IdentityCarrier:
    """The SOLE identity (by label) the operator gave the model's free-hunt eyes (``--as
    <label>``), and the EXACT origins where it may be carried (declared in accounts.json
    ``model_hunt_identities``, intersected with the scope). Carries nothing outside ``allowed``.
    The token lives only in a header value, never in an arg nor a trajectory (BH73, PLAN
    §BH73.5). It also keeps the cookies each origin sets, declared or not, and gives them back to
    that exact origin only; they are secrets too, so ``repr`` hides them (PLAN §BH73.12)."""

    identity: Identity | None = None
    allowed: frozenset[OriginKey] = frozenset()
    _jars: dict[OriginKey, httpx.Cookies] = field(
        default_factory=dict, init=False, repr=False, compare=False)
    _received: dict[OriginKey | None, dict[str, None]] = field(  # every cookie value ever set
        default_factory=dict, init=False, repr=False, compare=False)
    _asked: list[str] = field(  # what the model wrote so far, each URL and body, unescaped
        default_factory=list, init=False, repr=False, compare=False)

    @property
    def carries(self) -> bool:
        """An identity AND at least one allowed origin. When false, nothing is isolated: the
        client keeps its own cookies, exactly as without ``--as``."""
        return self.identity is not None and bool(self.allowed)

    def headers_for(self, url: str) -> dict[str, str] | None:
        """The identity headers to set on a request to ``url``, or ``None`` when the origin is
        not in ``allowed`` (the caller then sends EXACTLY as without opt-in). A cross-origin 3xx
        cannot carry the identity: the client follows no redirect, and a fresh request to the
        target is judged here again."""
        if self.identity is None or not _allows(url, self.allowed):
            return None
        return dict(self.identity.headers)

    def close_shared_jar(self, http: HttpClient) -> None:
        """``close_cookie_jars(http)``, only when ``carries``: otherwise no effect."""
        if self.carries:
            close_cookie_jars(http)

    def request_headers(self, url: str) -> dict[str, str] | None:
        """``headers_for(url)``, plus the cookies the EXACT origin of ``url`` has set; ``None``
        when there is nothing to send. A cookie the origin set replaces the identity's cookie of
        the same name: a server that rotates the session refuses the old value."""
        headers = self.headers_for(url)
        key = _origin_key(url)
        jar = None if key is None else self._jars.get(key)
        if jar is None:
            return headers
        try:
            bare = httpx.Request("GET", url)
        except (httpx.InvalidURL, UnicodeError):  # the client refuses this URL itself, as ever
            return headers
        jar.set_cookie_header(bare)  # path, Secure and expiry are the jar's to judge
        harvested = bare.headers.get("cookie")
        if not harvested:
            return headers
        renewed = {_cookie_name(pair) for pair in harvested.split(";")}
        merged: dict[str, str] = {}
        kept: list[str] = []
        for name, value in (headers or {}).items():
            if name.lower() != "cookie":
                merged[name] = value
                continue
            kept += [pair.strip() for pair in value.split(";")
                     if pair.strip() and _cookie_name(pair) not in renewed]
        merged["Cookie"] = "; ".join([*kept, harvested])
        return merged

    def harvest(self, url: str, resp: HttpResponse) -> None:
        """Keep the cookies ``resp`` sets in the jar of the origin of ``url``, and of it alone.
        ``resp`` is not read unless ``carries``."""
        if not self.carries:
            return
        content = (resp.sent.content if resp.sent else None) or b""
        asked = url + "\n" + content.decode("utf-8", "replace")
        self._asked.append(_plain(asked) + "\n" + _plain(asked.replace("+", " ")))
        key = _origin_key(url)
        # Per origin: another one must not make this one's session forgotten, then be sent it.
        received = self._received.setdefault(key, {})
        for value in (_cookie_value(c.partition(";")[0]) for c in resp.set_cookies):
            received.pop(value, None)
            received[value] = None  # the latest last
        for value in list(received)[:-RECEIVED_MAX]:
            del received[value]
        # A non-ASCII cookie is dropped: the client could not send it back (it raises).
        cookies = [("set-cookie", value) for value in resp.set_cookies if value.isascii()]
        if key is None or not cookies:
            return
        self._jars.setdefault(key, httpx.Cookies()).extract_cookies(
            httpx.Response(200, headers=cookies, request=httpx.Request("GET", url)))

    def _secrets(self) -> set[str]:
        """What the model must not read. What it WROTE is no secret to it: a page may keep the
        last search in a cookie, and masking it would hide the model's own marker from it."""
        assert self.identity is not None
        asked = "\n".join(self._asked)
        return _header_secrets(self.identity.headers) | {
            value for received in self._received.values() for value in received
            if len(value) >= MASK_MIN and _plain(value) not in asked}

    def mask(self, text: str) -> str:
        """``text`` without the values of the identity nor of the cookies received (PLAN
        §BH73.14). Unchanged unless ``carries``."""
        if not self.carries:
            return text
        return _masked(text, _forms(self._secrets()))

    def shown(self, resp: HttpResponse) -> HttpResponse:
        """``resp`` as the model may see it: masked BEFORE any cut, which could leave half a value.
        The raw artefact is written from ``resp`` itself. The very same object unless
        ``carries``."""
        if not self.carries:
            return resp
        secrets = self._secrets()
        forms = _forms(secrets)
        headers = {name: _masked(value, forms) for name, value in resp.headers.items()}
        if "content-length" not in {name.lower() for name in headers}:
            headers["Content-Length"] = str(len(resp.body))  # what a reader would count itself
        body = _masked(resp.body[:SHOWN_MAX].decode("utf-8", "surrogateescape"), forms)
        if len(resp.body) > SHOWN_MAX:  # half a value may stand at the very end
            longest = max(map(len, secrets), default=0)
            body = body[:len(body) - min(_ESCAPED_LENGTH * longest, SHOWN_CUT)]
        return replace(
            resp, reason=_masked(resp.reason, forms), headers=headers,
            location=None if resp.location is None else _masked(resp.location, forms),
            body=body.encode("utf-8", "surrogateescape"))

    def quiet(self) -> AbstractContextManager[None]:
        """Around a request of the eyes: see ``withhold_error_text``."""
        return withhold_error_text(lambda: self.carries)


NO_IDENTITY: Final = IdentityCarrier()  # carries nothing => byte-identical to the pre-BH73 build


def resolve_identity_carrier(
    label: str,
    sessions: SessionStore,
    accounts: Mapping[str, object] | None,
    covers_url: Callable[[str], bool],
) -> IdentityCarrier:
    """Resolve ``--as <label>`` into a carrier. ``IdentityOptInError`` (=> exit 2) when the label
    is unknown to ``sessions``, declares no usable origin in
    ``accounts['model_hunt_identities']``, or declares an origin that is not an ``http(s)`` URL.
    A declared origin OUT of scope (``_in_scope``) is DROPPED, not raised: the
    scope ALWAYS wins; a stderr line reports the NUMBER dropped, never a host (PLAN §BH73.2),
    and ``_PATH_HINT`` follows it (PLAN §BH82.2). When every declared origin is dropped, the
    carrier's ``allowed`` is empty and the command continues carrying nothing (byte-identical
    behaviour)."""
    try:
        identity = sessions.get(label)
    except KeyError:
        raise IdentityOptInError(_UNKNOWN_LABEL) from None
    declared: object = None
    if accounts is not None:
        table = accounts.get("model_hunt_identities")
        if isinstance(table, Mapping):
            declared = table.get(label)
    if not isinstance(declared, (list, tuple)) or not declared:
        raise IdentityOptInError(_NO_DECLARATION)
    keys: list[tuple[str, OriginKey]] = []
    for origin in declared:
        if not isinstance(origin, str):
            raise IdentityOptInError(_BAD_ORIGIN)
        key = _origin_key(origin)
        if key is None:
            raise IdentityOptInError(_BAD_ORIGIN)
        keys.append((origin, key))
    allowed: set[OriginKey] = set()
    dropped = 0
    for origin, key in keys:
        if _in_scope(origin, key, covers_url):
            allowed.add(key)
        else:
            dropped += 1  # out of scope: the scope wins, never carried
    if dropped:
        print(
            f"model-hunt identity: {dropped} declared origin(s) out of scope, not carried",
            file=sys.stderr,
        )
        print(_PATH_HINT, file=sys.stderr)
    return IdentityCarrier(identity=identity, allowed=frozenset(allowed))


# --- BH73 (PLAN §BH73.13): the gate every identity-bearing probe goes through -------------------


class IdentityWithheld(ScopeViolation):
    """A LOCAL refusal: nothing was sent with the identity, whose label does not declare the
    origin of the request. Its text is FIXED: no origin, no label, no secret."""

    def __init__(self) -> None:
        super().__init__(Decision(
            False, "IDENTITY_NOT_DECLARED",
            "this identity is not declared for this origin in accounts.json "
            "'model_hunt_identities'; request not sent"))


ProbeFactory = Callable[["HttpClient", SessionStore], Tool]  # the probe's class


class IdentityGate(SessionStore):
    """The store of a runtime: each identity WITH the origins it may be sent to. It is a
    ``SessionStore`` by type only: read directly it gives nothing, so a tool that was not confined
    sends no identity (fail-closed)."""

    def __init__(self, guard: ScopeGuard) -> None:
        super().__init__()
        self._guard = guard
        self._admitted: dict[str, tuple[Identity, frozenset[OriginKey]]] = {}

    def admit(self, identity: Identity, origins: object) -> bool:
        """Replace the identity of this label AND its allowed origins: the well-formed entries of
        ``origins`` (a list or tuple of ``str``) that are in scope. Returns whether one is left.
        A malformed entry is dropped here; ``--as`` keeps refusing it (exit 2)."""
        declared = origins if isinstance(origins, (list, tuple)) else ()
        keys = {o: _origin_key(o) for o in declared if isinstance(o, str)}
        allowed = frozenset(k for o, k in keys.items()
                            if k is not None and _in_scope(o, k, self._guard.covers_url))
        self._admitted[identity.label] = (identity, allowed)
        return bool(allowed)

    def set(self, identity: Identity) -> None:
        """``admit(identity, ())``: with no origin, it is never sent."""
        self.admit(identity, ())

    def get(self, label: str) -> Identity:
        """Always ``KeyError``, known label or not, with a FIXED text."""
        raise KeyError("identities are lent to confined probes only")

    def unusable(self, label: str, url: str) -> str:
        """Why the identity of ``label`` would not travel to ``url``; "" when it would. Pure. One
        of the fixed reasons of PLAN §BH77.2, which quotes nothing (BH77)."""
        if label not in self._admitted:
            return "identity_missing"
        identity, allowed = self._admitted[label]
        # Out of scope is not the identity's fault: the client refuses it in its own words.
        if not _allows(url, allowed) and self._guard.covers_url(url):
            return "identity_withheld"
        return identity.defect

    def confine(self, probe: ProbeFactory, http: HttpClient) -> Tool:
        """The tool ``probe`` makes, with every ``run`` on a NEW probe and a NEW lease: nothing
        a run read or was allowed outlives it, and two simultaneous runs share nothing."""
        return _Confined(self, probe, http)


class _Lease(SessionStore):
    """The identities ONE run has read, and the origins ALL of them may go to."""

    def __init__(self, gate: IdentityGate, http: HttpClient) -> None:
        super().__init__()
        self._gate = gate
        self._http = http
        self._allowed: frozenset[OriginKey] | None = None  # None: no label read yet

    def get(self, label: str) -> Identity:
        try:
            identity, allowed = self._gate._admitted[label]
        except KeyError:
            raise KeyError(f"unknown identity label: {label!r}") from None
        close_cookie_jars(self._http)  # a session cookie must not outlive this judgement
        self._allowed = allowed if self._allowed is None else self._allowed & allowed
        return identity

    def check(self, method: str, url: str, category: TestCategory, mutating: bool) -> None:
        """Return when the request may go as it is; otherwise raise, and nothing of the identity
        is sent. Neither headers nor body are looked at: a derived token, a rebuilt cookie or a
        URL the model turned elsewhere are covered without being recognised."""
        if self._allowed is None or _allows(url, self._allowed):
            return
        guard = self._gate._guard
        if not guard.check_halt().allow or not guard.covers_url(url):
            # Halted or out of scope: the client refuses it in its own words, as it always did
            # (exception, journal). It is shown neither the headers nor the body.
            self._http.request(method, url, category, mutating=mutating)
        elif guard.audit is not None:
            guard.audit.refused(method=method, url=url, category=category, mutating=mutating,
                                reason="IDENTITY_NOT_DECLARED", halt=False)
        raise IdentityWithheld


class _LeasedClient:
    """What a confined probe has for ``HttpClient``: EXACTLY the three names the probes use. Any
    other one is an ``AttributeError``: a way of sending added to ``HttpClient`` later is closed
    to the probes until it is judged here."""

    def __init__(self, http: HttpClient, lease: _Lease) -> None:
        self._own = http
        self._lease = lease

    def request(self, method: str, url: str, category: TestCategory, *,
                headers: dict[str, str] | None = None, mutating: bool = False,
                content: bytes | None = None) -> HttpResponse:
        self._lease.check(method, url, category, mutating)
        with withhold_error_text(lambda: self._lease._allowed is not None):
            return self._own.request(method, url, category, headers=headers, mutating=mutating,
                                     content=content)

    def get(self, url: str, category: TestCategory, *,
            headers: dict[str, str] | None = None) -> HttpResponse:
        return self.request("GET", url, category, headers=headers)

    def quarantine_exempt(self) -> AbstractContextManager[None]:
        return self._own.quarantine_exempt()


class _Confined:
    """A probe rebuilt for each ``run``, on a lease of its own."""

    def __init__(self, gate: IdentityGate, probe: ProbeFactory, http: HttpClient) -> None:
        self._gate = gate
        self._probe = probe
        self._http = http
        shown = self._fresh()
        self.name = shown.name
        self.category = shown.category

    def _fresh(self) -> Tool:
        lease = _Lease(self._gate, self._http)
        return self._probe(cast("HttpClient", _LeasedClient(self._http, lease)), lease)

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        return self._fresh().run(args, guard, ctx)


# --- BH75 (PLAN §BH75.2): the ONE parser of accounts.json 'identities' --------------------------

# What the HTTP client can send, no more, no less (h11): anything else loses the whole request.
_HEADER_NAME: Final = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE: Final = re.compile(r"[^\x00\t-\r ]+(?:[\t ]+[^\x00\t-\r ]+)*")
_LABEL_SHOWN: Final = re.compile(r"[\w.@-](?:[\w.@ -]{0,18}[\w.@-])?")
# Almost never the name of a REQUEST header: the identity is there, but no server reads it.
_UNLIKELY: Final = frozenset({
    "asp.net_sessionid", "authorisation", "bearer", "connect.sid", "cookies", "header",
    "jsessionid", "password", "phpsessid", "set-cookie", "value"})
_COOKIE_PREFIXES: Final = ("__host-", "__secure-")  # RFC 6265bis: the name of a cookie
# Names that hold no session either: fields of a login form, notes on the account, anti-CSRF
# tokens. With ``_ORDINARY`` and ``_UNLIKELY``, that is all: ANY other name may hold one, or an API
# with a header of its own would never conclude (BH77, PLAN §BH77.2).
_SESSIONLESS: Final = frozenset({
    "comment", "csrf-token", "description", "email", "id", "label", "login", "name", "note",
    "pass", "passwd", "pwd", "role", "type", "user", "username", "x-csrf-token", "x-csrftoken",
    "x-xsrf-token"})
# Names that hold nothing but a credential: one dropped is a session lost, whatever else is sent.
_CREDENTIAL: Final = frozenset({
    "api-key", "apikey", "authorization", "cookie", "x-access-token", "x-api-key",
    "x-auth-token"})
# The only KEY names ever printed: a secret typed in the place of a name is not one of them.
_KEYS_SHOWN: Final = _UNLIKELY | {
    "accept", "api-key", "apikey", "authorization", "cookie", "email", "headers", "host", "name",
    "origin", "referer", "role", "session", "token", "type", "user-agent", "username",
    "x-access-token", "x-api-key", "x-auth-token", "x-csrf-token", "x-forwarded-for",
    "x-requested-with", "x-xsrf-token"}
# What the root of the file may hold. Any other object there hints at a lost 'identities'.
_ROOT_KEYS: Final = frozenset({
    "attacker", "victim", "id_map", "identities", "model_hunt_identities", "cmdi", "xss", "sqli",
    "ssti", "open_redirect", "cors", "path_traversal", "nosqli", "jwt", "csrf"})
_NEAR_IDENTITIES: Final = frozenset({"identities", "identity", "identites"})
# BH79 (PLAN §BH79.3): the fields browsers' exports give a cookie, lowercased. Any other is said.
_COOKIE_FIELDS: Final = frozenset({
    "creationtime", "domain", "expirationdate", "expires", "expiry", "firstpartydomain",
    "hostonly", "httponly", "id", "lastaccessed", "maxage", "name", "partitioned",
    "partitionkey", "path", "priority", "sameparty", "samesite", "secure", "session", "size",
    "sourceport", "sourcescheme", "storeid", "url", "value"})
# What goes back as ONE cookie: printable ASCII, no ``;``, no ``=`` in the name, no space around.
_COOKIE_NAME: Final = re.compile(r"[!-:<>-~]+")
_COOKIE_TEXT: Final = re.compile(r"(?:[!-:<-~](?:[ -:<-~]*[!-:<-~])?)?")
_FLAT_COOKIE: Final = 'forme attendue : {"Cookie":"name=value"}'
_LOST: Final = "toute requête portant cette identité échouera"
_JSON_TYPES: Final = {dict: "objet", list: "liste", type(None): "null"}


def _label_shown(label: str, rank: int) -> str:
    return f"'{label}'" if _LABEL_SHOWN.fullmatch(label) else f"n° {rank}"


def _key_shown(key: str, rank: int) -> str:
    return f"'{key}'" if key.isascii() and key.lower() in _KEYS_SHOWN else f"n° {rank}"


def _has_value(name: str, value: str) -> bool:
    if name.lower() != "cookie":
        return bool(value)
    return any(_cookie_value(pair) if "=" in pair else pair.strip() for pair in value.split(";"))


def _improbable(name: str) -> bool:
    return name.lower() in _UNLIKELY or name.lower().startswith(_COOKIE_PREFIXES)


def _holds_session(name: str) -> bool:
    """May a header of this name hold a session? On the name alone: its value is not judged."""
    return not (_ORDINARY.fullmatch(name) or name.lower() in _SESSIONLESS or _improbable(name))


def _loses_session(name: str, value: object) -> bool:
    """Was a credential in this dropped key? Nothing was in ``null`` nor in an empty value."""
    if name.lower() != "headers":
        return bool(value) and name.lower() in _CREDENTIAL
    return isinstance(value, Mapping) and any(
        one and _has_value(str(key), str(one)) and _holds_session(str(key))
        for key, one in value.items())


def _means_identities(accounts: Mapping[str, object]) -> bool:
    """Does a file WITHOUT ``identities`` look like one that wanted it? A hint, not a proof."""
    return "model_hunt_identities" in accounts or any(
        str(key).strip().lower() in _NEAR_IDENTITIES
        or (isinstance(value, Mapping) and key not in _ROOT_KEYS and not str(key).startswith("_"))
        for key, value in accounts.items())


def _is_exported(raw: object) -> bool:
    """Is it a cookie as a browser exports it? ``name`` and ``value``, unless it holds a credential
    header and no ``domain``: those are headers, as before (PLAN §BH79.3)."""
    if not isinstance(raw, Mapping):
        return False
    keys = {str(key).lower() for key in raw}
    return {"name", "value"} <= keys and (
        "domain" in keys or not any(_loses_session(str(key), one) for key, one in raw.items()))


def _reaches(cookie: Mapping[str, object], origin: str) -> bool:
    """Would a browser send ``cookie`` to the declared ``origin``? (PLAN §BH79.4)"""
    key = _origin_key(origin)
    if key is None:
        return False
    scheme, host, _ = key
    domain = str(cookie["domain"]).lower()
    bare = domain.removeprefix(".")
    with contextlib.suppress(ValueError):
        bare = str(ipaddress.ip_address(bare.strip("[]")))
    wide = cookie["hostonly"] is False if "hostonly" in cookie else domain.startswith(".")
    if bare != host and not (wide and "." in bare and host.endswith("." + bare)
                             and not host.rpartition(".")[2].isdigit()):
        return False
    secure = cookie.get("secure")  # compared by identity: 0 is not a "no"
    if scheme != "https" and (not (secure is None or secure is False)
                              or str(cookie["name"]).lower().startswith(_COOKIE_PREFIXES)):
        return False
    path, asked = str(cookie.get("path") or "/"), urlsplit(origin).path or "/"
    return asked == path or asked.startswith(path if path.endswith("/") else path + "/")


def _ranks(ranks: list[int]) -> str:
    return "n° " + ", ".join(map(str, ranks[:10])) + (", …" if len(ranks) > 10 else "")


def _from_export(
    cookies: list[object], declared: object, who: str,
) -> tuple[dict[str, str], list[str], bool]:
    """The ``Cookie`` header the exported ``cookies`` make for EVERY origin ``declared``, what is
    said of it, and whether something that may hold the session was left out."""
    origins = [one for one in declared if isinstance(one, str) and _origin_key(one)] if isinstance(
        declared, (list, tuple)) else []
    pairs: list[str] = []
    unusable: list[int] = []
    foreign: list[int] = []
    extra: list[int] = []
    lost = False
    for rank, one in enumerate(cookies, 1):
        if not isinstance(one, Mapping) or not _is_exported(one):
            unusable.append(rank)
            lost = lost or bool(one)
            continue
        more = {str(k): v for k, v in one.items() if v and str(k).lower() not in _COOKIE_FIELDS}
        known = [(low, v) for k, v in one.items() if (low := str(k).lower()) in _COOKIE_FIELDS]
        cookie = dict(known)
        if more:
            extra.append(rank)
            lost = lost or any(_loses_session(k, v) for k, v in more.items())
        name, value = cookie["name"], cookie["value"]
        if len(cookie) < len(known):  # the same field twice: which one is meant is not ours
            unusable.append(rank)
            lost = True
            continue
        if not (isinstance(name, str) and _COOKIE_NAME.fullmatch(name)
                and isinstance(value, str) and _COOKIE_TEXT.fullmatch(value)
                and isinstance(cookie.get("domain"), str) and cookie["domain"]
                and isinstance(cookie.get("path"), (str, type(None)))):
            unusable.append(rank)
        elif not origins or not all(_reaches(cookie, origin) for origin in origins):
            foreign.append(rank)
        else:
            pairs.append(f"{name}={value}")
            continue
        lost = lost or bool(value)
    notes: list[str] = []
    if pairs:
        notes.append(f"{who} : cookie(s) exporté(s) converti(s) en en-tête Cookie "
                     f"({len(pairs)} sur {len(cookies)})")
    if foreign:
        notes.append(f"{who} : cookie(s) {_ranks(foreign)} exclu(s) : domain, path ou secure ne "
                     "convient pas à toutes les origines que 'model_hunt_identities' déclare pour "
                     "ce label, ou aucune n'y est déclarée ; à retirer du fichier, ou "
                     f"{_FLAT_COOKIE}")
    if unusable:
        notes.append(f"{who} : cookie(s) {_ranks(unusable)} exclu(s) : name, value, domain ou path "
                     f"absent ou inutilisable, ou un champ écrit deux fois ; {_FLAT_COOKIE}")
    if extra:
        notes.append(f"{who} : cookie(s) {_ranks(extra)} : clé(s) en trop ignorée(s), un cookie "
                     "exporté ne porte aucun en-tête")
    return ({"Cookie": "; ".join(pairs)} if pairs else {}), notes, lost


def parse_identities(
    accounts: Mapping[str, object] | None, used: str | None = None,
) -> tuple[list[Identity], list[str]]:
    """Every identity of ``accounts['identities']``, and what is wrong with their shape. Pure;
    never raises on a shape. A header that cannot be sent is KEPT, and said. ``used`` is the label
    of ``--as``. A note holds fixed text, a label and names of ``_KEYS_SHOWN``, or their rank:
    never a value, never another text of the file (PLAN §BH75.3). Cookies exported from a browser
    become one ``Cookie``, made of those valid for every origin of the label (PLAN §BH79)."""
    if not accounts:
        return [], []
    if "identities" not in accounts:
        return [], (["aucune clé 'identities' à la racine, alors que le fichier semble en vouloir "
                     "une : aucune identité chargée"] if _means_identities(accounts) else [])
    table = accounts["identities"]
    if not isinstance(table, Mapping):
        return [], ["'identities' ignoré : un objet {label: {en-tête: valeur}} est attendu"]
    opted = accounts.get("model_hunt_identities")
    found: list[Identity] = []
    notes: list[str] = []
    for rank, (label, raw) in enumerate(table.items(), 1):
        label = str(label)
        who = f"identité {_label_shown(label, rank)}"
        exported = raw if isinstance(raw, list) and any(map(_is_exported, raw)) else None
        if exported is None and not isinstance(raw, Mapping):
            notes.append(f"{who} ignorée : un objet {{en-tête: valeur}} est attendu")
            continue
        if exported is None and set(raw) == {"headers"} and isinstance(raw["headers"], Mapping):
            raw = raw["headers"]
            notes.append(f"{who} : clé 'headers' dépliée (forme dépréciée)")
        left_out = False
        if exported is None and _is_exported(raw):
            exported = [raw]
        if exported is not None:
            raw, said, left_out = _from_export(
                exported, opted.get(label) if isinstance(opted, Mapping) else None, who)
            notes += said
        headers: dict[str, str] = {}
        anonymous = True
        # What decides ``defect`` (PLAN §BH77.2): a header that cannot be sent, a key that held
        # something and is dropped, a session dropped for sure, a header that may hold one.
        unsendable = dropped = able = False
        lost = left_out
        for at, (key, value) in enumerate(raw.items(), 1):
            name = str(key)
            what = f"{who} : clé {_key_shown(name, at)}"
            if name.lower() == "headers":
                notes.append(f"{what} ignorée : elle n'est dépliée que seule, et si sa valeur est "
                             "un objet")
                dropped, lost = dropped or bool(value), lost or _loses_session(name, value)
                continue
            if type(value) in _JSON_TYPES:
                notes.append(f"{what} ignorée : valeur de type {_JSON_TYPES[type(value)]}, une "
                             "chaîne est attendue")
                dropped, lost = dropped or bool(value), lost or _loses_session(name, value)
                continue
            headers[name] = text = str(value)
            # Kept: without it the request would go anonymous, and conclude (PLAN §BH75.4).
            if not _HEADER_NAME.fullmatch(name):
                notes.append(f"{what} : nom d'en-tête invalide, {_LOST}")
                anonymous, unsendable = False, True
            elif text and not (text.isascii() and _HEADER_VALUE.fullmatch(text)):
                notes.append(f"{what} : valeur avec espace ou saut de ligne au bord, caractère de "
                             f"contrôle ou non ASCII, {_LOST}")
                anonymous, unsendable = False, True
            elif _has_value(name, text):
                anonymous = False
                able = able or _holds_session(name)
                if _improbable(name):
                    notes.append(f"{what} : nom d'en-tête improbable, envoyé tel quel ; un cookie "
                                 "va dans 'Cookie', un jeton dans 'Authorization'")
            else:
                notes.append(f"{what} sans valeur")
        if anonymous:
            notes.append(f"{who} ne porte aucun en-tête ; les requêtes seront anonymes"
                         if label == used else
                         f"{who} sans en-tête utilisable : une requête qui la porte est anonyme")
        defect = ("identity_unsendable" if unsendable else
                  "identity_incomplete" if lost or (dropped and not able) else
                  "" if able else "identity_no_session")
        found.append(Identity(label, headers, defect))
    return found, notes


def announce_identities(
    accounts: Mapping[str, object] | None, *, source: Path | None = None, used: str | None = None,
) -> list[Identity]:
    """``parse_identities``, its notes printed on stderr: to be called ONCE per command. ``source``
    is the file ``accounts`` was read from, ``used`` the label of ``--as``."""
    found, notes = parse_identities(accounts, used)
    # a broken link does not exist(), and is no less a file the operator meant to be read
    if not accounts and source is not None and (source.exists() or source.is_symlink()):
        notes.append("fichier illisible, vide, ou qui n'est pas un objet JSON : "
                     "aucune identité chargée")
    for note in notes:
        print(f"accounts.json: {note}", file=sys.stderr)
    return found


def announce_idle_label(
    accounts: Mapping[str, object] | None, used: str | None, *, verticals: bool,
) -> None:
    """For a hunt that does NOT use ``--as``: says so on stderr, and says when ``used`` is not the
    label of a loaded identity. Neither the label nor the file is quoted. ``None``: nothing."""
    if used is None:
        return
    print("note: --as est sans effet quand des verticales sont configurées : chacune porte "
          "l'identité que sa configuration nomme, ou aucune ; la passe automatique est anonyme"
          if verticals else
          "note: --as est sans effet sur le hunt automatique : ses requêtes sont anonymes",
          file=sys.stderr)
    if all(one.label != used for one in parse_identities(accounts)[0]):
        print("note: --as : ce label n'est pas une identité chargée d'accounts.json",
              file=sys.stderr)


def _names_an_origin(declared: object) -> bool:
    """Is there a well-formed ``http(s)`` origin in what a label declares? For a label left with
    none (``IdentityGate.admit``), it is then the scope that dropped it (PLAN §BH82.2)."""
    return isinstance(declared, (list, tuple)) and any(
        isinstance(one, str) and _origin_key(one) for one in declared)


def identity_gate(
    accounts: Mapping[str, object] | None, guard: ScopeGuard, *,
    source: Path | None = None, used: str | None = None,
) -> IdentityGate:
    """Each label of ``accounts['identities']``, admitted with the origins it declares in
    ``accounts['model_hunt_identities']``. When labels are left without a usable origin, ONE
    stderr line gives their NUMBER and the name of the key, never a label nor a host;
    ``_PATH_HINT`` follows when the scope dropped an origin one of them declares."""
    gate = IdentityGate(guard)
    declared = (accounts or {}).get("model_hunt_identities")
    table = declared if isinstance(declared, Mapping) else {}
    stranded = 0
    dropped = False
    for identity in announce_identities(accounts, source=source, used=used):
        origins = table.get(identity.label)
        if not gate.admit(identity, origins):
            stranded += 1
            dropped = dropped or _names_an_origin(origins)
    if stranded:
        print(f"accounts.json: {stranded} identity label(s) without a usable in-scope origin in "
              "'model_hunt_identities': never sent", file=sys.stderr)
    if dropped:
        print(_PATH_HINT, file=sys.stderr)
    return gate


class IdentityNotDeclared(Exception):
    """Stops ``validate``: a re-test that could not be SENT must not retract its draft. Since BH77
    (PLAN §BH77.4) an identity the CONFIGURATION cannot send there marks its draft beforehand;
    this is the net below, for a probe the MODEL turned to an origin not declared. Neither
    ``ValueError`` nor ``RuntimeError``, which ``run_react`` turns into an observation."""


class _Stopping:
    def __init__(self, tool: Tool) -> None:
        self._tool = tool
        self.name = tool.name
        self.category = tool.category

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        try:
            return self._tool.run(args, guard, ctx)
        except IdentityWithheld as exc:
            raise IdentityNotDeclared(exc.decision.detail) from None


def stop_on_withheld(tools: Mapping[str, Tool]) -> dict[str, Tool]:
    """The same tools, whose ``IdentityWithheld`` becomes an ``IdentityNotDeclared``."""
    return {name: _Stopping(tool) for name, tool in tools.items()}


def model_hunt_eyes(
    http: HttpClient,
    probe_inner: Tool,
    carrier: IdentityCarrier,
) -> dict[str, Tool]:
    """The two HTTP eyes of the free-hunt path: ``http_fetch`` and ``http_probe``. When
    ``carrier is NO_IDENTITY`` the returned dict is BYTE-IDENTICAL in behaviour to the pre-BH73
    build: ``probe_inner`` is reused as-is and ``HttpFetch`` carries no identity. Otherwise a
    fresh identity-bearing ``HttpProbe`` replaces ``probe_inner`` and ``HttpFetch`` carries the
    identity. Imports ``HttpFetch`` / ``HttpProbe`` LOCALLY (http_fetch imports this module)."""
    from .recon.http_fetch import HttpFetch
    from .recon.http_probe import HttpProbe

    probe: Tool = probe_inner if carrier is NO_IDENTITY else HttpProbe(http, carrier)
    return {
        "http_probe": HttpFetch.with_evidence_ref(probe),
        "http_fetch": HttpFetch(http, carrier),
    }


# --- BH78 (PLAN §BH78.2): do two identities prove two sessions? ---------------------------------

# Names that do not tell WHO is asking: tracing and network headers; cookies of display, audience,
# load balancing, bot detection and anti-CSRF. With the names ``_holds_session`` refuses, they count
# when nothing else is left.
_BYSTANDER: Final = re.compile(
    r"x-(request|correlation|trace|amzn-trace)-id|traceparent|tracestate|baggage|forwarded|via|"
    r"x-forwarded-(for|host|proto|port|server|scheme|prefix)|x-real-ip|x-bughunter-.*",
    re.IGNORECASE)
_BYSTANDER_COOKIE: Final = re.compile(
    r"_ga(_.*)?|_gid|_gat.*|_gcl_au|_fbp|_hj.*|theme|lang|language|locale|timezone|tz|currency|"
    r"cookie_?consent|awsalb(tg)?(cors)?|__cf_bm|_?(csrf|xsrf)([-_]?token)?|"
    r"(__(host|secure)-)?next-auth\.csrf-token|__requestverificationtoken.*", re.IGNORECASE)
# How a header, or a cookie, says that a token follows. A CLOSED list: the first word of any other
# value belongs to it (``X-User-Name: John Smith``).
_SCHEME: Final = re.compile(r"(bearer|basic|token|jwt|oauth2?|api-?key)\s+", re.IGNORECASE)


def _credentials(headers: Mapping[str, str]) -> frozenset[tuple[str, str]]:
    """The effective identity: every credential ``headers`` carry, as (name, value)."""
    firm: set[tuple[str, str]] = set()
    aside: set[tuple[str, str]] = set()
    for header, text in headers.items():
        if _ORDINARY.fullmatch(header):
            continue
        if header.lower() == "cookie":
            pairs = [pair if "=" in pair else f"={pair}" for pair in text.split(";")]
            parts = [(name := _cookie_name(pair), _cookie_value(pair),
                      _BYSTANDER_COOKIE.fullmatch(name) is not None) for pair in pairs]
        else:
            parts = [(header, text,
                      not _holds_session(header) or _BYSTANDER.fullmatch(header) is not None)]
        for name, value, bystander in parts:
            value = _plain(value).strip().strip('"')
            if scheme := _SCHEME.match(value):
                value = value[scheme.end():].strip('"')
            if value:
                (aside if bystander else firm).add((name.lower(), value))
    return frozenset(firm or aside)


def _held(credential: tuple[str, str], by: frozenset[tuple[str, str]]) -> bool:
    """Is it one of ``by``? A value of ``MASK_MIN`` characters or more is the same one under
    another name, unless ``by`` has this very name for something else: a user whose id is the
    number of a tenant is not that tenant."""
    name, value = credential
    return credential in by or (
        len(value) >= MASK_MIN and name not in {n for n, _ in by} and value in {v for _, v in by})


def attribution_doubt(one: Identity, other: Identity) -> str:
    """Why the two identities do not prove two sessions: ``identity_no_session`` when a side
    carries no credential, ``identity_shared`` unless EACH side has one that the other has not,
    "" when they are distinct. Pure, symmetric, and quotes nothing (PLAN §BH78.2 C)."""
    mine, theirs = _credentials(one.headers), _credentials(other.headers)
    if not mine or not theirs:
        return "identity_no_session"
    return "identity_shared" if (all(_held(c, theirs) for c in mine)
                                 or all(_held(c, mine) for c in theirs)) else ""
