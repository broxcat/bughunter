"""Burp proxy history -> in-memory endpoint entries (PLAN §S11.3). Deterministic, zero model.

The ONLY I/O of this module is ``reader.read_page("proxy_history", …)`` (:func:`fetch_history`):
everything else is pure. A history item is untrusted text: it is parsed IN MEMORY (request and
response heads ≤ 64 KiB, request body ≤ 64 KiB for parameter names) and forgotten. What leaves
:func:`normalize_item` is a :class:`BurpEntry`: the method, the canonical URL (no query, no
fragment, no userinfo), parameter NAMES (``{name, in, source: "burp"}``), an ``auth`` BOOLEAN,
the response status and bare response MIME type — NEVER a parameter/cookie/header value, a
cookie or header name, a body, a response text nor a Burp note.

:func:`ingest_items` applies the scope BEFORE anything else (a refused item only contributes
its scrubbed ORIGIN, never its path), then a scrub-equality filter (``SECRET_IN_URL``), then
aggregates by ``(method, url)``. Nothing here writes a file nor builds a client.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal, Protocol
from urllib.parse import parse_qsl, urlsplit

from bughunter.security import ScopeGuard
from bughunter.security.scope import parse_http_url
from bughunter.tools.recon.params import ParamItem, merge_params, query_params
from bughunter.tools.safety import (
    is_sensitive_key,
    redact_observation_text,
    safe_observation_url,
)

from .allowlist import ReadOp
from .client import ToolPage
from .config import BurpLimits, ItemFields

__all__ = [
    "BURP_SOURCE",
    "DROP_KINDS",
    "HTTP_METHODS",
    "MAX_BODY_BYTES",
    "MAX_DROPPED_ORIGINS",
    "MAX_HEAD_BYTES",
    "ORIGIN_MAX_CHARS",
    "BurpEntry",
    "DropKind",
    "FetchResult",
    "HistoryReader",
    "IngestResult",
    "SchemeResolver",
    "canonical_url",
    "fetch_history",
    "ingest_items",
    "normalize_item",
    "scheme_resolver",
    "scope_drop",
    "secret_free",
    "split_items",
]

DropKind = Literal["OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "BAD_METHOD", "NO_SCHEME",
                   "SECRET_IN_URL", "OVERSIZE", "UNPARSEABLE"]
DROP_KINDS: Final[tuple[DropKind, ...]] = (
    "OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "BAD_METHOD", "NO_SCHEME", "SECRET_IN_URL",
    "OVERSIZE", "UNPARSEABLE")
HTTP_METHODS: Final = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
BURP_SOURCE: Final = "burp"
MAX_HEAD_BYTES: Final = 64 * 1024
MAX_BODY_BYTES: Final = 64 * 1024
MAX_DROPPED_ORIGINS: Final = 50
ORIGIN_MAX_CHARS: Final = 200

# (authority "host[:port]" lower-case, path) -> "https" | "http" | None
SchemeResolver = Callable[[str, str], str | None]

_HISTORY_OP: Final[ReadOp] = "proxy_history"
_SCHEMES: Final = ("https", "http")
_DEFAULT_PORT: Final = {"http": 80, "https": 443}
# RFC 3986 pchar + "/", ≤ 256 characters (§S3.6): the raw path of a canonical URL.
_PATH_RE: Final = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,255}")
_HOST_RE: Final = re.compile(r"[a-z0-9_.-]{1,253}")
_AUTHORITY_RE: Final = re.compile(r"([a-z0-9_.-]{1,254})(?::([0-9]{1,5}))?")
_MIME_RE: Final = re.compile(r"[a-z0-9!#$&^_.+-]{1,50}/[a-z0-9!#$&^_.+-]{1,50}")
_STATUS_RE: Final = re.compile(r"HTTP/[0-9](?:\.[0-9])? ([0-9]{3})(?![0-9])")
_ABSOLUTE_RE: Final = re.compile(r"[hH][tT][tT][pP][sS]?://")
_JSON_WS: Final = re.compile(r"[ \t\n\r]*")
_FORM_MIME: Final = "application/x-www-form-urlencoded"
_JSON_MIME: Final = "application/json"


class HistoryReader(Protocol):
    def read_page(self, op: ReadOp, *, offset: int, count: int) -> ToolPage: ...


@dataclass(frozen=True)
class BurpEntry:
    """One normalised history item — memory only, never serialised as such."""

    method: str  # ∈ HTTP_METHODS
    url: str  # canonical_url
    host: str  # lower-case, no port
    path: str  # raw path ("" => "/")
    params: tuple[ParamItem, ...]  # merge_params, source "burp" only (path-id added by core)
    auth: bool
    status: int | None  # 100..599
    content_type: str  # bare MIME of the RESPONSE or ""


@dataclass(frozen=True)
class FetchResult:
    items: tuple[Mapping[str, Any], ...]
    drops: Mapping[str, int]  # UNPARSEABLE / OVERSIZE of the split (non-zero only)
    fetched: int  # len(items) + sum(drops)
    truncated: bool
    refused: bool  # a page flagged is_error => items=(), drops={}, fetched=0 (all or nothing)


@dataclass(frozen=True)
class IngestResult:
    entries: tuple[BurpEntry, ...]  # aggregated by (method, url), sorted (url, method)
    drops: Mapping[str, int]  # EVERY key of DROP_KINDS (0 included), fetch drops included
    dropped_origins: tuple[tuple[str, str], ...]  # (scrubbed origin, reason), first seen, ≤ 50
    fetched: int
    truncated: bool


# --------------------------------------------------------------------------- canonical URL


@dataclass(frozen=True)
class _Canon:
    url: str
    scheme: str
    host: str
    port: int | None  # None for the scheme's default port
    path: str


def _canonical(url: str) -> _Canon | None:
    parsed = parse_http_url(url)
    if parsed is None:
        return None
    try:
        netloc = urlsplit(url).netloc
    except ValueError:  # pragma: no cover - parse_http_url already split it
        return None
    if "@" in netloc or "[" in netloc or ":" in parsed.hostname:  # userinfo / IPv6 literal
        return None
    host = parsed.hostname.rstrip(".")
    if _HOST_RE.fullmatch(host) is None:
        return None
    path = parsed.path or "/"
    if _PATH_RE.fullmatch(path) is None:
        return None
    port = None if parsed.port in (None, _DEFAULT_PORT[parsed.scheme]) else parsed.port
    authority = host if port is None else f"{host}:{port}"
    return _Canon(url=f"{parsed.scheme}://{authority}{path}", scheme=parsed.scheme, host=host,
                  port=port, path=path)


def canonical_url(url: str) -> str | None:
    """``scheme://host[:port]`` (lower-case, default port and trailing dot removed) + the RAW
    path (``""`` => ``/``); query and fragment dropped. ``None`` for a non-http(s) URL, a
    userinfo, an IPv6 literal or a path outside ``^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,255}$``.
    The same key on both sides of the ledger merge."""
    if not isinstance(url, str):
        return None
    canon = _canonical(url)
    return None if canon is None else canon.url


# --------------------------------------------------------------------------- fetch


_Element = Mapping[str, Any] | DropKind


def _serialized_bytes(item: Mapping[str, Any]) -> int:
    text = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
    return len(text.encode("utf-8", "surrogatepass"))


def _one(value: Any, max_item_bytes: int) -> _Element:
    if not isinstance(value, dict):
        return "UNPARSEABLE"
    try:
        size = _serialized_bytes(value)
    except (ValueError, TypeError, RecursionError):
        return "UNPARSEABLE"
    return "OVERSIZE" if size > max_item_bytes else value


def _elements(page: ToolPage, max_item_bytes: int) -> list[_Element]:
    """Items and drops of ``page`` IN ORDER: repeated ``raw_decode`` per text block; an object
    is one item, a list contributes its objects; a non-object, a non-JSON rest or a
    ``RecursionError`` is ``UNPARSEABLE`` (the rest of that block is dropped as ONE element)."""
    decoder = json.JSONDecoder()
    out: list[_Element] = []
    for text in page.texts:
        pos, end = 0, len(text)
        while True:
            match = _JSON_WS.match(text, pos)
            pos = match.end() if match is not None else pos
            if pos >= end:
                break
            try:
                value, pos = decoder.raw_decode(text, pos)
            except (ValueError, RecursionError):
                out.append("UNPARSEABLE")
                break
            values = value if isinstance(value, list) else [value]
            out.extend(_one(v, max_item_bytes) for v in values)
    return out


def _partition(elements: Iterable[_Element]) -> tuple[list[Mapping[str, Any]], Counter[str]]:
    items: list[Mapping[str, Any]] = []
    drops: Counter[str] = Counter()
    for element in elements:
        if isinstance(element, str):
            drops[element] += 1
        else:
            items.append(element)
    return items, drops


def split_items(page: ToolPage, *, max_item_bytes: int,
                ) -> tuple[list[Mapping[str, Any]], Counter[str]]:
    """The JSON objects of ``page`` and the count of what was not one (``UNPARSEABLE``) or
    serialises to more than ``max_item_bytes`` UTF-8 bytes (``OVERSIZE``)."""
    return _partition(_elements(page, max_item_bytes))


def fetch_history(reader: HistoryReader, limits: BurpLimits) -> FetchResult:
    """Bounded, all-or-nothing read of the proxy history: offsets ``0, page_size, …`` with
    ``count=page_size``; stops on a page of fewer than ``page_size`` elements (objects + drops);
    a cumulated count ≥ ``max_items`` is cut there (``truncated``); ``max_pages`` reached on a
    full page => ``truncated``. A page flagged ``is_error`` => ``refused`` and NOTHING kept.
    Any :class:`~.errors.BurpError` of the reader propagates unchanged."""
    elements: list[_Element] = []
    truncated = False
    for index in range(limits.max_pages):
        page = reader.read_page(_HISTORY_OP, offset=index * limits.page_size,
                                count=limits.page_size)
        if page.is_error:
            return FetchResult(items=(), drops={}, fetched=0, truncated=False, refused=True)
        got = _elements(page, limits.max_item_bytes)
        elements.extend(got)
        if len(elements) >= limits.max_items:
            del elements[limits.max_items:]
            truncated = True
            break
        if len(got) < limits.page_size:
            break
    else:
        truncated = True
    items, drops = _partition(elements)
    return FetchResult(items=tuple(items),
                       drops={k: drops[k] for k in DROP_KINDS if drops[k]},
                       fetched=len(elements), truncated=truncated, refused=False)


# --------------------------------------------------------------------------- normalisation


def scheme_resolver(guard: ScopeGuard) -> SchemeResolver:
    """``(authority, path) ->`` the UNIQUE scheme ``s ∈ ("https", "http")`` such that
    ``guard.covers_url(f"{s}://{authority}{path}")``; none or both => ``None``. Never guessed
    from a port nor a header."""

    def resolve(authority: str, path: str) -> str | None:
        hits = [s for s in _SCHEMES if guard.covers_url(f"{s}://{authority}{path}")]
        return hits[0] if len(hits) == 1 else None

    return resolve


def _utf8_len_over(text: str, cap: int) -> bool:
    return len(text) > cap or len(text.encode("utf-8", "surrogatepass")) > cap


def _split_message(text: str) -> tuple[str, str] | None:
    """``(head, body)`` split at the first ``\\r\\n\\r\\n`` or ``\\n\\n``; ``None`` when the
    head exceeds :data:`MAX_HEAD_BYTES` (only a bounded window is searched)."""
    window = text[:MAX_HEAD_BYTES + 4]
    cuts = [(i, len(sep)) for sep in ("\r\n\r\n", "\n\n") if (i := window.find(sep)) >= 0]
    if cuts:
        at, size = min(cuts)
        head, body = text[:at], text[at + size:]
    else:
        head, body = text, ""
    return None if _utf8_len_over(head, MAX_HEAD_BYTES) else (head, body)


def _parse_head(head: str) -> tuple[str, list[tuple[str, str]]]:
    """Start line + ``(lower-case name, value)`` header pairs (folded/blank lines ignored)."""
    lines = head.split("\n")
    headers: list[tuple[str, str]] = []
    for raw in lines[1:]:
        line = raw.rstrip("\r")
        if not line or line[0] in " \t":
            continue
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip().lower(), value.strip()))
    return lines[0].rstrip("\r"), headers


def _bare_mime(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


def _single(headers: list[tuple[str, str]], name: str,
            norm: Callable[[str], str]) -> str | None:
    """The one normalised value of header ``name``; ``None`` when absent or ambiguous."""
    values = {norm(v) for n, v in headers if n == name}
    return next(iter(values)) if len(values) == 1 else None


def _host_header(value: str) -> tuple[str, int | None] | None:
    match = _AUTHORITY_RE.fullmatch(value.strip().lower())
    if match is None:
        return None
    host = match.group(1).rstrip(".")
    port = int(match.group(2)) if match.group(2) else None
    if not host or (port is not None and port > 65535):
        return None
    return host, port


def _qs_names(query: str) -> list[str]:
    try:
        return [name for name, _value in parse_qsl(query, keep_blank_values=True)]
    except ValueError:
        return []


def _body_names(body: str, mime: str | None) -> tuple[list[str], str]:
    """Top-level parameter NAMES of a request body and their location (§S11.3 (4))."""
    if not body or mime is None or _utf8_len_over(body, MAX_BODY_BYTES):
        return [], "body"
    if mime == _FORM_MIME:
        return _qs_names(body), "form"
    if mime == _JSON_MIME or mime.endswith("+json"):
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return [], "body"
        return ([k for k in data if isinstance(k, str)] if isinstance(data, dict) else []), "body"
    return [], "body"


def _response_meta(response: Any) -> tuple[int | None, str]:
    if not isinstance(response, str):
        return None, ""
    split = _split_message(response)
    if split is None:
        return None, ""
    start, headers = _parse_head(split[0])
    match = _STATUS_RE.match(start)
    code = int(match.group(1)) if match is not None else 0
    mime = _single(headers, "content-type", _bare_mime)
    return (code if 100 <= code <= 599 else None,
            mime if mime is not None and _MIME_RE.fullmatch(mime) else "")


def _normalize(item: Mapping[str, Any], fields: ItemFields,
               resolve_scheme: SchemeResolver | None) -> BurpEntry | DropKind:
    request = item.get(fields.request)
    split = _split_message(request) if isinstance(request, str) else ("", "")
    if split is None:
        return "OVERSIZE"
    start, headers = _parse_head(split[0])
    tokens = start.split()
    # (2) method
    if fields.method is not None:
        raw_method = item.get(fields.method)
        method = raw_method.upper() if isinstance(raw_method, str) else ""
    else:
        method = tokens[0].upper() if tokens else ""
    if method not in HTTP_METHODS:
        return "BAD_METHOD"
    # (3) URL
    target = tokens[1] if len(tokens) > 1 else ""
    hosts = {v.strip().lower() for n, v in headers if n == "host"}
    url_field = item.get(fields.url)
    if isinstance(url_field, str) and _ABSOLUTE_RE.match(url_field):
        source = url_field
    elif _ABSOLUTE_RE.match(target):
        source = target
    elif target.startswith("/") and hosts:
        authority = _host_header(next(iter(hosts))) if len(hosts) == 1 else None
        path = target.split("#", 1)[0].split("?", 1)[0]
        if authority is None or _PATH_RE.fullmatch(path) is None:
            return "BAD_URL"
        host, port = authority
        spelled = host if port is None else f"{host}:{port}"
        scheme = resolve_scheme(spelled, path) if resolve_scheme is not None else None
        if scheme not in _SCHEMES:
            return "NO_SCHEME"
        source = f"{scheme}://{spelled}{target}"
        hosts = set()  # the authority came from Host itself: nothing to cross-check
    else:
        return "BAD_URL"
    canon = _canonical(source)
    if canon is None:
        return "BAD_URL"
    if hosts:  # an absolute URL and a Host header must name the same canonical authority
        claimed = _host_header(next(iter(hosts))) if len(hosts) == 1 else None
        if claimed is None:
            return "BAD_URL"
        port = None if claimed[1] in (None, _DEFAULT_PORT[canon.scheme]) else claimed[1]
        if (claimed[0], port) != (canon.host, canon.port):
            return "BAD_URL"
    # (4) parameter NAMES
    query_names = _qs_names(urlsplit(source).query)
    body_names, where = _body_names(split[1], _single(headers, "content-type", _bare_mime))
    params = merge_params([
        *query_params(source, BURP_SOURCE),
        *({"name": n, "in": where, "source": BURP_SOURCE} for n in body_names),
    ])
    # (5) auth: a boolean, nothing else is kept
    auth = (any(n in ("authorization", "cookie") or is_sensitive_key(n) for n, _ in headers)
            or any(is_sensitive_key(n) for n in (*query_names, *body_names)))
    # (6) response status + bare MIME
    status, content_type = _response_meta(item.get(fields.response))
    return BurpEntry(method=method, url=canon.url, host=canon.host, path=canon.path,
                     params=tuple(params), auth=auth, status=status, content_type=content_type)


def normalize_item(item: Mapping[str, Any], fields: ItemFields, *,
                   resolve_scheme: SchemeResolver | None = None) -> BurpEntry | DropKind:
    """A :class:`BurpEntry` or the reason it is dropped (§S11.3): request head >
    :data:`MAX_HEAD_BYTES` => ``OVERSIZE``; method ∉ :data:`HTTP_METHODS` => ``BAD_METHOD``;
    URL from ``item[fields.url]`` (absolute http(s)), else an absolute-form request target,
    else an origin-form target + ``Host`` through ``resolve_scheme`` (``None`` => ``NO_SCHEME``);
    nothing usable, a Host naming another authority or no canonical form => ``BAD_URL``.
    Anything unexpected in an untrusted item => ``UNPARSEABLE`` (never an exception)."""
    try:
        return _normalize(item, fields, resolve_scheme)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return "UNPARSEABLE"


# --------------------------------------------------------------------------- scope + scrub


def scope_drop(guard: ScopeGuard, url: str) -> Literal["OUT_OF_SCOPE", "EXCLUDED"] | None:
    """``None`` iff ``guard.covers_url(url)``; else ``EXCLUDED`` when the HOST is excluded,
    ``OUT_OF_SCOPE`` otherwise."""
    if guard.covers_url(url):
        return None
    parsed = parse_http_url(url)
    if parsed is not None and guard.check_host(parsed.hostname).reason == "EXCLUDED":
        return "EXCLUDED"
    return "OUT_OF_SCOPE"


def secret_free(entry: BurpEntry) -> bool:
    """Scrub equality, fail closed: neither the URL nor any parameter name is altered by the
    observation scrubbers (a redacted URL would be a fake endpoint, so it is dropped)."""
    url = entry.url
    return (safe_observation_url(url) == url == redact_observation_text(url)
            and all(redact_observation_text(p["name"]) == p["name"] for p in entry.params))


def _scrubbed_origin(url: str) -> str:
    split = urlsplit(url)
    return safe_observation_url(f"{split.scheme}://{split.netloc}")[:ORIGIN_MAX_CHARS]


@dataclass
class _Acc:
    first: BurpEntry
    params: list[ParamItem]
    auth: bool
    status: int | None
    content_type: str


def ingest_items(fetch: FetchResult, fields: ItemFields, guard: ScopeGuard) -> IngestResult:
    """Per item, in history order: normalise -> scope FIRST (a refusal is counted and only its
    scrubbed origin kept) -> scrub equality (``SECRET_IN_URL``) -> aggregation by
    ``(method, url)``: merged params, ``auth`` OR, last status / content type carried."""
    drops: Counter[str] = Counter()
    for kind in DROP_KINDS:
        drops[kind] += fetch.drops.get(kind, 0)
    resolve = scheme_resolver(guard)
    origins: list[tuple[str, str]] = []
    acc: dict[tuple[str, str], _Acc] = {}
    for item in fetch.items:
        entry = normalize_item(item, fields, resolve_scheme=resolve)
        if isinstance(entry, str):
            drops[entry] += 1
            continue
        refusal = scope_drop(guard, entry.url)
        if refusal is not None:
            drops[refusal] += 1
            pair = (_scrubbed_origin(entry.url), refusal)
            if pair not in origins and len(origins) < MAX_DROPPED_ORIGINS:
                origins.append(pair)
            continue
        if not secret_free(entry):
            drops["SECRET_IN_URL"] += 1
            continue
        key = (entry.method, entry.url)
        cur = acc.get(key)
        if cur is None:
            acc[key] = _Acc(entry, list(entry.params), entry.auth, entry.status,
                            entry.content_type)
            continue
        cur.params.extend(entry.params)
        cur.auth = cur.auth or entry.auth
        cur.status = entry.status if entry.status is not None else cur.status
        cur.content_type = entry.content_type or cur.content_type
    entries = sorted(
        (BurpEntry(method=a.first.method, url=a.first.url, host=a.first.host, path=a.first.path,
                   params=tuple(merge_params(a.params)), auth=a.auth, status=a.status,
                   content_type=a.content_type) for a in acc.values()),
        key=lambda e: (e.url, e.method))
    return IngestResult(entries=tuple(entries), drops={k: drops[k] for k in DROP_KINDS},
                        dropped_origins=tuple(origins), fetched=fetch.fetched,
                        truncated=fetch.truncated)
