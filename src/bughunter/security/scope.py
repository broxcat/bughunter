"""Scope parsing / normalisation — Python port of the bughunter-web scope logic.

Ported (rewritten, never copied) from:
  ../bughunter-web/src/lib/bountyProgram.ts  (normalizeFqdn, matchesHost, isExcluded)
  ../bughunter-web/src/lib/scopeAssets.ts    (detectScopeAsset, assetAllowsHost,
                                              assetAllowsUrl)

Everything here is deterministic and side-effect free. No network, no model.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Literal, get_args
from urllib.parse import unquote, unquote_to_bytes, urlsplit

from .policy import TimeWindow, is_valid_user_agent

AssetFormat = Literal[
    "URL", "WILDCARD_DOMAIN", "DOMAIN", "SUBDOMAIN", "HOSTNAME", "IP", "CIDR"
]

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_IPV4_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
_OCTET_RE = re.compile(r"^(0|[1-9]\d{0,2})$")
_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_ESCAPE_RE = re.compile(r"\\([*.])")
_FORBIDDEN_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f\\]")
_AMBIGUOUS_ENCODING_RE = re.compile(r"%2e|%2f|%5c|%25", re.IGNORECASE)
_IPV4_AS_FQDN_RE = re.compile(r"^\d+(\.\d+){3}$")
_MALFORMED_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_DECODED_FORBIDDEN_RE = re.compile(r"[%\\\x00-\x1f\x7f-\x9f]")
_SLASH_RUN_RE = re.compile(r"/{2,}")
# BH68 (PLAN §BH68.3): a bare ``host:port`` rule, an IPv6 address in brackets only. FULLMATCH
# only (``match`` would accept ``h:8443/admin``); ``[0-9]``, not ``\d`` (ASCII digits only).
_HOST_PORT_RE: Final = re.compile(
    r"(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<name>[^\s:/?#@\\\[\]]+)):(?P<port>[0-9]{1,5})")
_DEFAULT_PORTS: Final = {"http": 80, "https": 443}
# BH67 (PLAN §BH67.3): an exclusion written with a BRACKETED IPv6 literal, alone or as a CIDR.
_BRACKETED_NET_RE: Final = re.compile(r"\[([^\[\]/]*:[^\[\]/]*)\](/[0-9]{1,3})?")


class ScopeError(ValueError):
    """Raised when a value cannot be parsed into a valid scope asset."""


@dataclass(frozen=True)
class TlsTrust:
    """How the certificate of ONE https origin is judged, by the operator's choice (BH72, PLAN
    §BH72.13). It authorises nothing: the asset that carries it does, as any other."""

    host: str
    port: int
    kind: Literal["cert", "ca", "insecure"]
    file: str | None = None  # as written; None iff ``insecure``
    certificates: tuple[bytes, ...] = ()  # DER: what ``file`` held when the scope was loaded


@dataclass(frozen=True)
class ScopeAsset:
    """A single authorised scope entry, after deterministic classification (+ T2: the
    scope.json ``type`` / ``value`` of a typed entry; ``None`` for a bare string)."""

    original: str
    normalized: str
    fmt: AssetFormat
    hostname: str | None
    executable: bool
    asset_type: str | None = field(default=None, repr=False)
    value: str | None = field(default=None, repr=False)
    tls: TlsTrust | None = field(default=None, repr=False)  # BH72: None => verified as usual


def _detect_ip(value: str) -> str | None:
    """Return the canonical IP string if ``value`` is an IPv4/IPv6 literal, else None."""
    if _IPV4_RE.match(value):
        parts = value.split(".")
        if all(_OCTET_RE.match(p) and int(p) <= 255 for p in parts):
            return value
        return None
    if ":" in value:
        try:
            return str(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            return None
    return None


def _ip_literal(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address ``value`` denotes as a STRICT literal, else None (S6-3.2 (1)). Never raises.

    IPv4 only in strict dotted-quad (``_detect_ip``'s rule: no hex, integer, short or
    zero-padded forms); IPv6 only without a zone id (``%``) or brackets. The address is built
    by ``ipaddress`` itself, so a trailing newline tolerated by ``$`` is refused (F6).
    """
    try:
        if _IPV4_RE.match(value):
            parts = value.split(".")
            if not all(_OCTET_RE.match(p) and int(p) <= 255 for p in parts):
                return None
            return ipaddress.IPv4Address(value)
        if ":" in value and "%" not in value and "[" not in value and "]" not in value:
            return ipaddress.IPv6Address(value)
    except ValueError:
        return None
    return None


def normalize_fqdn(s: str) -> str:
    """Lowercase, strip a trailing dot, validate labels; reject IP-as-FQDN and URLs.

    Preserves a leading ``*.`` wildcard without expanding it. Rejects anything that
    is not a plain FQDN (scheme/port/path/query/whitespace all rejected).
    """
    host = s.lower().rstrip(".")
    domain = host[2:] if host.startswith("*.") else host
    if (
        len(host) > 253
        or re.search(r"\s", s)
        or "." not in domain
        or _IPV4_AS_FQDN_RE.match(domain)
        or not all(_LABEL_RE.match(label) for label in domain.split("."))
    ):
        raise ScopeError(
            "Enter a FQDN such as api.example.com or *.example.com, "
            "without scheme, port, path, query or spaces"
        )
    return host


def _normalize_url(value: str) -> tuple[str, str]:
    """Validate a scope URL and return (normalized_url, hostname).

    Mirrors scopeAssets.ts: rejects credentials, query, fragment and ambiguous
    percent-encodings in the path.
    """
    path_part = re.split(r"[?#]", value, maxsplit=1)[0]
    if _AMBIGUOUS_ENCODING_RE.search(path_part):
        raise ScopeError("Ambiguous encoded scope path")

    parts = value.split("/")
    authority = parts[2] if len(parts) > 2 else ""
    if any(ord(ch) > 0x7F for ch in authority):
        raise ScopeError("IDN must be supplied in its explicit ASCII/punycode form")

    split = urlsplit(value)
    if (
        split.username
        or split.password
        or split.query
        or split.fragment
        or _AMBIGUOUS_ENCODING_RE.search(split.path)
    ):
        raise ScopeError(
            "Scope URLs must not contain credentials, queries, fragments "
            "or ambiguous encoded paths"
        )
    hostname = split.hostname or ""
    if not hostname:
        raise ScopeError("Scope URL is missing a hostname")
    if not _detect_ip(hostname):
        try:
            normalize_fqdn(hostname)
        except ScopeError:
            # A single-label host (e.g. ``localhost``) is a legitimate URL authority even
            # though it is not an FQDN. Accept it only when it is a well-formed DNS label;
            # a genuinely malformed hostname still raises. The origin lock (scheme+host+
            # port) is unchanged — this only widens what counts as a valid URL hostname.
            if not _LABEL_RE.match(hostname):
                raise

    scheme = split.scheme.lower()
    host = hostname.lower()
    port = f":{split.port}" if split.port is not None else ""
    path = split.path or "/"
    normalized = f"{scheme}://{host}{port}{path}"
    if len(normalized) > 2048:
        raise ScopeError("Normalized URL is too long")
    return normalized, host


def detect_scope_asset(value: str) -> ScopeAsset:
    """Classify a raw scope value into a :class:`ScopeAsset`.

    Rejects whitespace, control chars, backslashes, credentials, queries and
    fragments. Only document escapes of ``*`` and ``.`` are unescaped.
    """
    original = value
    cleaned = _ESCAPE_RE.sub(r"\1", value.strip())
    if not cleaned or len(cleaned) > 2048 or _FORBIDDEN_CHARS_RE.search(cleaned):
        raise ScopeError(
            "Enter one domain, wildcard, HTTP(S) URL, IP or CIDR; "
            "spaces and ambiguous escapes are unsupported"
        )

    hostname: str | None
    fmt: AssetFormat

    if _SCHEME_RE.match(cleaned):
        normalized, hostname = _normalize_url(cleaned)
        fmt = "URL"
    elif "/" in cleaned:
        pieces = cleaned.split("/")
        address = _detect_ip(pieces[0]) if len(pieces) == 2 else None
        if (
            len(pieces) != 2
            or address is None
            or not re.match(r"^\d{1,3}$", pieces[1])
            or int(pieces[1]) > (128 if ":" in address else 32)
        ):
            raise ScopeError("Invalid CIDR")
        normalized = f"{address}/{int(pieces[1])}"
        fmt = "CIDR"
        hostname = None
    elif _detect_ip(cleaned):
        normalized = _detect_ip(cleaned) or cleaned
        fmt = "IP"
        hostname = normalized
    elif "." not in cleaned and _LABEL_RE.match(cleaned):
        normalized = cleaned.lower()
        fmt = "HOSTNAME"
        hostname = normalized
    else:
        normalized = normalize_fqdn(cleaned)
        if normalized.startswith("*."):
            fmt = "WILDCARD_DOMAIN"
            hostname = None
        elif len(normalized.split(".")) > 2:
            fmt = "SUBDOMAIN"
            hostname = normalized
        else:
            fmt = "DOMAIN"
            hostname = normalized

    executable = fmt in ("WILDCARD_DOMAIN", "DOMAIN", "SUBDOMAIN") or (
        fmt == "URL" and hostname is not None and _detect_ip(hostname) is None
    )
    return ScopeAsset(
        original=original,
        normalized=normalized,
        fmt=fmt,
        hostname=hostname,
        executable=executable,
    )


def matches_host(host: str, rule: str) -> bool:
    """Wildcard ``*.`` matches subdomains ONLY (never the apex); else exact match."""
    if rule.startswith("*."):
        suffix = rule[1:]  # ".example.com"
        return host.endswith(suffix) and host != rule[2:]
    return host == rule


def is_excluded(host: str, exclusions: list[str]) -> bool:
    """Deny wins: a host is excluded if any exclusion rule matches it.

    A wildcard host that overlaps an exclusion also counts as excluded. A strict IP literal
    host is also excluded by any IP/CIDR rule containing it (an IPv4-mapped IPv6 host by
    its IPv4 too); a rule that is not a network is skipped by that check (S6-3.2 (5)).
    The verdict on ``host`` as given OR on ``host.lower().rstrip(".")`` (if non-empty): an
    exclusion normalises at least as much as coverage (``normalize_fqdn``) — S6-4.2 (4), F3.
    """
    if _is_excluded_as_is(host, exclusions):
        return True
    folded = host.lower().rstrip(".")
    return bool(folded) and _is_excluded_as_is(folded, exclusions)


def _is_excluded_as_is(host: str, exclusions: list[str]) -> bool:
    """The pre-S6-4 ``is_excluded`` body: ``host`` compared exactly as given. BH67 (PLAN
    §BH67.3): an IPv6 rule may be bracketed, ``[2001:db8::1]`` or ``[2001:db8::]/64``."""
    for rule in exclusions:
        if matches_host(host, rule):
            return True
        if host.startswith("*.") and matches_host(rule, host):
            return True
    address = _ip_literal(host)
    if address is None:
        return False
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    for rule in exclusions:
        bare = _BRACKETED_NET_RE.fullmatch(rule)  # BH67: read as the guard already reads it
        try:
            network = ipaddress.ip_network(
                rule if bare is None else bare[1] + (bare[2] or ""), strict=False)
        except ValueError:
            continue
        if address in network or (mapped is not None and mapped in network):
            return True
    return False


def host_port_rule(rule: str) -> tuple[str, int] | None:
    """The (host, port) an exclusion names, else ``None`` (BH68, PLAN §BH68.2): THE one
    analyser, shared by the guard and the notebook. Never raises.

    Either a bare ``host:port`` (an IPv6 address in brackets only), or a valid http(s) URL with
    an explicit port that is NOT its scheme's default and a path that is empty, ``/`` or
    ``/*``. Every other form (host, wildcard, IP, CIDR, URL without a port or with a real path)
    is not a host:port rule and keeps its own treatment. The host is lower-cased, without
    trailing dot nor brackets, an IPv4-mapped IPv6 (zone dropped) being ITS IPv4; the port is
    1..65535. A URL whose host is a number (last label decimal or ``0x…``) without being a
    strict IP names no host a judged IPv4 URL carries: not a rule either (v1.101.1)."""
    cleaned = _ESCAPE_RE.sub(r"\1", rule.strip())
    host: str | None
    port: int | None
    if _SCHEME_RE.match(cleaned):
        try:
            detect_scope_asset(rule)
            split = urlsplit(cleaned)  # the raw text: the normalised form loses the brackets
            host, port = split.hostname, split.port
        except ValueError:  # ScopeError included
            return None
        if split.path not in ("", "/", "/*") or port == _DEFAULT_PORTS.get(split.scheme):
            return None
    else:
        match = _HOST_PORT_RE.fullmatch(cleaned)
        if match is None:
            return None
        host, port = match["v6"] or match["name"], int(match["port"])
        if match["v6"] is not None and _ip_literal(host) is None:
            return None
    host = (host or "").lower().rstrip(".")
    if not host or port is None or not 1 <= port <= 65535:
        return None
    literal = _ip_literal(host.partition("%")[0])
    if isinstance(literal, ipaddress.IPv6Address) and literal.ipv4_mapped is not None:
        host = str(literal.ipv4_mapped)
    if (_SCHEME_RE.match(cleaned) and _ip_literal(host) is None
            and re.fullmatch(r"[0-9]+|0x[0-9a-f]*", host.rpartition(".")[2])):
        return None
    return host, port


def is_port_excluded(url: str, exclusions: list[str]) -> bool:
    """True iff a host:port rule (:func:`host_port_rule`) names the host of ``url``, compared by
    :func:`is_excluded` unchanged, AND its effective port: the explicit one, else 80 (http) or
    443 (https). The scheme and the path are never judged. Unreadable authority => ``False``
    (the callers refuse such a URL already). Never raises (BH68, PLAN §BH68.3)."""
    try:
        split = urlsplit(url)
        host, port = split.hostname, split.port
    except ValueError:
        return False
    if port is None:
        port = _DEFAULT_PORTS.get(split.scheme)
    if not host or port is None:
        return False
    named = [rule[0] for rule in map(host_port_rule, exclusions)
             if rule is not None and rule[1] == port]
    return is_excluded(host, named)


# --- authorisation predicates (port of assetAllowsHost / assetAllowsUrl) -----


@dataclass(frozen=True)
class _ParsedUrl:
    scheme: str
    username: str
    password: str
    hostname: str
    port: int | None
    path: str
    query: str
    fragment: str


def _origin(split: _ParsedUrl) -> str:
    port = split.port
    if (split.scheme == "http" and port == 80) or (
        split.scheme == "https" and port == 443
    ):
        port = None
    return f"{split.scheme}://{split.hostname}" + (
        f":{port}" if port is not None else ""
    )


def parse_http_url(value: str) -> _ParsedUrl | None:
    """Parse an http(s) URL used at runtime. Returns None when structurally unsafe."""
    if re.search(r"[\\\x00-\x20\x7f]", value):
        return None
    path_part = re.split(r"[?#]", value, maxsplit=1)[0]
    if _AMBIGUOUS_ENCODING_RE.search(path_part):
        return None
    try:
        split = urlsplit(value)
    except ValueError:
        return None
    scheme = split.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    hostname = split.hostname
    if not hostname:
        return None
    try:
        port = split.port
    except ValueError:
        return None
    return _ParsedUrl(
        scheme=scheme,
        username=split.username or "",
        password=split.password or "",
        hostname=hostname.lower(),
        port=port,
        path=split.path or "/",
        query=split.query,
        fragment=split.fragment,
    )


def _asset_url(asset: ScopeAsset) -> _ParsedUrl | None:
    """The URL a ``URL`` asset authorises, parsed for COMPARISON only (BH67, PLAN §BH67.3).

    ``normalized`` holds an IPv6 host without its brackets, hence unreadable: they are put back
    here around ``hostname``, whose exact text is known, never guessed from the string.
    ``normalized`` itself is a recon seed and a campaign key: it must not change. An IPv6 host
    with a zone id authorises nothing."""
    host = asset.hostname
    if host is None or ":" not in host:
        return parse_http_url(asset.normalized)
    scheme, _, rest = asset.normalized.partition("://")
    if _ip_literal(host) is None or not rest.startswith(host):
        return None
    return parse_http_url(f"{scheme}://[{host}]{rest[len(host):]}")


def _same_host(allowed: str, host: str) -> bool:
    """Two spellings of ONE IPv6 address are the same host; anything else is compared as text.
    An IPv4 is never its IPv4-mapped IPv6 (BH67, PLAN §BH67.3)."""
    address = _ip_literal(allowed)
    if isinstance(address, ipaddress.IPv6Address):
        return address == _ip_literal(host)
    return allowed == host


def asset_allows_host(asset: ScopeAsset, hostname: str) -> bool:
    """True if ``asset`` authorises requests to ``hostname``."""
    try:
        host = hostname.lower()
        if asset.fmt == "URL":
            split = _asset_url(asset)
            return split is not None and _same_host(split.hostname, host)
        if asset.fmt in ("DOMAIN", "SUBDOMAIN", "HOSTNAME", "WILDCARD_DOMAIN"):
            normalized_host = host if asset.fmt == "HOSTNAME" else normalize_fqdn(host)
            return matches_host(normalized_host, asset.normalized)
        if asset.fmt in ("IP", "CIDR"):
            return _ip_asset_allows(asset, host)
        return False
    except ScopeError:
        return False


def _ip_asset_allows(asset: ScopeAsset, host: str) -> bool:
    """IP/CIDR membership of a strict IP literal ``host`` (S6-3.2 (2)): canonical equality for
    ``IP``, network membership for ``CIDR``; a zoned CIDR never matches (R1), nor does a
    zoned IP (``host`` cannot carry a zone). Purely syntactic, never resolves DNS."""
    address = _ip_literal(host)
    if address is None:
        return False
    try:
        if asset.fmt == "IP":
            return address == ipaddress.ip_address(asset.normalized)
        if "%" in asset.normalized:
            return False
        return address in ipaddress.ip_network(asset.normalized, strict=False)
    except ValueError:
        return False


def _has_dot_segment(path: str) -> bool:
    """True iff a segment of ``path`` is ``.``/``..`` once unquoted and stripped of its
    ``;`` parameters (``..;``, ``.;x``, ``..%3b``, ``..;jsessionid=x``) — S6-3.2 (6)."""
    return any(unquote(s).split(";", 1)[0] in (".", "..") for s in path.split("/"))


def canonical_path(path: str) -> str | None:
    """THE single path normalisation point (S6-4.2 (1)); None = malformed. Never raises.

    In order: (1) a ``%`` not followed by two hex digits; (2) ONE percent-decoding to bytes
    then strict UTF-8 (overlong, invalid, surrogate, truncated sequences — and a raw lone
    surrogate, F8); (3) a decoded ``%`` (no second decoding), ``\\`` or a C0/DEL/C1 control;
    (4) a ``/`` introduced by decoding; (5) a dot segment (``_has_dot_segment``) — each ⇒
    None. Else the decoded text, every segment cut at its first ``;``, then runs of ``/``
    merged into one; case PRESERVED. A validity gate for coverage, the comparison basis for
    path exclusions only (hyp. 414).
    """
    if _MALFORMED_ESCAPE_RE.search(path):
        return None
    try:
        decoded = unquote_to_bytes(path).decode("utf-8")
    except UnicodeError:
        return None
    if _DECODED_FORBIDDEN_RE.search(decoded):
        return None
    if decoded.count("/") != path.count("/"):
        return None
    if _has_dot_segment(path):
        return None
    cut = "/".join(segment.split(";", 1)[0] for segment in decoded.split("/"))
    return _SLASH_RUN_RE.sub("/", cut)


def asset_allows_url(asset: ScopeAsset, value: str) -> bool:
    """True if ``asset`` authorises the full URL (origin + path-prefix for URL assets)."""
    split = parse_http_url(value)
    if split is None or split.username or split.password:
        return False
    if canonical_path(split.path) is None:  # validity gate only, never the comparison (F6)
        return False
    if not asset_allows_host(asset, split.hostname):
        return False
    if asset.fmt != "URL":
        return True
    allowed = _asset_url(asset)
    if allowed is None:
        return False
    path = allowed.path.rstrip("/")
    # The host is already judged above: its spelling is levelled, scheme and port decide (BH67).
    return _origin(replace(split, hostname=allowed.hostname)) == _origin(allowed) and (
        not path or split.path == path or split.path.startswith(f"{path}/")
    )


# --- scope.json loader -------------------------------------------------------


# Fixed (S9.2(3)): never the offending value.
SCOPE_UA_ERROR: Final = ("scope.json 'user_agent' must be a string of 1 to 256 printable ASCII "
                         "characters")


# T1 (PLAN §T1.2-§T1.4): per-program identity headers. Fixed messages, never the value.
IDENTITY_HEADERS_MAX: Final = 16
IDENTITY_HEADER_NAME_MAX: Final = 64
IDENTITY_HEADER_VALUE_MAX: Final = 256
IDENTITY_DENIED_NAMES: Final[frozenset[str]] = frozenset({
    "user-agent",
    # framing / connection
    "host", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer",
    "expect",
    # credentials
    "cookie", "authorization",
    # per-request (set by the probes / the client; identify() would override them everywhere)
    "origin", "referer", "accept", "accept-encoding", "range",
    # routing / forwarding (rewrite host / path / method server-side, after the scope check)
    "forwarded", "x-real-ip", "x-original-url", "x-rewrite-url", "x-http-method-override",
    "x-http-method", "x-method-override", "x-host",
    # source-IP spoofing (defeats attribution; T1.10)
    "x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip", "x-forwarded",
    "x-original-host",
    # source-IP spoofing, completed (T1.11)
    "client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-cluster-client-ip",
    # hop-by-hop routing (T1.10)
    "via", "max-forwards",
})
# "if-": conditionals forced on every request => 304/412, detection silently broken (T1.10)
IDENTITY_DENIED_PREFIXES: Final[tuple[str, ...]] = (
    "content-", "proxy-", "x-forwarded-", "x-bughunter-", "if-")
IDENTITY_PREFIX_EXCEPTIONS: Final[frozenset[str]] = frozenset({"x-bughunter-researcher"})
# RFC 9110 tchar; FULLMATCH only (never match / ^...$: ``$`` accepts a trailing newline).
_HEADER_TOKEN_RE: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
SCOPE_IDENTITY_ERROR: Final = "scope.json 'identity' must be an object whose only key is 'headers'"
SCOPE_IDENTITY_HEADERS_ERROR: Final = (
    "scope.json 'identity.headers' must be an object of at most 16 headers: each name an RFC 9110 "
    "token of 1 to 64 characters, each value a string of 1 to 256 printable ASCII characters "
    "without leading or trailing space")
SCOPE_IDENTITY_DENIED_ERROR: Final = (
    "scope.json 'identity.headers' must not set User-Agent (use 'user_agent'), a credential, "
    "a framing, routing, forwarding or client-IP header, a conditional If-* header, a "
    "per-request header or a reserved X-Bughunter-* header")
SCOPE_IDENTITY_DUPLICATE_ERROR: Final = (
    "scope.json 'identity.headers' names must be unique, case-insensitively")


# --- T2 (PLAN §T2): typed assets. Fixed messages, never the value. ----------------------
ASSET_TYPES_SCANNABLE: Final[frozenset[str]] = frozenset({"web", "api"})
ASSET_TYPES_NOT_SCANNABLE: Final[frozenset[str]] = frozenset({"mobile-ios", "mobile-android"})
ASSET_VALUES: Final[tuple[str, ...]] = ("critical", "high", "medium", "low")  # highest first
ASSET_TEXT_MAX: Final = 2048
_ASSET_TYPE_RE: Final = re.compile(r"[a-z][a-z0-9-]{0,31}")  # FULLMATCH only
_ASSET_KEYS: Final[frozenset[str]] = frozenset({"asset", "type", "value", "tls"})
DROP_TYPE_NOT_SCANNABLE: Final = "type-not-scannable"
DROP_TYPE_UNKNOWN: Final = "type-unknown"
SCOPE_ASSET_ENTRY_ERROR: Final = "scope.json 'assets' entries must be strings or objects"
SCOPE_ASSET_OBJECT_ERROR: Final = (
    "scope.json 'assets' objects must have the keys 'asset' and 'type', optionally 'value' and "
    "'tls', and nothing else; 'asset' must be a non-blank printable string of at most 2048 "
    "characters")
SCOPE_ASSET_TYPE_ERROR: Final = (
    "scope.json 'assets' object 'type' must be a lower-case token of 1 to 32 characters "
    "(a-z, 0-9, '-', starting with a letter); only 'web' and 'api' are scanned")
SCOPE_ASSET_VALUE_ERROR: Final = (
    "scope.json 'assets' object 'value' must be 'critical', 'high', 'medium' or 'low' when set")
# BH72 (PLAN §BH72.13): fixed messages too, never the value nor the path of the file.
CERTIFICATE_FILE_MAX: Final = 64 * 1024
_PEM_CERTIFICATE_RE: Final = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)
SCOPE_TLS_ERROR: Final = (
    "scope.json 'assets' object 'tls' must be an object with exactly one key: 'cert' or 'ca' (the "
    "path of a PEM file), or 'insecure' (true)")
SCOPE_TLS_ASSET_ERROR: Final = (
    "scope.json 'assets' object 'tls' is only for a 'web' or 'api' asset that is an https:// URL "
    "without wildcard")
SCOPE_TLS_DUPLICATE_ERROR: Final = (
    "scope.json 'assets' must not give 'tls' twice for the same host and port")
SCOPE_TLS_FILE_ERROR: Final = (
    "a certificate file of scope.json 'tls' is absent, unreadable, not a regular file or over "
    "64 KiB")
SCOPE_TLS_KEY_ERROR: Final = (
    "a certificate file of scope.json 'tls' holds a private key: give the certificate alone")
SCOPE_TLS_PEM_ERROR: Final = (
    "a certificate file of scope.json 'tls' must hold valid PEM certificates: exactly one for "
    "'cert', at least one for 'ca'")


@dataclass(frozen=True)
class DroppedAsset:
    """A typed ``scope.json`` asset that is NOT scannable (T2: default-deny by type): kept for
    traceability only, NEVER classified as a host nor passed to :func:`detect_scope_asset`.
    ``asset`` exactly as written; ``reason`` is ``DROP_TYPE_NOT_SCANNABLE`` or
    ``DROP_TYPE_UNKNOWN``."""

    asset: str
    asset_type: str
    value: str | None
    reason: str


@dataclass(frozen=True)
class ScopeIdentity:
    """Per-program attribution headers (T1). ``headers``: (name, value) in scope.json order,
    name casing kept, NEVER empty (an empty block normalises to ``Scope.identity = None``)."""

    headers: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Scope:
    """A loaded ``scope.json``: authorised assets + deny-wins exclusions (+ the program's
    optional authorised hours, S4-2) (+ the workspace's own User-Agent, S9: authoritative
    when set, ``None`` => ``config.toml`` / env / fallback) (+ the program's identity
    headers, T1: ``identity.headers``, ``None`` when absent / ``null`` / empty) (+ the typed
    assets dropped at load, T2: ``dropped``, ``()`` for an all-bare scope)."""

    assets: list[ScopeAsset]
    exclusions: list[str]
    time_windows: tuple[TimeWindow, ...] = ()
    user_agent: str | None = None
    identity: ScopeIdentity | None = None
    dropped: tuple[DroppedAsset, ...] = field(default=(), repr=False)

    def allows_host(self, host: str) -> bool:
        return any(asset_allows_host(a, host) for a in self.assets)

    def allows_url(self, url: str) -> bool:
        return any(asset_allows_url(a, url) for a in self.assets)


def load_scope(path: str | Path) -> Scope:
    """Load and validate ``scope.json`` ({"assets": [...], "exclusions": [...]}, optional
    ``time_windows`` and ``user_agent``: absent / ``null`` => ``None``, invalid =>
    ``ScopeError(SCOPE_UA_ERROR)``; optional ``identity`` = {"headers": {name: value}}:
    absent / ``null`` / empty => ``None``, invalid => ``ScopeError``, T1; the certificate files
    of the assets' ``tls`` are read here, once, BH72)."""
    scope = parse_scope(Path(path).read_text(encoding="utf-8"))
    folder = Path(path).parent  # a relative file is next to scope.json, never in the CWD
    return replace(scope, assets=[
        a if a.tls is None or a.tls.file is None else replace(a, tls=replace(
            a.tls, certificates=_read_certificates(folder / a.tls.file, a.tls.kind)))
        for a in scope.assets])


def parse_scope(raw: str) -> Scope:
    """The FULL validation of :func:`load_scope` on a ``scope.json`` text (a candidate is
    checked by it before it is ever written, S9.4(3)). Invalid JSON => ``ValueError``.
    Each ``assets`` entry is a bare string (scanned as before) or an object
    ``{"asset": str, "type": str, "value"?: "critical"|"high"|"medium"|"low", "tls"?: {"cert":
    file} | {"ca": file} | {"insecure": true}}`` (``tls``: BH72, files NOT read here) of which only
    the types ``web`` / ``api`` are scanned, every other type being recorded in ``dropped`` (T2)."""
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ScopeError("scope.json must be a JSON object")
    assets_raw = data.get("assets", [])
    exclusions_raw = data.get("exclusions", [])
    if not isinstance(assets_raw, list) or not isinstance(exclusions_raw, list):
        raise ScopeError("scope.json 'assets' and 'exclusions' must be arrays")
    # T2 (PLAN §T2.4): a bare string is scanned as before; an object is typed and ONLY 'web' /
    # 'api' reach Scope.assets: every other type is recorded in Scope.dropped and is NEVER
    # classified as a host (default-deny by type, at load, before recon / admission).
    loaded = [_load_asset_entry(a) for a in assets_raw]
    assets = [a for a in loaded if isinstance(a, ScopeAsset)]
    dropped = tuple(a for a in loaded if isinstance(a, DroppedAsset))
    trusted = [(a.tls.host, a.tls.port) for a in assets if a.tls is not None]
    if len(set(trusted)) != len(trusted):
        raise ScopeError(SCOPE_TLS_DUPLICATE_ERROR)
    exclusions = [str(e) for e in exclusions_raw]
    user_agent = data.get("user_agent")
    if user_agent is not None and not is_valid_user_agent(user_agent):
        raise ScopeError(SCOPE_UA_ERROR)  # FAIL CLOSED, the value never echoed
    identity = _load_identity(data.get("identity"))  # T1: after the UA check, before windows
    return Scope(assets=assets, exclusions=exclusions,
                 time_windows=_load_time_windows(data.get("time_windows", [])),
                 user_agent=user_agent, identity=identity, dropped=dropped)


def _load_asset_entry(raw: object) -> ScopeAsset | DroppedAsset:
    """One ``scope.json`` ``assets`` entry (T2, PLAN §T2.4, order FROZEN). A bare string =>
    :func:`detect_scope_asset` unchanged; an object is FULLY validated (keys, ``asset``,
    ``type``, ``value``) whatever its type, THEN only ``web`` / ``api`` are classified, every
    other type is a :class:`DroppedAsset` (never classified). Fixed messages, never the value."""
    if isinstance(raw, str):
        return detect_scope_asset(raw)
    if not isinstance(raw, dict):
        raise ScopeError(SCOPE_ASSET_ENTRY_ERROR)
    if not {"asset", "type"} <= set(raw) <= _ASSET_KEYS:
        raise ScopeError(SCOPE_ASSET_OBJECT_ERROR)
    asset = raw["asset"]
    if (not isinstance(asset, str) or not asset.strip() or len(asset) > ASSET_TEXT_MAX
            or not asset.isprintable()):
        raise ScopeError(SCOPE_ASSET_OBJECT_ERROR)
    kind = raw["type"]
    if not isinstance(kind, str) or _ASSET_TYPE_RE.fullmatch(kind) is None:
        raise ScopeError(SCOPE_ASSET_TYPE_ERROR)
    value = raw.get("value")
    if value is not None and (not isinstance(value, str) or value not in ASSET_VALUES):
        raise ScopeError(SCOPE_ASSET_VALUE_ERROR)
    if "tls" in raw and kind not in ASSET_TYPES_SCANNABLE:
        raise ScopeError(SCOPE_TLS_ASSET_ERROR)
    if kind in ASSET_TYPES_SCANNABLE:
        found = replace(detect_scope_asset(asset), asset_type=kind, value=value)
        return found if "tls" not in raw else replace(found, tls=_load_tls(raw["tls"], found))
    return DroppedAsset(asset, kind, value,
                        DROP_TYPE_NOT_SCANNABLE if kind in ASSET_TYPES_NOT_SCANNABLE
                        else DROP_TYPE_UNKNOWN)


def _load_tls(raw: object, asset: ScopeAsset) -> TlsTrust:
    """The ``tls`` of one typed asset (BH72, PLAN §BH72.13). Its key present and anything but one
    explicit choice, or an asset that is not ONE https origin => ``ScopeError``: a trust is never
    guessed nor ignored."""
    if not isinstance(raw, dict) or len(raw) != 1:
        raise ScopeError(SCOPE_TLS_ERROR)
    ((kind, given),) = raw.items()
    named = isinstance(given, str) and bool(given.strip()) and given.isprintable()
    if not (named if kind in ("cert", "ca") else kind == "insecure" and given is True):
        raise ScopeError(SCOPE_TLS_ERROR)
    url = _asset_url(asset) if asset.fmt == "URL" else None
    # httpcore connects to 443 when it is given port 0: not the origin the operator wrote
    if url is None or url.scheme != "https" or "*" in url.hostname or url.port == 0:
        raise ScopeError(SCOPE_TLS_ASSET_ERROR)
    host = str(_ip_literal(url.hostname) or url.hostname)  # one text per IPv6 address
    port = 443 if url.port is None else url.port
    if given is True:
        return TlsTrust(host, port, "insecure")
    return TlsTrust(host, port, "cert" if kind == "cert" else "ca", given)


def _read_certificates(path: Path, kind: str) -> tuple[bytes, ...]:
    """The certificates (DER) of the PEM file ``path``: exactly one for ``cert``, at least one
    for ``ca``; anything else, or a private key => ``ScopeError`` (BH72)."""
    try:
        if not path.is_file() or path.stat().st_size > CERTIFICATE_FILE_MAX:
            raise ScopeError(SCOPE_TLS_FILE_ERROR)
        data = path.read_bytes()
    except OSError:
        raise ScopeError(SCOPE_TLS_FILE_ERROR) from None
    if b"PRIVATE KEY" in data:
        raise ScopeError(SCOPE_TLS_KEY_ERROR)
    try:
        found = tuple(ssl.PEM_cert_to_DER_cert(pem)
                      for pem in _PEM_CERTIFICATE_RE.findall(data.decode("latin-1")))
        for der in found:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=der)
    except (ValueError, ssl.SSLError):
        raise ScopeError(SCOPE_TLS_PEM_ERROR) from None
    if not found or (kind == "cert" and len(found) != 1):
        raise ScopeError(SCOPE_TLS_PEM_ERROR)
    return found


_WINDOW_KEYS = frozenset({"start", "end", "tz"})


def _load_time_windows(raw: Any) -> tuple[TimeWindow, ...]:
    """``"time_windows": [{"start": "HH:MM", "end": "HH:MM", "tz": "<IANA>"}, …]`` (S4-2,
    optional; ``[]`` = no restriction). Anything else — another type, a missing or unknown
    key, a bad ``HH:MM``, an unknown zone — is a ``ScopeError`` (fail closed, Q11)."""
    if not isinstance(raw, list):
        raise ScopeError("scope.json 'time_windows' must be an array")
    windows: list[TimeWindow] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict) or set(entry) != _WINDOW_KEYS:
            raise ScopeError(f"scope.json time_windows[{i}] must be an object with exactly "
                             "the keys start, end, tz")
        try:
            windows.append(TimeWindow(entry["start"], entry["end"], entry["tz"]))
        except ValueError as exc:
            raise ScopeError(f"scope.json time_windows[{i}]: {exc}") from None
    return tuple(windows)


def _identity_name_ok(name: object) -> bool:
    """An RFC 9110 token of 1..64 characters. CR / LF / NUL are refused EXPLICITLY
    (anti header-splitting, redundant with the token by design); ``fullmatch`` only — a
    ``$`` anchor would accept a trailing newline."""
    return (isinstance(name, str)
            and 1 <= len(name) <= IDENTITY_HEADER_NAME_MAX
            and not any(c in name for c in ("\r", "\n", "\x00"))
            and _HEADER_TOKEN_RE.fullmatch(name) is not None)


def _identity_value_ok(value: object) -> bool:
    """A string of 1..256 printable ASCII characters (0x20-0x7E: HTAB, DEL, non-ASCII
    refused), CR / LF / NUL refused EXPLICITLY, no leading or trailing space."""
    return (isinstance(value, str)
            and 1 <= len(value) <= IDENTITY_HEADER_VALUE_MAX
            and not any(c in value for c in ("\r", "\n", "\x00"))
            and all(0x20 <= ord(c) <= 0x7E for c in value)
            and value == value.strip(" "))


def is_valid_identity_value(value: object) -> bool:
    """The ONE header-value rule of T1 (:func:`_identity_value_ok`), public: it also gates
    ``$BUGHUNTER_HUNTER_USERNAME`` in :func:`bughunter.config.build_policy` (PLAN §T1.10(B))."""
    return _identity_value_ok(value)


def _load_identity(raw: Any) -> ScopeIdentity | None:
    """``"identity": {"headers": {"Name": "Value", …}}`` (T1, optional). Absent / ``null`` /
    ``{}`` / ``{"headers": {}}`` => ``None``; anything else invalid => ``ScopeError`` with a
    FIXED message (never the offending name or value), in the order of PLAN §T1.3."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"headers"}:
        raise ScopeError(SCOPE_IDENTITY_ERROR)
    headers = raw.get("headers", {})
    if not isinstance(headers, dict) or len(headers) > IDENTITY_HEADERS_MAX:
        raise ScopeError(SCOPE_IDENTITY_HEADERS_ERROR)
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for name, value in headers.items():
        if not _identity_name_ok(name) or not _identity_value_ok(value):
            raise ScopeError(SCOPE_IDENTITY_HEADERS_ERROR)
        lowered = name.lower()
        if lowered in IDENTITY_DENIED_NAMES or (
                lowered.startswith(IDENTITY_DENIED_PREFIXES)
                and lowered not in IDENTITY_PREFIX_EXCEPTIONS):
            raise ScopeError(SCOPE_IDENTITY_DENIED_ERROR)
        if lowered in seen:
            raise ScopeError(SCOPE_IDENTITY_DUPLICATE_ERROR)
        seen.add(lowered)
        out.append((name, value))
    return ScopeIdentity(headers=tuple(out)) if out else None


ASSET_FORMATS: tuple[str, ...] = get_args(AssetFormat)
