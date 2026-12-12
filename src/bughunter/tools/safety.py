"""Credential scrubbing for observations before they enter context or disk trajectory.

Python rewrite of ../bughunter-web/src/lib/observationSafety.ts (logic ported, code
NOT copied). ``is_safe_read_url`` lives in the security layer (the guard needs it);
we re-export it here so tools have the full trio in one place.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from bughunter.security import is_safe_read_url

__all__ = [
    "is_safe_read_url",
    "is_sensitive_key",
    "redact_args",
    "redact_observation_text",
    "safe_observation_url",
]

_JWT_IN_PATH = re.compile(r"eyJ[A-Za-z0-9_-]+\.")
_UUID = re.compile(r"^[0-9a-f-]{36}$", re.IGNORECASE)
_SECRET_PREV_SEGMENT = re.compile(
    r"^(?:token|tokens|secret|password|session|sessions|code|callback)$", re.IGNORECASE
)
_VALID_QUERY_KEY = re.compile(r"^[a-z_][a-z0-9_.\[\]-]{0,63}$", re.IGNORECASE)

# A key carries a credential if one of its COMPONENTS (split on -_. and camelCase) is
# in this set, or two adjacent components join into one (api_key, private_key).
# So X-Auth-Token, client_secret, apiKey, PHPSESSID, connect.sid all match, while
# author, passenger or sort_key do not.
_SENSITIVE_PARTS = frozenset(
    {
        "auth", "authorization", "bearer", "token", "tokens", "secret", "secrets",
        "password", "passwd", "passphrase", "pwd", "pass", "cookie", "cookies",
        "session", "sessionid", "sessid", "phpsessid", "jsessionid", "sid", "jwt", "otp",
        "totp", "csrf", "xsrf", "credential", "credentials", "signature", "cipher",
        "apikey", "privatekey", "accesskey", "secretkey", "clientsecret",
        "databaseurl", "redisurl",
    }
)
_CREDENTIAL_SUFFIXES = ("token", "secret", "password", "passwd", "passcode")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SPLIT = re.compile(r"[^A-Za-z0-9]+")

# A sensitive key component -> the TYPE label used in a <REDACTED:type> placeholder.
_KIND_BY_PART: dict[str, str] = {
    "auth": "authorization", "authorization": "authorization", "bearer": "authorization",
    "token": "token", "tokens": "token",
    "secret": "secret", "secrets": "secret", "secretkey": "secret", "clientsecret": "secret",
    "cipher": "secret",
    "password": "password", "passwd": "password", "passphrase": "password",
    "pwd": "password", "pass": "password",
    "cookie": "cookie", "cookies": "cookie",
    "session": "session", "sessionid": "session", "sessid": "session",
    "phpsessid": "session", "jsessionid": "session", "sid": "session",
    "jwt": "jwt", "otp": "otp", "totp": "otp",
    "csrf": "csrf", "xsrf": "csrf", "signature": "signature",
    "apikey": "api_key", "privatekey": "key", "accesskey": "key",
    "credential": "credential", "credentials": "credential",
    "databaseurl": "credential", "redisurl": "credential",
}
_SUFFIX_KIND = {
    "token": "token", "secret": "secret", "password": "password",
    "passwd": "password", "passcode": "password",
}


def _sensitive_kind(key: str) -> str | None:
    """The credential TYPE a key denotes (component-wise), or None if it is benign."""
    parts = [p for p in _KEY_SPLIT.split(_CAMEL.sub(r"\1_\2", key).lower()) if p]
    for part in parts:
        if part in _KIND_BY_PART:
            return _KIND_BY_PART[part]
    for part in parts:
        for suffix in _CREDENTIAL_SUFFIXES:
            if part.endswith(suffix):
                return _SUFFIX_KIND[suffix]
    for first, second in zip(parts, parts[1:], strict=False):
        if first + second in _KIND_BY_PART:
            return _KIND_BY_PART[first + second]
    return None


def _is_sensitive_key(key: str) -> bool:
    return _sensitive_kind(key) is not None


def is_sensitive_key(key: str) -> bool:
    """True iff ``key`` (a header, parameter or field NAME) denotes a credential, judged
    component-wise (``X-Api-Key``, ``access_token``, ``csrf``, ``PHPSESSID``…; ``author`` or
    ``sort_key`` are benign). Public form of the scrubber's own key rule (PLAN §S3.1)."""
    return _is_sensitive_key(key)


_FLAG_CRED = re.compile(
    r"(--(?:password|passwd|pass|token|api-key|apikey|secret|cookie|authorization|user)"
    r"|(?<!\S)-u)(?:=|\s++)(?!\[REDACTED[ \]])(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_QUOTED = r"(?:\"(?:[^\"\\]|\\.)*+\"|'(?:[^'\\]|\\.)*+')"
# Header-style credentials whose value runs to the end of the line (or the closing
# quote): Authorization carries scheme + token; Cookie / Set-Cookie carry SEVERAL
# name=value pairs, so redacting only the first one would leak the rest.
# A quoted value ends the match only if it is the WHOLE value: followed by , } ] when
# the key is itself quoted (JSON/dict), by end of line otherwise.
_AUTH_HEADER = re.compile(
    r"\b((?:proxy-)?authorization|set-cookie|cookies?)(?P<kq>[\"'])?(\s*+(?>=>|[:=])\s*+)"
    rf"(?!\[REDACTED[ \]])(?:{_QUOTED}(?(kq)(?=[ \t]*(?:[,}}\]\r\n]|$))|(?=[ \t]*(?:[\r\n]|$)))"
    r"|[^\r\n]+)",
    re.IGNORECASE,
)
# Possessive \s++ everywhere a scheme is followed by its token: no backtracking.
_BEARER = re.compile(r"\bBearer\s++(?!\[REDACTED[ \]])[A-Za-z0-9_.~+/-]+=*", re.IGNORECASE)
# One linear match per line; the auth-parameter check runs in a callback (a lookahead
# rescanning the line at every "Digest" was quadratic on hostile titles).
_DIGEST = re.compile(r"\bDigest\s++(?!\[REDACTED[ \]])[^\r\n]+", re.IGNORECASE)
_DIGEST_PARAMS = re.compile(r"\b(?:username|realm|nonce|response)\s*+=", re.IGNORECASE)
_TOKEN_SCHEME = re.compile(r"\b(Basic|Negotiate|NTLM)\s++([A-Za-z0-9+/]{4,}={0,2})")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
# key<sep>value where key is checked with _is_sensitive_key; only the VALUE is
# replaced (no more eating the rest of the line).
# key<sep> finder. Every key is visited (a harmless key consumes nothing), and only
# for a SENSITIVE key does _value_end decide how far the value goes.
# Separators: key: / key= / key => (PHP, Ruby, Perl); 'key'] = (PHP array index);
# 'key', (PHP define('DB_PASSWORD', '...')). Atomic (?>…) so a second pass cannot
# backtrack "=>" into "=" and eat the ">".
_KV_KEY = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,64})"
    r"((?:[\"']\]?)?\s*+(?>=>|[:=])\s*+|[\"']\s*+,\s*+)"
)
_NEXT_KEY = re.compile(r"\s*[\"']?[A-Za-z0-9_.-]{1,64}[\"']?\s*[:=]")
_MIRROR = {'"': '"', "'": "'", "{": "}", "[": "]", "(": ")"}
_URL = re.compile(r"https?://[^\s<>\"`]+", re.IGNORECASE)


def safe_observation_url(value: str) -> str:
    """Strip credentials/fragments and redact secret-looking path segments and all query values."""
    try:
        split = urlsplit(value)
        if not split.scheme or not split.hostname:
            return "[REDACTED URL]"
        host = split.hostname
        netloc = f"{host}:{split.port}" if split.port else host
        origin = f"{split.scheme}://{netloc}"

        if _JWT_IN_PATH.search(split.path):
            return f"{origin}/[REDACTED]"

        segments = split.path.split("/")
        redacted_segments: list[str] = []
        for i, segment in enumerate(segments):
            prev = segments[i - 1] if i > 0 else ""
            if _SECRET_PREV_SEGMENT.match(prev) or (
                len(segment) > 48 and not _UUID.match(segment)
            ):
                redacted_segments.append("[REDACTED]")
            else:
                redacted_segments.append(segment)
        path = "/".join(redacted_segments)

        parts: list[str] = []
        for key, _val in parse_qsl(split.query, keep_blank_values=True):
            if not _VALID_QUERY_KEY.match(key):
                parts.append("redacted_key=[REDACTED]")
            else:
                parts.append(f"{key}=[REDACTED]")
        query = "&".join(parts)

        return urlunsplit((split.scheme, netloc, path, query, ""))
    except ValueError:
        return "[REDACTED URL]"


def _looks_encoded(token: str) -> bool:
    """A Basic/NTLM credential, not a word like "Basic Settings", "iPhone" or "2024"."""
    if len(token) < 8:
        return False
    return any(c.isdigit() or c in "+/=" for c in token) or (
        any(c.islower() for c in token) and any(c.isupper() for c in token[1:])
    )


def _redact_token_scheme(m: re.Match[str]) -> str:
    if _looks_encoded(m.group(2)):
        return f"[REDACTED_{m.group(1).upper()}]"
    return m.group(0)


def _context_closer(text: str, key_start: int, key_quoted: bool) -> str | None:
    """The character that closes the structure the key sits in, if any.

    ``"password=x"`` -> ``"``; ``{"password": x}`` / ``{password: x}`` -> ``}``;
    ``[token=x]`` -> ``]``; a bare ``password=x`` on a line -> None.
    """
    j = key_start - 1
    if key_quoted and j >= 0 and text[j] in "\"'":
        j -= 1
    while j >= 0 and text[j] in " \t":
        j -= 1
    return _MIRROR.get(text[j]) if j >= 0 else None


_QUOTE_TERMINATORS = " \t\r\n,;&)}]"


def _value_end(text: str, start: int, closer: str | None) -> int:
    """Where a credential value starting at ``start`` ends. Single iterative pass.

    Quoted: backslash escapes and doubled quotes (YAML/SQL ``'it''s'``) stay inside.
    The closing quote ends the value only if a real terminator follows it (space,
    ``,`` ``;`` ``&`` ``)`` ``}`` ``]``, ``closer`` or end of text); a quoted part glued
    to more text (``"abc"tail``) continues as unquoted, so the tail is redacted too.
    Unquoted: values may contain spaces and punctuation (YAML, .properties, generated
    passwords), so run to end of line, or to ``closer`` (the character closing the
    structure the KEY opened, never just any quote/brace); stop at ``&`` ``;`` ``,``
    only when another ``key=``/``key:`` follows (query string, cookie list).
    """
    n = len(text)
    i = start
    quote = text[i] if i < n and text[i] in "\"'" else None
    if quote is not None:
        i += 1
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch in "\r\n":
                return i
            if ch == quote:
                if i + 1 < n and text[i + 1] == quote:  # doubled-quote escape
                    i += 2
                    continue
                if i + 1 >= n or text[i + 1] in _QUOTE_TERMINATORS or text[i + 1] == closer:
                    return i + 1
                quote = None  # glued tail: keep going as unquoted
            i += 1
            continue
        if ch in "\r\n":
            return i
        # A closer ends the value only if a terminator follows it: "Ab)9x" in
        # User(password=Ab)9x, name=…) is one value (Lombok/Kotlin toString).
        if ch == closer and (
            i + 1 >= n or text[i + 1] in _QUOTE_TERMINATORS or text[i + 1] in "\"'"
        ):
            return i
        if ch in "&;," and _NEXT_KEY.match(text, i + 1):
            return i
        i += 1
    return n


def _redact_digest(m: re.Match[str]) -> str:
    return "[REDACTED DIGEST]" if _DIGEST_PARAMS.search(m.group(0)) else m.group(0)


def _redact_auth_header(m: re.Match[str]) -> str:
    return f"{m.group(1)}{m.group('kq') or ''}{m.group(3)}[REDACTED CREDENTIAL]"


def _redact_kvs(text: str) -> str:
    out: list[str] = []
    pos = 0
    for m in _KV_KEY.finditer(text):
        if m.start() < pos or not _is_sensitive_key(m.group(1)):
            continue
        value_start = m.end()
        # Skip values a rule ALREADY redacted ("[REDACTED]" / "[REDACTED …]"), but not
        # the "[REDACTED_JWT]"/"[REDACTED_AWS_KEY]" pre-pass markers: those only cover the
        # start of the value (AKIA…:secret, <jwt>:secret) and the rest must still go.
        if text.startswith("[REDACTED", value_start) and not text.startswith(
            "[REDACTED_", value_start
        ):
            continue
        key_quoted = m.group(2)[:1] in ("\"", "'")
        closer = _context_closer(text, m.start(1), key_quoted)
        value_end = _value_end(text, value_start, closer)
        if value_end == value_start:
            continue
        quote = text[value_start] if text[value_start] in "\"'" else ""
        out.append(text[pos:value_start])
        out.append(f"{quote}[REDACTED]{quote}")
        pos = value_end
    out.append(text[pos:])
    return "".join(out)


def _plain(text: str) -> str:
    # Space-free markers: they run before _URL, and a space would end the URL match and
    # let every later query value / fragment escape URL scrubbing.
    text = _JWT.sub("[REDACTED_JWT]", text)
    text = _AWS_KEY.sub("[REDACTED_AWS_KEY]", text)
    text = _URL.sub(lambda m: safe_observation_url(m.group(0)), text)
    text = _FLAG_CRED.sub(r"\1 [REDACTED CREDENTIAL]", text)
    text = _DIGEST.sub(_redact_digest, text)
    text = _AUTH_HEADER.sub(_redact_auth_header, text)
    # Partial-value markers are space-free ("[REDACTED_…]") like the JWT/AWS ones, so
    # _redact_kvs still redacts whatever follows them (Bearer abc:secret).
    text = _BEARER.sub("[REDACTED_BEARER]", text)
    text = _TOKEN_SCHEME.sub(_redact_token_scheme, text)
    text = _redact_kvs(text)
    return text


def _scrub(data: Any, depth: int = 0) -> Any:
    if depth > 16:
        return "[REDACTED NESTED DATA]"
    if isinstance(data, str):
        return _plain(data)
    if isinstance(data, list):
        # A header given as a [name, value] pair: judge the value by its name.
        if len(data) == 2 and isinstance(data[0], str) and _is_sensitive_key(data[0]):
            return [data[0], "[REDACTED CREDENTIAL]"]
        return [_scrub(item, depth + 1) for item in data]
    if isinstance(data, dict):
        result: dict[Any, Any] = {}
        for key, val in data.items():
            if _is_sensitive_key(str(key)):
                result[key] = "[REDACTED CREDENTIAL]"
            else:
                result[key] = _scrub(val, depth + 1)
        return result
    return data


def _redact_tree(data: Any, depth: int = 0) -> Any:
    if depth > 16:
        return "<REDACTED:nested>"
    if isinstance(data, dict):
        out: dict[Any, Any] = {}
        for key, value in data.items():
            kind = _sensitive_kind(str(key))
            out[key] = f"<REDACTED:{kind}>" if kind else _redact_tree(value, depth + 1)
        return out
    if isinstance(data, list):
        # A [name, value] header pair: judge the value by its name.
        if len(data) == 2 and isinstance(data[0], str):
            kind = _sensitive_kind(data[0])
            if kind:
                return [data[0], f"<REDACTED:{kind}>"]
        return [_redact_tree(item, depth + 1) for item in data]
    if isinstance(data, str):
        # Secondary net on a benign-keyed free-text value: scrubs an embedded secret,
        # leaves bare identifiers (an IDOR id 123->124) untouched.
        return _plain(data)
    return data  # int/float/bool/None kept verbatim: manipulated ids stay in clear


def redact_args(args: dict[str, Any]) -> dict[str, Any]:
    """Field-level scrub of a tool-call's args before they are written to a trajectory.

    PRIMARY: a sensitive key (password, token, cookie, authorization, api_key…) becomes
    a typed placeholder ``<REDACTED:kind>`` at any depth; the structure is preserved for
    fine-tuning. Non-sensitive scalar values are kept verbatim (a manipulated IDOR id
    stays in clear). Non-sensitive STRING values pass through the free-text net as a
    secondary filet. Returns a NEW dict: the caller still executes with the real args.
    """
    scrubbed = _redact_tree(args)
    if not isinstance(scrubbed, dict):  # pragma: no cover - _redact_tree preserves dicts
        raise TypeError("redact_args expects a dict")
    return scrubbed


def redact_observation_text(value: str) -> str:
    """Scrub credentials from free text or JSON before it enters a summary/trajectory."""
    try:
        data = json.loads(value)
    except (ValueError, TypeError, RecursionError):  # e.g. "[" * 100000 from a target
        return _plain(value)
    if isinstance(data, (dict, list)):
        return json.dumps(_scrub(data), ensure_ascii=False)
    return _plain(value)
