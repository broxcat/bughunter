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

__all__ = ["is_safe_read_url", "redact_observation_text", "safe_observation_url"]

_JWT_IN_PATH = re.compile(r"eyJ[A-Za-z0-9_-]+\.")
_UUID = re.compile(r"^[0-9a-f-]{36}$", re.IGNORECASE)
_SECRET_PREV_SEGMENT = re.compile(
    r"^(?:token|tokens|secret|password|session|sessions|code|callback)$", re.IGNORECASE
)
_VALID_QUERY_KEY = re.compile(r"^[a-z_][a-z0-9_.\[\]-]{0,63}$", re.IGNORECASE)

_SENSITIVE_KEY = re.compile(
    r"^(?:authorization|proxy-authorization|cookies?|set-cookie|password|secret|token"
    r"|(?:x[-_])?(?:csrf|xsrf)(?:[-_]?token)?|x[-_]api[-_]key|api[_ -]?key|access_token"
    r"|refresh_token|session[_ -]?(?:id|token)|sid|AUTH_SECRET|DATABASE_URL|REDIS_URL"
    r"|CREDENTIALS_ENCRYPTION_KEY)$|cipher$",
    re.IGNORECASE,
)

_FLAG_CRED = re.compile(
    r"(--(?:password|passwd|token|api-key|secret|cookie|authorization))"
    r"(?:=|\s+)(?:\"[^\"]*\"|'[^']*'|[^\s]+)",
    re.IGNORECASE,
)
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9_.~+/-]+=*", re.IGNORECASE)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_KV_CRED = re.compile(
    r"\b(?:authorization|proxy-authorization|cookies?|set-cookie|password|secret|token"
    r"|(?:x[-_])?(?:csrf|xsrf)(?:[-_]?token)?|x[-_]api[-_]key|api[_ -]?key|access_token"
    r"|refresh_token|session[_ -]?(?:id|token)|sid)[\"']?\s*[:=]\s*[^\r\n]+",
    re.IGNORECASE,
)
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


def _plain(text: str) -> str:
    text = _FLAG_CRED.sub(r"\1 [REDACTED CREDENTIAL]", text)
    text = _BEARER.sub("[REDACTED BEARER]", text)
    text = _JWT.sub("[REDACTED JWT]", text)
    text = _KV_CRED.sub("[REDACTED CREDENTIAL]", text)
    text = _URL.sub(lambda m: safe_observation_url(m.group(0)), text)
    return text


def _scrub(data: Any, depth: int = 0) -> Any:
    if depth > 16:
        return "[REDACTED NESTED DATA]"
    if isinstance(data, str):
        return _plain(data)
    if isinstance(data, list):
        return [_scrub(item, depth + 1) for item in data]
    if isinstance(data, dict):
        result: dict[Any, Any] = {}
        for key, val in data.items():
            if _SENSITIVE_KEY.search(str(key)):
                result[key] = "[REDACTED CREDENTIAL]"
            else:
                result[key] = _scrub(val, depth + 1)
        return result
    return data


def redact_observation_text(value: str) -> str:
    """Scrub credentials from free text or JSON before it enters a summary/trajectory."""
    try:
        data = json.loads(value)
    except (ValueError, TypeError):
        return _plain(value)
    if isinstance(data, (dict, list)):
        return json.dumps(_scrub(data))
    return _plain(value)
