"""Deterministic HTTP-response parser. Pure function, no network, no model.

Turns a raw HTTP response into a compact, credential-scrubbed set of facts + a short
summary line. The raw body never appears in the output; only safe, structured fields.
"""

from __future__ import annotations

import re
from typing import Any

from bughunter.tools.safety import redact_observation_text, safe_observation_url

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_MAX_DECODE = 256 * 1024  # never decode more than this for title extraction


def _clean_header(value: str) -> str | None:
    cleaned = redact_observation_text(value).strip()
    return cleaned or None


def _extract_title(body: bytes, content_type: str) -> str | None:
    if "html" not in content_type.lower():
        return None
    text = body[:_MAX_DECODE].decode("utf-8", errors="ignore")
    match = _TITLE.search(text)
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return redact_observation_text(title)[:200] or None


def parse_http_response(
    *,
    status: int,
    reason: str,
    headers: dict[str, str],
    body: bytes,
    location: str | None = None,
) -> dict[str, Any]:
    """Return deterministic, scrubbed facts for an HTTP response."""
    lower = {k.lower(): v for k, v in headers.items()}
    content_type = (lower.get("content-type", "").split(";")[0]).strip()
    declared_len = lower.get("content-length", "")
    content_length = int(declared_len) if declared_len.isdigit() else len(body)
    return {
        "status": status,
        "reason": reason,
        "content_type": content_type or None,
        "content_length": content_length,
        "server": _clean_header(lower.get("server", "")),
        "x_powered_by": _clean_header(lower.get("x-powered-by", "")),
        "has_set_cookie": "set-cookie" in lower,
        "location": safe_observation_url(location) if location else None,
        "title": _extract_title(body, content_type),
    }


def render_probe_summary(url: str, facts: dict[str, Any]) -> str:
    """One compact, human/LLM-readable line-set from parsed facts (already scrubbed)."""
    lines = [f"GET {safe_observation_url(url)} -> {facts['status']} {facts['reason']}"]
    if facts.get("content_type"):
        lines.append(f"content-type: {facts['content_type']} ({facts['content_length']} bytes)")
    if facts.get("server"):
        lines.append(f"server: {facts['server']}")
    if facts.get("x_powered_by"):
        lines.append(f"x-powered-by: {facts['x_powered_by']}")
    if facts.get("title"):
        lines.append(f"title: {facts['title']}")
    if facts.get("has_set_cookie"):
        lines.append("sets a cookie (value redacted)")
    if facts.get("location"):
        lines.append(f"redirects to: {facts['location']} (NOT followed — re-check scope to follow)")
    return redact_observation_text("\n".join(lines))
