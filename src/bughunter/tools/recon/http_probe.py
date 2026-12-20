"""http_probe — a single deterministic recon tool.

GETs an in-scope URL through the scope-guarded client, writes the raw response to
disk, and returns a scrubbed, capped summary + structured facts. Implements ``Tool``.
"""

from __future__ import annotations

from typing import Any

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..parsers.http_response import parse_http_response, render_probe_summary
from ..proof import record_exchange


def _dump_raw(resp: HttpResponse) -> bytes:
    head = f"HTTP {resp.status} {resp.reason}\r\n"
    head += "\r\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    return head.encode("utf-8", errors="replace") + b"\r\n\r\n" + resp.body


class HttpProbe:
    """Fetch one URL and report safe facts about the response."""

    name = "http_probe"
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard and re-checks each send
        url = args.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("http_probe requires a non-empty 'url' argument")
        resp = self._http.get(url, self.category)
        raw_ref = write_raw(ctx, self.name, _dump_raw(resp), "http")
        record_exchange(ctx, raw_ref, resp)
        facts = parse_http_response(
            status=resp.status,
            reason=resp.reason,
            headers=resp.headers,
            body=resp.body,
            location=resp.location,
        )
        summary, truncated = cap_summary(render_probe_summary(url, facts), ctx)
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=raw_ref, truncated=truncated
        )
