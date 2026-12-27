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
from ..identity_carrier import NO_IDENTITY, IdentityCarrier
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

    def __init__(self, http: HttpClient, identity: IdentityCarrier = NO_IDENTITY) -> None:
        self._http = http
        # BH73 (PLAN §BH73.5): NO_IDENTITY by default => byte-identical (the MCP surface, which
        # builds HttpProbe(http) positionally, is unaffected). The carried identity, when any,
        # is decided per-URL by ``request_headers`` at the client call below. The shared client
        # must not keep cookies of its own: it would send them to other origins (PLAN §BH73.12).
        self._identity = identity
        identity.close_shared_jar(http)

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard and re-checks each send
        url = args.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("http_probe requires a non-empty 'url' argument")
        with self._identity.quiet():
            resp = self._http.get(url, self.category, headers=self._identity.request_headers(url))
        self._identity.harvest(url, resp)
        raw_ref = write_raw(ctx, self.name, _dump_raw(resp), "http")
        record_exchange(ctx, raw_ref, resp)
        shown = self._identity.shown(resp)  # BH73 (PLAN §BH73.14): ``resp`` itself without --as
        facts = parse_http_response(
            status=shown.status,
            reason=shown.reason,
            headers=shown.headers,
            body=shown.body,
            location=shown.location,
        )
        summary, truncated = cap_summary(render_probe_summary(url, facts), ctx)
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=raw_ref, truncated=truncated
        )
