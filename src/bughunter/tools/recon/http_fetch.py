"""http_fetch — the model-path hunter's "eyes".

A BENIGN GET through the scope-guarded client that RETURNS the response body (status +
safe headers + body) to the agent, bounded to ``FETCH_BODY_MAX`` bytes and scrubbed of
secrets. The full, unbounded response is written to disk (the evidence ``emit_finding``
re-reads); only the RENDERED body is bounded + scrubbed. GET-only, no mutation, no armed
payload: the agent crafts its own INERT marker into the URL and reads where it lands and
whether a quote/angle-bracket survives RAW. Implements ``Tool``.
"""

from __future__ import annotations

from typing import Any, Final

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..parsers.http_response import parse_http_response, render_probe_summary
from ..safety import redact_observation_text

# 65536 — bytes of body RENDERED to the model (the raw transcript on disk stays FULL).
FETCH_BODY_MAX: Final = 64 * 1024
# Synthetic tool-origin HEAD line (never a target header), so the timing verifier can re-read it.
ELAPSED_HEADER: Final = "X-Bughunter-Elapsed-Ms"


def _dump_raw_fetch(resp: HttpResponse) -> bytes:
    """``http_probe`` raw format (head + ``\\r\\n\\r\\n`` + FULL body) with a synthetic
    ``X-Bughunter-Elapsed-Ms`` line inserted into the HEAD so ``emit_finding``'s timing
    verifier can re-read the elapsed time. The body written is COMPLETE (evidence integrity)."""
    head = f"HTTP {resp.status} {resp.reason}\r\n"
    lines = [f"{ELAPSED_HEADER}: {resp.elapsed_ms}"]
    lines += [f"{k}: {v}" for k, v in resp.headers.items()]
    head += "\r\n".join(lines)
    return head.encode("utf-8", errors="replace") + b"\r\n\r\n" + resp.body


class HttpFetch:
    """GET one in-scope URL and RETURN its (bounded, scrubbed) body to the agent."""

    name = "http_fetch"
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard and re-checks each send
        url = args.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("http_fetch requires a non-empty 'url' argument")
        # GET-only, inert: no method/body/payload argument reaches the client (benign by design).
        resp = self._http.get(url, self.category)
        raw_ref = write_raw(ctx, self.name, _dump_raw_fetch(resp), "http")
        facts = parse_http_response(
            status=resp.status,
            reason=resp.reason,
            headers=resp.headers,
            body=resp.body,
            location=resp.location,
        )
        truncated_body = len(resp.body) > FETCH_BODY_MAX
        preview = resp.body[:FETCH_BODY_MAX]
        scrubbed_body = redact_observation_text(preview.decode("utf-8", errors="replace"))
        rendered = render_probe_summary(url, facts) + "\n\nbody:\n" + scrubbed_body
        summary, truncated = cap_summary(rendered, ctx)
        facts["bytes"] = len(resp.body)
        facts["body_truncated"] = truncated_body
        facts["raw_ref"] = raw_ref
        return ToolResult(
            tool=self.name,
            summary=summary,
            facts=facts,
            raw_ref=raw_ref,
            truncated=truncated or truncated_body,
        )
