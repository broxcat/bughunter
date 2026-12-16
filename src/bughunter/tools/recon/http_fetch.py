"""http_fetch — the model-path hunter's "eyes".

A BENIGN GET through the scope-guarded client that RETURNS the response body (status +
safe headers + body) to the agent, bounded to ``FETCH_BODY_MAX`` bytes and scrubbed of
secrets. The full, unbounded response is written to disk (the evidence ``emit_finding``
re-reads); only the RENDERED body is bounded + scrubbed. GET-only, no mutation, no armed
payload: the agent crafts its own INERT marker into the URL and reads where it lands and
whether a quote/angle-bracket survives RAW. Implements ``Tool``.

S19-FIX-EVIDENCE-HANDLE (PLAN v1.78.1): the agent only ever sees ``ToolResult.summary``, so the
FIRST summary line is ``evidence_ref: raw/<tool>/<file>`` — a workspace-relative, POSIX handle
of the raw artefact that ``emit_finding`` maps back under ``raw_dir``. It is first so the summary
cap (which keeps the PREFIX) can never cut it. :meth:`HttpFetch.with_evidence_ref` gives the same
handle line to another raw-writing tool (``http_probe``) on the free-hunt path ONLY, without
touching that tool (shared with the MCP surface).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, Tool, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..parsers.http_response import parse_http_response, render_probe_summary
from ..safety import redact_observation_text

# 65536 — bytes of body RENDERED to the model (the raw transcript on disk stays FULL).
FETCH_BODY_MAX: Final = 64 * 1024
# Synthetic tool-origin HEAD line (never a target header), so the timing verifier can re-read it.
ELAPSED_HEADER: Final = "X-Bughunter-Elapsed-Ms"
# Prefix of the agent-visible evidence handle line (FIRST line of the summary).
EVIDENCE_REF_PREFIX: Final = "evidence_ref: "


def evidence_handle(raw_ref: str, raw_dir: Path) -> str:
    """``raw/<tool>/<file>``: the path of ``raw_ref`` relative to the WORKSPACE (``raw_dir`` is
    ``bughunter_<t>/raw``), POSIX separators. Pure (no I/O beyond a ``resolve`` fallback when the
    lexical relation fails). Carries NO target-derived byte: only the tool name and
    ``write_raw``'s timestamp + uuid8 file name. ``ValueError`` if ``raw_ref`` is not under
    ``raw_dir``."""
    ref = Path(raw_ref)
    try:
        rel = ref.relative_to(raw_dir)
    except ValueError:
        rel = ref.resolve().relative_to(raw_dir.resolve())
    return "raw/" + rel.as_posix()


def _with_handle_line(summary: str, handle: str) -> str:
    return f"{EVIDENCE_REF_PREFIX}{handle}\n{summary}"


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
        handle = evidence_handle(raw_ref, ctx.raw_dir)
        # The handle line is added OUTSIDE the body scrub and FIRST, so the cap (prefix-keeping)
        # can never cut it, however large the body.
        summary, truncated = cap_summary(_with_handle_line(rendered, handle), ctx)
        facts["bytes"] = len(resp.body)
        facts["body_truncated"] = truncated_body
        facts["raw_ref"] = raw_ref
        facts["evidence_ref"] = handle
        return ToolResult(
            tool=self.name,
            summary=summary,
            facts=facts,
            raw_ref=raw_ref,
            truncated=truncated or truncated_body,
        )

    @staticmethod
    def with_evidence_ref(inner: Tool) -> EvidenceRefTool:
        """Wrap another raw-writing tool (``http_probe``) so its summary also starts with the
        ``evidence_ref:`` handle line. Free-hunt path ONLY; the wrapped tool is untouched."""
        return EvidenceRefTool(inner)


class EvidenceRefTool:
    """Delegating wrapper: runs ``inner`` unchanged and, when it wrote a raw artefact, prepends
    ``evidence_ref: <handle>`` as the FIRST summary line + ``facts["evidence_ref"]``. Same name,
    same category, same egress (the inner tool's own guarded client): no new request."""

    def __init__(self, inner: Tool) -> None:
        self._inner = inner
        self.name = inner.name
        self.category: TestCategory = inner.category

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        res = self._inner.run(args, guard, ctx)
        if not res.raw_ref:
            return res
        handle = evidence_handle(res.raw_ref, ctx.raw_dir)
        summary, truncated = cap_summary(_with_handle_line(res.summary, handle), ctx)
        return ToolResult(
            tool=res.tool,
            summary=summary,
            facts={**res.facts, "evidence_ref": handle},
            raw_ref=res.raw_ref,
            truncated=res.truncated or truncated,
        )
