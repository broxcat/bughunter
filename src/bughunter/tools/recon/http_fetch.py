"""http_fetch — the model-path hunter's "eyes".

A BENIGN request through the scope-guarded client that RETURNS the response body (status +
safe headers + body) to the agent, bounded to ``FETCH_BODY_MAX`` bytes and scrubbed of
secrets. The full, unbounded response is written to disk (the evidence ``emit_finding``
re-reads); only the RENDERED body is bounded + scrubbed. No armed payload: the agent crafts
its own INERT marker into the URL (GET) or into ONE body field (POST) and reads where it
lands and whether a quote/angle-bracket survives RAW. Implements ``Tool``.

GET (default) is unchanged from v1.78.1 — artefact BYTE-IDENTICAL, no request-metadata head
lines. method=POST (content_type ``form`` = x-www-form-urlencoded or ``json`` =
application/json, PLAN §S19B.3) reaches inputs behind a POST / a JSON API; every POST that is
actually sent passes ``mutating=False`` (benign by construction — a detection probe, not a
declared state change; the guard still applies ``is_safe_read_url`` as it does for GET). A
manifestly mutating POST (login / create / delete / payment) is REFUSED WITHOUT a network call
and flagged for human review via ``facts`` only; this module stays autonomous (it never maps a
refusal to a reason code — the CLI does that). The POST artefact carries synthetic
``X-Bughunter-Req-*`` head lines (ASCII JSON, CRLF-free) so the pure verifier can prove the
differential is attributable to the single injected field.

S19-FIX-EVIDENCE-HANDLE (PLAN v1.78.1): the agent only ever sees ``ToolResult.summary``, so the
FIRST summary line is ``evidence_ref: raw/<tool>/<file>`` — a workspace-relative, POSIX handle
of the raw artefact that ``emit_finding`` maps back under ``raw_dir``. It is first so the summary
cap (which keeps the PREFIX) can never cut it. :meth:`HttpFetch.with_evidence_ref` gives the same
handle line to another raw-writing tool (``http_probe``) on the free-hunt path ONLY, without
touching that tool (shared with the MCP surface).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qsl, urlencode, urlsplit

from bughunter.security import ScopeGuard, is_safe_read_url
from bughunter.security.policy import TestCategory

from ..base import RunCtx, Tool, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..identity_carrier import NO_IDENTITY, IdentityCarrier
from ..parsers.http_response import parse_http_response, render_probe_summary
from ..proof import record_exchange
from ..safety import redact_observation_text

# 65536 — bytes of body RENDERED to the model (the raw transcript on disk stays FULL).
FETCH_BODY_MAX: Final = 64 * 1024
# Synthetic tool-origin HEAD line (never a target header), so the timing verifier can re-read it.
ELAPSED_HEADER: Final = "X-Bughunter-Elapsed-Ms"
# Prefix of the agent-visible evidence handle line (FIRST line of the summary).
EVIDENCE_REF_PREFIX: Final = "evidence_ref: "

# --- POST request-metadata (shared contract with finding_verifier; PLAN §S19B.3) ------------
# Synthetic tool-origin head lines written ONLY for a POST artefact (never a target header).
# The pure verifier re-reads these to prove attributability; the names MUST match its reader.
REQ_METHOD_HEADER: Final = "X-Bughunter-Req-Method"
REQ_CTYPE_HEADER: Final = "X-Bughunter-Req-Content-Type"
REQ_INPUTS_HEADER: Final = "X-Bughunter-Req-Inputs"
REQ_INPUTS_MAX: Final = 4096  # bound of the serialized inputs head line
ALLOWED_METHODS: Final = frozenset({"GET", "POST"})
CONTENT_TYPES: Final = {"form": "application/x-www-form-urlencoded", "json": "application/json"}

# A manifestly mutating POST is REFUSED unsent (guardrail): general, PUBLISHED technique only,
# no host / path / param / credential hardcoded.
# Auth endpoints: a POST here mints/forges a session (login-as-attack).
_AUTH_PATH_RE: Final = re.compile(
    r"login|log-in|signin|sign-in|authenticate|session|sso", re.IGNORECASE
)
# Financial verbs split the refusal into financial vs destructive (for the human-review mapping).
_FINANCIAL_RE: Final = re.compile(
    r"pay|payment|charge|refund|withdraw|transfer|checkout|purchase|redeem|billing|invoice",
    re.IGNORECASE,
)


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


def _dump_raw_fetch(resp: HttpResponse, req_head: tuple[str, ...] = ()) -> bytes:
    """``http_probe`` raw format (head + ``\\r\\n\\r\\n`` + FULL body) with a synthetic
    ``X-Bughunter-Elapsed-Ms`` line inserted into the HEAD so ``emit_finding``'s timing
    verifier can re-read the elapsed time. ``req_head`` (POST only) adds the synthetic
    ``X-Bughunter-Req-*`` lines right after the elapsed line and before the response headers;
    it is EMPTY for GET, so a GET artefact stays BYTE-IDENTICAL to v1.78.1. The body written is
    COMPLETE (evidence integrity)."""
    head = f"HTTP {resp.status} {resp.reason}\r\n"
    lines = [f"{ELAPSED_HEADER}: {resp.elapsed_ms}", *req_head]
    lines += [f"{k}: {v}" for k, v in resp.headers.items()]
    head += "\r\n".join(lines)
    return head.encode("utf-8", errors="replace") + b"\r\n\r\n" + resp.body


def _parse_body(value: object) -> dict[str, Any]:
    """POST ``body`` as given (object OR its JSON string) -> a dict of fields. ``ValueError``
    when it is not valid JSON or does not parse to an object at the root."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError) as exc:
            raise ValueError("http_fetch 'body' is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("http_fetch 'body' must be a JSON object of fields (for method=POST)")
    return {str(k): v for k, v in value.items()}


def _origin(split: Any) -> str:
    """netloc only: host[:port], NEVER userinfo / path / query (bound into facts + the record)."""
    host = split.hostname or ""
    return f"{host}:{split.port}" if split.port else host


class HttpFetch:
    """GET (or benign POST) one in-scope URL and RETURN its (bounded, scrubbed) body."""

    name = "http_fetch"
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient, identity: IdentityCarrier = NO_IDENTITY) -> None:
        self._http = http
        # BH73 (PLAN §BH73.5): the opted identity (or NO_IDENTITY => byte-identical). The
        # "carry the header or not" decision is ``identity.request_headers(url)`` below, at the
        # exact client call; ``None`` => the call is EXACTLY today's (artefact byte-identical).
        # The shared client must not keep cookies of its own: it would send them to other
        # origins (PLAN §BH73.12).
        self._identity = identity
        identity.close_shared_jar(http)

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard and re-checks each send
        url = args.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("http_fetch requires a non-empty 'url' argument")
        method = args.get("method", "GET")
        if not isinstance(method, str) or method not in ALLOWED_METHODS:
            raise ValueError("http_fetch 'method' must be GET or POST")
        if method == "GET":
            if args.get("body") or args.get("content_type"):  # NON-empty (truthy) only
                raise ValueError(
                    "http_fetch: a GET sends no body - omit 'body'/'content_type' for a GET, "
                    "or set method=POST to send a body"
                )
            # GET-only, inert: no body/payload reaches the client; artefact byte-identical v1.78.1
            # (request_headers(url) is None without an identity => get(url, cat, headers=None),
            # the exact pre-BH73 call).
            with self._identity.quiet():
                resp = self._http.get(
                    url, self.category, headers=self._identity.request_headers(url))
            self._identity.harvest(url, resp)
            return self._render(ctx, url, resp, _dump_raw_fetch(resp), extra_facts={})
        return self._post(args, ctx, url)

    def _post(self, args: dict[str, Any], ctx: RunCtx, url: str) -> ToolResult:
        content_type = args.get("content_type")
        if content_type not in CONTENT_TYPES:
            raise ValueError("http_fetch 'content_type' must be 'form' or 'json' for method=POST")
        fields = _parse_body(args.get("body"))
        if content_type == "form" and any(
            isinstance(v, (dict, list)) for v in fields.values()
        ):
            raise ValueError("http_fetch 'form' body values must be strings or numbers")

        split = urlsplit(url)
        query_items = parse_qsl(split.query, keep_blank_values=True)
        body_pairs = [(k, str(v)) for k, v in fields.items()]
        # Synthetic URL (URL + body folded into the query) so the EXISTING url-only guard verb
        # list inspects the body too; the body + auth endpoints are what the guard cannot see.
        synthetic = (
            f"{split.scheme}://{split.netloc}{split.path}"
            f"?{urlencode(query_items + body_pairs)}"
        )
        if not is_safe_read_url(synthetic) or _AUTH_PATH_RE.search(split.path):
            haystack = split.path + " " + " ".join(v for _, v in body_pairs)
            kind = "financial" if _FINANCIAL_RE.search(haystack) else "destructive"
            origin = _origin(split)
            return ToolResult(
                tool=self.name,
                summary=(
                    "http_fetch: manifestly mutating POST refused and flagged for human "
                    f"review (not sent) — {kind} action on {origin}"
                ),
                facts={
                    "refused": True,
                    "mutating_refused": True,
                    "mutating_kind": kind,
                    "origin": origin,
                },
                raw_ref="",
                truncated=False,
            )

        if content_type == "form":
            content = urlencode(sorted((k, str(v)) for k, v in fields.items())).encode()
        else:
            content = json.dumps(
                fields, ensure_ascii=True, sort_keys=True, separators=(",", ":")
            ).encode()
        # BH73 (PLAN §BH73.3(5,7)): the identity is merged ONLY AFTER the mutating-POST refusal
        # above (a manifestly mutating POST is refused UNSENT, with or without --as). The
        # identity never overrides Content-Type; outside the allowlist, ``request_headers`` holds
        # at most the cookies this very origin has set.
        extra = self._identity.request_headers(url)
        with self._identity.quiet():
            resp = self._http.request(
                "POST",
                url,
                self.category,
                headers={**(extra or {}), "Content-Type": CONTENT_TYPES[content_type]},
                mutating=False,
                content=content,
            )
        self._identity.harvest(url, resp)
        req_head = (
            f"{REQ_METHOD_HEADER}: POST",
            f"{REQ_CTYPE_HEADER}: {content_type}",
            f"{REQ_INPUTS_HEADER}: {self._inputs_line(query_items, fields)}",
        )
        return self._render(
            ctx,
            url,
            resp,
            _dump_raw_fetch(resp, req_head),
            extra_facts={"method": "POST", "request_content_type": content_type},
        )

    @staticmethod
    def _inputs_line(query_items: list[tuple[str, str]], fields: dict[str, Any]) -> str:
        """Canonical ASCII JSON of the request inputs (``q:<name>`` query, ``b:<name>`` body).
        ``ensure_ascii=True`` => no CRLF in the value => the single ``\\r\\n\\r\\n`` head/body
        split is preserved. Over ``REQ_INPUTS_MAX`` bytes => exactly ``(truncated)``."""
        inputs: dict[str, Any] = {f"q:{k}": v for k, v in query_items}
        inputs.update({f"b:{k}": v for k, v in fields.items()})
        serialized = json.dumps(inputs, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        return serialized if len(serialized.encode()) <= REQ_INPUTS_MAX else "(truncated)"

    def _render(
        self,
        ctx: RunCtx,
        url: str,
        resp: HttpResponse,
        raw_bytes: bytes,
        *,
        extra_facts: dict[str, Any],
    ) -> ToolResult:
        raw_ref = write_raw(ctx, self.name, raw_bytes, "http")
        record_exchange(ctx, raw_ref, resp)
        shown = self._identity.shown(resp)  # BH73 (PLAN §BH73.14): ``resp`` itself without --as
        facts = parse_http_response(
            status=shown.status,
            reason=shown.reason,
            headers=shown.headers,
            body=shown.body,
            location=shown.location,
        )
        truncated_body = len(resp.body) > FETCH_BODY_MAX
        preview = shown.body[:FETCH_BODY_MAX]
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
        facts.update(extra_facts)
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
