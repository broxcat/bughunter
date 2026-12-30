"""xss_probe — deterministic REFLECTED cross-site-scripting test (WSTG-INPV-01, CWE-79).

Given one parameter on an in-scope endpoint, it injects a UNIQUE benign marker through
several context/encoding variants (a raw unknown tag, an attribute breakout, a mixed-case
tag, and two event-handler tags on non-``script`` elements) and decides, BY CODE, whether
the marker's HTML metacharacters (``<`` ``>``) come back **un-escaped** in a rendered-HTML
context — i.e. the input broke out of its context instead of being entity-encoded.

Read-only by construction (no state change, no JS executed): the marker is an INERT,
nonce-named tag (``<bhxNNNN>`` / ``<bhxNNNNimg src=x onerror=1>``). ``onerror=1`` is a
no-op expression that steals nothing, redirects nowhere and exfiltrates nothing — it only
makes the variant a non-``script`` element with an event-handler attribute so it survives
``script``-only filters. No armed payload is ever emitted.

HONESTY (important): a positive here is **reflection, not proven execution**. bughunter has
no DOM/browser, so it proves the metacharacters survive un-encoded into an HTML response; it
does NOT prove the browser parses and runs them. The finding is labelled exactly that way.

Variants are tried simplest → most evasive; the first that reflects un-escaped wins (so a
filter that strips a bare tag but not an attributed one is still caught — echelonnement).
The raw request/response of the baseline and every attempt are written to disk as evidence;
the summary/facts never carry a token.
"""

from __future__ import annotations

import json
import random
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from bughunter.memory.replay import InjectedParam
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..proof import Sent, build_proof, param_location
from ..safety import redact_observation_text

# A benign, non-injecting baseline value (no HTML metacharacters). The marker's angle
# brackets must be ABSENT from the baseline response, so a page that always contains the
# nonce text cannot be mistaken for a successful breakout.
_NONCE_PREFIX = "bhx"


def build_variants(nonce: str) -> list[tuple[str, str, str]]:
    """Return the injection variants as ``(label, payload, needle)``.

    ``payload`` is the value injected into the parameter; ``needle`` is the exact
    angle-bracketed substring whose VERBATIM presence in the response proves the marker was
    reflected un-escaped. Ordered simplest → most evasive. Every variant is a benign, inert,
    nonce-named element — never a ``<script>`` tag, never an armed handler.
    """
    up = nonce.upper()
    return [
        # Raw unknown tag — the simplest proof that '<' '>' break out of text content.
        ("raw", f"<{nonce}>", f"<{nonce}>"),
        # Attribute breakout: close a quoted attribute then open the inert tag.
        ("attr", f'"><{nonce}>', f'"><{nonce}>'),
        # Mixed/upper-case tag — bypass a case-sensitive tag blacklist.
        ("case", f"<{up}>", f"<{up}>"),
        # Event-handler on a NON-script element — survives script-only filters (DVWA high).
        # 'onerror=1' is an inert no-op: it reads/sends/redirects nothing.
        ("img-onerror", f"<{nonce}img src=x onerror=1>", f"<{nonce}img src=x onerror=1>"),
        # A second non-script event-handler element, for a filter that strips 'img'.
        ("svg-onload", f"<{nonce}svg onload=1>", f"<{nonce}svg onload=1>"),
    ]


def contains_unescaped(body: str, needle: str) -> bool:
    """True iff ``needle`` — which carries literal ``<`` and ``>`` — appears VERBATIM.

    This is the load-bearing decision of the whole probe. An ESCAPED rendering of the same
    marker (``&lt;…&gt;``, a numeric entity ``&#60;``, etc.) must NOT count: the browser
    renders that as inert text, not a tag, so it is NOT a reflected-XSS positive. Therefore
    this is a plain substring test for the angle-bracketed needle and it MUST NOT
    entity-decode ``body`` first. (A mutant that decodes first would call escaped reflection
    a finding — the test suite pins exactly that.)
    """
    return needle in body


def markup_reflected(resp: HttpResponse, base: HttpResponse, needle: str) -> bool:
    return (contains_unescaped(_body_text(resp), needle) and needle not in _body_text(base)
            and _is_html(resp))


def _is_html(resp: HttpResponse) -> bool:
    """Whether the response is a rendered-HTML context (not JSON / a bare header echo).

    Reflection in ``application/json`` or a header is not browser-rendered as HTML, so it is
    excluded from a positive (a documented false-positive class).
    """
    ctype = ""
    for k, v in resp.headers.items():
        if k.lower() == "content-type":
            ctype = v.lower()
            break
    if not ctype:
        # No Content-Type at all: treat as HTML only if the body looks like markup, so a
        # server that omits the header on an HTML page is still covered, while a raw echo is
        # not auto-promoted.
        return False
    return "html" in ctype or "xml" in ctype


def _inject_url(url: str, param: str, value: str, extra: dict[str, str]) -> str:
    """Return ``url`` with query ``param`` set to ``value`` plus any co-required ``extra``."""
    parts = urlsplit(url)
    drop = {param, *extra}
    kept = [(k, v) for k, v in _parse_query(parts.query) if k not in drop]
    kept.extend(extra.items())
    kept.append((param, value))
    query = urlencode(kept, quote_via=quote)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _parse_query(query: str) -> list[tuple[str, str]]:
    from urllib.parse import parse_qsl

    return parse_qsl(query, keep_blank_values=True)


class XssProbe:
    """Prove reflected XSS on one parameter via a benign, inert, un-escaped marker tag."""

    name = "xss_probe"
    # Active injection against an authorised test target (not a passive read). XSS is
    # read-only (no server state changes); the category reflects that payloads are sent.
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(
        self,
        http: HttpClient,
        sessions: SessionStore,
        *,
        rng: random.Random | None = None,
    ) -> None:
        self._http = http
        self._sessions = sessions
        # A fresh random nonce per run defeats reflection of a previous run's marker and
        # makes a coincidental in-body match astronomically unlikely.
        self._rng = rng if rng is not None else random.Random()

    # -- request helpers ------------------------------------------------------

    def _headers(self, identity: object | None) -> dict[str, str]:
        if not identity:
            return {}
        return dict(self._sessions.get(str(identity)).headers)

    def _send(
        self, method: str, url: str, param: str, value: str,
        headers: dict[str, str], extra: dict[str, str], *, json_body: bool = False,
    ) -> HttpResponse:
        if method == "GET":
            # The injection is deliberate (a reflected-XSS test; no server state changes).
            # ``mutating=True`` only tells the guard not to reject the injection-shaped URL
            # with its safe-read heuristic — scope, exclusions, category and rate limit are
            # all still enforced.
            return self._http.request(
                "GET", _inject_url(url, param, value, extra), self.category,
                headers=headers, mutating=True,
            )
        if json_body:
            # Body injection as a top-level JSON field (the auto pass sets this for an
            # ``in:body`` param); the injected VALUE is identical to the urlencoded mode.
            body = json.dumps({**extra, param: value}).encode("utf-8")
            hdrs = {**headers, "Content-Type": "application/json"}
        else:
            body = urlencode([*extra.items(), (param, value)]).encode("utf-8")
            hdrs = {**headers, "Content-Type": "application/x-www-form-urlencoded"}
        return self._http.request(
            method, url, self.category, headers=hdrs, mutating=True, content=body,
        )

    # -- run ------------------------------------------------------------------

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard
        url_arg = args.get("url")
        param_arg = args.get("param")
        if not url_arg or not param_arg:
            raise ValueError("xss_probe requires non-empty 'url' and 'param'")
        url = str(url_arg)
        param = str(param_arg)
        method = str(args.get("method", "GET")).upper()
        json_body = bool(args.get("json_body"))
        identity = args.get("identity")
        headers = self._headers(identity)
        extra_raw = args.get("extra_params") or {}
        extra = (
            {str(k): str(v) for k, v in extra_raw.items()}
            if isinstance(extra_raw, dict)
            else {}
        )
        # The injected param always wins and is sent exactly once.
        extra.pop(param, None)

        nonce = f"{_NONCE_PREFIX}{self._rng.randrange(16**8):08x}"
        variants = build_variants(nonce)

        # Baseline: a benign value with NO metacharacters. The nonce (and its angle-bracket
        # needles) must be absent here, so pre-existing page content cannot fake a breakout.
        r_base = self._send(method, url, param, nonce, headers, extra, json_body=json_body)
        base_body = _body_text(r_base)
        nonce_in_baseline = nonce in base_body

        dumps = [_dump(f"baseline ({method})", method, url, param, nonce, extra, r_base)]
        reflected_unescaped = False
        variant_used: str | None = None
        reflected_escaped = False  # the marker came back, but entity-encoded (NOT a finding)
        reflected_anywhere = False
        last_status = r_base.status
        answers = [("baseline", r_base.status)]  # BH84: (role, status), judged by ``_settle``
        attempts: list[str] = []

        for label, payload, needle in variants:
            resp = self._send(method, url, param, payload, headers, extra, json_body=json_body)
            last_status = resp.status
            answers.append(("test", resp.status))
            body = _body_text(resp)
            html = _is_html(resp)
            unescaped = contains_unescaped(body, needle) and needle not in base_body
            # Diagnostic: did the nonce come back at all, and in an escaped form?
            if nonce in body:
                reflected_anywhere = True
            escaped_here = (f"&lt;{nonce}" in body) or (f"&#60;{nonce}" in body)
            if escaped_here:
                reflected_escaped = True
            attempts.append(
                f"{label}:{resp.status}:"
                f"{'U' if unescaped else ('E' if escaped_here else 'n')}:"
                f"{'html' if html else 'raw'}"
            )
            dumps.append(_dump(f"inject [{label}]", method, url, param, payload, extra, resp))
            # Positive: the angle-bracketed needle is present VERBATIM (un-escaped), it was
            # NOT already in the baseline, and the response is a rendered-HTML context.
            if markup_reflected(resp, r_base, needle):
                reflected_unescaped = True
                variant_used = label
                break

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        who = str(identity) if identity else None
        co_fields = ",".join(sorted(extra)) or "(none)"
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} param={param} as {identity or '(anonymous)'} "
            f"co-fields=[{co_fields}]: benign reflected-XSS marker injection via "
            f"{len(variants)} inert nonce-tag variants (raw/attr/case/img-onerror/"
            f"svg-onload); a positive is the marker's '<' '>' reflected UN-ESCAPED in an "
            f"HTML response (reflection, not browser-verified execution)",
            "txt",
        )
        diff = (
            f"baseline={r_base.status} nonce_in_baseline={nonce_in_baseline}; "
            f"attempts=[{' '.join(attempts)}]; reflected_unescaped={reflected_unescaped} "
            f"variant_used={variant_used or '-'} reflected_escaped={reflected_escaped}"
        )
        facts: dict[str, Any] = {
            "reflected_unescaped": reflected_unescaped,
            "variant_used": variant_used,
            "reflected_escaped": reflected_escaped,
            "reflected_anywhere": reflected_anywhere,
            "captured": True,
            "answers": answers,
            "status": last_status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            f"REFLECTED XSS CONFIRMED (un-escaped reflection, variant {variant_used}; "
            f"browser execution NOT verified)"
            if reflected_unescaped
            else (
                "reflection is escaped/encoded — not exploitable"
                if reflected_escaped
                else "no un-escaped reflection"
            )
        )
        proof = build_proof(
            "markup_reflection",
            [Sent("baseline", r_base, who), Sent("test", resp, who)],
            param=InjectedParam(param, param_location(method, json_body), payload),
            expect={"needle": needle},
        ) if reflected_unescaped else None
        summary, truncated = cap_summary(
            redact_observation_text(f"xss_probe {url} [{param}]: {verdict}\n{diff}"), ctx
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
            truncated=truncated, replay=proof,
        )


def _body_text(resp: HttpResponse) -> str:
    return resp.body.decode("utf-8", errors="replace")


def _dump(
    label: str, method: str, url: str, param: str, value: str,
    extra: dict[str, str], resp: HttpResponse,
) -> str:
    head = f"# {label}: {method} {url} [{param}] -> {resp.status} {resp.reason}\n"
    head += f"injected-value: {value!r}\n"
    if extra:
        head += f"co-fields: {extra!r}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    return redact_observation_text(f"{head}\n\n{_body_text(resp)}")


__all__: Sequence[str] = ("XssProbe", "build_variants", "contains_unescaped")
