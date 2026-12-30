"""open_redirect_probe — deterministic open-redirect test (WSTG-CLNT-04, CWE-601).

Given one redirect-shaped parameter on an in-scope endpoint, it supplies a RESERVED,
off-target host and decides, by code, whether the server sends the browser off-domain —
via a 3xx ``Location`` header, a ``<meta http-equiv=refresh>`` tag, or a JS
``location``/``location.href`` assignment in the body.

Benign-by-construction (repo safety, PLAN §6): the off-domain host is the RFC-2606 reserved
name ``bhx.example``, which resolves nowhere and is NEVER contacted — the HTTP client runs
with ``follow_redirects=False`` and this probe NEVER follows a captured redirect. It only
reads the already-parsed ``Location`` and scans the body; it sends nothing to the foreign
host. No credential, token or open-redirect chain to a live attacker host is ever emitted.

A positive requires the captured target's HOSTNAME to equal the foreign host (compared with
``urlsplit``, never a substring) AND the foreign host to be ABSENT from a baseline response
driven by a benign same-site relative value — so the off-domain target appears only because
we supplied it (input-tracking), not as pre-existing page content. Payload forms are tried
in order; the first that confirms wins. Raw evidence is written to disk; facts never carry a
token.
"""

from __future__ import annotations

import json
import re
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

# RFC-2606 reserved, benign, off-target host. Resolves nowhere; never contacted (redirects
# are not followed). The whole detection reduces to: does the server try to send the browser
# to THIS host?
FOREIGN_HOST = "bhx.example"

# A benign SAME-SITE relative value for the baseline. Its response must NOT name the foreign
# host, so any later off-domain target is attributable to our injected value (input-tracking).
_BASE_VALUE = "/bhx"


def build_variants() -> list[tuple[str, str]]:
    """Return the off-domain payload forms as ``(label, value)``.

    Every value points at :data:`FOREIGN_HOST` through a different notation a redirector may
    accept. Ordered simplest → most evasive; the first that confirms wins (echelonnement).
    """
    return [
        ("absolute", f"https://{FOREIGN_HOST}/"),         # fully-qualified absolute URL
        ("scheme-relative", f"//{FOREIGN_HOST}/"),         # protocol-relative (host only)
        ("no-slash", f"https://{FOREIGN_HOST}"),           # no trailing slash variant
    ]


_META_RE = re.compile(
    r"<meta[^>]*?http-equiv\s*=\s*['\"]?\s*refresh\b[^>]*?"
    r"content\s*=\s*['\"][^'\"]*?url\s*=\s*([^'\"\s;>]+)",
    re.IGNORECASE | re.DOTALL,
)
_JS_ASSIGN_RE = re.compile(
    r"(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_JS_REPLACE_RE = re.compile(
    r"(?:window\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",
    re.IGNORECASE,
)


def extract_targets(resp: HttpResponse) -> list[tuple[str, str]]:
    """Return ``(vector, target)`` redirect candidates WITHOUT following any of them.

    ``vector`` ∈ {"location","meta","js"}: a 3xx ``Location`` header (already parsed by the
    client), a ``<meta http-equiv=refresh>`` URL, or a JS ``location``/``location.href``
    assignment / ``location.replace``/``assign`` call in the body.
    """
    targets: list[tuple[str, str]] = []
    if resp.location:
        targets.append(("location", resp.location))
    body = resp.body.decode("utf-8", errors="replace")
    for m in _META_RE.finditer(body):
        targets.append(("meta", m.group(1)))
    for rx in (_JS_ASSIGN_RE, _JS_REPLACE_RE):
        for m in rx.finditer(body):
            targets.append(("js", m.group(1)))
    return targets


def _target_host(value: str) -> str | None:
    """The HOSTNAME a redirect target points at, or None if it is relative/host-less.

    A scheme-relative ``//host/…`` is parsed by ``urlsplit`` into a netloc, so its host is
    recovered; a bare ``/path`` yields no host (same-site) and returns None.
    """
    try:
        host = urlsplit(value.strip()).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def offsite_vector(resp: HttpResponse, own_host: str) -> str | None:
    for vec, target in extract_targets(resp):
        host = _target_host(target)
        if host == FOREIGN_HOST and host != own_host:
            return vec
    return None


def _names_foreign(resp: HttpResponse) -> bool:
    """Whether ANY captured target in ``resp`` points at the foreign host (host compare)."""
    return any(_target_host(t) == FOREIGN_HOST for _vec, t in extract_targets(resp))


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


class OpenRedirectProbe:
    """Prove an open redirect on one parameter via a reserved, never-contacted off-domain host."""

    name = "open_redirect_probe"
    # Active test against an authorised target. Read-only: no state changes, no redirect is
    # ever followed; the category reflects that crafted values are sent.
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient, sessions: SessionStore) -> None:
        self._http = http
        self._sessions = sessions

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
            # ``mutating=True`` only waives the guard's safe-read heuristic for the
            # redirect-shaped URL; scope, exclusions, category and rate limit still apply.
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
            raise ValueError("open_redirect_probe requires non-empty 'url' and 'param'")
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
        extra.pop(param, None)

        own_host = (urlsplit(url).hostname or "").lower()
        variants = build_variants()

        # Baseline: a benign same-site relative value. The foreign host must be ABSENT here so
        # a server that always links to it cannot be mistaken for input-driven redirection.
        r_base = self._send(method, url, param, _BASE_VALUE, headers, extra, json_body=json_body)
        baseline_names_foreign = _names_foreign(r_base)

        dumps = [_dump(f"baseline ({method})", method, url, param, _BASE_VALUE, extra, r_base)]
        redirected_offsite = False
        vector: str | None = None
        variant_used: str | None = None
        last_status = r_base.status
        answers = [("baseline", r_base.status)]  # BH84: (role, status), judged by ``_settle``
        attempts: list[str] = []

        for label, value in variants:
            resp = self._send(method, url, param, value, headers, extra, json_body=json_body)
            last_status = resp.status
            answers.append(("test", resp.status))
            hit_vector = offsite_vector(resp, own_host)
            attempts.append(f"{label}:{resp.status}:{hit_vector or 'n'}")
            dumps.append(_dump(f"inject [{label}]", method, url, param, value, extra, resp))
            # Positive: an off-domain target to the foreign host, NOT present in the baseline
            # (so it is attributable to our injected value — input-tracking).
            if hit_vector is not None and not baseline_names_foreign:
                redirected_offsite = True
                vector = hit_vector
                variant_used = label
                break

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        who = str(identity) if identity else None
        co_fields = ",".join(sorted(extra)) or "(none)"
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} param={param} as {identity or '(anonymous)'} "
            f"co-fields=[{co_fields}]: benign open-redirect probe via {len(variants)} "
            f"off-domain forms pointing at the reserved host {FOREIGN_HOST} (NEVER contacted; "
            f"redirects are not followed); a positive is a captured Location/meta/JS target "
            f"whose HOST equals the foreign host and is absent from the same-site baseline",
            "txt",
        )
        diff = (
            f"baseline={r_base.status} foreign_in_baseline={baseline_names_foreign}; "
            f"attempts=[{' '.join(attempts)}]; redirected_offsite={redirected_offsite} "
            f"vector={vector or '-'} variant_used={variant_used or '-'}"
        )
        facts: dict[str, Any] = {
            "redirected_offsite": redirected_offsite,
            "vector": vector,
            "variant_used": variant_used,
            "captured": True,
            "answers": answers,
            "status": last_status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            f"OPEN REDIRECT CONFIRMED (off-domain via {vector}, form {variant_used})"
            if redirected_offsite
            else "no off-domain redirect proven"
        )
        proof = build_proof(
            "offsite_redirect",
            [Sent("baseline", r_base, who), Sent("test", resp, who)],
            param=InjectedParam(param, param_location(method, json_body), value),
            expect={"host": FOREIGN_HOST},
        ) if redirected_offsite else None
        summary, truncated = cap_summary(
            redact_observation_text(f"open_redirect_probe {url} [{param}]: {verdict}\n{diff}"),
            ctx,
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
            truncated=truncated, replay=proof,
        )


def _dump(
    label: str, method: str, url: str, param: str, value: str,
    extra: dict[str, str], resp: HttpResponse,
) -> str:
    head = f"# {label}: {method} {url} [{param}] -> {resp.status} {resp.reason}\n"
    head += f"injected-value: {value!r}\n"
    if resp.location:
        head += f"location: {resp.location}\n"
    if extra:
        head += f"co-fields: {extra!r}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = resp.body.decode("utf-8", errors="replace")
    return redact_observation_text(f"{head}\n\n{body}")


__all__: Sequence[str] = (
    "FOREIGN_HOST", "OpenRedirectProbe", "build_variants", "extract_targets",
)
