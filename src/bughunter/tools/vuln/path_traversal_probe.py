"""path_traversal_probe — deterministic path-traversal test (WSTG-ATHZ-01, CWE-22).

Given one injectable parameter on an in-scope endpoint and a PUBLIC, non-sensitive
``known_file`` marker that already lives on the same host (e.g. ``/robots.txt`` or a CSS
asset), it decides, by code, whether the parameter lets an input-supplied ``../`` sequence
escape the intended directory and return THAT public file's bytes.

Benign-by-construction (repo safety, PLAN §6): the ONLY file a traversal sequence ever
points at is the caller-supplied public ``known_file`` — NEVER ``/etc/passwd`` nor any
system/config/secret path. No file is read other than one the caller already declared
public, and nothing is extracted: the probe compares captured response BYTES of the target
to a direct fetch of that same public file. A positive therefore proves the sink is
traversable without reading anything sensitive.

A positive requires a traversal variant's response body to equal the reference file OCTET
FOR OCTET **and** a benign non-traversing baseline to differ from it — so the match is
attributable to the ``../`` sequence (input-tracking), not to an endpoint that always
returns that file. Depth-escalating variants are tried simplest → deepest; the first that
confirms wins. Raw evidence (reference + baseline + every attempt) is written to disk; the
summary/facts never carry a payload or a credential.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from bughunter.memory.replay import InjectedParam
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..proof import Sent, build_proof, param_location
from ..safety import redact_observation_text

# A benign, non-traversing baseline value (no ``../`` and not the known file's basename, so a
# vulnerable sink does not accidentally return the reference bytes for the baseline).
_BASE_VALUE = "bhx"

# How many directory levels to climb. The first depth that confirms wins, so a shallow sink
# is caught immediately and a deeper one is still reached (echelonnement). Bounded for RPS.
_MAX_DEPTH = 6


def build_variants(basename: str) -> list[tuple[str, str]]:
    """Return depth-escalating traversal values as ``(label, value)``.

    Each value prefixes the public file's ``basename`` with an increasing run of ``../``
    (``../base``, ``../../base``, …). Ordered shallowest → deepest; the first that returns the
    reference bytes wins. The target of every sequence is the caller-declared PUBLIC file —
    never a sensitive path.
    """
    return [(f"depth-{depth}", ("../" * depth) + basename) for depth in range(1, _MAX_DEPTH + 1)]


def _reference_url(url: str, known_file: str) -> str:
    """Direct URL of ``known_file`` on the SAME host as ``url`` (scheme/netloc preserved)."""
    parts = urlsplit(url)
    path = known_file if known_file.startswith("/") else "/" + known_file
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _inject_url(url: str, param: str, value: str, extra: dict[str, str]) -> str:
    """Return ``url`` with query ``param`` set to ``value`` plus any co-required ``extra``."""
    parts = urlsplit(url)
    drop = {param, *extra}
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in drop]
    kept.extend(extra.items())
    kept.append((param, value))
    query = urlencode(kept, quote_via=quote)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


class PathTraversalProbe:
    """Prove path traversal on one parameter by octet-matching a public reference file."""

    name = "path_traversal_probe"
    # Active test against an authorised target. Read-only: it only READS a public file the
    # caller declared; no state change. The category reflects that crafted values are sent.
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
            # traversal-shaped URL; scope, exclusions, category and rate limit still apply.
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
        known_file_arg = args.get("known_file")
        if not url_arg or not param_arg or not known_file_arg:
            raise ValueError(
                "path_traversal_probe requires non-empty 'url', 'param' and 'known_file'"
            )
        url = str(url_arg)
        param = str(param_arg)
        known_file = str(known_file_arg)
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

        basename = known_file.rstrip("/").rsplit("/", 1)[-1]

        # Reference: a direct read of the PUBLIC known file. These are the exact bytes a
        # traversal sequence must reproduce for the sink to be proven traversable.
        ref_url = _reference_url(url, known_file)
        r_ref = self._http.request("GET", ref_url, self.category, headers=headers)
        reference = r_ref.body

        # Baseline: a benign, non-traversing value. It must NOT already equal the reference, so
        # a later octet match is attributable to the ``../`` sequence (input-tracking).
        r_base = self._send(method, url, param, _BASE_VALUE, headers, extra, json_body=json_body)
        baseline_eq_ref = r_base.body == reference

        dumps = [
            _dump("reference (direct)", "GET", ref_url, "-", known_file, {}, r_ref),
            _dump(f"baseline ({method})", method, url, param, _BASE_VALUE, extra, r_base),
        ]
        traversed = False
        variant_used: str | None = None
        last_status = r_base.status
        # BH84: (role, status), judged by ``_settle``
        answers = [("reference", r_ref.status), ("baseline", r_base.status)]
        attempts: list[str] = []

        for label, value in build_variants(basename):
            resp = self._send(method, url, param, value, headers, extra, json_body=json_body)
            last_status = resp.status
            answers.append(("test", resp.status))
            match = resp.body == reference
            attempts.append(f"{label}:{resp.status}:{'Y' if match else 'n'}")
            dumps.append(_dump(f"traverse [{label}]", method, url, param, value, extra, resp))
            # Proven traversal: the sink returned the reference bytes OCTET FOR OCTET and the
            # baseline did NOT — so the match is caused by the sequence, not by a sink that
            # always serves that file.
            if match and not baseline_eq_ref:
                traversed = True
                variant_used = label
                break

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        who = str(identity) if identity else None
        co_fields = ",".join(sorted(extra)) or "(none)"
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} param={param} as {identity or '(anonymous)'} "
            f"co-fields=[{co_fields}]: benign path-traversal probe against the PUBLIC marker "
            f"file (reference fetched directly on the same host); up to {_MAX_DEPTH} "
            f"depth-escalating '../' sequences point ONLY at that public file. A positive is a "
            f"captured response whose bytes equal the reference octet-for-octet while a "
            f"non-traversing baseline differs. No sensitive path is read; nothing is extracted",
            "txt",
        )
        diff = (
            f"reference={r_ref.status}/{len(reference)}B baseline={r_base.status} "
            f"baseline_eq_ref={baseline_eq_ref}; attempts=[{' '.join(attempts)}]; "
            f"traversed={traversed} variant_used={variant_used or '-'}"
        )
        facts: dict[str, Any] = {
            "traversed": traversed,
            "variant_used": variant_used,
            "captured": True,
            "answers": answers,
            "status": last_status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            f"PATH TRAVERSAL CONFIRMED (public file reproduced, {variant_used})"
            if traversed
            else "no traversal proven"
        )
        proof = build_proof(
            "file_equality",
            [Sent("reference", r_ref, who), Sent("baseline", r_base, who), Sent("test", resp, who)],
            param=InjectedParam(param, param_location(method, json_body), value),
        ) if traversed else None
        summary, truncated = cap_summary(
            redact_observation_text(f"path_traversal_probe {url} [{param}]: {verdict}\n{diff}"),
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
    head += f"body-bytes: {len(resp.body)}\n"
    if extra:
        head += f"co-fields: {extra!r}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = resp.body.decode("utf-8", errors="replace")
    return redact_observation_text(f"{head}\n\n{body}")


__all__: Sequence[str] = ("PathTraversalProbe", "build_variants")
