"""cors_probe — deterministic CORS misconfiguration test (WSTG-CLNT-07, CWE-942/CWE-346).

For one in-scope endpoint it sends read-only GETs carrying a RESERVED, arbitrary
``Origin`` header and decides, by code, whether the server reflects that attacker-chosen
origin back in ``Access-Control-Allow-Origin`` AND couples it with
``Access-Control-Allow-Credentials: true`` — the decisive, browser-exploitable
combination (a cross-origin page could then read the authenticated response).

Benign-by-construction (repo safety, PLAN §6): nothing is injected and no state changes.
The probe only varies the ``Origin`` request header to reserved RFC-2606 hosts
(``bhx.example`` / ``bhx2.example``) and reads response headers. Two DISTINCT arbitrary
origins are sent so that a server which merely echoes any origin is distinguished from one
with a fixed, legitimate allow-list — a fixed ACAO never equals either arbitrary origin.

A bare ``Access-Control-Allow-Origin: *`` WITHOUT credentials is explicitly NOT a finding:
browsers treat the wildcard as public, non-credentialed data. The equality check naturally
excludes it (``*`` never equals the sent origin). Raw evidence is written to disk; facts
never carry a token.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from bughunter.memory.replay import InjectedParam
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..proof import Sent, build_proof
from ..safety import redact_observation_text

# Two reserved, benign, DISTINCT arbitrary origins. If the server reflects BOTH, it echoes
# any origin (not a fixed allow-list). RFC-2606 ``.example`` resolves nowhere.
ORIGIN_1 = "https://bhx.example"
ORIGIN_2 = "https://bhx2.example"

_ACAO = "access-control-allow-origin"
_ACAC = "access-control-allow-credentials"


def _header(resp: HttpResponse, name: str) -> str | None:
    """Return a response header by case-insensitive name, or None."""
    low = name.lower()
    for k, v in resp.headers.items():
        if k.lower() == low:
            return v
    return None


def reflected_origins(r1: HttpResponse, r2: HttpResponse) -> tuple[bool, bool]:
    """(both arbitrary origins reflected, credentials allowed on the first)."""
    return (_header(r1, _ACAO) == ORIGIN_1 and _header(r2, _ACAO) == ORIGIN_2,
            (_header(r1, _ACAC) or "").strip().lower() == "true")


class CorsProbe:
    """Prove an insecure CORS policy: arbitrary-origin reflection WITH credentials."""

    name = "cors_probe"
    # Active test against an authorised target. Read-only: only the Origin request header is
    # varied; no body, no state change.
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
        self, method: str, url: str, origin: str | None, headers: dict[str, str],
    ) -> HttpResponse:
        hdrs = dict(headers)
        if origin is not None:
            hdrs["Origin"] = origin
        # A plain read: the preflight/ACAO behaviour is observed on a GET. ``mutating=True``
        # waives only the guard's safe-read heuristic; scope/rate/category still apply.
        return self._http.request(method, url, self.category, headers=hdrs, mutating=True)

    # -- run ------------------------------------------------------------------

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard
        url_arg = args.get("url")
        if not url_arg:
            raise ValueError("cors_probe requires a non-empty 'url'")
        url = str(url_arg)
        method = str(args.get("method", "GET")).upper()
        identity = args.get("identity")
        headers = self._headers(identity)

        # Baseline: NO Origin header (evidence that ACAO is request-driven, not static).
        r_base = self._send(method, url, None, headers)
        # Probe 1 and 2: two DISTINCT arbitrary origins.
        r1 = self._send(method, url, ORIGIN_1, headers)
        r2 = self._send(method, url, ORIGIN_2, headers)

        acao1 = _header(r1, _ACAO)
        acao2 = _header(r2, _ACAO)

        # Each arbitrary origin is reflected back verbatim: proves the server echoes ANY
        # origin (a fixed allow-list would never equal a reserved arbitrary host; ``*``
        # never equals the sent origin, so the wildcard is correctly excluded).
        acao_reflected, acac_true = reflected_origins(r1, r2)
        # Credentials allowed on the SAME reflected response.
        # The decisive, browser-exploitable combination.
        reflected_with_credentials = acao_reflected and acac_true

        dumps = [
            _dump("baseline (no Origin)", method, url, None, r_base),
            _dump(f"origin [{ORIGIN_1}]", method, url, ORIGIN_1, r1),
            _dump(f"origin [{ORIGIN_2}]", method, url, ORIGIN_2, r2),
        ]
        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        who = str(identity) if identity else None
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} as {identity or '(anonymous)'}: read-only CORS header analysis "
            f"via 3 GETs (no Origin baseline + two distinct reserved arbitrary origins "
            f"{ORIGIN_1} / {ORIGIN_2}); a finding requires BOTH arbitrary origins reflected "
            f"in Access-Control-Allow-Origin AND Access-Control-Allow-Credentials:true (a "
            f"bare '*' without credentials is not a finding)",
            "txt",
        )
        diff = (
            f"baseline={r_base.status} acao_base={_header(r_base, _ACAO) or '-'}; "
            f"o1={r1.status}/acao_reflected={acao1 == ORIGIN_1} "
            f"o2={r2.status}/acao_reflected={acao2 == ORIGIN_2}; "
            f"acac_true={acac_true}; reflected_with_credentials={reflected_with_credentials}"
        )
        facts: dict[str, Any] = {
            "reflected_with_credentials": reflected_with_credentials,
            "acao_reflected": acao_reflected,
            "acac_true": acac_true,
            "captured": True,
            # BH84: (role, status), judged by ``_settle``
            "answers": [("baseline", r_base.status), ("test", r1.status), ("test", r2.status)],
            "status": r1.status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            "INSECURE CORS CONFIRMED (arbitrary origin reflected WITH credentials)"
            if reflected_with_credentials
            else (
                "arbitrary origin reflected but credentials not allowed — not exploitable"
                if acao_reflected
                else "no arbitrary-origin reflection"
            )
        )
        proof = build_proof(
            "cors_reflection",
            [Sent("baseline", r_base, who), Sent("origin_1", r1, who),
             Sent("origin_2", r2, who)],
            param=InjectedParam("Origin", "header", ORIGIN_1),
        ) if reflected_with_credentials else None
        summary, truncated = cap_summary(
            redact_observation_text(f"cors_probe {url}: {verdict}\n{diff}"), ctx
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
            truncated=truncated, replay=proof,
        )


def _dump(
    label: str, method: str, url: str, origin: str | None, resp: HttpResponse,
) -> str:
    head = f"# {label}: {method} {url} -> {resp.status} {resp.reason}\n"
    head += f"sent-origin: {origin or '(none)'}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = resp.body.decode("utf-8", errors="replace")
    return redact_observation_text(f"{head}\n\n{body}")


__all__: Sequence[str] = ("ORIGIN_1", "ORIGIN_2", "CorsProbe")
