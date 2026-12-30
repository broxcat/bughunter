"""jwt_probe — deterministic JWT signature-verification test (WSTG-SESS-10, CWE-347).

Given an authenticated identity whose credential is a JWT, it decides, by code, whether an
in-scope endpoint actually VERIFIES that token's signature — by replaying signature-broken
variants of the SAME token and observing whether they are still accepted.

Benign-by-construction (repo safety, PLAN §6): the token's PAYLOAD is left UNCHANGED end to
end (no privilege claim is edited, no identity is forged); only the header ``alg`` and the
signature segment are manipulated. The secret is NEVER brute-forced or cracked, and nothing
is extracted. The three variants are the classic, harmless probes: ``alg:none`` with an
empty signature, a stripped signature, and a garbage signature.

Only the (possibly manipulated) ``Authorization: Bearer`` header is sent — the identity's
other cookies are deliberately withheld so the decision isolates token verification. A
positive requires THREE things: the original token is accepted (2xx), a request with NO
token is rejected (non-2xx — this control rules out an endpoint that keys off a session
cookie and ignores the token), AND a signature-broken variant is still accepted. The first
accepted variant wins. Raw evidence is written to disk; the summary/facts never carry the
token, its signature or any cookie value.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Sequence
from typing import Any

from bughunter.memory.replay import InjectedParam
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..proof import Sent, build_proof
from ..safety import redact_observation_text

_BEARER_RE = re.compile(r"\s*Bearer\s+(\S+)", re.IGNORECASE)
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
# A fixed, benign garbage signature (base64url). Deterministic; never a real/valid signature.
_GARBAGE_SIG = base64.urlsafe_b64encode(b"bhx-invalid-signature").rstrip(b"=").decode("ascii")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _looks_like_jwt(value: str) -> bool:
    """Whether ``value`` is a 3-segment, dot-separated base64url token (header.payload.sig)."""
    parts = value.split(".")
    if len(parts) != 3:
        return False
    return bool(parts[0] and parts[1] and _B64URL.match(parts[0]) and _B64URL.match(parts[1]))


def extract_jwt(headers: dict[str, str]) -> str | None:
    """Return the identity's JWT: an ``Authorization: Bearer`` token first, else a cookie JWT."""
    for key, value in headers.items():
        if key.lower() == "authorization":
            m = _BEARER_RE.match(value)
            if m and _looks_like_jwt(m.group(1)):
                return m.group(1)
    for key, value in headers.items():
        if key.lower() == "cookie":
            for pair in value.split(";"):
                _name, _sep, val = pair.strip().partition("=")
                if val and _looks_like_jwt(val):
                    return val
    return None


def build_variants(header_b64: str, payload_b64: str, sig_b64: str) -> list[tuple[str, str]]:
    """Return signature-broken token variants as ``(label, token)``. PAYLOAD IS UNCHANGED.

    - ``alg-none``   : header re-encoded with ``alg:none`` and an EMPTY signature.
    - ``sig-stripped``: original header/payload with the signature removed (trailing dot).
    - ``sig-altered`` : original header/payload with a fixed garbage signature.

    No secret is cracked and the payload segment is never modified.
    """
    del sig_b64  # never reused — the whole point is to break/replace the signature
    try:
        header = json.loads(_b64url_decode(header_b64))
        if not isinstance(header, dict):
            raise ValueError
    except (ValueError, json.JSONDecodeError):
        header = {"typ": "JWT"}
    none_header = _b64url_encode(json.dumps({**header, "alg": "none"}).encode("utf-8"))
    return [
        ("alg-none", f"{none_header}.{payload_b64}."),
        ("sig-stripped", f"{header_b64}.{payload_b64}."),
        ("sig-altered", f"{header_b64}.{payload_b64}.{_GARBAGE_SIG}"),
    ]


def _is_2xx(status: int) -> bool:
    return 200 <= status < 300


def signature_ignored(
    valid: HttpResponse, notoken: HttpResponse, broken: HttpResponse
) -> bool:
    return _is_2xx(valid.status) and not _is_2xx(notoken.status) and _is_2xx(broken.status)


class JwtProbe:
    """Prove a JWT's signature is not verified by replaying signature-broken variants."""

    name = "jwt_probe"
    # Active test against an authorised target. Read-only: only the Authorization header is
    # varied; the payload is unchanged, no secret is cracked, no state changes.
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient, sessions: SessionStore) -> None:
        self._http = http
        self._sessions = sessions

    # -- request helpers ------------------------------------------------------

    def _send(self, method: str, url: str, token: str | None) -> HttpResponse:
        # Only the bearer is sent (or nothing) — the identity's other cookies are withheld so
        # the decision isolates token verification. ``mutating=True`` waives only the guard's
        # safe-read heuristic; scope/rate/category still apply.
        headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
        return self._http.request(method, url, self.category, headers=headers, mutating=True)

    # -- run ------------------------------------------------------------------

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard
        url_arg = args.get("url")
        identity_arg = args.get("identity")
        if not url_arg or not identity_arg:
            raise ValueError("jwt_probe requires non-empty 'url' and 'identity'")
        url = str(url_arg)
        identity = str(identity_arg)
        method = str(args.get("method", "GET")).upper()

        token = extract_jwt(dict(self._sessions.get(identity).headers))
        if token is None:
            note = (
                f"{method} {url} as {identity}: no JWT found in the identity's headers "
                f"(no Authorization Bearer and no 3-segment cookie token) — nothing to probe"
            )
            request_ref = write_raw(ctx, self.name, note, "txt")
            response_ref = write_raw(ctx, self.name, f"# {note}\n", "http")
            facts: dict[str, Any] = {
                "accepted": False,
                "variant_used": None,
                "captured": False,
                "status": 0,
                "diff": "no JWT in identity headers; probe not run",
                "request_ref": request_ref,
                "response_ref": response_ref,
            }
            summary, truncated = cap_summary(
                redact_observation_text(f"jwt_probe {url}: no JWT on identity {identity}"), ctx
            )
            return ToolResult(
                tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
                truncated=truncated,
            )

        header_b64, payload_b64, sig_b64 = token.split(".")
        variants = build_variants(header_b64, payload_b64, sig_b64)

        # Controls: the original token should be accepted; no token should be rejected. The
        # no-token control rules out an endpoint that keys off a session cookie / ignores JWTs.
        r_valid = self._send(method, url, token)
        r_notoken = self._send(method, url, None)
        valid_ok = _is_2xx(r_valid.status)
        notoken_rejected = not _is_2xx(r_notoken.status)

        dumps = [
            _dump("control valid-token", method, url, r_valid),
            _dump("control no-token", method, url, r_notoken),
        ]
        variant_used: str | None = None
        attempts: list[str] = []
        # BH84: (role, status), judged by ``_settle``. Not the request without a token: any answer
        # but a 2xx is what it waits for.
        answers = [("valid", r_valid.status)]

        for label, manip in variants:
            resp = self._send(method, url, manip)
            accepted_variant = _is_2xx(resp.status)
            answers.append(("forged", resp.status))
            attempts.append(f"{label}:{resp.status}:{'Y' if accepted_variant else 'n'}")
            dumps.append(_dump(f"manipulated [{label}]", method, url, resp))
            if accepted_variant and variant_used is None:
                variant_used = label
                break

        # Accepted iff the endpoint requires+checks a token (valid accepted, none rejected) AND
        # a signature-broken variant still passes.
        accepted = variant_used is not None and signature_ignored(r_valid, r_notoken, resp)

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} as {identity}: benign JWT signature-verification probe. Sends only "
            f"the Authorization bearer (identity cookies withheld): the original token (expect "
            f"2xx), no token (expect non-2xx), then signature-broken variants (alg:none, "
            f"stripped, altered) with the PAYLOAD UNCHANGED. A positive requires valid accepted "
            f"AND no-token rejected AND a broken variant still accepted. No secret is cracked",
            "txt",
        )
        diff = (
            f"valid={r_valid.status}(ok={valid_ok}) notoken={r_notoken.status}"
            f"(rejected={notoken_rejected}); attempts=[{' '.join(attempts)}]; "
            f"accepted={accepted} variant_used={variant_used or '-'}"
        )
        facts = {
            "accepted": accepted,
            "variant_used": variant_used,
            "captured": True,
            "answers": answers,
            "status": r_valid.status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            f"JWT SIGNATURE NOT VERIFIED (broken variant accepted, {variant_used})"
            if accepted
            else "JWT signature appears verified"
        )
        proof = build_proof(
            "jwt_unverified",
            [Sent("valid", r_valid, identity, "original"),
             Sent("no_token", r_notoken),
             Sent("broken", resp, identity, variant_used)],
            param=InjectedParam("Authorization", "header", str(variant_used)),
        ) if accepted else None
        summary, truncated = cap_summary(
            redact_observation_text(f"jwt_probe {url}: {verdict}\n{diff}"), ctx
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
            truncated=truncated, replay=proof,
        )


def _dump(label: str, method: str, url: str, resp: HttpResponse) -> str:
    # Only the RESPONSE is written; the request's Authorization bearer (the secret) is never
    # echoed into evidence, and redaction scrubs any token/cookie that a body might reflect.
    head = f"# {label}: {method} {url} -> {resp.status} {resp.reason}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = resp.body.decode("utf-8", errors="replace")
    return redact_observation_text(f"{head}\n\n{body}")


__all__: Sequence[str] = ("JwtProbe", "build_variants", "extract_jwt")
