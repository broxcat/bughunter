"""Replays a recorded proof and re-decides the SAME signal (PLAN §RE1). Decision functions are
the probes' / the verifier's own; every request goes through the guarded ``HttpClient``."""

from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import parse_qsl, urlsplit

import httpx

from bughunter.memory.replay import MODEL_KINDS, STATE_KINDS, ReplayProof, ReplayStep, Scalar
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from .base import RunCtx, ScopeViolation, SessionStore, write_raw
from .finding_verifier import verify_finding_signal
from .http import HttpClient, HttpResponse
from .proof import MODEL_ROLES, REPLAY_METHODS, computed_marker
from .recon.http_fetch import HttpFetch
from .safety import redact_observation_text
from .vuln.cors_probe import reflected_origins
from .vuln.idor_probe import cross_user_read
from .vuln.jwt_probe import build_variants, extract_jwt, signature_ignored
from .vuln.nosqli_probe import operator_widened
from .vuln.open_redirect_probe import offsite_vector
from .vuln.sqli_probe import _normalize, boolean_trial, error_signal, timing_signal
from .vuln.xss_probe import markup_reflected

ReplayStatus = Literal["reproduced", "not_reproduced", "not_replayable", "inconclusive"]
TRANSIENT_STATUSES: Final = frozenset({429, 503})
# Roles that must answer as they did at emission, else the replay proves nothing either way.
CONTROL_ROLES: Final = frozenset({"baseline", "reference", "self_own", "other_own", "valid"})
# A model differential has no baseline step. Both sides of a boolean one must keep their status:
# a TRUE side now blocked (403) still differs from FALSE and would pass for the signal.
MODEL_CONTROL_ROLES: Final = frozenset({"baseline", "false", "true", "fast"})


@dataclass(frozen=True)
class ReplayOutcome:
    status: ReplayStatus
    reason: str = ""
    evidence_ref: str = ""


def _text(r: HttpResponse) -> str:
    return r.body.decode("utf-8", errors="replace")


def _payload(p: ReplayProof) -> str:
    return p.param.value if p.param is not None else ""


def _sql_boolean(p: ReplayProof, r: Sequence[HttpResponse]) -> bool:
    tv, fv, bv = (str(p.expect[k]) for k in ("true_value", "false_value", "base_value"))
    base = _normalize(_text(r[0]), bv)
    return all(boolean_trial(_normalize(_text(t), tv), _normalize(_text(f), fv), base)
               for t, f in zip(r[1::2], r[2::2], strict=True))


def _offsite(p: ReplayProof, r: Sequence[HttpResponse]) -> bool:
    own = (urlsplit(p.steps[1].url).hostname or "").lower()
    return offsite_vector(r[1], own) is not None and offsite_vector(r[0], own) is None


# kind -> (roles of its requests, category, decision)
EVALUATORS: Final[Mapping[str, tuple[
    tuple[str, ...], TestCategory, Callable[[ReplayProof, Sequence[HttpResponse]], bool]]]] = {
    "computed_marker": (("baseline", "test"), "ACTIVE_SCANNING", lambda p, r: computed_marker(
        _text(r[1]), _text(r[0]), str(p.expect["marker"]), _payload(p))),
    "markup_reflection": (("baseline", "test"), "ACTIVE_SCANNING", lambda p, r: markup_reflected(
        r[1], r[0], str(p.expect["needle"]))),
    "sql_error": (("baseline", "test"), "ACTIVE_SCANNING", lambda p, r: error_signal(
        _text(r[1]), _text(r[0])) == p.expect["engine"]),
    "sql_boolean": (("baseline", "true", "false", "true", "false"), "ACTIVE_SCANNING",
                    _sql_boolean),
    "sql_timing": (("baseline", "control", "slow"), "ACTIVE_SCANNING", lambda p, r: timing_signal(
        r[0].elapsed_ms, r[1].elapsed_ms, r[2].elapsed_ms, float(p.expect["sleep_seconds"]))),
    "offsite_redirect": (("baseline", "test"), "ACTIVE_SCANNING", _offsite),
    "file_equality": (("reference", "baseline", "test"), "ACTIVE_SCANNING", lambda p, r: (
        r[2].body == r[0].body and r[1].body != r[0].body)),
    "operator_differential": (("baseline", "true", "false", "true", "false"), "ACTIVE_SCANNING",
                              lambda p, r: all(operator_widened(t.body, f.body) for t, f
                                               in zip(r[1::2], r[2::2], strict=True))),
    "cors_reflection": (("baseline", "origin_1", "origin_2"), "ACTIVE_SCANNING",
                        lambda p, r: all(reflected_origins(r[1], r[2]))),
    "cross_user_read": (("self_own", "self_other", "other_own", "anon_other"),
                        "AUTHENTICATED_TESTING",
                        lambda p, r: cross_user_read(r[0], r[1], r[2], r[3])),
    "jwt_unverified": (("valid", "no_token", "broken"), "ACTIVE_SCANNING",
                       lambda p, r: signature_ignored(r[0], r[1], r[2])),
}

# kind -> the ``expect`` entries its decision reads, with their type
_EXPECTED: Final[Mapping[str, Mapping[str, type | tuple[type, ...]]]] = {
    "computed_marker": {"marker": str},
    "markup_reflection": {"needle": str},
    "sql_error": {"engine": str},
    "sql_boolean": {"base_value": str, "true_value": str, "false_value": str},
    "sql_timing": {"sleep_seconds": (int, float)},
    "marker_raw_reflection": {"marker": str},
    "timing_differential": {"min_delta_ms": int},
}


class _NoIdentity(Exception):
    """A recorded identity name does not resolve to a usable session."""


def _usable(value: Scalar | None, types: type | tuple[type, ...]) -> bool:
    if value is None or isinstance(value, bool) or not isinstance(value, types):
        return False
    return value != "" if isinstance(value, str) else value > 0


def _well_formed(proof: ReplayProof) -> bool:
    """Roles and expectations are those of the kind: checked BEFORE anything is sent."""
    if proof.kind in MODEL_KINDS:
        roles = tuple(role for role, _ in MODEL_ROLES[proof.kind])
    elif proof.kind in EVALUATORS:
        roles = EVALUATORS[proof.kind][0]
    else:
        return False
    if any(s.method not in REPLAY_METHODS for s in proof.steps):
        return False
    return tuple(s.role for s in proof.steps) == roles and all(
        _usable(proof.expect.get(k), t) for k, t in _EXPECTED.get(proof.kind, {}).items())


def _headers(req: ReplayStep, sessions: SessionStore | None) -> dict[str, str]:
    """Identity headers re-resolved BY NAME, a JWT re-derived by label, + the recorded ones."""
    headers: dict[str, str] = {}
    if req.identity is not None:
        if sessions is None:
            raise _NoIdentity
        try:
            headers = dict(sessions.get(req.identity).headers)
        except KeyError:
            raise _NoIdentity from None
    if req.token is not None:
        token = extract_jwt(headers)
        if token is None:
            raise _NoIdentity
        variants = {"original": token, **dict(build_variants(*token.split(".")))}
        headers = {"Authorization": f"Bearer {variants[req.token]}"}
    return {**headers, **req.headers}


def _transient(req: ReplayStep, status: int,
               controls: Collection[str] = CONTROL_ROLES) -> bool:
    return (status in TRANSIENT_STATUSES and status != req.status) or (
        req.role in controls and status // 100 != (req.status or 0) // 100)


def _send(proof: ReplayProof, category: TestCategory, http: HttpClient,
          sessions: SessionStore | None) -> list[HttpResponse]:
    waive = proof.kind != "cross_user_read"
    resolved = [_headers(req, sessions) for req in proof.steps]  # all, before the first request
    return [http.request(
        req.method, req.url, category, headers=headers,
        mutating=waive and req.role != "reference",
        content=None if req.body is None else req.body.encode("utf-8"),
    ) for req, headers in zip(proof.steps, resolved, strict=True)]


def replay_proof(proof: ReplayProof | None, http: HttpClient, guard: ScopeGuard, ctx: RunCtx,
                 sessions: SessionStore | None = None) -> ReplayOutcome:
    """Re-send the recorded requests, in order, and re-decide. ``Halt`` propagates."""
    if proof is None:
        return ReplayOutcome("not_replayable", "no_proof")
    if proof.kind in STATE_KINDS:  # whatever the flag says
        return ReplayOutcome("not_replayable", "state_change")
    if not proof.replayable:
        return ReplayOutcome("not_replayable", proof.reason)
    if not _well_formed(proof):
        return ReplayOutcome("not_replayable", "malformed_proof")
    try:
        if proof.kind in MODEL_KINDS:
            return _replay_model(proof, http, guard, ctx)
        return _replay_probe(proof, http, ctx, sessions)
    except ScopeViolation as exc:
        return ReplayOutcome("inconclusive", f"refused:{exc.decision.reason}")
    except httpx.HTTPError as exc:
        return ReplayOutcome("inconclusive", f"transport:{type(exc).__name__}")
    except _NoIdentity:
        return ReplayOutcome("inconclusive", "identity_unavailable")
    except (LookupError, TypeError, ValueError, httpx.InvalidURL):  # a hand-edited record
        return ReplayOutcome("not_replayable", "malformed_proof")


def _replay_probe(proof: ReplayProof, http: HttpClient, ctx: RunCtx,
                  sessions: SessionStore | None) -> ReplayOutcome:
    _, category, decide = EVALUATORS[proof.kind]
    responses = _send(proof, category, http, sessions)
    ref = write_raw(ctx, "replay", _dump(proof, responses), "http")
    if any(_transient(q, r.status) for q, r in zip(proof.steps, responses, strict=True)):
        return ReplayOutcome("inconclusive", "control_changed", ref)
    if decide(proof, responses):
        return ReplayOutcome("reproduced", "", ref)
    if proof.kind == "sql_timing" and max(r.elapsed_ms for r in responses[:2]) >= (
            float(proof.expect["sleep_seconds"]) * 500):
        return ReplayOutcome("inconclusive", "timing_noise", ref)
    return ReplayOutcome("not_reproduced", "", ref)


def _dump(proof: ReplayProof, responses: Sequence[HttpResponse]) -> str:
    out = []
    for req, resp in zip(proof.steps, responses, strict=True):
        head = f"# replay {req.role}: {req.method} -> {resp.status} {resp.elapsed_ms}ms\n"
        head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        out.append(redact_observation_text(f"{head}\n\n{_text(resp)}"))
    return "\n\n".join(out)


def _fetch_args(req: ReplayStep) -> dict[str, Any]:
    """The ``http_fetch`` call that sent ``req`` (``ValueError`` on a record it never sent)."""
    if req.method == "GET":
        return {"url": req.url}
    if req.method != "POST" or req.body is None:
        raise ValueError("not an http_fetch request")
    as_json = any("json" in v for k, v in req.headers.items() if k.lower() == "content-type")
    return {
        "url": req.url, "method": "POST", "content_type": "json" if as_json else "form",
        "body": (json.loads(req.body) if as_json
                 else dict(parse_qsl(req.body, keep_blank_values=True))),
    }


def _replay_model(proof: ReplayProof, http: HttpClient, guard: ScopeGuard, ctx: RunCtx
                  ) -> ReplayOutcome:
    """Re-fetch with ``http_fetch`` itself, then ask the UNCHANGED verifier."""
    fetch = HttpFetch(http)
    refs: list[str] = []
    lengths: list[int] = []
    calls = [_fetch_args(req) for req in proof.steps]  # all, before the first request
    for req, args in zip(proof.steps, calls, strict=True):
        res = fetch.run(args, guard, ctx)
        if not res.raw_ref:
            return ReplayOutcome("inconclusive", "refused:mutating")
        if _transient(req, int(res.facts["status"]), MODEL_CONTROL_ROLES):
            return ReplayOutcome("inconclusive", "control_changed", res.raw_ref)
        refs.append(res.raw_ref)
        lengths.append(int(res.facts["bytes"]))
    signal: dict[str, object] = {"kind": proof.kind, **proof.expect,
                                 **{field: ref for (_, field), ref
                                    in zip(MODEL_ROLES[proof.kind], refs, strict=True)}}
    vr = verify_finding_signal(signal, ctx.raw_dir)
    same = vr.ok and (proof.kind != "boolean_differential" or (
        (lengths[1] > lengths[0]) == ((proof.steps[1].length or 0) > (proof.steps[0].length or 0))))
    if not same and proof.kind == "timing_differential":
        took = [ctx.exchanges[str(Path(ref).resolve())].elapsed_ms for ref in refs[::2]]
        slowest = max(req.elapsed_ms or 0 for req in proof.steps[::2])
        if max(took) >= slowest + float(proof.expect["min_delta_ms"]):
            return ReplayOutcome("inconclusive", "timing_noise", refs[1])
    return ReplayOutcome("reproduced" if same else "not_reproduced",
                         "" if same else vr.reason, refs[1])
