"""idor_probe — deterministic cross-user object-reference test (WSTG-ATHZ-04).

Given an object URL template and two identities, it issues three reads and decides,
by code, whether one identity can read the other's object. The raw HTTP of all three
is written to disk as evidence; the summary/facts never carry a token.
"""

from __future__ import annotations

from typing import Any

from bughunter.memory.replay import InjectedParam
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..identity_carrier import attribution_doubt
from ..proof import Sent, build_proof
from ..safety import redact_observation_text


def _dump(label: str, url: str, resp: HttpResponse) -> str:
    head = f"# {label}: GET {url} -> {resp.status} {resp.reason}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = resp.body.decode("utf-8", errors="replace")
    return redact_observation_text(f"{head}\n\n{body}")


def cross_user_read(
    self_own: HttpResponse, self_other: HttpResponse, other_own: HttpResponse,
    anon_other: HttpResponse,
) -> bool:
    # KNOWN LIMIT (PLAN §BH99 / §BH100; frozen-zone fix deferred to §BH101): a MEMBER-PUBLIC
    # resource (any authenticated identity may read it, anon denied) whose body echoes the URL
    # passes every clause below and yields a false CONFIRMED. The four statuses are identical to
    # a real IDOR; only the body distinguishes member-public from private-to-victim. Closing it
    # needs a NEW access-control control here (frozen zone), not a matcher change in pipeline.py.
    return (
        anon_other.status in (401, 403)
        and self_other.status == 200
        and other_own.status == 200
        and self_other.body == other_own.body
        and self_own.body != self_other.body
    )


class IdorProbe:
    """Read self's own object, the other's object AS self (the attempt), and as other."""

    name = "idor_probe"
    category: TestCategory = "AUTHENTICATED_TESTING"

    def __init__(self, http: HttpClient, sessions: SessionStore) -> None:
        self._http = http
        self._sessions = sessions

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard
        template = args["url_template"]
        if "{id}" not in str(template):
            raise ValueError("idor_probe requires a 'url_template' containing '{id}'")
        id_self, id_other = args["id_self"], args["id_other"]
        actor = self._sessions.get(str(args["identity_self"]))
        victim = self._sessions.get(str(args["identity_other"]))

        url_self = str(template).replace("{id}", str(id_self))
        url_other = str(template).replace("{id}", str(id_other))
        r_self_own = self._http.get(url_self, self.category, headers=dict(actor.headers))
        r_self_other = self._http.get(url_other, self.category, headers=dict(actor.headers))
        r_other_own = self._http.get(url_other, self.category, headers=dict(victim.headers))
        r_anon_other = self._http.get(url_other, self.category)  # no identity: authz control

        # Cross-user access requires ALL of:
        #  - the object is actually access-controlled (anonymous read is denied), so a
        #    public per-id resource is NOT mistaken for an IDOR;
        #  - the attacker (self) gets 200 on the victim's object;
        #  - the victim can legitimately read it (200);
        #  - what the attacker got equals the victim's own view (it IS the victim's data);
        #  - it is not merely the attacker's own object again (excludes shared/empties).
        seen = cross_user_read(r_self_own, r_self_other, r_other_own, r_anon_other)
        # BH78 (PLAN §BH78.2 C): what was seen proves nothing unless the attacker is not the
        # victim. One identity on both sides tests nothing at all, whatever was seen.
        doubt = attribution_doubt(actor, victim)
        unproven = doubt if seen or doubt == "identity_shared" else ""
        # A server that denies the attacker what is said to be its OWN object may well be a healthy
        # one, facing two sessions of the same account (PLAN §BH78.3).
        if seen and not unproven and r_self_own.status in (401, 403):
            unproven = "identity_not_owner"
        cross = seen and not unproven

        evidence = (
            _dump("attacker reads own object", url_self, r_self_own)
            + "\n\n" + _dump("attacker reads VICTIM object (IDOR attempt)", url_other, r_self_other)
            + "\n\n" + _dump("victim reads own object (control)", url_other, r_other_own)
            + "\n\n"
            + _dump("anonymous reads VICTIM object (authz control)", url_other, r_anon_other)
        )
        response_ref = write_raw(ctx, self.name, evidence, "http")
        request_ref = write_raw(
            ctx, self.name,
            f"GET {url_other} as {actor.label} (attacker) vs as {victim.label} (victim)",
            "txt",
        )
        diff = (
            f"attacker@own={r_self_own.status} attacker@victim={r_self_other.status} "
            f"victim@own={r_other_own.status}; attacker_got_victim_data={cross}"
        )
        facts: dict[str, Any] = {
            "cross_user_access": cross,
            "unproven": unproven,
            "status_self_own": r_self_own.status,
            "status_self_other": r_self_other.status,
            "status_other_own": r_other_own.status,
            "status_anon_other": r_anon_other.status,
            "captured": True,
            "request_ref": request_ref,
            "response_ref": response_ref,
            "diff": diff,
        }
        verdict = ("IDOR CONFIRMED" if cross else
                   f"INCONCLUSIVE:{unproven}" if unproven else "no cross-user access")
        in_query = "{id}" in str(template).partition("?")[2]
        proof = build_proof(
            "cross_user_read",
            [Sent("self_own", r_self_own, actor.label),
             Sent("self_other", r_self_other, actor.label),
             Sent("other_own", r_other_own, victim.label),
             Sent("anon_other", r_anon_other)],
            param=InjectedParam("id", "query" if in_query else "path", str(id_other)),
        ) if cross else None
        summary, truncated = cap_summary(
            redact_observation_text(f"idor_probe {url_other}: {verdict}\n{diff}"), ctx
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref, truncated=truncated,
            replay=proof
        )
