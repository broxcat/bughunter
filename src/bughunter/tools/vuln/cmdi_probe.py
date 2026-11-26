"""cmdi_probe — deterministic OS command-injection test (WSTG-INPV-12, CWE-78).

Given one injectable parameter on an in-scope endpoint, it injects a BENIGN payload
through several shell separators (``;`` ``|`` ``&`` ``&&`` newline ``$()`` backticks) and
decides, by code, whether the server actually *executed* a command — as opposed to merely
*reflecting* the payload back.

Benign-by-construction (repo safety, PLAN §6): the only command sent is a harmless
arithmetic ``echo`` of a random nonce product (``echo $((A*B))``). Proven execution =
the COMPUTED result of that arithmetic (``A*B``) appears in the response AND was never
present in the payload itself (the payload carries ``A*B`` as an expression, never the
product). No armed payload is ever emitted — no ``whoami``/``id`` disclosure, no file
read/write, no reverse shell, no exfiltration, no time-based or out-of-band channel.

Separators are tried in order; the first one that proves execution wins (so a filter that
blocks ``;`` but not ``|`` is still caught — echelonnement). The raw request/response of
the baseline and every attempt are written to disk as evidence; the summary/facts never
carry a token.
"""

from __future__ import annotations

import random
import re
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..safety import redact_observation_text

# A benign, non-injecting base value prepended before the separator so the original
# command still has an argument. Deliberately inert (not a shell metacharacter).
_BASE_VALUE = "bhx"

# Ordered (label, builder) separators. The builder returns the injected parameter VALUE
# for a given benign command ``cmd``. ``echo $((A*B))`` is the whole armament: it forces
# the shell to COMPUTE, so the product distinguishes execution from reflection.
_SEPARATORS: tuple[tuple[str, Callable[[str], str]], ...] = (
    (";", lambda cmd: f"{_BASE_VALUE};{cmd}"),
    ("|", lambda cmd: f"{_BASE_VALUE}|{cmd}"),
    ("&", lambda cmd: f"{_BASE_VALUE}&{cmd}"),
    ("&&", lambda cmd: f"{_BASE_VALUE}&&{cmd}"),
    ("newline", lambda cmd: f"{_BASE_VALUE}\n{cmd}"),
    ("$()", lambda cmd: f"{_BASE_VALUE}$({cmd})"),
    ("`", lambda cmd: f"{_BASE_VALUE}`{cmd}`"),
)

_ARITH_CMD = "echo $(({a}*{b}))"


def _inject_url(url: str, param: str, value: str, extra: dict[str, str]) -> str:
    """Return ``url`` with query ``param`` set to ``value`` plus any co-required ``extra``.

    ``extra`` carries the co-required form fields many real endpoints demand (e.g. DVWA's
    ``Submit=Submit``); without them the server-side handler never runs.
    """
    parts = urlsplit(url)
    # Replace/append the injected param and the extra fields; drop prior copies so one
    # value per name is sent.
    drop = {param, *extra}
    kept = [(k, v) for k, v in _parse_query(parts.query) if k not in drop]
    kept.extend(extra.items())
    kept.append((param, value))
    # quote_via=quote so a space becomes %20 (not +) and the shell metacharacters are
    # percent-encoded unambiguously in the query component.
    query = urlencode(kept, quote_via=quote)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _parse_query(query: str) -> list[tuple[str, str]]:
    from urllib.parse import parse_qsl

    return parse_qsl(query, keep_blank_values=True)


class CmdiProbe:
    """Prove OS command execution on one parameter via a benign computed-arithmetic marker."""

    name = "cmdi_probe"
    # Active injection against an authorised test target (not a passive read).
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
        # Random operands per run defeat reflection of a *previous* run's marker and make
        # a coincidental in-body match astronomically unlikely (8-digit product).
        self._rng = rng if rng is not None else random.Random()

    # -- request helpers ------------------------------------------------------

    def _headers(self, identity: object | None) -> dict[str, str]:
        if not identity:
            return {}
        return dict(self._sessions.get(str(identity)).headers)

    def _send(
        self, method: str, url: str, param: str, value: str,
        headers: dict[str, str], extra: dict[str, str],
    ) -> HttpResponse:
        if method == "GET":
            # The injection is deliberate (not a passive read): mark it mutating so the
            # guard's action-shaped-URL heuristic does not reject the probe. Scope,
            # exclusions, category and rate limit are still enforced.
            return self._http.request(
                "GET", _inject_url(url, param, value, extra), self.category,
                headers=headers, mutating=True,
            )
        # Co-required fields go in the body ALONGSIDE the injected param.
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
            # A malformed model action becomes a clean, recoverable tool error (ValueError
            # is caught by the ReAct loop) rather than aborting the whole hunt.
            raise ValueError("cmdi_probe requires non-empty 'url' and 'param'")
        url = str(url_arg)
        param = str(param_arg)
        method = str(args.get("method", "GET")).upper()
        identity = args.get("identity")
        headers = self._headers(identity)
        extra_raw = args.get("extra_params") or {}
        # Co-required fields (e.g. {"Submit": "Submit"}); sent on EVERY request, baseline
        # included, so the server-side handler runs identically for the comparison.
        extra = (
            {str(k): str(v) for k, v in extra_raw.items()}
            if isinstance(extra_raw, dict)
            else {}
        )
        # The injected param always wins and is sent exactly once: never let a co-field of
        # the same name double it up (config footgun).
        extra.pop(param, None)

        a = self._rng.randint(1000, 9999)
        b = self._rng.randint(1000, 9999)
        cmd = _ARITH_CMD.format(a=a, b=b)
        marker = str(a * b)  # the COMPUTED product; never present in any payload text

        # Baseline: a benign, non-injecting value. The marker must be absent here so a
        # server that happens to always contain the number cannot be mistaken for execution.
        r_base = self._send(method, url, param, _BASE_VALUE, headers, extra)
        baseline_has_marker = marker in _body_text(r_base)

        dumps = [_dump(f"baseline ({method})", method, url, param, _BASE_VALUE, extra, r_base)]
        executed = False
        computed_marker_present = False
        separator_used: str | None = None
        last_status = r_base.status
        attempts: list[str] = []

        for label, build in _SEPARATORS:
            payload = build(cmd)
            resp = self._send(method, url, param, payload, headers, extra)
            last_status = resp.status
            body = _body_text(resp)
            marker_in_body = marker in body
            marker_in_payload = marker in payload  # structurally always False; verified
            attempts.append(f"{label}:{resp.status}:{'Y' if marker_in_body else 'n'}")
            dumps.append(_dump(f"inject [{label}]", method, url, param, payload, extra, resp))
            # Proven execution: the shell COMPUTED the arithmetic (product in the body),
            # the product was NOT in what we sent (so it is not reflection), and it was
            # not already present in the baseline (so it is not pre-existing content).
            if marker_in_body and not marker_in_payload and not baseline_has_marker:
                executed = True
                computed_marker_present = True
                separator_used = label
                break

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        co_fields = ",".join(sorted(extra)) or "(none)"
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} param={param} as {identity or '(anonymous)'} "
            f"co-fields=[{co_fields}]: "
            f"benign arithmetic injection via {len(_SEPARATORS)} separators "
            f"(marker is the COMPUTED product, absent from every payload)",
            "txt",
        )
        diff = (
            f"baseline={r_base.status} marker_in_baseline={baseline_has_marker}; "
            f"attempts=[{' '.join(attempts)}]; executed={executed} "
            f"separator_used={separator_used or '-'}"
        )
        facts: dict[str, Any] = {
            "executed": executed,
            "computed_marker_present": computed_marker_present,
            "captured": True,
            "status": last_status,
            "diff": diff,
            "separator_used": separator_used,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            f"COMMAND INJECTION CONFIRMED (separator {separator_used})"
            if executed
            else "no command execution proven"
        )
        summary, truncated = cap_summary(
            redact_observation_text(f"cmdi_probe {url} [{param}]: {verdict}\n{diff}"), ctx
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
            truncated=truncated,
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


# Exposed for tests / fakes that emulate a shell: the arithmetic pattern a vulnerable
# server would evaluate. Kept here so the detection contract is in one place.
_ARITH_RE = re.compile(r"\$\(\((\d+)\s*\*\s*(\d+)\)\)")


def compute_markers(text: str) -> list[str]:
    """Return the products a shell would compute for every ``$((A*B))`` in ``text``.

    This is the SERVER side of the contract (what a vulnerable host does), provided so a
    test double can emulate execution without shelling out. The probe itself never calls
    it — the probe only observes the response.
    """
    return [str(int(m.group(1)) * int(m.group(2))) for m in _ARITH_RE.finditer(text)]


__all__: Sequence[str] = ("CmdiProbe", "compute_markers")
