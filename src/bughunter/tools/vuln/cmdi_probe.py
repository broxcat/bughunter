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

import json
import random
import re
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from bughunter.memory.replay import InjectedParam
from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..proof import Sent, build_proof, computed_marker, param_location
from ..safety import redact_observation_text

# A benign, non-injecting base value prepended before the separator so the original
# command still has an argument. Deliberately inert (not a shell metacharacter).
_BASE_VALUE = "bhx"

# Separator wrappers: label -> builder(cmd) -> injected parameter VALUE.
_SEP_SEMI = (";", lambda cmd: f"{_BASE_VALUE};{cmd}")
# Bare pipe (NO trailing space): survives filters that blacklist "| " (e.g. DVWA high).
_SEP_PIPE = ("|", lambda cmd: f"{_BASE_VALUE}|{cmd}")
_SEP_AMP = ("&", lambda cmd: f"{_BASE_VALUE}&{cmd}")
_SEP_AND = ("&&", lambda cmd: f"{_BASE_VALUE}&&{cmd}")
_SEP_NL = ("newline", lambda cmd: f"{_BASE_VALUE}\n{cmd}")
_SEP_SUBST = ("$()", lambda cmd: f"{_BASE_VALUE}$({cmd})")
_SEP_BACKTICK = ("`", lambda cmd: f"{_BASE_VALUE}`{cmd}`")

_ALL_SEPARATORS: tuple[tuple[str, Callable[[str], str]], ...] = (
    _SEP_SEMI, _SEP_PIPE, _SEP_AMP, _SEP_AND, _SEP_NL, _SEP_SUBST, _SEP_BACKTICK,
)
# Separators that survive a hard filter which strips ``$ ( ) ; & `` `` and ``||`` but not a
# bare pipe or a newline (the DVWA-high regime and many WAFs).
_SURVIVING_SEPARATORS: tuple[tuple[str, Callable[[str], str]], ...] = (_SEP_PIPE, _SEP_NL)


# Command FORMS: each makes a shell OUTPUT the product A*B (benign — only arithmetic).
# ``arith`` uses ``$(( ))``; the ``expr`` forms avoid ``$ ( )`` entirely, so they keep
# working when those characters are stripped. ``expr-split`` also quote-splits the word
# ``expr`` to survive a literal-string blacklist. None is armed: no whoami/id, no file,
# no network, no reverse shell.
def _cmd_arith(a: int, b: int) -> str:
    return f"echo $(({a}*{b}))"


def _cmd_expr(a: int, b: int) -> str:
    return f"expr {a} '*' {b}"


def _cmd_expr_split(a: int, b: int) -> str:
    return f"e''xpr {a} '*' {b}"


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
        headers: dict[str, str], extra: dict[str, str], *, json_body: bool = False,
    ) -> HttpResponse:
        if method == "GET":
            # The injection is deliberate (not a passive read): mark it mutating so the
            # guard's action-shaped-URL heuristic does not reject the probe. Scope,
            # exclusions, category and rate limit are still enforced.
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
        json_body = bool(args.get("json_body"))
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
        marker = str(a * b)  # the COMPUTED product; never present in any payload text

        # Escalation, simplest -> most evasive (the first that COMPUTES the product wins):
        #  phase A — echo-arith across every separator (covers an unfiltered / lightly
        #    filtered sink, e.g. DVWA low/medium where a bare pipe still passes);
        #  phase B — $()-free `expr` forms across the separators that survive a hard filter
        #    stripping `$ ( ) ; & ` ||` (DVWA high and many WAFs). ``expr-split`` also
        #    quote-splits the word to dodge a literal "expr" blacklist.
        candidates: list[tuple[str, str, str]] = []  # (separator, form, payload)
        for label, build in _ALL_SEPARATORS:
            candidates.append((label, "arith", build(_cmd_arith(a, b))))
        for label, build in _SURVIVING_SEPARATORS:
            candidates.append((label, "expr", build(_cmd_expr(a, b))))
        for label, build in _SURVIVING_SEPARATORS:
            candidates.append((label, "expr-split", build(_cmd_expr_split(a, b))))

        # Baseline: a benign, non-injecting value. The marker must be absent here so a
        # server that happens to always contain the number cannot be mistaken for execution.
        r_base = self._send(method, url, param, _BASE_VALUE, headers, extra, json_body=json_body)
        baseline_has_marker = marker in _body_text(r_base)

        dumps = [_dump(f"baseline ({method})", method, url, param, _BASE_VALUE, extra, r_base)]
        executed = False
        computed_marker_present = False
        separator_used: str | None = None
        marker_form: str | None = None
        last_status = r_base.status
        answers = [("baseline", r_base.status)]  # BH84: (role, status), judged by ``_settle``
        attempts: list[str] = []

        for label, form, payload in candidates:
            resp = self._send(method, url, param, payload, headers, extra, json_body=json_body)
            last_status = resp.status
            answers.append(("test", resp.status))
            body = _body_text(resp)
            marker_in_body = marker in body
            attempts.append(f"{label}/{form}:{resp.status}:{'Y' if marker_in_body else 'n'}")
            dumps.append(
                _dump(f"inject [{label}/{form}]", method, url, param, payload, extra, resp)
            )
            # Proven execution: the shell COMPUTED the arithmetic (product in the body),
            # the product was NOT in what we sent (so it is not reflection), and it was
            # not already present in the baseline (so it is not pre-existing content).
            if computed_marker(body, _body_text(r_base), marker, payload):
                executed = True
                computed_marker_present = True
                separator_used = label
                marker_form = form
                break

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        who = str(identity) if identity else None
        co_fields = ",".join(sorted(extra)) or "(none)"
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} param={param} as {identity or '(anonymous)'} "
            f"co-fields=[{co_fields}]: "
            f"benign arithmetic injection via {len(candidates)} payloads "
            f"(echo-arith + $()-free expr forms; marker is the COMPUTED product, absent "
            f"from every payload)",
            "txt",
        )
        diff = (
            f"baseline={r_base.status} marker_in_baseline={baseline_has_marker}; "
            f"attempts=[{' '.join(attempts)}]; executed={executed} "
            f"separator_used={separator_used or '-'} marker_form={marker_form or '-'}"
        )
        facts: dict[str, Any] = {
            "executed": executed,
            "computed_marker_present": computed_marker_present,
            "captured": True,
            "answers": answers,
            "status": last_status,
            "diff": diff,
            "separator_used": separator_used,
            "marker_form": marker_form,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            f"COMMAND INJECTION CONFIRMED (separator {separator_used}, {marker_form})"
            if executed
            else "no command execution proven"
        )
        proof = build_proof(
            "computed_marker",
            [Sent("baseline", r_base, who), Sent("test", resp, who)],
            param=InjectedParam(param, param_location(method, json_body), payload),
            expect={"marker": marker},
        ) if executed else None
        summary, truncated = cap_summary(
            redact_observation_text(f"cmdi_probe {url} [{param}]: {verdict}\n{diff}"), ctx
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


# Exposed for tests / fakes that emulate a shell: the arithmetic patterns a vulnerable
# server would evaluate. Kept here so the detection contract is in one place.
_ARITH_RE = re.compile(r"\$\(\((\d+)\s*\*\s*(\d+)\)\)")
_EXPR_RE = re.compile(r"\bexpr\s+(\d+)\s+\*\s+(\d+)")


def compute_markers(text: str) -> list[str]:
    """Return the products a shell would compute for the benign markers in ``text``.

    Handles both ``echo $((A*B))`` and ``expr A '*' B`` (and its quote-split ``e''xpr``
    form): quotes are removed first, mimicking shell quote removal, so ``e''xpr`` becomes
    ``expr`` and ``'*'`` becomes ``*``. This is the SERVER side of the contract (what a
    vulnerable host does), provided so a test double can emulate execution without shelling
    out. The probe itself never calls it — the probe only observes the response.
    """
    # NB: this is an OPTIMISTIC emulator — it strips quotes then still multiplies, i.e. it
    # treats a quote-stripping filter as a success. A real shell would instead glob-expand
    # the now-unquoted ``*`` and ``expr`` would error. That mismatch can only make the real
    # world MISS (a clean false negative), never fake a finding: production never calls this
    # and decides solely from observed response bytes.
    shell = text.replace("''", "").replace('""', "").replace("'", "").replace('"', "")
    products = [str(int(m.group(1)) * int(m.group(2))) for m in _ARITH_RE.finditer(shell)]
    products += [str(int(m.group(1)) * int(m.group(2))) for m in _EXPR_RE.finditer(shell)]
    return products


__all__: Sequence[str] = ("CmdiProbe", "compute_markers")
