"""ssti_probe — deterministic server-side template injection test (WSTG-INPV-18, CWE-1336/CWE-94).

Given one injectable parameter on an in-scope endpoint, it injects a BENIGN template
expression that a vulnerable engine would EVALUATE to a fixed arithmetic product, and
decides, by code, whether the server actually *evaluated* the template — as opposed to
merely *reflecting* the expression back.

Benign-by-construction (repo safety, PLAN §6): the only expression sent is harmless
INTEGER ARITHMETIC (``1337*7331``), wrapped in each engine's delimiters. Proven
evaluation = the COMPUTED product ``9801547`` appears in the response AND was never
present in the expression we sent (the payload carries ``1337*7331``, never ``9801547``)
AND it was absent from a baseline that omits the expression. No code gadget is ever
emitted — no ``__``/config/self/lipsum/cycler, no exec/eval/system/getClass/popen, no
file/network access, no object traversal of any kind. The probe cannot escalate past
integer arithmetic; a real SSTI operator would, but this tool deliberately does not.

Engine-delimiter variants are tried in order; the first one that proves evaluation wins
(so a Jinja-only filter that misses ``${…}`` is still caught via FreeMarker/EL —
echelonnement). The raw request/response of the baseline and every attempt are written to
disk as evidence; the summary/facts never carry a token.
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
from ..proof import Sent, build_proof, computed_marker, param_location
from ..safety import redact_observation_text

# A benign, non-injecting baseline value (no template delimiters). The computed MARKER must
# be absent from the baseline response, so a page that always contains the number cannot be
# mistaken for evaluation.
_BASE_VALUE = "bhx"

# The two operands and their product. The operands are large, co-prime-ish and chosen so the
# product (8 digits) is astronomically unlikely to appear by coincidence, and so that the
# product is NEVER a substring of the expression text ``1337*7331``.
_OPERAND_A = 1337
_OPERAND_B = 7331
MARKER = str(_OPERAND_A * _OPERAND_B)  # "9801547" — the COMPUTED value, never in a payload


def build_variants() -> list[tuple[str, str]]:
    """Return the engine-delimiter variants as ``(label, payload)``.

    ``payload`` is the value injected into the parameter: an INTEGER arithmetic expression
    wrapped in one template engine's delimiters, computing :data:`MARKER`. Ordered by engine
    popularity. Every variant is integer arithmetic only — never an object/attribute gadget.
    """
    expr = f"{_OPERAND_A}*{_OPERAND_B}"
    return [
        ("jinja", "{{" + expr + "}}"),          # Jinja2 / Twig
        ("freemarker", "${" + expr + "}"),       # FreeMarker / JSP-EL / Thymeleaf expr
        ("ruby", "#{" + expr + "}"),             # Ruby ERB / Slim / some EL
        ("thymeleaf", "*{" + expr + "}"),        # Thymeleaf selection expression
        ("razor", "@(" + expr + ")"),            # ASP.NET Razor
    ]


# Server-side EMULATOR (test double only): what a vulnerable engine would render for each
# benign variant. The probe itself NEVER calls this — it decides solely from response bytes.
_EVAL_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}"),   # jinja / twig
    re.compile(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),       # freemarker / EL
    re.compile(r"#\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),        # ruby
    re.compile(r"\*\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),       # thymeleaf
    re.compile(r"@\(\s*(\d+)\s*\*\s*(\d+)\s*\)"),        # razor
)


def evaluate_template(text: str) -> list[str]:
    """Return the products a template engine would compute for the benign markers in ``text``.

    This is the SERVER side of the contract (what a vulnerable host does), provided so a test
    double can emulate evaluation without a real engine. Production never calls it: the probe
    only observes the response. An emulator that over-matches can only make the real world
    MISS (a clean false negative), never fake a finding.
    """
    products: list[str] = []
    for rx in _EVAL_RES:
        products += [str(int(m.group(1)) * int(m.group(2))) for m in rx.finditer(text)]
    return products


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


class SstiProbe:
    """Prove SSTI on one parameter via a benign computed-arithmetic marker."""

    name = "ssti_probe"
    # Active injection against an authorised test target (not a passive read). SSTI is
    # read-only here (no server state changes); the category reflects that payloads are sent.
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
            # The injection is deliberate (an SSTI test; no server state changes).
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
            raise ValueError("ssti_probe requires non-empty 'url' and 'param'")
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

        variants = build_variants()

        # Baseline: a benign, non-injecting value. MARKER must be absent here so a server that
        # happens to always contain the number cannot be mistaken for evaluation.
        r_base = self._send(method, url, param, _BASE_VALUE, headers, extra, json_body=json_body)
        baseline_has_marker = MARKER in _body_text(r_base)

        dumps = [_dump(f"baseline ({method})", method, url, param, _BASE_VALUE, extra, r_base)]
        evaluated = False
        variant_used: str | None = None
        last_status = r_base.status
        answers = [("baseline", r_base.status)]  # BH84: (role, status), judged by ``_settle``
        attempts: list[str] = []

        for label, payload in variants:
            resp = self._send(method, url, param, payload, headers, extra, json_body=json_body)
            last_status = resp.status
            answers.append(("test", resp.status))
            body = _body_text(resp)
            marker_in_body = MARKER in body
            attempts.append(f"{label}:{resp.status}:{'Y' if marker_in_body else 'n'}")
            dumps.append(_dump(f"inject [{label}]", method, url, param, payload, extra, resp))
            # Proven evaluation: the engine COMPUTED the arithmetic (product in the body),
            # the product was NOT in what we sent (so it is not reflection), and it was not
            # already present in the baseline (so it is not pre-existing content).
            if computed_marker(body, _body_text(r_base), MARKER, payload):
                evaluated = True
                variant_used = label
                break

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        who = str(identity) if identity else None
        co_fields = ",".join(sorted(extra)) or "(none)"
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} param={param} as {identity or '(anonymous)'} "
            f"co-fields=[{co_fields}]: benign SSTI probe via {len(variants)} engine-delimiter "
            f"variants (jinja/freemarker/ruby/thymeleaf/razor), INTEGER ARITHMETIC ONLY; a "
            f"positive is the COMPUTED product reflected into the response and absent from "
            f"both the payload and the baseline (evaluation, not reflection)",
            "txt",
        )
        diff = (
            f"baseline={r_base.status} marker_in_baseline={baseline_has_marker}; "
            f"attempts=[{' '.join(attempts)}]; evaluated={evaluated} "
            f"variant_used={variant_used or '-'}"
        )
        facts: dict[str, Any] = {
            "evaluated": evaluated,
            "variant_used": variant_used,
            "captured": True,
            "answers": answers,
            "status": last_status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        verdict = (
            f"SSTI CONFIRMED (template evaluated, engine {variant_used})"
            if evaluated
            else "no template evaluation proven"
        )
        proof = build_proof(
            "computed_marker",
            [Sent("baseline", r_base, who), Sent("test", resp, who)],
            param=InjectedParam(param, param_location(method, json_body), payload),
            expect={"marker": MARKER},
        ) if evaluated else None
        summary, truncated = cap_summary(
            redact_observation_text(f"ssti_probe {url} [{param}]: {verdict}\n{diff}"), ctx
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


__all__: Sequence[str] = ("MARKER", "SstiProbe", "build_variants", "evaluate_template")
