"""nosqli_probe — deterministic NoSQL operator-injection test (WSTG-INPV-05, CWE-943).

Given one filter/search parameter on an in-scope endpoint, it decides, by code, whether the
parameter lets an input-supplied MongoDB-style comparison operator (``$ne`` / ``$eq``)
change the query semantics — observed as a reproducible boolean widening/narrowing of the
result set, never by extracting any data.

Benign-by-construction (repo safety, PLAN §6): the only values sent are a harmless reserved
marker (``bhx-nomatch``, chosen never to match real data) wrapped in a ``$ne`` or ``$eq``
operator. There is NO extraction: no projection, no ``$where``, no regex dump, no auth
bypass. The decision is a pure boolean DIFFERENTIAL over captured response bytes — ``$ne``
(match-everything-except-marker) should WIDEN the set while ``$eq`` (match-only-marker)
EMPTIES it. It is run only against a read-only search/filter field, never a login or a
mutating form.

A positive requires the differential to be REPRODUCIBLE across independent trials: on every
trial the ``$ne`` body must both differ from the ``$eq`` body AND be longer than it. One
flaky trial is enough to reject. Raw evidence (baseline + each trial's true/false pair) is
written to disk; the summary/facts never carry a payload, operator sigil or credential.

GROUP mode (BH62, body-only): a non-empty ``args["group_params"]`` list makes the probe wrap
the SAME operator around EVERY named param TOGETHER (TRUE = all ``{"$ne":marker}``, FALSE =
all ``{"$eq":marker}``, baseline = all literal), to catch a multi-field bypass (typically
auth) that is invisible when the operator hits only one field at a time. The signal, trials
and benign-by-construction guarantees are identical to the mono mode; ``facts`` merely gains
``group:True`` + ``params:[…]`` and ``build_proof`` keeps a single representative param.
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
from ..proof import Sent, build_proof
from ..safety import redact_observation_text

# A benign literal baseline value (a plain string, no operator) and a reserved marker that is
# vanishingly unlikely to equal any real stored value (so ``$eq`` on it empties the set).
_BASE_VALUE = "bhx"
_MARKER = "bhx-nomatch"

# Independent repetitions of the true/false couple. Confirmation requires the differential to
# hold on EVERY trial; kept small to respect the RPS budget.
_TRIALS = 2


def operator_widened(true_body: bytes, false_body: bytes) -> bool:
    return true_body != false_body and len(true_body) > len(false_body)


def _inject_url(
    url: str, inject_key: str, value: str, extra: dict[str, str], base_param: str,
) -> str:
    """Return ``url`` with ``inject_key`` set to ``value``, dropping any prior ``base_param``.

    ``inject_key`` may carry an object-notation operator (``param[$ne]``). Every pre-existing
    occurrence of ``base_param`` or its bracket forms is removed so exactly one encoding of
    the parameter is sent; unrelated query params and ``extra`` are preserved.
    """
    parts = urlsplit(url)
    kept = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k != base_param and not k.startswith(base_param + "[") and k not in extra
    ]
    kept.extend(extra.items())
    kept.append((inject_key, value))
    query = urlencode(kept, quote_via=quote)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


class NosqliProbe:
    """Prove NoSQL operator injection via a reproducible boolean ``$ne``/``$eq`` differential."""

    name = "nosqli_probe"
    # Active test against an authorised target. Read-only: only a comparison operator is
    # varied on a search/filter field; no state change, no data extraction.
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient, sessions: SessionStore) -> None:
        self._http = http
        self._sessions = sessions

    # -- request helpers ------------------------------------------------------

    def _headers(self, identity: object | None) -> dict[str, str]:
        if not identity:
            return {}
        return dict(self._sessions.get(str(identity)).headers)

    def _send_query(
        self, method: str, url: str, inject_key: str, value: str,
        extra: dict[str, str], base_param: str, headers: dict[str, str],
    ) -> HttpResponse:
        # ``mutating=True`` only waives the guard's safe-read heuristic for the operator-shaped
        # URL; scope, exclusions, category and rate limit still apply.
        return self._http.request(
            method, _inject_url(url, inject_key, value, extra, base_param), self.category,
            headers=headers, mutating=True,
        )

    def _send_body(
        self, method: str, url: str, obj: dict[str, Any], headers: dict[str, str],
    ) -> HttpResponse:
        content = json.dumps(obj).encode("utf-8")
        hdrs = {**headers, "Content-Type": "application/json"}
        return self._http.request(
            method, url, self.category, headers=hdrs, mutating=True, content=content,
        )

    # -- run ------------------------------------------------------------------

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard
        url_arg = args.get("url")
        param_arg = args.get("param")
        if not url_arg or not param_arg:
            raise ValueError("nosqli_probe requires non-empty 'url' and 'param'")
        url = str(url_arg)
        param = str(param_arg)
        method = str(args.get("method", "GET")).upper()
        identity = args.get("identity")
        headers = self._headers(identity)
        extra_raw = args.get("extra_params") or {}
        extra = (
            {str(k): str(v) for k, v in extra_raw.items()}
            if isinstance(extra_raw, dict)
            else {}
        )
        extra.pop(param, None)

        # BH62: GROUP mode iff a non-empty ``group_params`` list is given — the operator hits
        # ALL named params TOGETHER (body-only), to catch a multi-field bypass invisible to the
        # mono-param mode. Empty/absent => mono-param mode, byte-identical to before.
        group = [str(x) for x in (args.get("group_params") or [])]

        # Body injection iff POST with a JSON-object template; else query (bracket) injection.
        template: dict[str, Any] | None = None
        group_template: dict[str, Any] = {}  # non-optional view used only in group mode
        body_arg = args.get("body")
        if group:
            # Group mode is a programming contract with the caller (the synth guarantees a POST
            # JSON body); a missing/unparseable body here is a caller bug, not a probe outcome.
            if method != "POST" or not body_arg:
                raise ValueError("nosqli_probe group mode requires a POST 'body' (JSON object)")
            try:
                parsed = json.loads(str(body_arg))
            except ValueError:
                parsed = None
            if not isinstance(parsed, dict):
                raise ValueError("nosqli_probe group mode requires a JSON-object 'body'")
            gset = set(group)
            group_template = {k: v for k, v in parsed.items() if k not in gset}
            template = group_template
        elif method == "POST" and body_arg:
            try:
                parsed = json.loads(str(body_arg))
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                template = {k: v for k, v in parsed.items() if k != param}
        location = "body" if template is not None else "query"
        # Evidence label: the whole group when grouped, else the single param (mono-identical).
        label_param = ",".join(group) if group else param

        def send_true() -> HttpResponse:
            if group:
                obj = {**group_template, **{p: {"$ne": _MARKER} for p in group}}
                return self._send_body(method, url, obj, headers)
            if template is not None:
                return self._send_body(method, url, {**template, param: {"$ne": _MARKER}}, headers)
            return self._send_query(method, url, f"{param}[$ne]", _MARKER, extra, param, headers)

        def send_false() -> HttpResponse:
            if group:
                obj = {**group_template, **{p: {"$eq": _MARKER} for p in group}}
                return self._send_body(method, url, obj, headers)
            if template is not None:
                return self._send_body(method, url, {**template, param: {"$eq": _MARKER}}, headers)
            return self._send_query(method, url, f"{param}[$eq]", _MARKER, extra, param, headers)

        # Baseline: a benign literal (no operator) — evidence the differential is operator-driven.
        if group:
            base_obj = {**group_template, **{p: _BASE_VALUE for p in group}}
            r_base = self._send_body(method, url, base_obj, headers)
        elif template is not None:
            r_base = self._send_body(method, url, {**template, param: _BASE_VALUE}, headers)
        else:
            r_base = self._send_query(method, url, param, _BASE_VALUE, extra, param, headers)

        dumps = [_dump(f"baseline ({method}/{location})", method, url, label_param, r_base)]
        trials: list[str] = []
        pairs: list[tuple[str, HttpResponse]] = []
        confirmed = True
        last_status = r_base.status

        for i in range(1, _TRIALS + 1):
            r_true = send_true()
            r_false = send_false()
            last_status = r_true.status
            widened = operator_widened(r_true.body, r_false.body)
            pairs += [("true", r_true), ("false", r_false)]
            confirmed = confirmed and widened
            trials.append(
                f"t{i}:ne={r_true.status}/{len(r_true.body)}B "
                f"eq={r_false.status}/{len(r_false.body)}B widened={'Y' if widened else 'n'}"
            )
            dumps.append(_dump(f"trial {i} TRUE [$ne]", method, url, label_param, r_true))
            dumps.append(_dump(f"trial {i} FALSE [$eq]", method, url, label_param, r_false))

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        who = str(identity) if identity else None
        co_fields = ",".join(sorted(extra)) or "(none)"
        # BH62: in group mode the evidence names the whole group of params hit TOGETHER.
        target_desc = f"params=[{','.join(group)}]" if group else f"param={param}"
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} {target_desc} as {identity or '(anonymous)'} "
            f"co-fields=[{co_fields}] location={location}: benign NoSQL operator-injection "
            f"probe. A reserved marker is wrapped in a not-equal operator (TRUE, should widen "
            f"the result set) vs an equal operator (FALSE, should empty it), repeated over "
            f"{_TRIALS} independent trials. A positive is a boolean differential reproducible "
            f"on every trial (TRUE body differs from and is longer than FALSE). No extraction",
            "txt",
        )
        diff = (
            f"baseline={r_base.status}/{len(r_base.body)}B location={location}; "
            f"trials=[{' | '.join(trials)}]; confirmed={confirmed}"
        )
        facts: dict[str, Any] = {
            "confirmed": confirmed,
            "operator_used": "ne",
            "location": location,
            "captured": True,
            # BH84: (role, status), judged by ``_settle``
            "answers": [("baseline", r_base.status), *(("test", r.status) for _, r in pairs)],
            "status": last_status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        if group:  # BH62: ONLY the group mode adds these keys (mono facts stay byte-identical)
            facts["group"] = True
            facts["params"] = group
        verdict = (
            f"NOSQL INJECTION CONFIRMED (reproducible boolean differential, {location})"
            if confirmed
            else "no reproducible NoSQL differential"
        )
        proof = build_proof(
            "operator_differential",
            [Sent("baseline", r_base, who),
             *(Sent(role, r, who) for role, r in pairs)],
            param=InjectedParam(param, "json" if template is not None else "query", _MARKER),
        ) if confirmed else None
        summary, truncated = cap_summary(
            redact_observation_text(f"nosqli_probe {url} [{param}]: {verdict}\n{diff}"), ctx
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
            truncated=truncated, replay=proof,
        )


def _dump(label: str, method: str, url: str, param: str, resp: HttpResponse) -> str:
    head = f"# {label}: {method} {url} [{param}] -> {resp.status} {resp.reason}\n"
    head += f"body-bytes: {len(resp.body)}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = resp.body.decode("utf-8", errors="replace")
    return redact_observation_text(f"{head}\n\n{body}")


__all__: Sequence[str] = ("NosqliProbe",)
