"""csrf_probe — deterministic Cross-Site Request Forgery test (WSTG-SESS-05, CWE-352).

CSRF is the ABSENCE of protection on a state-changing action: a request a cross-site
attacker can forge (because the browser attaches the victim's ambient session) and that
the server performs anyway, having no unpredictable anti-CSRF token / SameSite cookie /
Origin check to stop it.

This probe is MUTANT by nature — unlike idor/cmdi it must actually CHANGE server state to
prove the point. It does so SAFELY:

* the change is BENIGN and operator-chosen (``fields``), and
* it is immediately RESTORED to the prior value (``restore``), so the target is left as
  it was found.

It is therefore kept OUT of the MCP surface and only runs behind an explicit
``--enable-mutation`` opt-in, scope-gated like every other egress, against an authorised
target with a disposable test account.

How a genuine CSRF test must work (and why token DETECTION is load-bearing): a cross-site
attacker cannot read the victim's unpredictable anti-CSRF token, so the test replays the
state-changing request **with that token STRIPPED**. If the change still happens → there
is no effective protection → CSRF. If stripping the token makes the server reject the
request → the token is enforced → NOT a finding (true negative). Detecting which form
field is the token is exactly what lets us strip it; without that step we would replay the
harvested valid token and wrongly "confirm" a protected endpoint.

Regimes this distinguishes (e.g. DVWA):
* low    — no token at all → tokenless change succeeds → CONFIRMED.
* medium — a weak Referer substring check → bypassed with a forged Referer that merely
           CONTAINS the host → CONFIRMED.
* high   — an unpredictable per-request token is required; the tokenless request is
           REJECTED → NO finding (true negative; zero false positive is the hard bar).

Credits: methodology adapted (not copied) from the consolidated Red-Team / Bug-Bounty
skill that fuses **Claude-BugHunter** (github.com/elementalsouls/Claude-BugHunter) and
**Claude-Red** (github.com/SnailSploit/claude-red) — §"CSRF" (token absent/non vérifié,
SameSite, bypass via Referer/méthode). Claude-Red's public index carries no standalone
CSRF skill yet (on its roadmap), so the binary decision criteria here are grounded in
OWASP WSTG-SESS-05 (anti-CSRF tokens, SameSite, Origin/Referer). No armed payload: the
only action sent is the operator's benign, reversible field change.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, SessionStore, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from ..safety import redact_observation_text

# Field names that denote an anti-CSRF / synchronizer token (case-insensitive, matched as a
# whole word allowing common separators). These are the fields a real CSRF PoC must STRIP,
# because a cross-site attacker cannot know their unpredictable value.
_TOKEN_NAME_RE = re.compile(
    r"(?:^|[_\-])?(?:"
    r"csrf|xsrf|_?csrf_?token|csrfmiddlewaretoken|authenticity_token|"
    r"__requestverificationtoken|request_?verification_?token|anti[_\-]?csrf|"
    r"user_token|form_?token|nonce|_?wpnonce|_?token"
    r")(?:$|[_\-]?token)?",
    re.IGNORECASE,
)

# A hidden input whose value looks high-entropy (hex / base64-ish, length >= 16) is treated
# as a probable token even if its name is unfamiliar — belt and braces for the stripping.
_HIGH_ENTROPY_RE = re.compile(r"^[A-Za-z0-9+/=_\-]{16,}$")

# Extract <input ...> fields from a form: name + value, in either attribute order.
_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_ATTR_NAME_RE = re.compile(r"\bname\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_ATTR_VALUE_RE = re.compile(r"\bvalue\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_ATTR_TYPE_RE = re.compile(r"\btype\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)

# A session-cookie carrying SameSite=Strict|Lax would not be attached on a cross-site
# request, so the forgeable attack premise fails → not a finding.
_SAMESITE_RE = re.compile(r"samesite\s*=\s*(strict|lax)", re.IGNORECASE)


def _is_token_field(name: str, value: str, input_type: str) -> bool:
    if _TOKEN_NAME_RE.fullmatch(name) or _TOKEN_NAME_RE.search(name):
        return True
    # Only treat an unknown-named field as a token when it is hidden AND high-entropy, to
    # avoid stripping a legitimate business field.
    return input_type.lower() == "hidden" and bool(_HIGH_ENTROPY_RE.match(value))


def detect_token_fields(form_html: str) -> dict[str, str]:
    """Return the form's anti-CSRF token fields as ``{name: value}``.

    Exposed at module level so the mutation test can neutralise it: with this returning an
    empty mapping, the probe replays the harvested VALID token and a token-protected (DVWA
    high) endpoint is wrongly "confirmed" — proving the detection is what prevents the
    false positive.
    """
    tokens: dict[str, str] = {}
    for tag in _INPUT_TAG_RE.findall(form_html):
        name_m = _ATTR_NAME_RE.search(tag)
        if not name_m or not name_m.group(1):
            continue
        name = name_m.group(1)
        value_m = _ATTR_VALUE_RE.search(tag)
        value = value_m.group(1) if value_m else ""
        type_m = _ATTR_TYPE_RE.search(tag)
        itype = type_m.group(1) if type_m else ""
        if _is_token_field(name, value, itype):
            tokens[name] = value
    return tokens


def _harvest_form_fields(form_html: str) -> dict[str, str]:
    """Harvest every named ``<input>`` (name -> value) from the form.

    A real CSRF PoC replays the whole form; we harvest it so the request is realistic, then
    strip the detected token(s). Operator ``fields`` overlay these defaults.
    """
    fields: dict[str, str] = {}
    for tag in _INPUT_TAG_RE.findall(form_html):
        name_m = _ATTR_NAME_RE.search(tag)
        if not name_m or not name_m.group(1):
            continue
        value_m = _ATTR_VALUE_RE.search(tag)
        fields[name_m.group(1)] = value_m.group(1) if value_m else ""
    return fields


def _inject_url(url: str, fields: dict[str, str]) -> str:
    parts = urlsplit(url)
    kept = [(k, v) for k, v in _parse_query(parts.query) if k not in fields]
    kept.extend(fields.items())
    query = urlencode(kept, quote_via=quote)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _parse_query(query: str) -> list[tuple[str, str]]:
    from urllib.parse import parse_qsl

    return parse_qsl(query, keep_blank_values=True)


class CsrfProbe:
    """Prove a state change survives WITHOUT a valid anti-CSRF token, then restore it."""

    name = "csrf_probe"
    # Mutating action against an authorised test target.
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient, sessions: SessionStore) -> None:
        self._http = http
        self._sessions = sessions

    def _headers(self, identity: object | None) -> dict[str, str]:
        if not identity:
            return {}
        return dict(self._sessions.get(str(identity)).headers)

    def _send(
        self, method: str, url: str, fields: dict[str, str], headers: dict[str, str]
    ) -> HttpResponse:
        # Every csrf request is mutating: the scope guard still enforces scope / exclusions /
        # category / rate limit, but skips the action-shaped-URL read heuristic (we are
        # deliberately hitting a state-changing endpoint).
        if method == "GET":
            return self._http.request(
                "GET", _inject_url(url, fields), self.category, headers=headers, mutating=True
            )
        body = urlencode(list(fields.items())).encode("utf-8")
        hdrs = {**headers, "Content-Type": "application/x-www-form-urlencoded"}
        return self._http.request(
            method, url, self.category, headers=hdrs, mutating=True, content=body
        )

    def _request_fields(
        self, form_fields: dict[str, str], operator_fields: dict[str, str],
        token_fields: dict[str, str],
    ) -> dict[str, str]:
        """Harvested form fields, overlaid with the operator's benign values, token STRIPPED."""
        merged = {**form_fields, **operator_fields}
        for token_name in token_fields:
            merged.pop(token_name, None)
        return merged

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard  # the injected HttpClient holds the authoritative guard
        url_arg = args.get("url")
        if not url_arg:
            raise ValueError("csrf_probe requires a non-empty 'url'")
        url = str(url_arg)
        method = str(args.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            raise ValueError("csrf_probe 'method' must be GET or POST")
        fields_raw = args.get("fields")
        if not isinstance(fields_raw, dict) or not fields_raw:
            raise ValueError("csrf_probe requires non-empty 'fields' (the benign change)")
        operator_fields = {str(k): str(v) for k, v in fields_raw.items()}
        success = str(args.get("success", ""))
        if not success:
            raise ValueError("csrf_probe requires a 'success' signal to verify the change")
        restore_raw = args.get("restore") or {}
        restore_fields = (
            {str(k): str(v) for k, v in restore_raw.items()}
            if isinstance(restore_raw, dict) else {}
        )
        identity = args.get("identity")
        headers = self._headers(identity)

        # 1. Fetch the form (baseline) with the session: harvest its fields, detect the
        #    anti-CSRF token, and read the baseline body so the success signal must be a
        #    genuine CHANGE, not pre-existing form content.
        r_form = self._send(method, url, {}, headers)
        form_body = _body_text(r_form)
        form_fields = _harvest_form_fields(form_body)
        token_fields = detect_token_fields(form_body)
        samesite_protected = _has_samesite_protection(r_form.headers)
        success_in_baseline = success in form_body

        req_fields = self._request_fields(form_fields, operator_fields, token_fields)
        host = urlsplit(url).hostname or ""

        dumps = [_dump(f"form/baseline ({method})", method, url, {}, r_form)]
        state_changed = False
        bypass_used: str | None = None
        last_status = r_form.status
        # BH84: (role, status), judged by ``_settle``. A form POSTed bare has no token either: its
        # 403 may be the answer of a fixed server, so it is no control.
        answers = [("baseline" if method == "GET" else "test", r_form.status)]

        # 2. Attempt the state change WITHOUT a valid token. First with no Referer/Origin
        #    (catches the no-protection regime), then with a FORGED Referer/Origin that
        #    merely CONTAINS the host (catches a weak substring Referer/Origin check).
        attempts: list[tuple[str, dict[str, str]]] = [
            ("none", {}),
            (
                "referer",
                {
                    "Referer": f"http://attacker.invalid/{host}/",
                    "Origin": "http://attacker.invalid",
                },
            ),
        ]
        success_attempt_headers = headers
        attempt_log: list[str] = []
        for bypass, extra in attempts:
            attempt_headers = {**headers, **extra}
            resp = self._send(method, url, req_fields, attempt_headers)
            last_status = resp.status
            answers.append(("forged", resp.status))
            body = _body_text(resp)
            changed = success in body and not success_in_baseline
            attempt_log.append(f"{bypass}:{resp.status}:{'Y' if changed else 'n'}")
            dumps.append(_dump(f"change [bypass={bypass}]", method, url, req_fields, resp))
            if changed:
                state_changed = True
                bypass_used = bypass
                success_attempt_headers = attempt_headers
                break

        # 3. RESTORE: if we changed state, immediately put it back (benign, reversible). Use
        #    the headers of the successful attempt so the restore request also goes through.
        restore_attempted = False
        restore_ok = False
        if state_changed and restore_fields:
            restore_attempted = True
            restore_req = self._request_fields(form_fields, restore_fields, token_fields)
            # S18-E (PLAN §S18E.15): the restore undoes the change made just above, so the
            # availability quarantine never blocks it; the guard and the pacer still apply.
            with self._http.quarantine_exempt():
                r_restore = self._send(method, url, restore_req, success_attempt_headers)
            restore_ok = r_restore.status < 400
            dumps.append(_dump("restore", method, url, restore_req, r_restore))

        # 4. CODE decides the finding. Confirmed iff the state changed WITHOUT a valid token
        #    AND no SameSite cookie protection would have blocked the forged request.
        confirmed = state_changed and not samesite_protected

        evidence = "\n\n".join(dumps)
        response_ref = write_raw(ctx, self.name, evidence, "http")
        request_ref = write_raw(
            ctx, self.name,
            f"{method} {url} as {identity or '(anonymous)'}: benign state-changing "
            f"request replayed WITHOUT the anti-CSRF token "
            f"(detected token fields: {sorted(token_fields) or '(none)'}); "
            f"fields={sorted(operator_fields)}; restore={sorted(restore_fields) or '(none)'}",
            "txt",
        )
        diff = (
            f"form_status={r_form.status} token_detected={bool(token_fields)} "
            f"samesite_protected={samesite_protected} "
            f"attempts=[{' '.join(attempt_log)}] state_changed={state_changed} "
            f"bypass_used={bypass_used or '-'} restore_attempted={restore_attempted} "
            f"restore_ok={restore_ok}"
        )
        facts: dict[str, Any] = {
            "confirmed": confirmed,
            "state_changed": state_changed,
            "bypass_used": bypass_used,
            "token_detected": bool(token_fields),
            "token_fields": sorted(token_fields),
            "samesite_protected": samesite_protected,
            "restore_attempted": restore_attempted,
            "restore_ok": restore_ok,
            "captured": True,
            "answers": answers,
            "status": last_status,
            "form_status": r_form.status,
            "diff": diff,
            "request_ref": request_ref,
            "response_ref": response_ref,
        }
        if confirmed:
            verdict = f"CSRF CONFIRMED (bypass={bypass_used})"
        elif state_changed and samesite_protected:
            verdict = "state changed but a SameSite cookie would block a cross-site request"
        elif token_fields:
            verdict = "no CSRF: an anti-CSRF token is required and the tokenless request failed"
        else:
            verdict = "no state change proven without a valid token"
        summary, truncated = cap_summary(
            redact_observation_text(f"csrf_probe {url}: {verdict}\n{diff}"), ctx
        )
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=response_ref,
            truncated=truncated,
        )


def _body_text(resp: HttpResponse) -> str:
    return resp.body.decode("utf-8", errors="replace")


def _has_samesite_protection(headers: dict[str, str]) -> bool:
    for key, value in headers.items():
        if key.lower() == "set-cookie" and _SAMESITE_RE.search(value):
            return True
    return False


def _dump(
    label: str, method: str, url: str, fields: dict[str, str], resp: HttpResponse
) -> str:
    head = f"# {label}: {method} {url} -> {resp.status} {resp.reason}\n"
    if fields:
        head += f"fields: {sorted(fields)}\n"
    head += "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    return redact_observation_text(f"{head}\n\n{_body_text(resp)}")


__all__: Sequence[str] = ("CsrfProbe", "detect_token_fields")
