"""Builds the runtime tool registry + their catalog specs for the prompt."""

from __future__ import annotations

from bughunter.llm import ToolSpec
from bughunter.tools import Tool
from bughunter.tools.base import SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.enumerate import ReconProbe
from bughunter.tools.recon.http_probe import HttpProbe
from bughunter.tools.vuln.cmdi_probe import CmdiProbe
from bughunter.tools.vuln.csrf_probe import CsrfProbe
from bughunter.tools.vuln.idor_probe import IdorProbe
from bughunter.tools.vuln.sqli_probe import SqliProbe
from bughunter.tools.vuln.xss_probe import XssProbe

_HTTP_PROBE = ToolSpec(
    name="http_probe",
    description=(
        "GET one in-scope http(s) URL. Returns status, safe header facts, page title and "
        "any redirect Location (NOT followed). Read-only; action-shaped URLs are rejected."
    ),
    parameters={"url": "absolute in-scope http(s) URL to fetch"},
)
_RECON_PROBE = ToolSpec(
    name="recon_probe",
    description=(
        "Enumerate candidate endpoints under a base URL. Returns facts.endpoints: a list "
        "of {method, url, path, auth, has_id}. Read-only."
    ),
    parameters={"base": "base URL of the in-scope target, e.g. https://host"},
)
_IDOR_PROBE = ToolSpec(
    name="idor_probe",
    description=(
        "Cross-user object-reference test. Fetches the self object as self, the other "
        "object as self (the IDOR attempt) and as other (control); returns "
        "facts.cross_user_access and writes raw evidence. Identities are LABELS."
    ),
    parameters={
        "url_template": "object URL containing '{id}'",
        "id_self": "the acting identity's own object id",
        "id_other": "the other identity's object id (the target of the attempt)",
        "identity_self": "label of the acting identity",
        "identity_other": "label of the other identity",
    },
)
_CMDI_PROBE = ToolSpec(
    name="cmdi_probe",
    description=(
        "OS command-injection test (WSTG-INPV-12, CWE-78) on one parameter. Injects a "
        "BENIGN arithmetic payload through several shell separators (; | & && newline "
        "$() backticks) and returns facts.executed: proven only when the COMPUTED result "
        "appears in the response and was never in the payload (execution, not reflection). "
        "Writes raw evidence; identities are LABELS. No armed payload is ever sent."
    ),
    parameters={
        "url": "absolute in-scope endpoint URL carrying the injectable parameter",
        "param": "name of the parameter to inject",
        "method": "HTTP method: GET (query) or POST (form body); default GET",
        "identity": "optional label of an authenticated identity (session)",
        "extra_params": (
            "optional object of co-required fields sent alongside the injected param on "
            'every request (e.g. {"Submit":"Submit"} for a form that needs them)'
        ),
    },
)
_XSS_PROBE = ToolSpec(
    name="xss_probe",
    description=(
        "Reflected XSS test (WSTG-INPV-01, CWE-79) on one parameter. Injects a BENIGN, inert "
        "nonce-named marker through several context variants (raw tag, attribute breakout, "
        "mixed case, non-script event-handler tags) and returns facts.reflected_unescaped: "
        "true only when the marker's '<' '>' come back UN-ESCAPED in an HTML response and were "
        "absent from the baseline (reflection, NOT browser-verified execution). Reports "
        "facts.variant_used; writes raw evidence; identities are LABELS. No armed payload."
    ),
    parameters={
        "url": "absolute in-scope endpoint URL carrying the reflecting parameter",
        "param": "name of the parameter to inject the marker into",
        "method": "HTTP method: GET (query) or POST (form body); default GET",
        "identity": "optional label of an authenticated identity (session)",
        "extra_params": (
            "optional object of co-required fields sent alongside the injected param on "
            'every request (e.g. {"Submit":"Submit"} for a form that needs them)'
        ),
    },
)
_SQLI_PROBE = ToolSpec(
    name="sqli_probe",
    description=(
        "SQL-injection INJECTABILITY test (WSTG-INPV-05, CWE-89) on one parameter. Sends a "
        "BENIGN boolean differential (AND 1=1 vs AND 1=2) and a syntax-breaking quote across "
        "context variants (string / numeric / comment styles), and returns facts.confirmed: "
        "true only when a TRUE payload matches the baseline while a FALSE payload diverges "
        "REPRODUCIBLY, or a known SQL error signature appears that was absent from the "
        "baseline. Reports facts.signal_type (boolean/error/timing) and facts.variant_used. "
        "A bounded SLEEP time-based signal runs ONLY when enable_timing is set. NEVER extracts "
        "data (no UNION, no information_schema, no auth bypass, no stacked/destructive queries). "
        "Writes raw evidence; identities are LABELS. No armed payload."
    ),
    parameters={
        "url": "absolute in-scope endpoint URL carrying the injectable parameter",
        "param": "name of the parameter to inject",
        "method": "HTTP method: GET (query) or POST (form body); default GET",
        "identity": "optional label of an authenticated identity (session)",
        "extra_params": (
            "optional object of co-required fields sent alongside the injected param on "
            'every request (e.g. {"Submit":"Submit"} for a form that needs them)'
        ),
        "enable_timing": (
            "optional bool; when true, also try ONE bounded time-based (SLEEP) signal "
            "(off by default — it loads the server)"
        ),
    },
)
_CSRF_PROBE = ToolSpec(
    name="csrf_probe",
    description=(
        "MUTATING Cross-Site Request Forgery test (WSTG-SESS-05, CWE-352). Fetches the "
        "form, detects and STRIPS the anti-CSRF token, replays the BENIGN state-changing "
        "action without it (and with a forged Referer to defeat a weak Referer check), "
        "verifies the change via the 'success' signal, then RESTORES the prior value. "
        "Returns facts.confirmed: true ONLY when the change succeeds without a valid token "
        "and no SameSite cookie would block it. Off the MCP surface; needs --enable-mutation. "
        "Identities are LABELS; no armed payload — only the operator's reversible change."
    ),
    parameters={
        "url": "absolute in-scope URL of the state-changing endpoint (and its form)",
        "method": "HTTP method: GET (query) or POST (form body); default GET",
        "fields": "object of benign field->value for the state change (e.g. a new value)",
        "success": "a string that appears in the response ONLY when the change succeeded",
        "restore": "object of field->value that restores the prior state (reversibility)",
        "identity": "label of the authenticated identity whose session is being forged",
    },
)


def build_tools(http: HttpClient) -> dict[str, Tool]:
    """P0 tool set (http_probe only). Kept for the P0 smoke path."""
    probe = HttpProbe(http)
    return {probe.name: probe}


def tool_specs() -> list[ToolSpec]:
    """P0 catalog."""
    return [_HTTP_PROBE]


def all_tool_specs() -> list[ToolSpec]:
    """The FULL runtime catalog (every family), as data only — no tool is instantiated.

    Used by the offline training export to advertise the same ``tools`` the runtime can
    offer, without building an HttpClient or touching a target.
    """
    return [
        _HTTP_PROBE, _RECON_PROBE, _IDOR_PROBE, _CMDI_PROBE, _XSS_PROBE, _SQLI_PROBE,
        _CSRF_PROBE,
    ]


def build_runtime_tools(
    http: HttpClient,
    sessions: SessionStore,
    *,
    include_cmdi: bool = False,
    include_csrf: bool = False,
    include_xss: bool = False,
    include_sqli: bool = False,
) -> tuple[dict[str, Tool], list[ToolSpec]]:
    """Full P1 tool set (recon + idor + http_probe) and its catalog.

    ``include_cmdi`` adds the command-injection probe; ``include_xss`` adds the reflected-XSS
    probe; ``include_sqli`` adds the SQL-injection probe (all three read-only but active);
    ``include_csrf`` adds the MUTATING CSRF probe. All are OFF by default so the MCP runtime
    (the Claude/ChatGPT brain) keeps IDOR as its only vulnerability family — the CLI verticals
    opt in explicitly, and the MCP runtime calls this positionally so none ever reaches the MCP
    surface. ``csrf`` is mutating and is only enabled by the CLI behind ``--enable-mutation``.
    """
    tools: dict[str, Tool] = {
        "http_probe": HttpProbe(http),
        "recon_probe": ReconProbe(http),
        "idor_probe": IdorProbe(http, sessions),
    }
    specs = [_HTTP_PROBE, _RECON_PROBE, _IDOR_PROBE]
    if include_cmdi:
        tools["cmdi_probe"] = CmdiProbe(http, sessions)
        specs.append(_CMDI_PROBE)
    if include_xss:
        tools["xss_probe"] = XssProbe(http, sessions)
        specs.append(_XSS_PROBE)
    if include_sqli:
        tools["sqli_probe"] = SqliProbe(http, sessions)
        specs.append(_SQLI_PROBE)
    if include_csrf:
        tools["csrf_probe"] = CsrfProbe(http, sessions)
        specs.append(_CSRF_PROBE)
    return tools, specs
