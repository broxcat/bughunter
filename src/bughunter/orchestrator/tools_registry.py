"""Builds the runtime tool registry + their catalog specs for the prompt."""

from __future__ import annotations

from bughunter.llm import ToolSpec
from bughunter.tools import Tool
from bughunter.tools.base import SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.enumerate import ReconProbe
from bughunter.tools.recon.http_probe import HttpProbe
from bughunter.tools.vuln.cmdi_probe import CmdiProbe
from bughunter.tools.vuln.idor_probe import IdorProbe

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


def build_tools(http: HttpClient) -> dict[str, Tool]:
    """P0 tool set (http_probe only). Kept for the P0 smoke path."""
    probe = HttpProbe(http)
    return {probe.name: probe}


def tool_specs() -> list[ToolSpec]:
    """P0 catalog."""
    return [_HTTP_PROBE]


def build_runtime_tools(
    http: HttpClient, sessions: SessionStore, *, include_cmdi: bool = False
) -> tuple[dict[str, Tool], list[ToolSpec]]:
    """Full P1 tool set (recon + idor + http_probe) and its catalog.

    ``include_cmdi`` adds the command-injection probe. It is OFF by default so the MCP
    runtime (the Claude/ChatGPT brain) keeps IDOR as its only vulnerability family — the
    CLI cmdi vertical opts in explicitly. No new offensive tool reaches the MCP surface.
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
    return tools, specs
