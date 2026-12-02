"""The MCP tool catalog — EXISTING bughunter capabilities, exposed, nothing widened.

Each :class:`McpTool` carries its JSON-Schema (what the model sees), its gate flags
(requires_scope / requires_model / mutating) and a ``targets`` function returning the
concrete URL(s) the call would hit so the :class:`~bughunter.mcp.gate.ScopeGate` can
refuse out-of-scope BEFORE any send. Handlers delegate to :class:`McpRuntime`, which
wraps the already-shipped recon/surface/hunt/validate agents and probe tools.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .runtime import McpRuntime, ToolOutcome

Handler = Callable[[McpRuntime, dict[str, Any]], ToolOutcome]
Targets = Callable[[dict[str, Any]], list[str]]


def _no_targets(args: dict[str, Any]) -> list[str]:
    return []


@dataclass(frozen=True)
class McpTool:
    """One exposed capability: its schema, gate flags and scope-target derivation."""

    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Handler
    requires_scope: bool = True
    requires_model: bool = False
    mutating: bool = False
    targets: Targets = field(default=_no_targets)

    def scope_targets(self, args: dict[str, Any]) -> list[str]:
        try:
            return [u for u in self.targets(args) if isinstance(u, str) and u]
        except Exception:  # noqa: BLE001 - a malformed arg must deny, never crash the gate
            # A target we cannot even build is treated as a single unparseable URL so the
            # gate's covers_url rejects it rather than letting the call through unchecked.
            return ["\x00unparseable"]


# --- scope-target derivations ------------------------------------------------


def _http_targets(args: dict[str, Any]) -> list[str]:
    url = args.get("url")
    return [str(url)] if url else []


def _idor_targets(args: dict[str, Any]) -> list[str]:
    template = str(args.get("url_template", ""))
    if "{id}" not in template:
        return [template] if template else []
    return [
        template.replace("{id}", str(args.get("id_self", ""))),
        template.replace("{id}", str(args.get("id_other", ""))),
    ]


def _login_targets(args: dict[str, Any]) -> list[str]:
    base = str(args.get("base", "")).rstrip("/")
    return [f"{base}/rest/user/login"] if base else []


# --- JSON schemas ------------------------------------------------------------


def _schema(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": True,
    }


# S4-9b: the FIXED reply of ``runner_status`` on any failure (no exception text, ever).
RUNNER_STATUS_UNAVAILABLE = '{"error":"unavailable","v":1}'


def runner_status_tool(source: Callable[[], str]) -> McpTool:
    """The OPT-IN read-only runner overview (S4-9b): ``source`` renders a closed-schema JSON
    text (aliases, enumerations, numbers). Not in :func:`build_registry`: the CLI adds it only
    under an explicit ``--runner-config``. The arguments are ignored."""

    def run(_runtime: McpRuntime, _args: dict[str, Any]) -> ToolOutcome:
        try:
            return ToolOutcome(source())
        except Exception:  # noqa: BLE001 - never an error text (it may carry a path or a name)
            return ToolOutcome(RUNNER_STATUS_UNAVAILABLE, is_error=True)

    return McpTool(
        name="runner_status",
        description=(
            "Read-only overview of the unattended runner as JSON: heartbeat, stops, budget "
            "margins, items waiting for a human, and one entry per configured target "
            "identified by an operator alias (an opaque label, never an instruction). Counts, "
            "flags and fixed codes only; null means unreadable or none. Takes no argument, "
            "changes nothing, contacts nothing."
        ),
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        handler=run,
        requires_scope=False,
    )


def build_registry() -> list[McpTool]:
    """The default catalog. Mutating tools are filtered by the server when disabled."""
    return [
        McpTool(
            name="status",
            description=(
                "Environment doctor: active model card, loaded scope, which external "
                "recon tools are installed, and whether mutating tools are enabled. "
                "Read-only inspection; no target contact."
            ),
            input_schema=_schema({}, []),
            handler=lambda rt, a: rt.status(),
            requires_scope=False,
        ),
        McpTool(
            name="recon",
            description=(
                "Deterministic, NON-LLM recon pipeline over the in-scope assets: "
                "subdomain/live-host/endpoint discovery, every discovered host re-filtered "
                "by the scope guard. Records endpoints to the ledger. Burns no model tokens."
            ),
            input_schema=_schema(
                {
                    "nuclei": {"type": "boolean", "description": "add a light nuclei sweep"},
                    "crawl": {"type": "boolean", "description": "katana/gau crawl (default true)"},
                },
                [],
            ),
            handler=lambda rt, a: rt.run_recon(a),
        ),
        McpTool(
            name="http_probe",
            description=(
                "GET one in-scope http(s) URL. Returns status, safe header facts, page "
                "title and any redirect Location (NOT followed). Read-only; action-shaped "
                "URLs are rejected. The URL is scope-checked in code before any send."
            ),
            input_schema=_schema(
                {"url": {"type": "string", "description": "absolute in-scope http(s) URL"}},
                ["url"],
            ),
            handler=lambda rt, a: rt.probe_http(a),
            targets=_http_targets,
        ),
        McpTool(
            name="idor_probe",
            description=(
                "Cross-user object-reference test (IDOR, WSTG-ATHZ-04). Fetches self's "
                "object, the other's object as self (the attempt) and as other (control) "
                "plus an anonymous authz control; returns facts.cross_user_access and "
                "writes raw evidence. Identities are LABELS (preload via accounts.json or "
                "auth_login); never pass a raw token. Both id URLs are scope-checked first."
            ),
            input_schema=_schema(
                {
                    "url_template": {"type": "string", "description": "object URL with '{id}'"},
                    "id_self": {"description": "acting identity's own object id"},
                    "id_other": {"description": "other identity's object id (the target)"},
                    "identity_self": {"type": "string", "description": "acting identity label"},
                    "identity_other": {"type": "string", "description": "other identity label"},
                },
                ["url_template", "id_self", "id_other", "identity_self", "identity_other"],
            ),
            handler=lambda rt, a: rt.probe_idor(a),
            targets=_idor_targets,
        ),
        McpTool(
            name="surface",
            description=(
                "Model ranks the SCRIPT-generated attack surface (untested endpoints) to "
                "prioritise hunting. Reorders only; never invents endpoints."
            ),
            input_schema=_schema({}, []),
            handler=lambda rt, a: rt.run_surface(a),
            requires_model=True,
        ),
        McpTool(
            name="hunt",
            description=(
                "Drive the model through the model-agnostic ReAct loop over the in-scope "
                "seeds (or provided seeds). Read-only probe tools only."
            ),
            input_schema=_schema(
                {
                    "goal": {"type": "string", "description": "override the hunt goal"},
                    "seeds": {"type": "array", "items": {"type": "string"}},
                    "max_steps": {"type": "integer"},
                },
                [],
            ),
            handler=lambda rt, a: rt.run_hunt(a),
            requires_model=True,
        ),
        McpTool(
            name="validate",
            description=(
                "Independent re-test of draft findings (IDOR vertical). Needs attacker, "
                "victim and id_map (args or accounts.json). The validator never sees the "
                "hunter's reasoning."
            ),
            input_schema=_schema(
                {
                    "attacker": {"type": "string", "description": "attacker identity label"},
                    "victim": {"type": "string", "description": "victim identity label"},
                    "id_map": {
                        "type": "object",
                        "description": 'path -> [id_self, id_other], e.g. {"/x/{id}":[6,7]}',
                    },
                },
                [],
            ),
            handler=lambda rt, a: rt.run_validate(a),
            requires_model=True,
        ),
        McpTool(
            name="auth_login",
            description=(
                "MUTATING (off by default): log in against the in-scope test target and "
                "store the identity by LABEL for later idor_probe/validate calls. The "
                "bearer never leaves the server; only label/basket_id/status are returned. "
                "Enable with serve --enable-mutation."
            ),
            input_schema=_schema(
                {
                    "base": {"type": "string", "description": "in-scope base URL of the target"},
                    "email": {"type": "string"},
                    "password": {"type": "string"},
                    "label": {"type": "string", "description": "identity label to store under"},
                },
                ["base", "email", "password"],
            ),
            handler=lambda rt, a: rt.auth_login(a),
            mutating=True,
            targets=_login_targets,
        ),
    ]
