"""The MCP SCOPE GATE — the reviewer-priority invariant.

EVERY ``tools/call`` passes through :meth:`ScopeGate.authorize` BEFORE the tool handler
runs. The gate enforces, in code:

1. **A scope must be loaded.** A tool that touches a target is refused outright when no
   guard/scope is bound (``scope_not_loaded``).
2. **Out-of-scope is refused before any send.** For every concrete URL a tool would hit,
   the gate asks the real :class:`~bughunter.security.ScopeGuard` (``covers_url``,
   PATH-granular, rate-limit-free) and refuses the whole call if any URL is not covered —
   so no out-of-scope request is ever emitted.
3. **Mutating tools stay off by default.** auth/login and other mutating tools are only
   authorised when the server was started with explicit approval (``enable_mutation``).
4. **Model-backed tools need a model.** surface/hunt/validate are refused without a card.

The gate uses the guard's non-consuming membership check so it never burns the rate
budget; the actual egress still passes the guard's full ``check_url`` inside the tool
(defense in depth). The gate decision is taken *before* dispatch, so removing it lets an
out-of-scope handler run — which the mutation test detects.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from bughunter.security import ScopeGuard

if TYPE_CHECKING:
    from .tools import McpTool

GateReason = str


@dataclass(frozen=True)
class GateDecision:
    """The gate verdict for one ``tools/call``. ``allow`` is the only thing trusted."""

    allow: bool
    reason: GateReason = "ALLOW"
    detail: str = ""

    def as_text(self) -> str:
        return f"scope-denied [{self.reason}]: {self.detail}"


class ScopeGate:
    """Authorises a tool call against the loaded scope BEFORE the handler runs."""

    def __init__(self, guard: ScopeGuard | None, *, enable_mutation: bool, has_model: bool) -> None:
        self._guard = guard
        self._enable_mutation = enable_mutation
        self._has_model = has_model

    def authorize(self, tool: McpTool, args: dict[str, object]) -> GateDecision:
        # 1. mutation gate (deny mutating tools unless explicitly enabled).
        if tool.mutating and not self._enable_mutation:
            return GateDecision(
                False, "MUTATION_DISABLED",
                f"'{tool.name}' is a mutating tool; start serve with --enable-mutation",
            )
        # 2. model gate.
        if tool.requires_model and not self._has_model:
            return GateDecision(
                False, "MODEL_NOT_LOADED",
                f"'{tool.name}' needs a model card; start serve with --model <card.yaml>",
            )
        # 3. scope-loaded gate.
        if tool.requires_scope and self._guard is None:
            return GateDecision(
                False, "SCOPE_NOT_LOADED",
                f"'{tool.name}' requires a loaded scope (bughunter_<target>/scope.json)",
            )
        # 4. per-URL scope membership — refuse out-of-scope BEFORE any send.
        if self._guard is not None:
            for url in tool.scope_targets(args):
                if not self._guard.covers_url(url):
                    return GateDecision(False, "OUT_OF_SCOPE", f"no asset covers {url}")
        return GateDecision(True)
