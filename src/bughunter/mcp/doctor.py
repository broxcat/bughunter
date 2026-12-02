"""``bughunter mcp doctor`` — what the MCP server WOULD expose, checked before serving.

Lists the exposed tools (and which are hidden until ``--enable-mutation``), confirms a
scope is loaded, reports which external recon tools are installed and which model card is
active. Pure inspection: it never starts the server or contacts a target.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from bughunter import doctor as base_doctor
from bughunter.llm import ModelCard
from bughunter.security import Scope

from .tools import McpTool, build_registry


@dataclass
class McpDoctorReport:
    target: str
    scope_loaded: bool
    scope_assets: int
    scope_exclusions: int
    model_id: str | None
    enable_mutation: bool
    tools: list[McpTool] = field(default_factory=list)
    external: base_doctor.DoctorReport | None = None

    def _tool_line(self, tool: McpTool) -> str:
        flags = []
        if tool.mutating:
            flags.append("mutating")
        if tool.requires_model:
            flags.append("model")
        if not tool.requires_scope:
            flags.append("no-scope")
        hidden = tool.mutating and not self.enable_mutation
        state = "HIDDEN (enable with --enable-mutation)" if hidden else "exposed"
        suffix = f" [{', '.join(flags)}]" if flags else ""
        return f"  - {tool.name}: {state}{suffix}"

    def render(self) -> str:
        lines = [f"mcp doctor — target: {self.target}"]
        if self.scope_loaded:
            lines.append(
                f"scope: LOADED ({self.scope_assets} assets, {self.scope_exclusions} exclusions)"
            )
        else:
            lines.append("scope: NOT LOADED — the server will refuse every scoped tool call")
        lines.append(f"model card: {self.model_id or '(none — surface/hunt/validate disabled)'}")
        mut = "ENABLED" if self.enable_mutation else "disabled (default)"
        lines.append(f"mutating tools: {mut}")
        lines.append("exposed MCP tools:")
        for tool in self.tools:
            lines.append(self._tool_line(tool))
        if self.external is not None:
            lines.append("external recon tools:")
            for t in self.external.tools:
                mark = "present" if t.present else "absent (step will be skipped)"
                lines.append(f"  - {t.name}: {mark}")
        return "\n".join(lines)


def build_mcp_report(
    *,
    target: str,
    scope: Scope | None,
    card: ModelCard | None,
    enable_mutation: bool,
    models_dir: Path,
    extra_tools: Sequence[McpTool] = (),
) -> McpDoctorReport:
    return McpDoctorReport(
        target=target,
        scope_loaded=scope is not None,
        scope_assets=len(scope.assets) if scope else 0,
        scope_exclusions=len(scope.exclusions) if scope else 0,
        model_id=card.id if card else None,
        enable_mutation=enable_mutation,
        tools=[*build_registry(), *extra_tools],
        external=base_doctor.build_report(models_dir),
    )
