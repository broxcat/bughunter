"""Chat-template abstraction.

A :class:`ChatTemplate` isolates a model family's specifics: the reasoning toggle,
the prompted tool catalogue, and the think/visible split. No special token may be
hard-coded anywhere outside a concrete template adapter.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class ToolSpec:
    """A tool as advertised to the model in ``prompted`` mode."""

    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class ChatTemplate(Protocol):
    name: str

    def system_preamble(self, reasoning: str) -> str:
        """Return the system preamble, toggling the model's thinking mode."""
        ...

    def wrap_tool_catalog(self, tools: list[ToolSpec]) -> str:
        """Render the tool catalogue for prompted tool-calling."""
        ...

    def parse_reasoning(self, text: str) -> tuple[str | None, str]:
        """Split a raw completion into (reasoning, visible). Reasoning may be None."""
        ...
