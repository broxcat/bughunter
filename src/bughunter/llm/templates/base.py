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


@dataclass(frozen=True)
class ThinkingSwitch:
    """How a model family HARD-disables its thinking mode (card ``disable_thinking``).

    ``request_fields`` are merged into the top level of every OpenAI-compatible chat
    request body (the raw-HTTP equivalent of the SDK's ``extra_body``).
    ``system_directive`` is a soft-switch appended at the END of the system prompt, as a
    fallback for servers that ignore ``request_fields``. A family without a thinking
    mode returns an empty switch, so the request stays byte-for-byte unchanged.
    """

    request_fields: dict[str, Any] = field(default_factory=dict)
    system_directive: str | None = None


@runtime_checkable
class ChatTemplate(Protocol):
    name: str

    def system_preamble(self, reasoning: str) -> str:
        """Return the system preamble, toggling the model's thinking mode."""
        ...

    def thinking_off(self) -> ThinkingSwitch:
        """The request fields + system soft-switch that turn thinking OFF."""
        ...

    def wrap_tool_catalog(self, tools: list[ToolSpec]) -> str:
        """Render the tool catalogue for prompted tool-calling."""
        ...

    def parse_reasoning(self, text: str) -> tuple[str | None, str]:
        """Split a raw completion into (reasoning, visible). Reasoning may be None.

        ALL reasoning blocks are removed from ``visible``, not just the first one.
        """
        ...

    def visible_segments(self, text: str) -> list[str]:
        """The maximal non-reasoning slices of ``text``, each VERBATIM from the raw output.

        An executable action must lie entirely inside ONE of them: JSON that only
        exists once reasoning is cut out (stitched across a removed block) is refused.
        """
        ...

    def reasoning_violation(self, text: str) -> str | None:
        """Why this turn's reasoning markup makes it non-executable, or None.

        E.g. a block opened but never closed (everything after the opener is
        reasoning), or a marker sitting inside a quoted string where it cannot be
        told apart from action data. The caller must request a repair, never execute.
        """
        ...
