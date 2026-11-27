"""Neutral chat template. No model-family tokens, no reasoning markers."""

from __future__ import annotations

import json

from .base import ThinkingSwitch, ToolSpec

_TOOL_CALL_SHAPE = (
    '{"thought": "...", "action": {"tool": "<tool_name>", "args": {...}}}'
)


class GenericTemplate:
    name = "generic"

    def system_preamble(self, reasoning: str) -> str:
        return (
            "You are an autonomous security-research agent. Think step by step, then "
            "act using exactly one tool per turn. Emit a single JSON object of the form "
            f"{_TOOL_CALL_SHAPE}. Use the terminal tool 'final' when the task is done."
        )

    def thinking_off(self) -> ThinkingSwitch:
        # No thinking mode to disable: an empty switch leaves requests untouched.
        return ThinkingSwitch()

    def wrap_tool_catalog(self, tools: list[ToolSpec]) -> str:
        catalog = [
            {"tool": t.name, "description": t.description, "args": t.parameters}
            for t in tools
        ]
        return "Available tools (JSON):\n" + json.dumps(catalog, indent=2)

    def parse_reasoning(self, text: str) -> tuple[str | None, str]:
        # A neutral template exposes no reasoning markers.
        return None, text

    def visible_segments(self, text: str) -> list[str]:
        return [text]

    def reasoning_violation(self, text: str) -> str | None:
        return None
