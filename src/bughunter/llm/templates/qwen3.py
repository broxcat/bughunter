"""Qwen3 chat template adapter.

Isolates the Qwen3 family specifics: the ``<think>…</think>`` reasoning block and
the ``/think`` ``/no_think`` hybrid toggle. The ``<|im_*|>`` turn tokens are applied
server-side by the model's own chat template; they are referenced ONLY here so no
model-specific token leaks into the rest of the codebase.
"""

from __future__ import annotations

import json
import re

from .base import ToolSpec

# Qwen3 turn delimiters — referenced only inside this adapter.
IM_START = "<|im_start|>"
IM_END = "<|im_end|>"
THINK_OPEN = "<think>"
THINK_CLOSE = "</think>"

_THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)

_TOOL_CALL_SHAPE = (
    '{"thought": "...", "action": {"tool": "<tool_name>", "args": {...}}}'
)


class Qwen3Template:
    name = "qwen3"

    def system_preamble(self, reasoning: str) -> str:
        base = (
            "You are an autonomous security-research agent. Act using exactly one tool "
            "per turn by emitting a single JSON object of the form "
            f"{_TOOL_CALL_SHAPE}. Use the terminal tool 'final' when done."
        )
        # Qwen3 hybrid thinking is toggled by /think and /no_think directives.
        if reasoning == "never":
            return f"{base} /no_think"
        if reasoning == "always":
            return f"{base} /think"
        return base  # hybrid: let the model decide per turn

    def wrap_tool_catalog(self, tools: list[ToolSpec]) -> str:
        catalog = [
            {"tool": t.name, "description": t.description, "args": t.parameters}
            for t in tools
        ]
        return "Available tools (JSON):\n" + json.dumps(catalog, indent=2)

    def parse_reasoning(self, text: str) -> tuple[str | None, str]:
        """Isolate the first ``<think>…</think>`` block; return (think, visible)."""
        match = _THINK_RE.search(text)
        if not match:
            return None, text
        think = match.group(1).strip()
        visible = _THINK_RE.sub("", text, count=1).strip()
        return (think or None), visible
