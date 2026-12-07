"""Qwen3 chat template adapter.

Isolates the Qwen3 family specifics: the ``<think>…</think>`` reasoning block and
the ``/think`` ``/no_think`` hybrid toggle. The ``<|im_*|>`` turn tokens are applied
server-side by the model's own chat template; they are referenced ONLY here so no
model-specific token leaks into the rest of the codebase.

A generic option for an endpoint that serves the Qwen3 template itself (e.g. with
``tool_calling: prompted``); it is NOT the production path: the shipped cloud cards
(``models/or-*.yaml``) use ``chat_template: generic`` + ``tool_calling: native``.
"""

from __future__ import annotations

import json
import re

from .base import ThinkingSwitch, ToolSpec

# Qwen3 turn delimiters — referenced only inside this adapter.
IM_START = "<|im_start|>"
IM_END = "<|im_end|>"
THINK_OPEN = "<think>"
THINK_CLOSE = "</think>"

# Tolerate whitespace inside the tags (``<think >``, ``< /think>``) and any case.
_OPEN = r"<\s*think\s*>"
_CLOSE = r"<\s*/\s*think\s*>"
_THINK_RE = re.compile(rf"{_OPEN}(.*?){_CLOSE}", re.DOTALL | re.IGNORECASE)
_THINK_OPEN_RE = re.compile(_OPEN, re.IGNORECASE)
_THINK_CLOSE_RE = re.compile(_CLOSE, re.IGNORECASE)
_UNESCAPED_QUOTE = re.compile(r'(?<!\\)"')


Span = tuple[int, int]


def _covered(pos: int, spans: list[Span]) -> bool:
    return any(a <= pos < b for a, b in spans)


def _inside_quotes(text: str, pos: int, spans: list[Span]) -> bool:
    """True if ``pos`` sits inside a double-quoted string on its line (odd quote count),
    ignoring quotes that belong to closed reasoning blocks."""
    line_start = text.rfind("\n", 0, pos) + 1
    quotes = [
        m.start()
        for m in _UNESCAPED_QUOTE.finditer(text, line_start, pos)
        if not _covered(m.start(), spans)
    ]
    return len(quotes) % 2 == 1


def _merge(spans: list[Span]) -> list[Span]:
    merged: list[Span] = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def _analyse(text: str) -> tuple[list[str], list[str], str | None]:
    """Return (reasoning parts, verbatim visible segments, violation or None).

    Works on positions in the ORIGINAL text:
    1. Every closed ``<think>…</think>`` block is reasoning.
    2. A leftover ``</think>`` with no opener means the opener was injected in the
       generation prompt: everything before the last one is reasoning. If such a
       stray closer sits inside a quoted string it may be action data rather than a
       terminator: the turn is ambiguous (violation).
    3. A leftover ``<think>`` with no closer: everything after it is reasoning and
       the turn is unterminated (violation).
    """
    parts: list[str] = []
    closed: list[Span] = []
    for m in _THINK_RE.finditer(text):
        closed.append(m.span())
        parts.append(m.group(1).strip())
    spans = list(closed)
    violation: str | None = None

    strays = [c for c in _THINK_CLOSE_RE.finditer(text) if not _covered(c.start(), closed)]
    if any(_inside_quotes(text, c.start(), closed) for c in strays):
        violation = "reasoning marker inside a quoted string"
    prefix_end = 0
    if strays:
        prefix_end = strays[-1].end()
        parts.insert(0, text[: strays[-1].start()].strip())
        spans.append((0, prefix_end))

    opener = next(
        (
            o
            for o in _THINK_OPEN_RE.finditer(text)
            if o.start() >= prefix_end and not _covered(o.start(), closed)
        ),
        None,
    )
    if opener is not None:
        # Everything after an unclosed opener is reasoning, so it is stripped. This is
        # NOT a hard violation: a valid action BEFORE the opener (in the visible prefix)
        # still executes; if nothing valid precedes it, parsing fails on "no JSON" and a
        # repair is requested anyway. This avoids false refusals when reasoning is
        # truncated at max_tokens right after a complete action.
        parts.append(text[opener.end() :].strip())
        spans.append((opener.start(), len(text)))

    segments: list[str] = []
    cursor = 0
    for a, b in _merge(spans):
        if a > cursor:
            segments.append(text[cursor:a])
        cursor = max(cursor, b)
    if cursor < len(text):
        segments.append(text[cursor:])
    return [p for p in parts if p], segments, violation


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

    def thinking_off(self) -> ThinkingSwitch:
        # Hard switch: Qwen3's own chat template reads ``enable_thinking`` from the
        # server's ``chat_template_kwargs`` (any server that applies the Qwen3 template).
        # Soft switch fallback: ``/no_think`` for servers that drop that kwarg.
        return ThinkingSwitch(
            request_fields={"chat_template_kwargs": {"enable_thinking": False}},
            system_directive="/no_think",
        )

    def wrap_tool_catalog(self, tools: list[ToolSpec]) -> str:
        catalog = [
            {"tool": t.name, "description": t.description, "args": t.parameters}
            for t in tools
        ]
        return "Available tools (JSON):\n" + json.dumps(catalog, indent=2)

    def parse_reasoning(self, text: str) -> tuple[str | None, str]:
        """Remove ALL reasoning blocks; return (joined reasoning, visible)."""
        parts, segments, _violation = _analyse(text)
        return ("\n\n".join(parts) or None), "".join(segments).strip()

    def visible_segments(self, text: str) -> list[str]:
        return _analyse(text)[1]

    def reasoning_violation(self, text: str) -> str | None:
        return _analyse(text)[2]
