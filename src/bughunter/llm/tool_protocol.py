"""Prompted tool-calling: strict JSON envelope + tolerant parser + repair loop.

The model emits one JSON object per turn:
    {"thought": "...", "action": {"tool": "http_get", "args": {"url": "..."}}}
Terminal action: {"action": {"tool": "final", "args": {...}}}

Correctif n°2: ``strip_reasoning`` removes any reasoning block BEFORE JSON
extraction; the repair loop is capped at ``MAX_REPAIR_ATTEMPTS`` and raises
``RepairExhausted`` beyond the cap (no prefill-burning loop).

Prompted mode is a generic option for an endpoint without native tool calling; the
shipped cloud cards (``models/or-*.yaml``) use ``tool_calling: native``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .templates.base import ChatTemplate, ToolSpec

MAX_REPAIR_ATTEMPTS = 2

# Registered tool names are snake_case; anything else (prose, a pasted token) is not a
# tool and must never reach the trajectory as one.
_TOOL_NAME = re.compile(r"[a-z_][a-z0-9_]{0,63}")


class RepairExhausted(RuntimeError):
    """Raised when tool-call parsing still fails after MAX_REPAIR_ATTEMPTS repairs."""


@dataclass
class ToolCall:
    tool: str
    args: dict[str, Any]
    thought: str | None = None


@dataclass
class ParseOutcome:
    ok: bool
    call: ToolCall | None
    error: str | None


def strip_reasoning(text: str, template: ChatTemplate) -> str:
    """Isolate and REMOVE the reasoning block (think) before JSON extraction.

    The removed reasoning is returned-by-side only through the template split and
    is expected to be logged separately by the caller; here we keep only the
    visible, actionable text.
    """
    _think, visible = template.parse_reasoning(text)
    return visible


def _extract_fenced(text: str) -> str | None:
    """Return the body of the first ```json (or bare ```) fenced block, if any."""
    fence = "```"
    start = text.find(fence)
    if start == -1:
        return None
    after = text[start + len(fence) :]
    newline = after.find("\n")
    if newline == -1:
        return None
    # Drop an optional language tag on the opening fence line (e.g. "json").
    body_start = newline + 1
    end = after.find(fence, body_start)
    if end == -1:
        return None
    return after[body_start:end].strip()


def _extract_balanced_object(text: str) -> str | None:
    """Return the first balanced ``{...}`` object, respecting strings/escapes."""
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_string = False
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


def _build_call(data: Any) -> ParseOutcome:
    if not isinstance(data, dict):
        return ParseOutcome(False, None, "top-level JSON must be an object")
    action = data.get("action")
    if not isinstance(action, dict):
        return ParseOutcome(False, None, "missing 'action' object")
    tool = action.get("tool")
    if not isinstance(tool, str) or not _TOOL_NAME.fullmatch(tool):
        return ParseOutcome(
            False, None, "'action.tool' must be a tool name like http_probe ([a-z_][a-z0-9_]*)"
        )
    args = action.get("args", {})
    if not isinstance(args, dict):
        return ParseOutcome(False, None, "'action.args' must be an object")
    thought = data.get("thought")
    thought_str = thought if isinstance(thought, str) else None
    return ParseOutcome(True, ToolCall(tool=tool, args=args, thought=thought_str), None)


def canonical_action_json(call: ToolCall) -> str:
    """The ONLY form of a model turn that may enter ReAct history.

    Never the raw completion, never reasoning, never the broken pre-repair text: just
    the parsed action, serialized deterministically.
    """
    return json.dumps(
        {"action": {"tool": call.tool, "args": call.args}},
        ensure_ascii=False,
        sort_keys=True,
    )


def parse_tool_call(text: str, template: ChatTemplate) -> ParseOutcome:
    """Strip reasoning, then parse a ```json fence or the first balanced object.

    Refused (repair requested, nothing executed) when:
    - the template reports a reasoning violation (e.g. an unclosed block: everything
      after the opener is reasoning, even well-formed JSON);
    - the extracted action is not a verbatim slice of the raw output, i.e. removing
      reasoning stitched the action together from pieces. The harness never executes
      an action the model did not literally emit.
    """
    violation = template.reasoning_violation(text)
    if violation is not None:
        return ParseOutcome(False, None, f"{violation}: nothing to execute this turn")
    visible = strip_reasoning(text, template)
    candidate = _extract_fenced(visible) or _extract_balanced_object(visible)
    if candidate is None:
        return ParseOutcome(False, None, "no JSON object found in model output")
    if not any(candidate in segment for segment in template.visible_segments(text)):
        return ParseOutcome(
            False,
            None,
            "action JSON was altered by reasoning removal (reasoning marker inside the "
            "action): nothing to execute this turn",
        )
    try:
        data = json.loads(candidate)
    except json.JSONDecodeError as exc:
        return ParseOutcome(False, None, f"invalid JSON: {exc.msg}")
    return _build_call(data)


def repair_prompt(error: str) -> str:
    """Re-prompt the model to emit a single valid tool-call object."""
    return (
        "Your previous output could not be parsed as a tool call "
        f"({error}). Reply with ONE JSON object and nothing else, of the form "
        '{"thought": "...", "action": {"tool": "<tool_name>", "args": {...}}}. '
        "Do not include any prose, markdown, or reasoning outside the JSON."
    )


def parse_with_repair(
    initial_text: str,
    regenerate: Callable[[str], str],
    template: ChatTemplate,
    max_attempts: int = MAX_REPAIR_ATTEMPTS,
) -> ToolCall:
    """Parse, repairing up to ``max_attempts`` times, then raise ``RepairExhausted``.

    ``regenerate(repair_prompt)`` must return the model's fresh completion text.
    """
    outcome = parse_tool_call(initial_text, template)
    attempts = 0
    while not outcome.ok:
        if attempts >= max_attempts:
            raise RepairExhausted(
                f"tool-call parsing failed after {max_attempts} repair(s): {outcome.error}"
            )
        attempts += 1
        new_text = regenerate(repair_prompt(outcome.error or "unparseable output"))
        outcome = parse_tool_call(new_text, template)
    assert outcome.call is not None
    return outcome.call


def native_tool_schema(specs: list[ToolSpec]) -> list[dict[str, Any]]:
    """Render the tool catalog as OpenAI ``tools`` function schemas (native path).

    The SAME ``ToolSpec`` list drives both the prompted catalog and the native schema,
    so switching ``tool_calling`` is a model-card lever and never a code/skill change.
    """
    schemas: list[dict[str, Any]] = []
    for spec in specs:
        properties = {
            name: {"type": "string", "description": str(desc)}
            for name, desc in spec.parameters.items()
        }
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": list(properties),
                    },
                },
            }
        )
    return schemas


def parse_native_tool_calls(tool_calls: list[dict[str, Any]]) -> list[ToolCall]:
    """Native path (card.tool_calling == 'native'): map server ``tool_calls``."""
    calls: list[ToolCall] = []
    for entry in tool_calls:
        fn = entry.get("function", entry)
        name = fn.get("name")
        if not isinstance(name, str) or not name:
            continue
        raw_args = fn.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                parsed = json.loads(raw_args) if raw_args else {}
            except json.JSONDecodeError:
                parsed = {}
        else:
            parsed = raw_args
        args = parsed if isinstance(parsed, dict) else {}
        calls.append(ToolCall(tool=name, args=args, thought=None))
    return calls
