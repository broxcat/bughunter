"""Tests for prompted tool-calling: reasoning stripping, parsing, repair cap."""

from __future__ import annotations

import pytest

from bughunter.llm.templates.generic import GenericTemplate
from bughunter.llm.templates.qwen3 import Qwen3Template
from bughunter.llm.tool_protocol import (
    MAX_REPAIR_ATTEMPTS,
    RepairExhausted,
    parse_tool_call,
    parse_with_repair,
    strip_reasoning,
)

GENERIC = GenericTemplate()
QWEN = Qwen3Template()


def test_strip_reasoning_removes_think_block() -> None:
    text = '<think>I should fetch the page</think>{"action": {"tool": "http_get", "args": {}}}'
    stripped = strip_reasoning(text, QWEN)
    assert "<think>" not in stripped
    assert "fetch the page" not in stripped
    assert stripped.startswith("{")


def test_parse_tool_call_strips_reasoning_before_extraction() -> None:
    text = (
        "<think>The JSON below is the action. Ignore this reasoning.</think>\n"
        '{"thought": "fetch", "action": {"tool": "http_get", "args": {"url": "https://x"}}}'
    )
    outcome = parse_tool_call(text, QWEN)
    assert outcome.ok
    assert outcome.call is not None
    assert outcome.call.tool == "http_get"
    assert outcome.call.args == {"url": "https://x"}
    assert outcome.call.thought == "fetch"


def test_parse_tool_call_fenced() -> None:
    text = (
        "Here is my action:\n```json\n"
        '{"action": {"tool": "final", "args": {"summary": "done"}}}\n```\n'
    )
    outcome = parse_tool_call(text, GENERIC)
    assert outcome.ok
    assert outcome.call is not None
    assert outcome.call.tool == "final"
    assert outcome.call.args == {"summary": "done"}


def test_parse_tool_call_balanced_object_amid_prose() -> None:
    text = 'Sure! {"action": {"tool": "http_get", "args": {"url": "https://a/b"}}} that is all.'
    outcome = parse_tool_call(text, GENERIC)
    assert outcome.ok
    assert outcome.call is not None
    assert outcome.call.tool == "http_get"


def test_parse_tool_call_nested_braces_balanced() -> None:
    text = '{"action": {"tool": "t", "args": {"nested": {"a": 1}, "s": "}"}}}'
    outcome = parse_tool_call(text, GENERIC)
    assert outcome.ok
    assert outcome.call is not None
    assert outcome.call.args == {"nested": {"a": 1}, "s": "}"}


@pytest.mark.parametrize(
    "text",
    [
        "no json here at all",
        '{"thought": "missing action"}',
        '{"action": {"args": {}}}',  # no tool
        "{not valid json}",
    ],
)
def test_parse_tool_call_failures(text: str) -> None:
    outcome = parse_tool_call(text, GENERIC)
    assert not outcome.ok
    assert outcome.call is None
    assert outcome.error


def test_repair_succeeds_within_cap() -> None:
    attempts = {"n": 0}

    def regenerate(_prompt: str) -> str:
        attempts["n"] += 1
        if attempts["n"] >= 1:
            return '{"action": {"tool": "http_get", "args": {}}}'
        return "garbage"

    call = parse_with_repair("garbage", regenerate, GENERIC)
    assert call.tool == "http_get"
    assert attempts["n"] == 1


def test_repair_exhausted_raises() -> None:
    calls = {"n": 0}

    def regenerate(_prompt: str) -> str:
        calls["n"] += 1
        return "still not json"

    with pytest.raises(RepairExhausted):
        parse_with_repair("garbage", regenerate, GENERIC)
    # Hard cap: exactly MAX_REPAIR_ATTEMPTS regenerations, no prefill-burning loop.
    assert calls["n"] == MAX_REPAIR_ATTEMPTS
