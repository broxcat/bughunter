"""Tests for prompted tool-calling: reasoning stripping, parsing, repair cap."""

from __future__ import annotations

import json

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


# --- Correctif 2: reasoning isolation (P0 decision, points 2-4) ---------------

_PROBE = '{"action": {"tool": "http_probe", "args": {"url": "https://example.com/"}}}'
_EVIL = '{"action": {"tool": "evil_from_reasoning", "args": {}}}'


def test_closed_think_then_json_executes() -> None:
    outcome = parse_tool_call(f"<think>plan: probe the home page</think>\n{_PROBE}", QWEN)
    assert outcome.ok and outcome.call is not None
    assert outcome.call.tool == "http_probe"


def test_unclosed_think_is_not_executable() -> None:
    # Everything after an unclosed <think> is reasoning; no visible action remains.
    outcome = parse_tool_call(f"<think>I could call {_PROBE} maybe", QWEN)
    assert not outcome.ok
    assert outcome.call is None
    # A closed block before a valid action is fine (no violation).
    assert QWEN.reasoning_violation(f"<think>ok</think>{_PROBE}") is None


def test_trailing_unclosed_block_after_a_valid_action_executes() -> None:
    # A complete action, then a NEW reasoning block truncated at max_tokens. The action
    # precedes the opener, so it is visible and executes; the truncated reasoning (with
    # its EVIL JSON) is stripped and never runs. (worktree p0-correctif2 case)
    outcome = parse_tool_call(f"<think>plan</think>{_PROBE}\n<think>more {_EVIL}", QWEN)
    assert outcome.ok and outcome.call is not None
    assert outcome.call.tool == "http_probe"


def test_two_think_blocks_no_reasoning_json_executed() -> None:
    text = f"<think>{_EVIL}</think>\n{_PROBE}\n<think>second thought {_EVIL}</think>"
    outcome = parse_tool_call(text, QWEN)
    assert outcome.ok and outcome.call is not None
    assert outcome.call.tool == "http_probe"
    think, visible = QWEN.parse_reasoning(text)
    assert "evil_from_reasoning" not in visible
    assert think is not None and think.count("evil_from_reasoning") == 2


def test_two_think_blocks_with_only_reasoning_json_is_not_executed() -> None:
    # If the only JSON lives inside reasoning blocks, nothing may execute.
    outcome = parse_tool_call(f"<think>{_EVIL}</think> <think>{_EVIL}</think>", QWEN)
    assert not outcome.ok


def test_stray_close_tag_treats_prefix_as_reasoning() -> None:
    # Opener injected by the server's generation prompt: only a closing tag is seen.
    outcome = parse_tool_call(f"weighing options {_EVIL}</think>\n{_PROBE}", QWEN)
    assert outcome.ok and outcome.call is not None
    assert outcome.call.tool == "http_probe"


# --- reasoning markers inside action data (re-review findings) -----------------


def test_closed_think_inside_json_string_is_refused_not_rewritten() -> None:
    # Stripping would turn ?q=<think>x</think>y into ?q=y: an action the model never emitted.
    text = '{"action": {"tool": "http_probe", "args": {"url": "https://ex.com/?q=<think>x</think>y"}}}'
    outcome = parse_tool_call(text, QWEN)
    assert not outcome.ok
    assert outcome.error is not None and "altered" in outcome.error


def test_stray_close_inside_json_string_does_not_run_trailing_object() -> None:
    text = (
        '{"action": {"tool": "http_probe", "args": {"url": "https://ex.com/?q=</think>"}}} '
        + _EVIL
    )
    outcome = parse_tool_call(text, QWEN)
    assert not outcome.ok  # neither the mangled action nor the trailing EVIL object runs
    assert outcome.call is None


def test_spaced_and_mixed_case_tags_are_reasoning() -> None:
    variants = (("<think >", "</think>"), ("<THINK>", "< /Think >"), ("<think\n>", "</think>"))
    for opener, closer in variants:
        outcome = parse_tool_call(f"{opener}{_EVIL}{closer}{_PROBE}", QWEN)
        assert outcome.ok and outcome.call is not None, opener
        assert outcome.call.tool == "http_probe"
    unclosed = parse_tool_call(f"<think >{_EVIL}", QWEN)
    assert not unclosed.ok


def test_action_stitched_across_a_reasoning_block_is_refused() -> None:
    # The stitched visible JSON equals JSON present INSIDE reasoning: a substring check
    # against the whole raw text would accept it. It must lie in one visible segment.
    stitched = '{"action": {"tool": "ev<think>x</think>il_tool", "args": {}}}'
    decoy = '<think>{"action": {"tool": "evil_tool", "args": {}}}</think>'
    for text in (decoy + stitched, decoy + "```json\n" + stitched + "\n```"):
        outcome = parse_tool_call(text, QWEN)
        assert not outcome.ok, text
        assert outcome.error is not None and "altered" in outcome.error


def test_tool_name_must_be_a_snake_case_identifier() -> None:
    for bad in ("Bearer abc123def", "http probe", "../x", "EVIL", ""):
        text = '{"action": {"tool": ' + json.dumps(bad) + ', "args": {}}}'
        assert not parse_tool_call(text, GENERIC).ok, bad
    assert parse_tool_call('{"action": {"tool": "http_probe", "args": {}}}', GENERIC).ok


def test_legit_injected_opener_with_quotes_and_braces_is_accepted() -> None:
    # Server injected <think>; reasoning has quotes/braces; closer on its own line.
    text = 'I will use the "url" field and maybe {a, b}.\n</think>\n\n' + _PROBE
    outcome = parse_tool_call(text, QWEN)
    assert outcome.ok and outcome.call is not None
    assert outcome.call.tool == "http_probe"
