"""Cost of a model call — PURE, exact integers only (S4-9a, PLAN §S4.18.2, I94–I96).

A tariff is in micro-units of the currency per 1 000 000 tokens: ``tokens * price`` is an
exact number of PICO-units, with no rounding, no float and no division anywhere.

* :func:`call_reserve` bounds ONE call before it is sent, from BYTES — not from the card's
  tokenizer, which is only approximate for a paid model: a byte-level (or byte-fallback)
  tokenizer spends at least one byte of the text per token. NOT bounded: text the provider adds
  beyond the framing constants, a tokenizer producing more than one token per byte, output
  billed beyond ``max_tokens``, per-call fees or surcharges outside the tariff.
* :func:`settled_cost` reads the usage the provider DECLARED after the call: exact when it is
  coherent, else at least the reservation. It never raises on any JSON.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any, NamedTuple, TypeGuard

from bughunter.security.cost import PICO_BOUND

from .model_card import ModelCard, Tariff
from .provider import CompletionRequest, CompletionResult, _message_payload
from .thinking import apply_thinking_directive

FRAMING_TOKENS = 1024              # chat template, BOS… of one request
FRAMING_TOKENS_PER_MESSAGE = 16    # role / delimiters of one message
_PLAUSIBLE_BYTES_PER_TOKEN = 32    # beyond it, a declared count is not believed (hyp. 290)

_MAX_LEVELS, _MAX_ENTRIES = 8, 512   # of a usage block (levels of objects / lists, its own first)
_MAX_TOKENS = 10**9                # beyond it, a figure is absurd: nothing is booked from it
_INPUT_WORDS, _OUTPUT_WORDS = ("prompt", "input", "cache"), ("reasoning", "output", "completion")
_COUNTERS = ("prompt_tokens", "completion_tokens", "total_tokens")


def _whole(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _compact(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8", "surrogatepass")


def call_cost(tariff: Tariff, prompt: int, completion: int) -> int:
    """Exact cost, in pico-units, of ``prompt`` + ``completion`` tokens."""
    for value in (tariff.input_micro, tariff.output_micro, prompt, completion):
        if not _whole(value):
            raise ValueError("a cost needs non-negative integers")
    return prompt * tariff.input_micro + completion * tariff.output_micro


def reserve_cost(card: ModelCard) -> int:
    """The worst-case cost of ONE call by the CARD's bounds (like ``halting.reserve_tokens``):
    pre-flight and dispatch only, where no request exists yet. A card without a tariff has NO
    cost: ``ValueError``, never 0."""
    if card.tariff is None:
        raise ValueError("the model card has no tariff")
    return call_cost(card.tariff, card.kv_cache_budget_tokens, card.max_output_tokens)


def _wire_messages(card: ModelCard, req: CompletionRequest) -> tuple[int, int]:
    """``(bytes, count)`` of the messages as they leave: thinking directive applied, the
    provider's own payload (role, content, name, id)."""
    messages = apply_thinking_directive(req.messages, card)
    try:
        return len(_compact([_message_payload(m) for m in messages])), len(messages)
    except (TypeError, RecursionError):
        raise ValueError("a message cannot be serialised") from None


def prompt_bytes(card: ModelCard, req: CompletionRequest) -> int:
    """Bytes of the messages of ``req`` on the wire (compact UTF-8 JSON)."""
    return _wire_messages(card, req)[0]


def call_reserve(card: ModelCard, req: CompletionRequest) -> int:
    """The worst-case cost of THIS call: the larger of the card's prompt budget and the bytes of
    the messages, plus the native tool schema at its longest usual re-serialisation, plus the
    framing; the larger of the card's and the request's output caps. Never below
    :func:`reserve_cost`; ``ValueError`` on any bound that is not an integer >= 0."""
    if card.tariff is None:
        raise ValueError("the model card has no tariff")
    for value in (card.kv_cache_budget_tokens, card.max_output_tokens, req.max_tokens):
        if not _whole(value):
            raise ValueError("a bound of the call is not an integer >= 0")
    size, count = _wire_messages(card, req)
    tools = 0
    if req.tools is not None:
        try:
            tools = len(json.dumps(req.tools, ensure_ascii=True, indent=4))
        except (TypeError, RecursionError):
            raise ValueError("the tool schema cannot be serialised") from None
    prompt = (max(card.kv_cache_budget_tokens, size) + tools + FRAMING_TOKENS
              + FRAMING_TOKENS_PER_MESSAGE * count)
    return call_cost(card.tariff, prompt, max(card.max_output_tokens, req.max_tokens))


def _size(value: object) -> int:
    """Bytes of a generated value (nothing, text, or anything else as compact JSON)."""
    if not value:
        return 0
    if isinstance(value, str):
        return len(value.encode("utf-8", "surrogatepass"))
    return len(_compact(value))


def _output_bytes(result: CompletionResult) -> int | None:
    """Bytes the model visibly produced (text, tool calls, reasoning); ``None``: unmeasurable."""
    message: object = None
    choices = result.raw.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        message = choices[0].get("message")
    parts: list[object] = [result.text, result.tool_calls]
    if isinstance(message, dict):
        parts += [message.get("reasoning_content"), message.get("reasoning")]
    try:
        return sum(_size(part) for part in parts)
    except (TypeError, ValueError, RecursionError):
        return None


class _Figures(NamedTuple):
    """The token figures a usage declares beside its three counters, per class (a figure of
    unknown or ambiguous class is in BOTH). Each list starts with a 0."""

    inputs: list[int]
    outputs: list[int]
    readable: bool         # every figure is a whole number, within the traversal bounds


def _declared(usage: dict[str, Any]) -> _Figures:
    """Walk the WHOLE usage (iteratively: no nesting makes it raise). A leaf is a token figure
    when a key of its path names a token; what it is made of is read from the path too."""
    inputs, outputs, readable, visited = [0], [0], True, 0
    stack: list[tuple[object, tuple[str, ...], int]] = [(usage, (), 1)]
    while stack:
        container, path, level = stack.pop()
        if level > _MAX_LEVELS:                                                      # D1
            return _Figures(inputs, outputs, False)
        entries: Iterable[tuple[object, object]]
        if isinstance(container, dict):
            entries = container.items()
        else:
            assert isinstance(container, list)
            entries = ((None, item) for item in container)
        for key, value in entries:
            if level == 1 and key in _COUNTERS and not isinstance(value, dict | list):
                continue
            visited += 1
            if visited > _MAX_ENTRIES:                                               # D1
                return _Figures(inputs, outputs, False)
            where = path if key is None else (*path, str(key).casefold())
            if isinstance(value, dict | list):
                stack.append((value, where, level + 1))
            elif value is None or not _names(where, ("token",)):                     # D2
                continue
            elif not _whole(value):
                readable = False
            else:                                                                    # D3
                entering, leaving = _names(where, _INPUT_WORDS), _names(where, _OUTPUT_WORDS)
                if entering or not leaving:
                    inputs.append(value)
                if leaving or not entering:
                    outputs.append(value)
    return _Figures(inputs, outputs, readable)


def _names(path: tuple[str, ...], words: tuple[str, ...]) -> bool:
    return any(word in key for key in path for word in words)


def settled_cost(tariff: Tariff, *, reserve: int, prompt_bytes: int,
                 result: CompletionResult) -> tuple[int, bool]:
    """``(amount, estimated)`` of a call that answered (§S4.18.2: U0–U4, D1–D6, N, U10, U11).

    A coherent declaration is booked exactly: prompt + completion, plus the tokens of
    ``total_tokens`` beyond them (the « excess ») at the dearer price. It is coherent when that
    ONE excess covers every declared figure — and every byte seen — the two counters do not.
    Otherwise nothing is believed alone: the reservation, or what is declared when that is more.
    Plausibility only ever RAISES the amount. The usage stays the provider's claim."""
    usage: Any = result.raw.get("usage") if isinstance(result.raw, dict) else None
    if not isinstance(usage, dict):                                                  # U0
        return reserve, True
    prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
    p0 = prompt if _whole(prompt) else 0
    c0 = completion if _whole(completion) else 0
    contradictory = p0 == 0 or not _whole(completion)                                # U1
    excess = 0
    total = usage.get("total_tokens")
    if total is not None:                                                            # U2
        if _whole(total) and total >= p0 + c0:
            excess = total - p0 - c0                                                 # U3
        else:
            contradictory = True                                                     # U4
    figures = _declared(usage)
    contradictory = contradictory or not figures.readable                            # D1, D2
    if max(p0, c0, total if _whole(total) else 0, *figures.inputs, *figures.outputs) > (
            _MAX_TOKENS):
        return PICO_BOUND, True             # out of range: settle refuses it (fail closed)
    missing_in = max(0, max(figures.inputs) - p0)                                    # D4
    missing_out = max(0, max(figures.outputs) - c0)
    produced = _output_bytes(result)                                                 # D5
    short_out = max(0, (produced or 0) - _PLAUSIBLE_BYTES_PER_TOKEN * c0)
    short_in = max(0, prompt_bytes - _PLAUSIBLE_BYTES_PER_TOKEN * p0)
    unit = _PLAUSIBLE_BYTES_PER_TOKEN
    if produced is None or (max(unit * missing_out, short_out)                       # N
                            + max(unit * missing_in, short_in)) > unit * excess:
        contradictory = True
    dearer = max(tariff.input_micro, tariff.output_micro)
    declared = call_cost(tariff, p0, c0) + excess * dearer
    if not contradictory:
        return declared, False                                                       # U10
    extra = (sum(n for n in figures.inputs if n > p0)                                # D6
             + sum(n for n in figures.outputs if n > c0))
    return max(reserve, declared + extra * dearer), True                             # U11


__all__ = ["FRAMING_TOKENS", "FRAMING_TOKENS_PER_MESSAGE", "call_cost", "call_reserve",
           "prompt_bytes", "reserve_cost", "settled_cost"]
