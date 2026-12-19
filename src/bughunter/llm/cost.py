"""Cost of a model call — PURE, exact integers only (S4-9a, PLAN §S4.18.2, I94–I96; CC1).

A tariff is in micro-units of the currency per 1 000 000 tokens: ``tokens * price`` is an
exact number of PICO-units, with no float and no true division anywhere. The only rounding is
UPWARD: an undeclared cache price, a regional multiplier, a displayed amount.

* :func:`call_reserve` bounds ONE call before it is sent, from BYTES — not from the card's
  tokenizer, which is only approximate for a paid model: a byte-level (or byte-fallback)
  tokenizer spends at least one byte of the text per token. NOT bounded: text the provider adds
  beyond the framing constants, a tokenizer producing more than one token per byte, output
  billed beyond ``max_tokens``, per-call fees or surcharges outside the tariff.
* :func:`settled_cost` reads the usage the provider DECLARED after the call: exact when it is
  coherent, else at least the reservation. It never raises on any JSON. A usage that reports
  its cached tokens beside ``input_tokens`` (CC1, hyp. 991) is priced counter by counter: plain
  input, cache read, 5-minute write, 1-hour write, output. In doubt, the dearer price.
* :func:`call_bound` and :class:`RunCost` (CC1): the hard cap of ONE command, in memory.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any, NamedTuple, TypeGuard

from bughunter.security.cost import (
    MICRO_PER_UNIT,
    PICO_BOUND,
    micro_ceil,
    valid_currency,
)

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
_DEFAULT_REGIONS = (None, "global", "not_available")   # of a usage: no regional multiplier


def _whole(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _compact(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8", "surrogatepass")


def _billed(tariff: Tariff, amount: int, prompt: int, *, regional: bool) -> int:
    """``amount`` with the multipliers of the whole request (CC1): its prompt over
    ``long_prompt_tokens``, inference outside the default region. Rounded UP."""
    if tariff.long_prompt_tokens is not None and prompt > tariff.long_prompt_tokens:
        amount *= tariff.long_prompt_factor
    return -(-amount * tariff.region_micro // MICRO_PER_UNIT) if regional else amount


def call_cost(tariff: Tariff, prompt: int, completion: int) -> int:
    """Exact cost, in pico-units, of ``prompt`` (uncached) + ``completion`` tokens."""
    for value in (tariff.input_micro, tariff.output_micro, prompt, completion):
        if not _whole(value):
            raise ValueError("a cost needs non-negative integers")
    return _billed(tariff, prompt * tariff.input_micro + completion * tariff.output_micro,
                   prompt, regional=False)


def _worst_cost(card: ModelCard, prompt: int, completion: int) -> int:
    """Upper bound of a call not sent yet (CC1): a cached prompt may be entirely WRITTEN, the
    inference may run in the dearest region. ``ValueError`` without a tariff."""
    tariff = card.tariff
    if tariff is None:
        raise ValueError("the model card has no tariff")
    call_cost(tariff, prompt, completion)      # its validation
    dearest = tariff.input_micro
    if card.prompt_caching:
        dearest = max(dearest, tariff.cache_prices[1])
    return _billed(tariff, prompt * dearest + completion * tariff.output_micro, prompt,
                   regional=True)


def reserve_cost(card: ModelCard) -> int:
    """The worst-case cost of ONE call by the CARD's bounds (like ``halting.reserve_tokens``):
    pre-flight and dispatch only, where no request exists yet. A card without a tariff has NO
    cost: ``ValueError``, never 0."""
    return _worst_cost(card, card.kv_cache_budget_tokens, card.max_output_tokens)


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


def _call_size(card: ModelCard, req: CompletionRequest) -> tuple[int, int, int]:
    """``(message bytes, other prompt tokens at most, output cap)`` of ``req``: the native tool
    schema at its longest usual re-serialisation plus the framing; the larger of the card's
    and the request's output caps. ``ValueError`` on any bound that is not an integer >= 0."""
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
    return (size, tools + FRAMING_TOKENS + FRAMING_TOKENS_PER_MESSAGE * count,
            max(card.max_output_tokens, req.max_tokens))


def call_bound(card: ModelCard, req: CompletionRequest, counted: int | None = None) -> int:
    """The TIGHT worst case of this call, for a cap on one run (CC1): like
    :func:`call_reserve` without the floor of the card's prompt budget. ``counted``: the
    tokens of the messages by the biller's OWN counter; only ever lowers the bound."""
    size, other, output = _call_size(card, req)
    if counted is not None:
        if not _whole(counted):
            raise ValueError("a token count is not an integer >= 0")
        size = min(size, counted)
    return _worst_cost(card, size + other, output)


def call_reserve(card: ModelCard, req: CompletionRequest) -> int:
    """The worst-case cost of THIS call: the larger of the card's prompt budget and the bytes of
    the messages, plus the native tool schema at its longest usual re-serialisation, plus the
    framing; the larger of the card's and the request's output caps. Never below
    :func:`reserve_cost`; ``ValueError`` on any bound that is not an integer >= 0."""
    if card.tariff is None:
        raise ValueError("the model card has no tariff")
    size, other, output = _call_size(card, req)
    return _worst_cost(card, max(card.kv_cache_budget_tokens, size) + other, output)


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


class SplitUsage(NamedTuple):
    """A usage in the ``input_tokens`` / ``output_tokens`` dialect (CC1, hyp. 991), where the
    cached tokens come BESIDE ``input_tokens``, never inside."""

    plain: int
    read: int
    write: int             # 5-minute entry
    write_1h: int          # 1-hour entry, or an entry of unstated lifetime
    output: int
    coherent: bool         # the write counter equals its own breakdown (when there is one)

    @property
    def prompt(self) -> int:
        return self.plain + self.read + self.write + self.write_1h


def split_usage(usage: dict[str, Any]) -> SplitUsage | None:
    """``None``: another dialect (``prompt_tokens`` / ``completion_tokens``, whatever their
    values) or an unusable total. A ``null`` cache counter is 0; one that is missing or not a
    whole number reads as 0 too, but makes the usage incoherent: the API always reports both."""
    if "prompt_tokens" in usage or "completion_tokens" in usage:
        return None
    plain, output = usage.get("input_tokens"), usage.get("output_tokens")
    if not _whole(plain) or not _whole(output):
        return None

    given = usage.get("cache_creation")
    detail: dict[str, Any] = given if isinstance(given, dict) else {}
    raw = [usage.get("cache_read_input_tokens"), usage.get("cache_creation_input_tokens"),
           detail.get("ephemeral_5m_input_tokens"), detail.get("ephemeral_1h_input_tokens")]
    read, write, short, hour = (v if _whole(v) else 0 for v in raw)
    valid = ("cache_read_input_tokens" in usage and "cache_creation_input_tokens" in usage
             and (given is None or isinstance(given, dict))
             and all(v is None or _whole(v) for v in raw))
    if not detail:                                                   # lifetime not stated
        return SplitUsage(plain, read, 0, write, output, valid)
    if short + hour != write:
        return SplitUsage(plain, read, 0, max(write, short + hour), output, False)
    return SplitUsage(plain, read, short, hour, output, valid)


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
    base, dearer = p0 * tariff.input_micro + c0 * tariff.output_micro, max(
        tariff.input_micro, tariff.output_micro)
    regional = False
    split = split_usage(usage)
    if split is not None:                                                            # CC1
        p0, c0 = split.prompt, split.output
        prices = (tariff.input_micro, *tariff.cache_prices, tariff.output_micro)
        base, dearer = sum(n * p for n, p in zip(split[:5], prices, strict=True)), max(prices)
        regional = usage.get("inference_geo") not in _DEFAULT_REGIONS
        contradictory = (p0 == 0 or not split.coherent
                         or usage.get("speed") not in (None, "standard")
                         or (regional and tariff.region_micro == MICRO_PER_UNIT))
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
    if not contradictory:
        return _billed(tariff, base + excess * dearer, p0 + excess, regional=regional), False # U10
    extra = (sum(n for n in figures.inputs if n > p0)                                # D6
             + sum(n for n in figures.outputs if n > c0))
    return max(reserve, _billed(tariff, base + (excess + extra) * dearer, p0 + excess + extra,
                                regional=regional)), True                            # U11


class RunCostReached(RuntimeError):
    """The cap of THIS run admits no further model call (CC1); nothing was sent. An ordinary
    exception, unlike ``Halt``: the loop ends its track and the command finishes cleanly."""


class RunCost:
    """What ONE command spent on its model, in memory only (CC1): no file, no window, nothing
    shared. ``cap`` ``None`` = count without limiting. A refusal is FINAL (``refused``): a later,
    smaller call is not let through either."""

    def __init__(self, *, currency: str, cap: int | None = None) -> None:
        if not valid_currency(currency):
            raise ValueError("currency must match [A-Z]{3}")
        if cap is not None and (not _whole(cap) or cap == 0):
            raise ValueError("a cap is an integer above 0")
        self.currency = currency
        self.cap = cap
        self.spent = 0
        self.calls = 0
        self.estimated_calls = 0
        self.refused: int | None = None      # the worst case of the call that did not fit

    def fits(self, amount: int) -> bool:
        return self.cap is None or (
            self.refused is None and self.spent + amount <= self.cap)

    def refuse(self, amount: int) -> RunCostReached:
        if self.refused is None:
            self.refused = amount
        return RunCostReached(self.reason())

    def reason(self) -> str:
        assert self.cap is not None and self.refused is not None
        return (f"cost cap of this run reached: {money(self.spent)} of {money(self.cap)} "
                f"{self.currency} spent, the next model call may cost up to {money(self.refused)}")

    def book(self, amount: int, *, estimated: bool) -> None:
        """Add one call; may exceed the cap only if the provider billed above the bound."""
        self.spent += amount
        self.calls += 1
        self.estimated_calls += int(estimated)


def money(picos: int) -> str:
    """``picos`` as a decimal amount of the currency, rounded UP to the fourth decimal."""
    cents = -(-micro_ceil(picos) // 100)
    return f"{cents // 10_000}.{cents % 10_000:04d}"


__all__ = ["FRAMING_TOKENS", "FRAMING_TOKENS_PER_MESSAGE", "RunCost",
           "RunCostReached", "SplitUsage", "call_bound", "call_cost", "call_reserve", "money",
           "prompt_bytes", "reserve_cost", "settled_cost", "split_usage"]
