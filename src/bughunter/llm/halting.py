"""Halting provider — the kill-switch / stop request before EVERY model call (S4-1), plus the
global token budget of unattended processes (S4-2).

PLAN « Incrément S4 » §S4.4.4: ``HaltingProvider.complete`` runs ``halts.check()`` first; a
halt raises :class:`~bughunter.security.halt.Halt` and ``inner.complete`` is never called.
With a :class:`~bughunter.security.halt.TokenMeter` (unattended only), the call must then be
admitted with its WORST-CASE reserve — ``card.kv_cache_budget_tokens +
card.max_output_tokens``, model-agnostic (card fields only) — else ``Halt(TOKEN_BUDGET)``,
still before any call; after the call its usage is recorded (server usage absent from
``raw`` — or partial, zero, negative or not plain ints — => the reserve is booked,
``estimated=True``; a call that raised, even with a ``BaseException``, is booked the same
way: it may have consumed tokens). Otherwise the request is handed over UNCHANGED (same
object, same bytes on the wire). The tokenizer is not behind it (it generates nothing).

``halts.check_llm()`` comes next (S4-9c): an engaged LLM stop => ``Halt(LLM_STOP)``, nothing
admitted, reserved nor written. Nothing is checked between the call and its settlement: a stop
engaged DURING a call still books what it spent.

With a :class:`~bughunter.security.cost.CostMeter` (S4-9a: unattended, and only under
``budget.cost_per_24h``), the cost of THIS call (``cost.call_reserve``) is then RESERVED on
disk BEFORE the call and settled after it: at what the provider coherently declares
(``cost.settled_cost``), at the reservation or more otherwise (absent or contradictory usage,
exception); a crash leaves the reservation, still counted. Refused, unwritable or unreadable,
or a card without a tariff in the cap's currency => ``Halt(COST_BUDGET)`` and no call.
"""

from __future__ import annotations

from contextlib import suppress
from typing import NamedTuple

from bughunter.security.cost import CostMeter
from bughunter.security.halt import Halt, HaltSource

from .cost import call_reserve, prompt_bytes, settled_cost
from .model_card import ModelCard, Tariff
from .provider import CompletionRequest, CompletionResult, Provider


def reserve_tokens(card: ModelCard) -> int:
    """The worst-case tokens of ONE call of ``card`` (prompt budget + output cap)."""
    return card.kv_cache_budget_tokens + card.max_output_tokens


def reported_usage(result: CompletionResult) -> tuple[int, int] | None:
    """``(prompt, completion)`` from the server's ``usage`` block, ONLY when both are present
    as plain ints with ``prompt_tokens > 0`` and ``completion_tokens >= 0``; anything else
    (absent, partial, zeros, negatives, bools, floats…) is ``None``: the caller books the
    worst-case reserve, never a too-small number."""
    usage = result.raw.get("usage") if isinstance(result.raw, dict) else None
    if not isinstance(usage, dict):
        return None
    prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
    if (not isinstance(prompt, int) or isinstance(prompt, bool) or prompt <= 0
            or not isinstance(completion, int) or isinstance(completion, bool)
            or completion < 0):
        return None
    return prompt, completion


class _Hold(NamedTuple):
    """One reservation in flight."""

    cost: CostMeter
    tariff: Tariff
    rid: str
    amount: int
    prompt_bytes: int


class HaltingProvider:
    """A :class:`Provider` that checks ``halts`` before delegating; ``close`` delegates."""

    def __init__(self, inner: Provider, halts: HaltSource, *, card: ModelCard) -> None:
        self.inner = inner
        self.halts = halts
        self.card = card

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.halts.check()  # BEFORE the call: a halt means no model call at all
        self.halts.check_llm()  # S4-9c: before any admission, reservation or write
        meter, cost = self.halts.meter, self.halts.cost
        if meter is None and cost is None:
            return self.inner.complete(req)
        if meter is not None:
            try:
                admitted = meter.admit(reserve_tokens(self.card))
            except (OSError, ValueError):
                raise Halt("TOKEN_BUDGET",
                           "token meter state unreadable (fail closed)") from None
            if not admitted:
                raise Halt("TOKEN_BUDGET", "global token budget reached")
        hold = None if cost is None else self._reserve(cost, req)  # persisted BEFORE the call
        settled: tuple[int, bool] | None = None     # None => the reservation, estimated
        try:
            try:
                result = self.inner.complete(req)
            except BaseException:  # incl. KeyboardInterrupt: the call went out, book its worst
                with suppress(Halt):  # case; a booking failure never masks the in-flight one
                    self._record(None)
                raise
            if hold is not None:
                with suppress(Exception):
                    settled = settled_cost(hold.tariff, reserve=hold.amount,
                                           prompt_bytes=hold.prompt_bytes, result=result)
            self._record(result)
        except BaseException:  # settled whatever raised (the call, or the token booking);
            with suppress(Halt, Exception):  # a failure here leaves the reservation counted
                self._settle(hold, settled)
            raise
        self._settle(hold, settled)
        return result

    def _reserve(self, cost: CostMeter, req: CompletionRequest) -> _Hold:
        """The persisted worst-case reservation of one call, or ``Halt(COST_BUDGET)``."""
        tariff = self.card.tariff
        if tariff is None or tariff.currency != cost.currency:
            raise Halt("COST_BUDGET",
                       "model card without a tariff in the cap's currency (fail closed)")
        try:
            amount, size = call_reserve(self.card, req), prompt_bytes(self.card, req)
            rid = cost.reserve(amount)
        except (OSError, ValueError):
            raise Halt("COST_BUDGET", "cost meter state unusable (fail closed)") from None
        if rid is None:
            raise Halt("COST_BUDGET", "cost cap reached")
        return _Hold(cost, tariff, rid, amount, size)

    def _settle(self, hold: _Hold | None, settled: tuple[int, bool] | None) -> None:
        """``settled`` ``None`` (the call raised, or its answer is unreadable) => the
        reservation, estimated. A failure leaves the reservation open (counted) and halts."""
        if hold is None:
            return
        try:
            amount, estimated = (hold.amount, True) if settled is None else settled
            hold.cost.settle(hold.rid, amount, estimated=estimated)
        except (OSError, ValueError):
            raise Halt("COST_BUDGET", "cost meter state unwritable (fail closed)") from None

    def _record(self, result: CompletionResult | None) -> None:
        meter = self.halts.meter
        if meter is None:
            return
        usage = reported_usage(result) if result is not None else None
        try:
            if usage is not None:
                meter.record(*usage, estimated=False)
            else:
                meter.record(self.card.kv_cache_budget_tokens, self.card.max_output_tokens,
                             estimated=True)
        except (OSError, ValueError):
            raise Halt("TOKEN_BUDGET", "token meter state unwritable (fail closed)") from None

    def close(self) -> None:
        close = getattr(self.inner, "close", None)
        if callable(close):
            close()


__all__ = ["HaltingProvider", "reported_usage", "reserve_tokens"]
