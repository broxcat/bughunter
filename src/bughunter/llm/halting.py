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

With a :class:`~.cost.RunCost` (CC1: ``count_run``, set by ``bughunter hunt`` only), the worst
case of the call (``cost.call_bound``) must first fit in the cap of THIS run, before any
admission above: else ``RunCostReached`` — an ordinary exception, nothing sent nor written.
Once admitted, the call is always booked: at its settled cost, at its worst case when it raised
or declared nothing usable. Without ``count_run`` nothing of this happens.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from typing import NamedTuple

from bughunter.security.cost import PICO_BOUND, CostMeter
from bughunter.security.halt import Halt, HaltSource

from .budget import TokenizerUnavailable
from .cost import RunCost, call_bound, call_reserve, prompt_bytes, settled_cost, split_usage
from .model_card import ModelCard, Tariff
from .provider import ChatMessage, CompletionRequest, CompletionResult, Provider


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
    split = split_usage(usage)
    if split is not None:      # CC1: the other dialect, cache included at face value
        return (split.prompt, split.output) if split.coherent and split.prompt > 0 else None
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
        self.run: RunCost | None = None      # CC1: set by ``count_run`` only
        self._count: Callable[[list[ChatMessage]], int] | None = None

    def count_run(self, run: RunCost,
                  count: Callable[[list[ChatMessage]], int] | None = None) -> None:
        """Count every later call in ``run`` and refuse (``RunCostReached``, nothing sent) the
        first one whose worst case does not fit. ``count``: the BILLER's own token counter,
        asked only when the byte bound does not fit."""
        self.run, self._count = run, count

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.halts.check()  # BEFORE the call: a halt means no model call at all
        self.halts.check_llm()  # S4-9c: before any admission, reservation or write
        run = self.run
        if run is None:
            return self._complete(req)
        bound = self._admit(run, req)
        tariff = self.card.tariff
        assert tariff is not None            # _admit: call_bound needs one
        settled: tuple[int, bool] | None = None
        try:
            result = self._complete(req)
            with suppress(Exception):
                settled = settled_cost(tariff, reserve=bound, result=result,
                                       prompt_bytes=prompt_bytes(self.card, req))
                if settled[0] >= PICO_BOUND:     # an absurd usage tells nothing
                    settled = None
            return result
        finally:     # whatever was raised once admitted: the call may have gone out
            amount, estimated = (bound, True) if settled is None else settled
            run.book(amount, estimated=estimated)

    def _admit(self, run: RunCost, req: CompletionRequest) -> int:
        """The worst case of ``req``, once it fits in ``run``; ``RunCostReached`` otherwise."""
        bound = call_bound(self.card, req)
        if not run.fits(bound) and self._count is not None and run.refused is None:
            with suppress(TokenizerUnavailable, ValueError):     # no usable count: the byte bound
                bound = call_bound(self.card, req, self._count(req.messages))
        if not run.fits(bound):
            raise run.refuse(bound)
        return bound

    def _complete(self, req: CompletionRequest) -> CompletionResult:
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
