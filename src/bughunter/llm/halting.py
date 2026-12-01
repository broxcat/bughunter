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
"""

from __future__ import annotations

from contextlib import suppress

from bughunter.security.halt import Halt, HaltSource

from .model_card import ModelCard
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


class HaltingProvider:
    """A :class:`Provider` that checks ``halts`` before delegating; ``close`` delegates."""

    def __init__(self, inner: Provider, halts: HaltSource, *, card: ModelCard) -> None:
        self.inner = inner
        self.halts = halts
        self.card = card

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.halts.check()  # BEFORE the call: a halt means no model call at all
        meter = self.halts.meter
        if meter is None:
            return self.inner.complete(req)
        try:
            admitted = meter.admit(reserve_tokens(self.card))
        except (OSError, ValueError):
            raise Halt("TOKEN_BUDGET", "token meter state unreadable (fail closed)") from None
        if not admitted:
            raise Halt("TOKEN_BUDGET", "global token budget reached")
        try:
            result = self.inner.complete(req)
        except BaseException:  # incl. KeyboardInterrupt: the call went out, book its worst
            with suppress(Halt):  # case; a booking failure never masks the in-flight one
                self._record(None)
            raise
        self._record(result)
        return result

    def _record(self, result: CompletionResult | None) -> None:
        meter = self.halts.meter
        assert meter is not None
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
