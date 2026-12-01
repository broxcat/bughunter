"""Halting provider — the kill-switch / stop request before EVERY model call (S4-1).

PLAN « Incrément S4 » §S4.4.4: ``HaltingProvider.complete`` runs ``halts.check()`` first; a
halt raises :class:`~bughunter.security.halt.Halt` and ``inner.complete`` is never called.
Otherwise the request is handed over UNCHANGED (same object, same bytes on the wire). The
tokenizer is not behind it (it generates nothing). Model-agnostic: the card is only kept
for S4-2's worst-case token reserve (``kv_cache_budget_tokens + max_output_tokens``).
"""

from __future__ import annotations

from bughunter.security.halt import HaltSource

from .model_card import ModelCard
from .provider import CompletionRequest, CompletionResult, Provider


class HaltingProvider:
    """A :class:`Provider` that checks ``halts`` before delegating; ``close`` delegates."""

    def __init__(self, inner: Provider, halts: HaltSource, *, card: ModelCard) -> None:
        self.inner = inner
        self.halts = halts
        self.card = card

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.halts.check()  # BEFORE the call: a halt means no model call at all
        return self.inner.complete(req)

    def close(self) -> None:
        close = getattr(self.inner, "close", None)
        if callable(close):
            close()


__all__ = ["HaltingProvider"]
