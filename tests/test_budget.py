"""Tests for model-bound token counting and the hard KV-cache budget (correctif n°1)."""

from __future__ import annotations

import pytest

from bughunter.llm.budget import (
    Budget,
    BudgetExceeded,
    TokenizerUnavailable,
    make_counter,
)
from bughunter.llm.model_card import ModelCard
from bughunter.llm.provider import ChatMessage


def make_card(**overrides: object) -> ModelCard:
    base: dict[str, object] = dict(
        id="test",
        endpoint="http://localhost:8080/v1",
        api_key_env=None,
        model=None,
        context_window=8192,
        max_output_tokens=1024,
        kv_cache_budget_tokens=100,
        tool_output_max_tokens=500,
        tokenizer="server",
        hf_tokenizer_id=None,
        tokenize_endpoint="/tokenize",
        chat_template="generic",
        tool_calling="prompted",
        reasoning="never",
        temperature=0.2,
        top_p=0.9,
        stop=[],
        request_timeout_s=60,
    )
    base.update(overrides)
    return ModelCard(**base)  # type: ignore[arg-type]


class FakeCounter:
    """Deterministic word-count stand-in; its source mirrors a card value."""

    def __init__(self, source: str = "server") -> None:
        self.source = source

    def count(self, text: str) -> int:
        return len(text.split())


def test_make_counter_server_source_matches_card() -> None:
    card = make_card(tokenizer="server")
    counter = make_counter(card)
    # Correctif n°1: the counter's source must mirror the card, with no network hit.
    assert counter.source == card.tokenizer == "server"


def test_make_counter_hf_unavailable_raises_not_heuristic() -> None:
    card = make_card(tokenizer="hf", hf_tokenizer_id="Qwen/Qwen3-27B")
    # The optional 'tokenizers' package is not installed; must raise, never fall
    # back to a generic heuristic.
    with pytest.raises(TokenizerUnavailable):
        make_counter(card)


def test_make_counter_hf_missing_id_raises() -> None:
    card = make_card(tokenizer="hf", hf_tokenizer_id=None)
    with pytest.raises(TokenizerUnavailable):
        make_counter(card)


def test_budget_fits_and_enforce() -> None:
    card = make_card(kv_cache_budget_tokens=20)
    budget = Budget(card, FakeCounter())
    small = [ChatMessage(role="user", content="one two three")]  # 3 + 4 overhead = 7
    assert budget.fits(small, reserve_output=5) is True
    budget.enforce(small)  # does not raise


def test_budget_enforce_raises_before_overflow() -> None:
    card = make_card(kv_cache_budget_tokens=5)
    budget = Budget(card, FakeCounter())
    big = [ChatMessage(role="user", content="a b c d e f g h")]  # 8 + 4 overhead = 12
    assert budget.fits(big, reserve_output=0) is False
    with pytest.raises(BudgetExceeded):
        budget.enforce(big)


def test_budget_source_is_model_bound() -> None:
    # A counter sourced from 'hf' and one from 'server' are both honoured as-is.
    for src in ("hf", "server"):
        budget = Budget(make_card(), FakeCounter(source=src))
        assert budget.counter.source == src
