"""Tests for model-bound token counting and the hard KV-cache budget (correctif n°1)."""

from __future__ import annotations

import builtins
import json as _json

import httpx
import pytest

from bughunter.llm.budget import (
    APPROX_CHARS_PER_TOKEN,
    ApproxTokenCounter,
    Budget,
    BudgetExceeded,
    ServerTokenCounter,
    TokenCounter,
    TokenizerUnavailable,
    make_counter,
)
from bughunter.llm.model_card import ModelCard
from bughunter.llm.provider import ChatMessage


def make_card(**overrides: object) -> ModelCard:
    base: dict[str, object] = dict(
        id="test",
        endpoint="http://llm.test.invalid/v1",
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
    # Only meaningful when the optional 'tokenizers' package is genuinely absent: this
    # asserts there is no silent heuristic fallback. When the 'hf' extra is installed
    # (e.g. after `uv sync --extra hf` for the shakedown) hf counting IS available, so
    # the precondition does not hold and the case is skipped.
    try:
        import tokenizers  # noqa: F401
    except ImportError:
        pass
    else:
        pytest.skip("'tokenizers' is installed; hf counting is available, nothing to assert")
    card = make_card(tokenizer="hf", hf_tokenizer_id="example-org/example-tokenizer")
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


# --- /tokenize against a simulated server (P0 decision, point 5) ---------------

def test_server_tokenize_posts_and_counts_exactly() -> None:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"tokens": [101, 7, 7, 42, 9]})

    client = httpx.Client(transport=httpx.MockTransport(handle))
    counter = ServerTokenCounter("http://llm.test/v1", "/tokenize", client=client)
    assert counter.count("hello tokenizer") == 5
    assert len(seen) == 1
    assert seen[0].method == "POST"
    assert str(seen[0].url) == "http://llm.test/v1/tokenize"
    assert _json.loads(seen[0].content) == {"content": "hello tokenizer"}


def test_server_tokenize_http_500_raises_unavailable() -> None:
    client = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(500, text="boom"))
    )
    counter = ServerTokenCounter("http://llm.test/v1", "/tokenize", client=client)
    with pytest.raises(TokenizerUnavailable):
        counter.count("anything")


def test_server_tokenize_malformed_body_raises_unavailable() -> None:
    client = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"n": 3}))
    )
    counter = ServerTokenCounter("http://llm.test/v1", "/tokenize", client=client)
    with pytest.raises(TokenizerUnavailable):
        counter.count("anything")


def test_server_tokenize_non_json_body_raises_unavailable() -> None:
    client = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>oops</html>"))
    )
    counter = ServerTokenCounter("http://llm.test/v1", "/tokenize", client=client)
    with pytest.raises(TokenizerUnavailable):
        counter.count("anything")


# --- tokenizer: approx (explicit card choice, upper-bound estimate) -----------------------


def test_approx_counter_source_and_constant() -> None:
    assert APPROX_CHARS_PER_TOKEN == 3
    counter = ApproxTokenCounter()
    assert counter.source == "approx"
    assert isinstance(counter, TokenCounter)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", 0),
        ("a", 1),
        ("abc", 1),
        ("abcd", 2),
        ("abcdef", 2),
        ("abcdefg", 3),
        ("é" * 4, 2),  # code points, not UTF-8 bytes
        ("\U0001f600" * 3, 1),
        ("x" * 3_000_001, 1_000_001),  # integer ceiling, no float rounding
    ],
)
def test_approx_counter_ceil_arithmetic(text: str, expected: int) -> None:
    assert ApproxTokenCounter().count(text) == expected


def test_make_counter_approx_dispatch_no_tokenizers_no_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def guarded_import(name: str, *args: object, **kwargs: object) -> object:
        if name == "tokenizers" or name.startswith("tokenizers."):
            raise AssertionError("approx must never import 'tokenizers'")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    def no_client(*_a: object, **_k: object) -> None:
        raise AssertionError("approx must never build an httpx client")

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    monkeypatch.setattr(httpx, "Client", no_client)
    card = make_card(tokenizer="approx", hf_tokenizer_id=None, tokenize_endpoint="")
    counter = make_counter(card)
    assert isinstance(counter, ApproxTokenCounter)
    assert counter.source == card.tokenizer == "approx"
    assert counter.count("abcd") == 2


def test_budget_with_approx_counter_enforces_cap() -> None:
    card = make_card(tokenizer="approx", tokenize_endpoint="", kv_cache_budget_tokens=20)
    budget = Budget(card, ApproxTokenCounter())
    # 30 chars -> 10 tokens + 4 framing overhead = 14 <= 20
    assert budget.count_messages([ChatMessage(role="user", content="x" * 30)]) == 14
    budget.enforce([ChatMessage(role="user", content="x" * 30)])
    with pytest.raises(BudgetExceeded):
        budget.enforce([ChatMessage(role="user", content="x" * 60)])  # 20 + 4 > 20
