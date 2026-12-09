"""Token budget — counting bound to the MODEL CARD, never a silent heuristic.

Correctif n°1: the token-count source is an explicit choice of the model card.
  * ``tokenizer: hf``     -> exact local count via the ``tokenizers`` lib (OPTIONAL
                             dep, imported lazily; raises ``TokenizerUnavailable`` if
                             absent).
  * ``tokenizer: server`` -> POST ``{endpoint}{tokenize_endpoint}`` (a server exposing
                             its own tokenizer); the server reports its own count.
  * ``tokenizer: approx`` -> ``ceil(len(text) / APPROX_CHARS_PER_TOKEN)``: zero
                             dependency, no network. For cloud endpoints that expose no
                             tokenizer.
  * ``tokenizer: anthropic`` -> POST ``{endpoint}/v1/messages/count_tokens`` for an EXACT
                             count before emission (the native Anthropic path). Costs one
                             network round-trip per count; ``approx`` is the zero-latency
                             alternative.

``approx`` is an EXPLICIT card choice, never a fallback: an unavailable ``hf`` or
``server`` source still raises ``TokenizerUnavailable``. ``approx`` is an UPPER BOUND
used only for the pre-emission cap (``kv_cache_budget_tokens`` is the hard cap,
checked before a request is sent); exact cost accounting still comes from the
response ``usage`` block (``CompletionResult.prompt_tokens`` / ``completion_tokens``).
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import httpx

from .model_card import ModelCard
from .thinking import apply_thinking_directive

if TYPE_CHECKING:
    from .provider import ChatMessage, Provider

# Conservative per-message framing overhead (role/delimiters) added to content tokens.
_PER_MESSAGE_OVERHEAD = 4

# ``tokenizer: approx`` divisor (Unicode code points per token). Real BPE tokenizers
# average ~3.5-4 chars/token on English text and code, so 3 over-counts there.
APPROX_CHARS_PER_TOKEN = 3


class TokenizerUnavailable(RuntimeError):
    """Raised when the card's requested token-count source cannot be used."""


class BudgetExceeded(RuntimeError):
    """Raised when an assembled prompt would exceed the hard KV-cache budget."""


@runtime_checkable
class TokenCounter(Protocol):
    source: str  # "hf" | "server" | "approx" | "anthropic"

    def count(self, text: str) -> int: ...


class HfTokenCounter:
    """Exact local counting via the HF ``tokenizers`` library (lazy import)."""

    source = "hf"

    def __init__(self, hf_tokenizer_id: str) -> None:
        if not hf_tokenizer_id:
            raise TokenizerUnavailable("tokenizer: hf requires 'hf_tokenizer_id'")
        try:
            import tokenizers  # noqa: F401 (lazy optional dep; see mypy override)
        except ImportError as exc:
            raise TokenizerUnavailable(
                "tokenizer: hf requires the optional 'tokenizers' package "
                "(install the 'hf' extra)"
            ) from exc
        self._hf_tokenizer_id = hf_tokenizer_id
        self._tokenizer: object | None = None

    def _load(self) -> object:
        if self._tokenizer is None:
            from tokenizers import Tokenizer

            self._tokenizer = Tokenizer.from_pretrained(self._hf_tokenizer_id)
        return self._tokenizer

    def count(self, text: str) -> int:
        tokenizer = self._load()
        encoded = tokenizer.encode(text)  # type: ignore[attr-defined]
        return len(encoded.ids)


class ApproxTokenCounter:
    """Conservative UPPER-BOUND estimate: ``ceil(len(text) / APPROX_CHARS_PER_TOKEN)``.

    Zero dependency, no network. ``len`` counts Unicode code points: on Latin text and
    code (~3.5-4 chars/token) the estimate over-counts, so the pre-emission cap stays
    safe. Dense non-Latin scripts (CJK, etc.) may approach 1 char/token, where this is
    NOT an upper bound — size ``kv_cache_budget_tokens`` with headroom for such
    payloads. Only selected by an explicit ``tokenizer: approx`` card.
    """

    source = "approx"

    def count(self, text: str) -> int:
        # Integer ceiling division: exact for any length (no float rounding).
        return -(-len(text) // APPROX_CHARS_PER_TOKEN)


class ServerTokenCounter:
    """Counting via the server's own tokenizer endpoint (``card.tokenize_endpoint``)."""

    source = "server"

    def __init__(
        self,
        endpoint: str,
        tokenize_endpoint: str,
        api_key_env: str | None = None,
        client: httpx.Client | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._url = endpoint.rstrip("/") + tokenize_endpoint
        self._api_key_env = api_key_env
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key_env:
            key = os.environ.get(self._api_key_env)
            if key:
                headers["Authorization"] = f"Bearer {key}"
        return headers

    def count(self, text: str) -> int:
        try:
            resp = self._client.post(
                self._url, json={"content": text}, headers=self._headers()
            )
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:  # ValueError: non-JSON body
            raise TokenizerUnavailable(
                f"server tokenizer unavailable at {self._url}: {exc}"
            ) from exc
        tokens = data.get("tokens") if isinstance(data, dict) else data
        if not isinstance(tokens, list):
            raise TokenizerUnavailable(
                f"server tokenizer returned no token list from {self._url}"
            )
        return len(tokens)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class AnthropicTokenCounter:
    """Exact pre-emission counting via the native Anthropic ``count_tokens`` endpoint
    (``POST {endpoint}/v1/messages/count_tokens``). One network round-trip per count; the
    text is wrapped as a single user message. Raises ``TokenizerUnavailable`` on any failure
    so counting never silently falls back to an estimate."""

    source = "anthropic"

    def __init__(
        self,
        endpoint: str,
        model: str,
        api_key_env: str | None = None,
        client: httpx.Client | None = None,
        timeout: float = 30.0,
    ) -> None:
        if not model:
            raise TokenizerUnavailable(
                "tokenizer: anthropic requires the card's 'model' (count_tokens needs it)"
            )
        self._url = endpoint.rstrip("/") + "/v1/messages/count_tokens"
        self._model = model
        self._api_key_env = api_key_env
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout)

    def _headers(self) -> dict[str, str]:
        from .anthropic_provider import ANTHROPIC_API_VERSION

        headers = {
            "Content-Type": "application/json",
            "anthropic-version": ANTHROPIC_API_VERSION,
        }
        if self._api_key_env:
            key = os.environ.get(self._api_key_env)
            if key:
                headers["x-api-key"] = key
        return headers

    def count(self, text: str) -> int:
        payload = {"model": self._model, "messages": [{"role": "user", "content": text}]}
        try:
            resp = self._client.post(self._url, json=payload, headers=self._headers())
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:  # ValueError: non-JSON body
            raise TokenizerUnavailable(
                f"Anthropic count_tokens unavailable at {self._url}: {exc}"
            ) from exc
        tokens = data.get("input_tokens") if isinstance(data, dict) else None
        if not isinstance(tokens, int) or isinstance(tokens, bool):
            raise TokenizerUnavailable(
                f"Anthropic count_tokens returned no input_tokens from {self._url}"
            )
        return tokens

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


def make_counter(card: ModelCard, provider: Provider | None = None) -> TokenCounter:
    """Build the token counter whose ``source`` matches ``card.tokenizer``.

    No silent fallback: if the requested ``hf``/``server`` source is unavailable,
    raises ``TokenizerUnavailable``. The ``approx`` estimate is returned ONLY when the
    card explicitly asks for it.
    """
    if card.tokenizer == "hf":
        return HfTokenCounter(card.hf_tokenizer_id or "")
    if card.tokenizer == "server":
        return ServerTokenCounter(
            card.endpoint, card.tokenize_endpoint, api_key_env=card.api_key_env
        )
    if card.tokenizer == "approx":
        return ApproxTokenCounter()
    if card.tokenizer == "anthropic":
        return AnthropicTokenCounter(card.endpoint, card.model or "", card.api_key_env)
    raise TokenizerUnavailable(f"unknown tokenizer source: {card.tokenizer!r}")


class Budget:
    """Enforces ``kv_cache_budget_tokens`` on the single assembled prompt."""

    def __init__(self, card: ModelCard, counter: TokenCounter) -> None:
        self.card = card
        self.counter = counter

    def count_messages(self, messages: list[ChatMessage]) -> int:
        # Count the prompt EXACTLY as the provider will emit it (incl. any
        # thinking-off soft-switch appended to the system prompt).
        total = 0
        for msg in apply_thinking_directive(messages, self.card):
            total += self.counter.count(msg.content) + _PER_MESSAGE_OVERHEAD
        return total

    def fits(self, messages: list[ChatMessage], reserve_output: int) -> bool:
        return (
            self.count_messages(messages) + reserve_output
            <= self.card.kv_cache_budget_tokens
        )

    def enforce(self, messages: list[ChatMessage]) -> None:
        """Raise ``BudgetExceeded`` before overflow (no silent truncation of meaning)."""
        used = self.count_messages(messages)
        if used > self.card.kv_cache_budget_tokens:
            raise BudgetExceeded(
                f"prompt is {used} tokens, over the hard budget of "
                f"{self.card.kv_cache_budget_tokens}"
            )
