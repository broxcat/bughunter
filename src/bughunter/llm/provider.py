"""LLM provider — a single OpenAI-compatible chat client.

``base_url`` comes from ``card.endpoint``; the API key is read from the environment
variable NAMED by ``card.api_key_env`` (never hard-coded). Honors the card's stop
tokens, temperature, top_p and request timeout. Token counts are populated from the
response ``usage`` block when present. When the card sets ``disable_thinking: true``,
EVERY request carries the template's thinking-off switch (extra body fields + the
system-prompt soft-switch); otherwise the request is unchanged.

Target: OpenRouter or any OpenAI-compatible endpoint. Only when the card's endpoint is
an OpenRouter host (openrouter.ai or a subdomain) over https, the OPTIONAL attribution headers
``HTTP-Referer`` (env ``BUGHUNTER_OR_REFERER``) and ``X-Title`` (env
``BUGHUNTER_OR_TITLE``) are added, each only when set, non-empty and printable ASCII
(a value with CR/LF or any control character is skipped, never sent). Any other
endpoint gets exactly the generic headers.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from .model_card import ModelCard
from .thinking import apply_thinking_directive, thinking_request_fields


@dataclass
class ChatMessage:
    role: str  # "system" | "user" | "assistant" | "tool"
    content: str
    name: str | None = None
    tool_call_id: str | None = None


@dataclass
class CompletionRequest:
    messages: list[ChatMessage]
    max_tokens: int
    stop: list[str]
    temperature: float
    top_p: float
    tools: list[dict[str, Any]] | None = None  # native path only


@dataclass
class CompletionResult:
    """One completion. ``raw`` is the WHOLE decoded response body, untouched.

    Token counts come from ``raw["usage"]``. A gateway that reports the request's
    billed cost (OpenRouter: ``raw["usage"]["cost"]``, in credits) leaves it in
    ``raw`` as-is; read it with :func:`usage_cost`. It is informational only: the
    token accounting and the cost cap do not consume it.
    """

    text: str
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str
    tool_calls: list[dict[str, Any]] | None
    raw: dict[str, Any] = field(default_factory=dict)


def usage_cost(result: CompletionResult) -> float | None:
    """``raw["usage"]["cost"]`` when present, numeric (not bool) and finite; else None."""
    usage = result.raw.get("usage")
    if not isinstance(usage, dict):
        return None
    cost = usage.get("cost")
    if isinstance(cost, bool) or not isinstance(cost, (int, float)):
        return None
    value = float(cost)
    return value if math.isfinite(value) else None


OPENROUTER_HOST = "openrouter.ai"
# Optional attribution headers -> the environment variable each is read from.
OPENROUTER_ATTRIBUTION_ENV: tuple[tuple[str, str], ...] = (
    ("HTTP-Referer", "BUGHUNTER_OR_REFERER"),
    ("X-Title", "BUGHUNTER_OR_TITLE"),
)


def is_openrouter_endpoint(endpoint: str) -> bool:
    """True iff the URL is an OpenRouter host (openrouter.ai or a subdomain) over https
    (parsed scheme + host comparison, never a substring match on the URL)."""
    try:
        parts = urlsplit(endpoint)
        host = parts.hostname
    except ValueError:
        return False
    if parts.scheme.lower() != "https" or not host:
        return False
    host = host.rstrip(".")
    return host == OPENROUTER_HOST or host.endswith("." + OPENROUTER_HOST)


def _safe_header_value(value: str) -> bool:
    """Printable ASCII only: no CR/LF (header injection), no control or non-ASCII."""
    return all(0x20 <= ord(ch) < 0x7F for ch in value)


class Provider(Protocol):
    def complete(self, req: CompletionRequest) -> CompletionResult: ...


class ProviderError(RuntimeError):
    """Raised on a transport or protocol failure talking to the LLM endpoint."""


def _message_payload(msg: ChatMessage) -> dict[str, Any]:
    payload: dict[str, Any] = {"role": msg.role, "content": msg.content}
    if msg.name is not None:
        payload["name"] = msg.name
    if msg.tool_call_id is not None:
        payload["tool_call_id"] = msg.tool_call_id
    return payload


class OpenAICompatibleProvider:
    """POSTs to ``{card.endpoint}/chat/completions`` (OpenRouter / any OpenAI-compatible
    endpoint)."""

    def __init__(self, card: ModelCard, client: httpx.Client | None = None) -> None:
        self.card = card
        self._base_url = card.endpoint.rstrip("/")
        self._openrouter = is_openrouter_endpoint(card.endpoint)
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=card.request_timeout_s)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.card.api_key_env:
            key = os.environ.get(self.card.api_key_env)
            if key:
                headers["Authorization"] = f"Bearer {key}"
        if self._openrouter:
            for header, env in OPENROUTER_ATTRIBUTION_ENV:
                value = os.environ.get(env, "")
                if value and _safe_header_value(value):
                    headers[header] = value
        return headers

    def complete(self, req: CompletionRequest) -> CompletionResult:
        messages = apply_thinking_directive(req.messages, self.card)
        payload: dict[str, Any] = {
            "messages": [_message_payload(m) for m in messages],
            "max_tokens": req.max_tokens,
            "temperature": req.temperature,
            "top_p": req.top_p,
        }
        if self.card.model is not None:
            payload["model"] = self.card.model
        stop = req.stop or self.card.stop
        if stop:
            payload["stop"] = stop
        if req.tools is not None:
            payload["tools"] = req.tools
        for key, value in thinking_request_fields(self.card).items():
            current = payload.get(key)
            if isinstance(current, dict) and isinstance(value, dict):
                payload[key] = {**current, **value}
            else:
                payload[key] = value

        try:
            resp = self._client.post(
                f"{self._base_url}/chat/completions",
                json=payload,
                headers=self._headers(),
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
        except httpx.HTTPError as exc:
            raise ProviderError(f"LLM request failed: {exc}") from exc

        choices = data.get("choices") or []
        if not choices:
            raise ProviderError("LLM response contained no choices")
        choice = choices[0]
        message = choice.get("message") or {}
        usage = data.get("usage") or {}
        return CompletionResult(
            text=message.get("content") or "",
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            finish_reason=str(choice.get("finish_reason") or ""),
            tool_calls=message.get("tool_calls"),
            raw=data,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> OpenAICompatibleProvider:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
