"""Native Anthropic provider — POSTs to ``{card.endpoint}/v1/messages``.

Implements the :class:`~bughunter.llm.provider.Provider` protocol against the Anthropic
Messages API (not an OpenAI-compatible shim). Chosen by :func:`make_provider` when a card
targets Anthropic (``provider: anthropic`` or an ``api.anthropic.com`` endpoint).

Request translation
    * system ``ChatMessage``s  -> the top-level ``system`` field (joined);
    * user / assistant messages -> Anthropic ``messages`` (string content);
    * ``tool`` messages        -> a user message carrying a ``tool_result`` block keyed by
                                   ``tool_call_id``;
    * native tools (OpenAI function schema) -> Anthropic ``tools`` with ``input_schema``;
    * ``max_tokens`` -> ``max_tokens``; ``stop`` -> ``stop_sequences``.
    * ``temperature`` / ``top_p`` are deliberately NOT forwarded: current Claude models
      (5.x) reject sampling params (adaptive thinking owns sampling; sending them is a 400).

Prompt caching (THE cost lever): when ``card.prompt_caching`` is set, at most three
``cache_control: {"type": "ephemeral"}`` breakpoints (the API allows four) are placed:
    * the stable prefix: the ``system`` block, which in Anthropic's ``tools -> system ->
      messages`` render order also caches the tool catalog before it; if there is no system
      text, the last tool;
    * the first message (the goal), still readable once the oldest history is trimmed;
    * the last message, so the next ReAct step reads the whole dialogue sent so far.
Text messages are then sent as text blocks: same text, same order. Caching changes the
billing only, never what the model sees (PLAN §PC1).

Response parsing
    * ``text``        <- concatenated ``text`` blocks;
    * ``tool_calls``  <- ``tool_use`` blocks, re-emitted in the OpenAI ``function`` shape so
                         the shared ``parse_native_tool_calls`` consumes them unchanged;
    * ``prompt_tokens``     <- ``input_tokens`` + ``cache_read_input_tokens`` +
                               ``cache_creation_input_tokens`` (total input at face value);
    * ``cache_read_tokens`` / ``cache_creation_tokens`` <- the same two cache counters,
                               ``None`` when absent or invalid;
    * ``completion_tokens`` <- ``output_tokens``; ``raw`` is the whole decoded body.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlsplit

import httpx

from .model_card import ModelCard
from .provider import (
    ChatMessage,
    CompletionRequest,
    CompletionResult,
    OpenAICompatibleProvider,
    Provider,
    ProviderError,
)

# Stable, long-lived Anthropic API version. Pinned deliberately: newer dated versions
# (e.g. 2026-10-21) reject sampling params and change other defaults; this one is the
# canonical stable value the SDKs still default to. Verify at docs.anthropic.com.
ANTHROPIC_API_VERSION = "2023-06-01"

ANTHROPIC_HOST = "api.anthropic.com"
_EPHEMERAL = {"type": "ephemeral"}


def is_anthropic_card(card: ModelCard) -> bool:
    """True iff the card targets the native Anthropic API: ``provider: anthropic`` (case
    insensitive) OR an ``api.anthropic.com`` endpoint host (parsed, never a substring)."""
    if (card.provider or "").strip().lower() == "anthropic":
        return True
    try:
        host = urlsplit(card.endpoint).hostname
    except ValueError:
        return False
    if not host:
        return False
    return host.rstrip(".").lower() == ANTHROPIC_HOST


def make_provider(card: ModelCard, client: httpx.Client | None = None) -> Provider:
    """Select the provider for ``card``: native Anthropic when the card targets Anthropic,
    the generic OpenAI-compatible client otherwise (kept for offline/tests)."""
    if is_anthropic_card(card):
        return AnthropicProvider(card, client=client)
    return OpenAICompatibleProvider(card, client=client)


def _split_system(messages: list[ChatMessage]) -> tuple[str | None, list[dict[str, Any]]]:
    """Pull system text to the top level; translate the rest to Anthropic messages."""
    system_parts: list[str] = []
    out: list[dict[str, Any]] = []
    for msg in messages:
        if msg.role == "system":
            system_parts.append(msg.content)
        elif msg.role == "tool":
            out.append({
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": msg.tool_call_id or "",
                    "content": msg.content,
                }],
            })
        else:  # user | assistant
            out.append({"role": msg.role, "content": msg.content})
    system = "\n\n".join(p for p in system_parts if p) if system_parts else None
    return system, out


def _cached_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A NEW list with the cache breakpoints on the first and last messages (last block).

    EVERY non-blank text becomes a text block, marked or not, so that two successive payloads
    differ only by ``cache_control`` and the appended messages. A blank text is left as is
    and never marked (the API refuses it). The argument is never mutated."""
    out: list[dict[str, Any]] = []
    for i, msg in enumerate(messages):
        blocks = msg["content"]
        if isinstance(blocks, str):
            if not blocks.strip():
                out.append(msg)
                continue
            blocks = [{"type": "text", "text": blocks}]
        if i in (0, len(messages) - 1):
            blocks = [*blocks[:-1], {**blocks[-1], "cache_control": _EPHEMERAL}]
        out.append({**msg, "content": blocks})
    return out


def _anthropic_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """OpenAI function schemas -> Anthropic tools (``name`` / ``description`` /
    ``input_schema``). A tool already in Anthropic shape (``input_schema`` present) is
    passed through."""
    out: list[dict[str, Any]] = []
    for tool in tools:
        if "input_schema" in tool:
            out.append(dict(tool))
            continue
        fn = tool.get("function", tool)
        out.append({
            "name": fn.get("name", ""),
            "description": fn.get("description", ""),
            "input_schema": fn.get("parameters", {"type": "object", "properties": {}}),
        })
    return out


class AnthropicProvider:
    """POSTs to ``{card.endpoint}/v1/messages`` (native Anthropic Messages API)."""

    def __init__(self, card: ModelCard, client: httpx.Client | None = None) -> None:
        self.card = card
        self._base_url = card.endpoint.rstrip("/")
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=card.request_timeout_s)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "anthropic-version": ANTHROPIC_API_VERSION,
        }
        if self.card.api_key_env:
            key = os.environ.get(self.card.api_key_env)
            if key:
                headers["x-api-key"] = key
        return headers

    def build_payload(self, req: CompletionRequest) -> dict[str, Any]:
        system, messages = _split_system(req.messages)
        if self.card.prompt_caching:
            messages = _cached_messages(messages)
        payload: dict[str, Any] = {"max_tokens": req.max_tokens, "messages": messages}
        if self.card.model is not None:
            payload["model"] = self.card.model
        stop = req.stop or self.card.stop
        if stop:
            payload["stop_sequences"] = stop
        tools = _anthropic_tools(req.tools) if req.tools else None
        caching = self.card.prompt_caching

        if system is not None:
            if caching:
                payload["system"] = [
                    {"type": "text", "text": system, "cache_control": _EPHEMERAL}
                ]
            else:
                payload["system"] = system
        if tools is not None:
            # One breakpoint caches the whole stable prefix. Prefer the system block (it
            # sits after `tools` in render order, so it covers the tool catalog too); only
            # fall back to the last tool when there is no system text to anchor on.
            if caching and system is None and tools:
                tools[-1] = {**tools[-1], "cache_control": _EPHEMERAL}
            payload["tools"] = tools
        return payload

    def complete(self, req: CompletionRequest) -> CompletionResult:
        payload = self.build_payload(req)
        try:
            resp = self._client.post(
                f"{self._base_url}/v1/messages",
                json=payload,
                headers=self._headers(),
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
        except httpx.HTTPError as exc:
            raise ProviderError(f"Anthropic request failed: {exc}") from exc
        return _parse_response(data)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> AnthropicProvider:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _reported(usage: dict[str, Any], key: str) -> int | None:
    """A usage counter as reported (0 included); ``None`` when absent or invalid. Never
    raises: billing data must not stop a run."""
    value = usage.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _parse_response(data: dict[str, Any]) -> CompletionResult:
    blocks = data.get("content") or []
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "text":
            text_parts.append(str(block.get("text") or ""))
        elif btype == "tool_use":
            tool_calls.append({
                "id": block.get("id"),
                "type": "function",
                "function": {
                    "name": block.get("name"),
                    "arguments": block.get("input") or {},
                },
            })
    usage = data.get("usage") or {}

    def _u(key: str) -> int:
        value = usage.get(key, 0)
        return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) \
            else 0

    prompt_tokens = (
        _u("input_tokens") + _u("cache_read_input_tokens") + _u("cache_creation_input_tokens")
    )
    return CompletionResult(
        text="".join(text_parts),
        prompt_tokens=prompt_tokens,
        completion_tokens=_u("output_tokens"),
        finish_reason=str(data.get("stop_reason") or ""),
        tool_calls=tool_calls or None,
        raw=data,
        cache_read_tokens=_reported(usage, "cache_read_input_tokens"),
        cache_creation_tokens=_reported(usage, "cache_creation_input_tokens"),
    )
