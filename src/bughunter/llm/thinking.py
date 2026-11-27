"""Thinking-mode switch — applies a card's ``disable_thinking`` to chat requests.

Model-agnostic: WHAT to send comes from the chat-template adapter
(:meth:`ChatTemplate.thinking_off`); this module only decides WHETHER to apply it. A
card without ``disable_thinking: true`` (or a template with an empty switch) leaves the
messages and the request body byte-for-byte unchanged.

Both the provider (at emission) and the budget (at counting) go through
:func:`apply_thinking_directive`, so the hard ``kv_cache_budget_tokens`` cap accounts
for the appended soft-switch exactly as it is sent.
"""

from __future__ import annotations

import copy
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from .templates import ThinkingSwitch, get_template

if TYPE_CHECKING:  # avoid an import cycle: provider imports this module
    from .model_card import ModelCard
    from .provider import ChatMessage


def thinking_enabled(card: ModelCard) -> bool:
    """The EFFECTIVE thinking flag (for headers / logs).

    ``False`` only when the card asks for it AND its template actually has a switch to
    send: ``disable_thinking: true`` on a family with no thinking mode changes nothing on
    the wire, so it is not reported as ``off``.
    """
    switch = _switch(card)
    return switch is None or not (switch.request_fields or switch.system_directive)


def thinking_label(card: ModelCard) -> str:
    """``thinking=on`` / ``thinking=off`` — the run-header tag."""
    return f"thinking={'on' if thinking_enabled(card) else 'off'}"


def _switch(card: ModelCard) -> ThinkingSwitch | None:
    if not card.disable_thinking:
        return None
    return get_template(card.chat_template).thinking_off()


def thinking_request_fields(card: ModelCard) -> dict[str, Any]:
    """Extra top-level request-body fields (``extra_body``); ``{}`` when not disabling."""
    switch = _switch(card)
    return copy.deepcopy(switch.request_fields) if switch is not None else {}


def apply_thinking_directive(
    messages: list[ChatMessage], card: ModelCard
) -> list[ChatMessage]:
    """Append the template's soft-switch at the END of the system prompt.

    Returns ``messages`` itself (untouched) when thinking is not disabled or the
    template has no directive. Otherwise returns a NEW list (inputs never mutated)
    whose first system message ends with the directive — idempotent, so a context
    that already ends with it is not doubled. With no system message at all, a
    directive-only system message is prepended.
    """
    switch = _switch(card)
    directive = switch.system_directive if switch is not None else None
    if not directive:
        return messages
    out = list(messages)
    for i, msg in enumerate(out):
        if msg.role == "system":
            if msg.content.rstrip().endswith(directive):
                return messages
            sep = "\n\n" if msg.content.strip() else ""
            out[i] = replace(msg, content=f"{msg.content.rstrip()}{sep}{directive}")
            return out
    from .provider import ChatMessage as _ChatMessage  # runtime import, cycle-safe

    return [_ChatMessage(role="system", content=directive), *out]
