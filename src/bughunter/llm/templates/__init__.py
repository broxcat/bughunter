"""Chat-template registry: name -> ChatTemplate (selected by ``card.chat_template``)."""

from __future__ import annotations

from .base import ChatTemplate, ThinkingSwitch, ToolSpec
from .generic import GenericTemplate
from .qwen3 import Qwen3Template

_REGISTRY: dict[str, ChatTemplate] = {
    "qwen3": Qwen3Template(),
    "generic": GenericTemplate(),
}


class UnknownTemplateError(KeyError):
    """Raised when a model card references a template with no registered adapter."""


def get_template(name: str) -> ChatTemplate:
    """Return the chat-template adapter registered under ``name``."""
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise UnknownTemplateError(
            f"No chat template adapter named {name!r}; known: {sorted(_REGISTRY)}"
        ) from exc


__all__ = [
    "ChatTemplate",
    "GenericTemplate",
    "Qwen3Template",
    "ThinkingSwitch",
    "ToolSpec",
    "UnknownTemplateError",
    "get_template",
]
