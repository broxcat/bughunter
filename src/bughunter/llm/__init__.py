"""LLM abstraction: model-agnostic provider, templates, tool protocol, budget."""

from __future__ import annotations

from .budget import (
    ApproxTokenCounter,
    Budget,
    BudgetExceeded,
    TokenCounter,
    TokenizerUnavailable,
    make_counter,
)
from .model_aliases import (
    ALIASES_RELPATH,
    ModelAliasError,
    load_model_aliases,
    resolve_model_alias,
)
from .model_card import ModelCard, ModelCardError, load_model_card
from .provider import (
    ChatMessage,
    CompletionRequest,
    CompletionResult,
    OpenAICompatibleProvider,
    Provider,
    is_openrouter_endpoint,
    usage_cost,
)
from .templates import ChatTemplate, ThinkingSwitch, ToolSpec, get_template
from .thinking import (
    apply_thinking_directive,
    thinking_enabled,
    thinking_label,
    thinking_request_fields,
)
from .tool_protocol import (
    MAX_REPAIR_ATTEMPTS,
    ParseOutcome,
    RepairExhausted,
    ToolCall,
    canonical_action_json,
    native_tool_schema,
    parse_native_tool_calls,
    parse_tool_call,
    parse_with_repair,
    repair_prompt,
    strip_reasoning,
)

__all__ = [
    "MAX_REPAIR_ATTEMPTS",
    "ALIASES_RELPATH",
    "ApproxTokenCounter",
    "Budget",
    "BudgetExceeded",
    "ChatMessage",
    "ChatTemplate",
    "CompletionRequest",
    "CompletionResult",
    "ModelAliasError",
    "ModelCard",
    "ModelCardError",
    "OpenAICompatibleProvider",
    "ParseOutcome",
    "Provider",
    "RepairExhausted",
    "TokenCounter",
    "TokenizerUnavailable",
    "ThinkingSwitch",
    "ToolCall",
    "ToolSpec",
    "apply_thinking_directive",
    "canonical_action_json",
    "get_template",
    "is_openrouter_endpoint",
    "load_model_aliases",
    "load_model_card",
    "make_counter",
    "native_tool_schema",
    "parse_native_tool_calls",
    "parse_tool_call",
    "parse_with_repair",
    "repair_prompt",
    "resolve_model_alias",
    "strip_reasoning",
    "thinking_enabled",
    "thinking_label",
    "thinking_request_fields",
    "usage_cost",
]
