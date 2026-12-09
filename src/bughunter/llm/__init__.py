"""LLM abstraction: model-agnostic provider, templates, tool protocol, budget."""

from __future__ import annotations

from .anthropic_provider import (
    ANTHROPIC_API_VERSION,
    AnthropicProvider,
    is_anthropic_card,
    make_provider,
)
from .budget import (
    AnthropicTokenCounter,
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
    ProviderError,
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
    "ANTHROPIC_API_VERSION",
    "MAX_REPAIR_ATTEMPTS",
    "ALIASES_RELPATH",
    "AnthropicProvider",
    "AnthropicTokenCounter",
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
    "ProviderError",
    "RepairExhausted",
    "TokenCounter",
    "TokenizerUnavailable",
    "ThinkingSwitch",
    "ToolCall",
    "ToolSpec",
    "apply_thinking_directive",
    "canonical_action_json",
    "get_template",
    "is_anthropic_card",
    "load_model_aliases",
    "load_model_card",
    "make_counter",
    "make_provider",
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
