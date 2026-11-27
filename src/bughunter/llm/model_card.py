"""Model card — the single source of model-specific configuration.

Everything that varies between models (endpoint, context window, stop tokens,
tokenizer source, chat template, tool-calling mode) lives in a YAML card. Nothing
in the rest of the codebase may hard-code any of it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, get_args

import yaml

Tokenizer = Literal["hf", "server"]
ToolCalling = Literal["prompted", "native"]
Reasoning = Literal["hybrid", "always", "never"]

_TOKENIZER_VALUES: tuple[str, ...] = get_args(Tokenizer)
_TOOL_CALLING_VALUES: tuple[str, ...] = get_args(ToolCalling)
_REASONING_VALUES: tuple[str, ...] = get_args(Reasoning)


class ModelCardError(ValueError):
    """Raised when a model card is missing a field or has an invalid value."""


@dataclass(frozen=True)
class ModelCard:
    id: str
    endpoint: str
    api_key_env: str | None
    model: str | None
    context_window: int
    max_output_tokens: int
    kv_cache_budget_tokens: int
    tool_output_max_tokens: int
    tokenizer: Tokenizer
    hf_tokenizer_id: str | None
    tokenize_endpoint: str
    chat_template: str
    tool_calling: ToolCalling
    reasoning: Reasoning
    temperature: float
    top_p: float
    stop: list[str]
    request_timeout_s: int
    # OPTIONAL (default False => byte-for-byte the pre-existing behaviour). When True,
    # every chat request hard-disables the model's thinking mode through the chat
    # template adapter's own switch (see ``llm/thinking.py``): no model-specific kwarg
    # or token lives here.
    disable_thinking: bool = False


_REQUIRED_KEYS = (
    "id",
    "endpoint",
    "context_window",
    "max_output_tokens",
    "kv_cache_budget_tokens",
    "tool_output_max_tokens",
    "tokenizer",
    "tokenize_endpoint",
    "chat_template",
    "tool_calling",
    "reasoning",
    "temperature",
    "top_p",
    "stop",
    "request_timeout_s",
)


def _require_int(data: dict[str, Any], key: str) -> int:
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ModelCardError(f"'{key}' must be an integer")
    return value


def _require_float(data: dict[str, Any], key: str) -> float:
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ModelCardError(f"'{key}' must be a number")
    return float(value)


def _optional_bool(data: dict[str, Any], key: str, default: bool) -> bool:
    """An optional boolean: absent or ``null`` -> ``default``; anything but a bool raises."""
    value = data.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ModelCardError(f"'{key}' must be true or false")
    return value


def load_model_card(path: str | Path) -> ModelCard:
    """Load, validate and freeze a model card. Raises on any missing/invalid field."""
    raw = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ModelCardError("Model card must be a YAML mapping")

    missing = [k for k in _REQUIRED_KEYS if k not in data or data[k] is None]
    if missing:
        raise ModelCardError(f"Model card missing required fields: {', '.join(missing)}")

    tokenizer = str(data["tokenizer"])
    if tokenizer not in _TOKENIZER_VALUES:
        raise ModelCardError(f"'tokenizer' must be one of {_TOKENIZER_VALUES}")
    tool_calling = str(data["tool_calling"])
    if tool_calling not in _TOOL_CALLING_VALUES:
        raise ModelCardError(f"'tool_calling' must be one of {_TOOL_CALLING_VALUES}")
    reasoning = str(data["reasoning"])
    if reasoning not in _REASONING_VALUES:
        raise ModelCardError(f"'reasoning' must be one of {_REASONING_VALUES}")

    hf_tokenizer_id = data.get("hf_tokenizer_id")
    if tokenizer == "hf" and not hf_tokenizer_id:
        raise ModelCardError("'hf_tokenizer_id' is required when tokenizer == 'hf'")

    stop_raw = data["stop"]
    if not isinstance(stop_raw, list) or not all(isinstance(s, str) for s in stop_raw):
        raise ModelCardError("'stop' must be a list of strings")

    return ModelCard(
        id=str(data["id"]),
        endpoint=str(data["endpoint"]),
        api_key_env=(str(data["api_key_env"]) if data.get("api_key_env") else None),
        model=(str(data["model"]) if data.get("model") else None),
        context_window=_require_int(data, "context_window"),
        max_output_tokens=_require_int(data, "max_output_tokens"),
        kv_cache_budget_tokens=_require_int(data, "kv_cache_budget_tokens"),
        tool_output_max_tokens=_require_int(data, "tool_output_max_tokens"),
        tokenizer=tokenizer,  # type: ignore[arg-type]
        hf_tokenizer_id=(str(hf_tokenizer_id) if hf_tokenizer_id else None),
        tokenize_endpoint=str(data["tokenize_endpoint"]),
        chat_template=str(data["chat_template"]),
        tool_calling=tool_calling,  # type: ignore[arg-type]
        reasoning=reasoning,  # type: ignore[arg-type]
        temperature=_require_float(data, "temperature"),
        top_p=_require_float(data, "top_p"),
        stop=list(stop_raw),
        request_timeout_s=_require_int(data, "request_timeout_s"),
        disable_thinking=_optional_bool(data, "disable_thinking", False),
    )
