"""Model card — the single source of model-specific configuration.

Everything that varies between models (endpoint, context window, stop tokens,
tokenizer source, chat template, tool-calling mode) lives in a YAML card. Nothing
in the rest of the codebase may hard-code any of it.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, get_args

import yaml

from bughunter.security.cost import micro_units, valid_currency

from .model_aliases import ALIASES_RELPATH, load_model_aliases, resolve_model_alias

Tokenizer = Literal["hf", "server", "approx", "anthropic"]
ToolCalling = Literal["prompted", "native"]
Reasoning = Literal["hybrid", "always", "never"]

_TOKENIZER_VALUES: tuple[str, ...] = get_args(Tokenizer)
_TOOL_CALLING_VALUES: tuple[str, ...] = get_args(ToolCalling)
_REASONING_VALUES: tuple[str, ...] = get_args(Reasoning)


class ModelCardError(ValueError):
    """Raised when a model card is missing a field or has an invalid value."""


@dataclass(frozen=True)
class Tariff:
    """What the operator declares a card costs (S4-9a): micro-units of ``currency`` per
    1 000 000 tokens (``"0.25"`` -> 250 000). An explicit zero declares a free model."""

    currency: str
    input_micro: int
    output_micro: int
    # CC1 (PLAN §CC1.3), OPTIONAL: prompt-cache prices. None = not declared: read
    # ``cache_prices``, which then falls back UPWARD, never to a discount.
    cache_read_micro: int | None = None
    cache_write_micro: int | None = None      # 5-minute entry
    cache_write_1h_micro: int | None = None   # 1-hour entry
    # Every price is multiplied by ``long_prompt_factor`` for a request whose WHOLE prompt
    # (cache included) is over ``long_prompt_tokens``; None = one price whatever the length.
    long_prompt_tokens: int | None = None
    long_prompt_factor: int = 1
    # Largest regional multiplier the provider may apply, in millionths (1_100_000 = 1.1).
    region_micro: int = 1_000_000

    @property
    def cache_prices(self) -> tuple[int, int, int]:
        """``(read, 5-minute write, 1-hour write)``; an undeclared price is an upper bound."""
        read = self.input_micro if self.cache_read_micro is None else self.cache_read_micro
        write = (-(-self.input_micro * 5 // 4) if self.cache_write_micro is None
                 else self.cache_write_micro)
        hour = (max(2 * self.input_micro, write) if self.cache_write_1h_micro is None
                else self.cache_write_1h_micro)
        return read, write, hour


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
    # Required (non-empty) only when ``tokenizer == "server"``; "" when absent/null
    # otherwise (``hf`` / ``approx`` cards make no tokenize request at all).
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
    # OPTIONAL. Names the transport: "anthropic" selects the native Anthropic
    # (/v1/messages) provider; anything else (or None) uses the generic OpenAI-compatible
    # provider. The factory also treats an api.anthropic.com endpoint as native.
    provider: str | None = None
    # OPTIONAL (default False). When True on a native-Anthropic card, the provider marks the
    # stable prefix (system + tool catalog) with cache_control {"type": "ephemeral"} so
    # successive ReAct steps hit the prompt cache. No effect on the generic provider.
    prompt_caching: bool = False
    # OPTIONAL (S4-9a): None = NO tariff, which is never a zero one. Read by the 24 h cost cap
    # (``budget.cost_per_24h`` of the runner config) and by ``bughunter hunt`` (CC1: its
    # ``--max-cost``, its early stop, the cost it prints); no default. Every shipped cloud card
    # declares the published prices of the day it names: check them before relying on a cap.
    tariff: Tariff | None = None


_REQUIRED_KEYS = (
    "id",
    "endpoint",
    "context_window",
    "max_output_tokens",
    "kv_cache_budget_tokens",
    "tool_output_max_tokens",
    "tokenizer",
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


_TARIFF_KEYS = ("currency", "input_per_mtok", "output_per_mtok")
_TARIFF_PRICES = {"cache_read_per_mtok": "cache_read_micro",
                  "cache_write_per_mtok": "cache_write_micro",
                  "cache_write_1h_per_mtok": "cache_write_1h_micro",
                  "region_multiplier": "region_micro"}                 # CC1: optional amounts
_TARIFF_INTS = {"long_prompt_over_tokens": "long_prompt_tokens",
                "long_prompt_multiplier": "long_prompt_factor"}        # CC1: both or neither


class _UniqueKeyLoader(yaml.SafeLoader):
    """``SafeLoader`` refusing duplicate mapping keys (used for a card with a tariff only)."""


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> Any:
    loader.flatten_mapping(node)
    seen: list[Any] = []
    for key_node, _value in node.value:
        key = loader.construct_object(key_node)
        if key in seen:
            raise ModelCardError(f"duplicate key {_key_hint(key)}")
        seen.append(key)
    return loader.construct_mapping(node)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def _key_hint(key: object) -> str:
    """A key, for an error message: only a short identifier-shaped key is echoed."""
    if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", key):
        return repr(key)
    return "<key>"


def _optional_tariff(data: dict[str, Any], raw: str) -> Tariff | None:
    """The optional ``tariff`` (absent or ``null`` -> ``None``, never 0). Exact keys; a card
    that names one is read again with unique keys; a message names a key, never a value."""
    if "tariff" not in data:
        return None
    try:
        yaml.load(raw, Loader=_UniqueKeyLoader)  # SafeLoader subclass
    except (yaml.YAMLError, RecursionError) as exc:
        raise ModelCardError(
            f"a card with a tariff must be strict YAML ({type(exc).__name__})") from None
    tariff = data["tariff"]
    if tariff is None:
        return None
    if not isinstance(tariff, dict):
        raise ModelCardError("'tariff' must be a mapping")
    for key in tariff:
        if key not in (*_TARIFF_KEYS, *_TARIFF_PRICES, *_TARIFF_INTS):
            raise ModelCardError(f"'tariff': unknown key {_key_hint(key)}")
    for key in _TARIFF_KEYS:
        if key not in tariff:
            raise ModelCardError(f"'tariff.{key}' is required")
    if not valid_currency(tariff["currency"]):
        raise ModelCardError("'tariff.currency' must match [A-Z]{3}")
    extra = {name: _tariff_amount(tariff, key)
             for key, name in _TARIFF_PRICES.items() if key in tariff}
    if extra.get("region_micro", 1_000_000) < 1_000_000:
        raise ModelCardError("'tariff.region_multiplier' must be at least \"1\"")
    given = [key for key in _TARIFF_INTS if key in tariff]
    if given:
        for key, name in _TARIFF_INTS.items():
            value = tariff.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ModelCardError(f"'tariff.{key}' must be a whole number >= 1 "
                                     "(long_prompt_* keys go together)")
            extra[name] = value
    return Tariff(currency=tariff["currency"],
                  input_micro=_tariff_amount(tariff, "input_per_mtok"),
                  output_micro=_tariff_amount(tariff, "output_per_mtok"), **extra)


def _tariff_amount(tariff: dict[str, Any], key: str) -> int:
    try:
        return micro_units(tariff[key])
    except ValueError:
        raise ModelCardError(
            f"'tariff.{key}' must be a quoted decimal string, e.g. \"0.25\" "
            "(quote the amount)") from None


def _aliased_model(card_path: str | Path, model: str | None, has_tariff: bool) -> str | None:
    """A retired slug mapped to its live successor (single hop) by the DATA table at
    ``<card dir>/ALIASES_RELPATH``; no file -> unchanged; malformed file -> error.

    A retired slug on a card WITH a tariff is refused (the tariff was declared for the
    old model: the cost cap would bill the new one at the old price). Without a tariff
    the alias is applied and ONE notice line goes to stderr. Never echoes a tariff."""
    aliases_path = Path(card_path).parent / ALIASES_RELPATH
    if not aliases_path.exists():
        return model
    try:
        aliases = load_model_aliases(aliases_path)
    except (ValueError, OSError) as exc:
        raise ModelCardError(f"model aliases: {exc}") from None
    resolved = resolve_model_alias(model, aliases)
    if resolved == model:
        return model
    if has_tariff:
        raise ModelCardError(
            f"model slug retired -> {resolved}: update 'model' and 'tariff' in the card")
    print(f"notice: model slug {model} is retired, using {resolved} (update the card)",
          file=sys.stderr)
    return resolved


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
    tokenize_endpoint = data.get("tokenize_endpoint")
    if tokenizer == "server" and not tokenize_endpoint:
        raise ModelCardError("'tokenize_endpoint' is required when tokenizer == 'server'")

    stop_raw = data["stop"]
    if not isinstance(stop_raw, list) or not all(isinstance(s, str) for s in stop_raw):
        raise ModelCardError("'stop' must be a list of strings")

    tariff = _optional_tariff(data, raw)
    return ModelCard(
        id=str(data["id"]),
        endpoint=str(data["endpoint"]),
        api_key_env=(str(data["api_key_env"]) if data.get("api_key_env") else None),
        model=_aliased_model(path, str(data["model"]) if data.get("model") else None,
                             has_tariff=tariff is not None),
        context_window=_require_int(data, "context_window"),
        max_output_tokens=_require_int(data, "max_output_tokens"),
        kv_cache_budget_tokens=_require_int(data, "kv_cache_budget_tokens"),
        tool_output_max_tokens=_require_int(data, "tool_output_max_tokens"),
        tokenizer=tokenizer,  # type: ignore[arg-type]
        hf_tokenizer_id=(str(hf_tokenizer_id) if hf_tokenizer_id else None),
        tokenize_endpoint=(str(tokenize_endpoint) if tokenize_endpoint else ""),
        chat_template=str(data["chat_template"]),
        tool_calling=tool_calling,  # type: ignore[arg-type]
        reasoning=reasoning,  # type: ignore[arg-type]
        temperature=_require_float(data, "temperature"),
        top_p=_require_float(data, "top_p"),
        stop=list(stop_raw),
        request_timeout_s=_require_int(data, "request_timeout_s"),
        disable_thinking=_optional_bool(data, "disable_thinking", False),
        provider=(str(data["provider"]) if data.get("provider") else None),
        prompt_caching=_optional_bool(data, "prompt_caching", False),
        tariff=tariff,
    )
