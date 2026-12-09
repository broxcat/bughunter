"""Native Anthropic provider + tokenizer, and the Claude-only model cards/aliases
(hermetic: httpx.MockTransport, no network).

- ``tokenizer: anthropic`` cards load; ``approx`` still loads without hf/tokenize_endpoint;
  ``server`` still requires ``tokenize_endpoint``;
- ``make_provider`` / ``is_anthropic_card`` select the native provider by ``provider:
  anthropic`` or an api.anthropic.com endpoint, else the generic OpenAI-compatible client;
- request translation: system -> top-level ``system``; user/assistant/tool messages;
  native tools -> ``input_schema``; ``max_tokens`` / ``stop_sequences``; NO temperature/top_p;
  ``x-api-key`` + ``anthropic-version`` headers;
- prompt caching: a ``cache_control`` breakpoint on the stable prefix when ``prompt_caching``;
- response parsing: text + tool_use + usage (incl. cache tokens);
- ``AnthropicTokenCounter`` posts to ``/v1/messages/count_tokens`` and returns ``input_tokens``;
- retired model ids are aliased on load (single hop); ``usage_cost`` stays readable in ``raw``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter.llm import (
    ALIASES_RELPATH,
    ANTHROPIC_API_VERSION,
    AnthropicProvider,
    AnthropicTokenCounter,
    ChatMessage,
    CompletionRequest,
    CompletionResult,
    ModelAliasError,
    ModelCard,
    ModelCardError,
    OpenAICompatibleProvider,
    TokenizerUnavailable,
    is_anthropic_card,
    load_model_aliases,
    load_model_card,
    make_counter,
    make_provider,
    parse_native_tool_calls,
    resolve_model_alias,
    usage_cost,
)

_CARD = {
    "id": "claude-card",
    "endpoint": "https://api.anthropic.com",
    "api_key_env": "BUGHUNTER_TEST_ANTHROPIC_KEY",
    "provider": "anthropic",
    "model": "claude-opus-5-5",
    "context_window": 1000000,
    "max_output_tokens": 4096,
    "kv_cache_budget_tokens": 150000,
    "tool_output_max_tokens": 1500,
    "tokenizer": "anthropic",
    "chat_template": "generic",
    "tool_calling": "native",
    "reasoning": "never",
    "prompt_caching": True,
    "temperature": 1.0,
    "top_p": 1.0,
    "stop": [],
    "request_timeout_s": 60,
}

_KEY_ENV = "BUGHUNTER_TEST_ANTHROPIC_KEY"
_DROP = object()


def write_card(tmp_path: Path, **overrides: Any) -> Path:
    data = dict(_CARD)
    for key, value in overrides.items():
        if value is _DROP:
            data.pop(key, None)
        else:
            data[key] = value
    path = tmp_path / "card.yaml"
    path.write_text(json.dumps(data), encoding="utf-8")  # JSON is valid YAML
    return path


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    monkeypatch.delenv(_KEY_ENV, raising=False)
    return monkeypatch


# --- model card: tokenizer + new fields -----------------------------------------------------


def test_anthropic_card_loads_with_new_fields(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path))
    assert card.tokenizer == "anthropic"
    assert card.provider == "anthropic"
    assert card.prompt_caching is True
    assert card.hf_tokenizer_id is None and card.tokenize_endpoint == ""


def test_card_defaults_provider_none_and_caching_false(tmp_path: Path) -> None:
    card = load_model_card(
        write_card(tmp_path, provider=_DROP, prompt_caching=_DROP, tokenizer="approx")
    )
    assert card.provider is None and card.prompt_caching is False


def test_approx_card_loads_without_hf_id_or_tokenize_endpoint(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, tokenizer="approx"))
    assert card.tokenizer == "approx"
    assert card.hf_tokenizer_id is None and card.tokenize_endpoint == ""


@pytest.mark.parametrize("value", [_DROP, None, ""])
def test_server_card_still_requires_tokenize_endpoint(tmp_path: Path, value: object) -> None:
    with pytest.raises(ModelCardError, match="'tokenize_endpoint' is required"):
        load_model_card(write_card(tmp_path, tokenizer="server", tokenize_endpoint=value))


def test_unknown_tokenizer_still_rejected(tmp_path: Path) -> None:
    with pytest.raises(ModelCardError, match="'tokenizer' must be one of"):
        load_model_card(write_card(tmp_path, tokenizer="heuristic"))


def test_prompt_caching_must_be_bool(tmp_path: Path) -> None:
    with pytest.raises(ModelCardError, match="'prompt_caching' must be true or false"):
        load_model_card(write_card(tmp_path, prompt_caching="yes"))


# --- provider selection ---------------------------------------------------------------------


def test_make_provider_selects_anthropic_by_provider_field(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, endpoint="https://proxy.local/anthropic"))
    assert is_anthropic_card(card) is True
    assert isinstance(make_provider(card), AnthropicProvider)


@pytest.mark.parametrize("endpoint", [
    "https://api.anthropic.com",
    "https://api.anthropic.com/",
    "https://API.Anthropic.COM",
])
def test_make_provider_selects_anthropic_by_host(tmp_path: Path, endpoint: str) -> None:
    card = load_model_card(write_card(tmp_path, endpoint=endpoint, provider=_DROP))
    assert is_anthropic_card(card) is True
    assert isinstance(make_provider(card), AnthropicProvider)


@pytest.mark.parametrize("endpoint", [
    "https://api.example.com/v1",
    "https://api.anthropic.com.evil.example/v1",
    "http://llm.local/v1",
])
def test_make_provider_falls_back_to_generic(tmp_path: Path, endpoint: str) -> None:
    card = load_model_card(write_card(tmp_path, endpoint=endpoint, provider=_DROP))
    assert is_anthropic_card(card) is False
    assert isinstance(make_provider(card), OpenAICompatibleProvider)


# --- AnthropicProvider: request translation + response parsing ------------------------------

_REPLY: dict[str, Any] = {
    "id": "msg_1",
    "type": "message",
    "role": "assistant",
    "content": [{"type": "text", "text": "ok"}],
    "stop_reason": "end_turn",
    "usage": {"input_tokens": 11, "output_tokens": 2,
              "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0},
}


def _call(card: ModelCard, req: CompletionRequest, reply: dict[str, Any] | None = None
          ) -> tuple[httpx.Request, dict[str, Any], CompletionResult]:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=reply if reply is not None else _REPLY)

    client = httpx.Client(transport=httpx.MockTransport(handle))
    provider = AnthropicProvider(card, client=client)
    result = provider.complete(req)
    assert len(seen) == 1
    return seen[0], json.loads(seen[0].content), result


def test_request_hits_v1_messages_with_headers(tmp_path: Path, env: pytest.MonkeyPatch) -> None:
    env.setenv(_KEY_ENV, "sk-ant-test")
    card = load_model_card(write_card(tmp_path))
    req = CompletionRequest(messages=[ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=0.2, top_p=0.9)
    request, body, _ = _call(card, req)
    assert str(request.url) == "https://api.anthropic.com/v1/messages"
    assert request.headers["x-api-key"] == "sk-ant-test"
    assert request.headers["anthropic-version"] == ANTHROPIC_API_VERSION
    assert body["model"] == "claude-opus-5-5"
    assert body["max_tokens"] == 8


def test_sampling_params_are_not_forwarded(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path))
    req = CompletionRequest(messages=[ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=0.2, top_p=0.9)
    _, body, _ = _call(card, req)
    assert "temperature" not in body and "top_p" not in body and "top_k" not in body


def test_system_lifted_and_messages_translated(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, prompt_caching=False))
    req = CompletionRequest(
        messages=[
            ChatMessage(role="system", content="SYS"),
            ChatMessage(role="user", content="U1"),
            ChatMessage(role="assistant", content="A1"),
            ChatMessage(role="tool", content="OBS", tool_call_id="call_7"),
        ],
        max_tokens=16, stop=["X"], temperature=1.0, top_p=1.0)
    _, body, _ = _call(card, req)
    assert body["system"] == "SYS"
    assert body["stop_sequences"] == ["X"]
    assert body["messages"] == [
        {"role": "user", "content": "U1"},
        {"role": "assistant", "content": "A1"},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call_7", "content": "OBS"}]},
    ]


def test_tools_translated_to_input_schema(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, prompt_caching=False))
    tools = [{"type": "function", "function": {
        "name": "http_probe", "description": "GET a URL",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}},
                       "required": ["url"]}}}]
    req = CompletionRequest(messages=[ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=1.0, top_p=1.0, tools=tools)
    _, body, _ = _call(card, req)
    assert body["tools"] == [{
        "name": "http_probe", "description": "GET a URL",
        "input_schema": {"type": "object", "properties": {"url": {"type": "string"}},
                         "required": ["url"]}}]


def test_prompt_caching_marks_system_prefix(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, prompt_caching=True))
    req = CompletionRequest(messages=[ChatMessage(role="system", content="SYS"),
                                      ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=1.0, top_p=1.0)
    _, body, _ = _call(card, req)
    assert body["system"] == [
        {"type": "text", "text": "SYS", "cache_control": {"type": "ephemeral"}}]


def test_prompt_caching_marks_last_tool_when_no_system(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, prompt_caching=True))
    tools = [{"type": "function", "function": {"name": "a", "description": "d",
              "parameters": {"type": "object", "properties": {}}}}]
    req = CompletionRequest(messages=[ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=1.0, top_p=1.0, tools=tools)
    _, body, _ = _call(card, req)
    assert body.get("system") is None
    assert body["tools"][-1]["cache_control"] == {"type": "ephemeral"}


def test_caching_off_leaves_plain_system(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, prompt_caching=False))
    req = CompletionRequest(messages=[ChatMessage(role="system", content="SYS"),
                                      ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=1.0, top_p=1.0)
    _, body, _ = _call(card, req)
    assert body["system"] == "SYS"


def test_response_text_and_usage_parsed(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path))
    reply = {
        "content": [{"type": "text", "text": "Hello "}, {"type": "text", "text": "world"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 100, "output_tokens": 20,
                  "cache_creation_input_tokens": 5, "cache_read_input_tokens": 40},
    }
    req = CompletionRequest(messages=[ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=1.0, top_p=1.0)
    _, _, result = _call(card, req, reply)
    assert result.text == "Hello world"
    assert result.finish_reason == "end_turn"
    assert result.prompt_tokens == 145  # 100 + 40 + 5 (full billed input)
    assert result.completion_tokens == 20
    assert result.tool_calls is None
    assert result.raw == reply


def test_response_tool_use_parsed_and_consumable(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path))
    reply = {
        "content": [
            {"type": "text", "text": "let me probe"},
            {"type": "tool_use", "id": "toolu_1", "name": "http_probe",
             "input": {"url": "https://example.com/"}},
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }
    req = CompletionRequest(messages=[ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=1.0, top_p=1.0)
    _, _, result = _call(card, req, reply)
    assert result.finish_reason == "tool_use"
    assert result.tool_calls is not None
    calls = parse_native_tool_calls(result.tool_calls)
    assert len(calls) == 1
    assert calls[0].tool == "http_probe"
    assert calls[0].args == {"url": "https://example.com/"}


def test_missing_key_sends_no_x_api_key(tmp_path: Path, env: pytest.MonkeyPatch) -> None:
    card = load_model_card(write_card(tmp_path))
    req = CompletionRequest(messages=[ChatMessage(role="user", content="hi")],
                            max_tokens=8, stop=[], temperature=1.0, top_p=1.0)
    request, _, _ = _call(card, req)
    assert "x-api-key" not in request.headers


# --- AnthropicTokenCounter --------------------------------------------------------------------


def _counter(reply: dict[str, Any] | int) -> tuple[list[httpx.Request], AnthropicTokenCounter]:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = reply if isinstance(reply, dict) else {"input_tokens": reply}
        return httpx.Response(200, json=body)

    client = httpx.Client(transport=httpx.MockTransport(handle))
    counter = AnthropicTokenCounter("https://api.anthropic.com", "claude-opus-5-5",
                                    _KEY_ENV, client=client)
    return seen, counter


def test_token_counter_posts_count_tokens(env: pytest.MonkeyPatch) -> None:
    env.setenv(_KEY_ENV, "sk-ant-test")
    seen, counter = _counter(42)
    assert counter.source == "anthropic"
    assert counter.count("some text") == 42
    (request,) = seen
    assert str(request.url) == "https://api.anthropic.com/v1/messages/count_tokens"
    assert request.headers["anthropic-version"] == ANTHROPIC_API_VERSION
    assert request.headers["x-api-key"] == "sk-ant-test"
    body = json.loads(request.content)
    assert body == {"model": "claude-opus-5-5",
                    "messages": [{"role": "user", "content": "some text"}]}


def test_token_counter_requires_model() -> None:
    with pytest.raises(TokenizerUnavailable, match="requires the card's 'model'"):
        AnthropicTokenCounter("https://api.anthropic.com", "", _KEY_ENV)


def test_token_counter_bad_body_raises() -> None:
    _, counter = _counter({"nope": 1})
    with pytest.raises(TokenizerUnavailable, match="no input_tokens"):
        counter.count("x")


def test_make_counter_builds_anthropic(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path))
    counter = make_counter(card)
    assert isinstance(counter, AnthropicTokenCounter)
    assert counter.source == "anthropic"


# --- slug aliases (Claude-only table) --------------------------------------------------------

_SHIPPED_ALIASES = Path(__file__).resolve().parents[1] / "models" / ALIASES_RELPATH

_EXPECTED = {
    "claude-opus-4-7": "claude-opus-5-5",
    "claude-opus-4-8": "claude-opus-5-5",
    "claude-opus-5": "claude-opus-5-5",
    "claude-sonnet-5": "claude-sonnet-5-5",
    "claude-sonnet-4-6": "claude-sonnet-5-5",
    "claude-haiku-4-5": "claude-haiku-5-5",
}

_GOOD_ALIASES = (
    "kind: model-aliases\nversion: 1\naliases:\n"
    "  vendor/old-model: vendor/new-model\n"
)
_TARIFF = {"currency": "USD", "input_per_mtok": "4.00", "output_per_mtok": "20.00"}


def write_aliases(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ALIASES_RELPATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_shipped_alias_table_is_exact_single_hop_and_immutable() -> None:
    aliases = load_model_aliases(_SHIPPED_ALIASES)
    assert dict(aliases) == _EXPECTED
    assert not set(aliases.values()) & set(aliases)  # no chains
    with pytest.raises(TypeError):
        aliases["x"] = "y"  # type: ignore[index]


def test_resolve_model_alias() -> None:
    aliases = {"vendor/old-model": "vendor/new-model"}
    assert resolve_model_alias("vendor/old-model", aliases) == "vendor/new-model"
    assert resolve_model_alias("vendor/unknown", aliases) == "vendor/unknown"
    assert resolve_model_alias(None, aliases) is None


@pytest.mark.parametrize(("text", "match"), [
    ("- a\n", "must be a YAML mapping"),
    ("kind: model-aliases\nversion: 1\n", "'aliases' is required"),
    ("version: 1\naliases: {a: b}\n", "'kind' is required"),
    ("kind: cards\nversion: 1\naliases: {a: b}\n", "'kind' must be"),
    ("kind: model-aliases\nversion: 2\naliases: {a: b}\n", "'version' must be 1"),
    ("kind: model-aliases\nversion: 1\naliases: [a, b]\n", "'aliases' must be a mapping"),
    ("kind: model-aliases\nversion: 1\naliases: {a: a}\n", "alias 'a' maps to itself"),
    ("kind: model-aliases\nversion: 1\naliases: {a: b, b: c}\n", "alias 'a' chains"),
    ("kind: model-aliases\nversion: 1\naliases:\n  a: b\n  a: c\n", "duplicate key 'a'"),
])
def test_alias_loader_validation(tmp_path: Path, text: str, match: str) -> None:
    path = write_aliases(tmp_path, text)
    with pytest.raises(ModelAliasError, match=match):
        load_model_aliases(path)
    with pytest.raises(ModelCardError, match="model aliases: .*" + match):
        load_model_card(write_card(tmp_path))  # malformed -> never silently ignored


def test_shipped_aliases_applied_to_card_in_models_layout(tmp_path: Path) -> None:
    write_aliases(tmp_path, _SHIPPED_ALIASES.read_text(encoding="utf-8"))
    card = load_model_card(write_card(tmp_path, model="claude-opus-4-8", tokenizer="approx"))
    assert card.model == "claude-opus-5-5"


def test_retired_slug_with_tariff_refused(tmp_path: Path) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    with pytest.raises(ModelCardError, match="model slug retired"):
        load_model_card(write_card(tmp_path, model="vendor/old-model", tariff=_TARIFF))


def test_live_slug_with_tariff_loads(tmp_path: Path) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    card = load_model_card(write_card(tmp_path, model="vendor/new-model", tariff=_TARIFF))
    assert card.model == "vendor/new-model" and card.tariff is not None


# --- usage_cost (generic; Anthropic returns no cost -> None) --------------------------------


def test_usage_cost_absent_is_none(tmp_path: Path) -> None:
    result = CompletionResult(text="", prompt_tokens=0, completion_tokens=0,
                              finish_reason="", tool_calls=None, raw=dict(_REPLY))
    assert usage_cost(result) is None


def test_usage_cost_numeric_readable() -> None:
    result = CompletionResult(text="", prompt_tokens=0, completion_tokens=0,
                              finish_reason="", tool_calls=None,
                              raw={"usage": {"cost": 0.0012}})
    assert usage_cost(result) == 0.0012
