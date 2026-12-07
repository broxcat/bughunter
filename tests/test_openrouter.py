"""OpenRouter / cloud-provider support (hermetic: httpx.MockTransport, no network).

- ``tokenizer: approx`` cards load without ``hf_tokenizer_id`` / ``tokenize_endpoint``;
  ``server`` still requires ``tokenize_endpoint``;
- retired model slugs are aliased on load (single hop, unknown unchanged, null stays None);
- OpenRouter attribution headers are sent ONLY to an openrouter.ai host, only when set,
  never with CR/LF; generic endpoints get byte-identical headers;
- ``usage.cost`` is preserved in ``raw`` and readable via ``usage_cost``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter.llm import (
    ALIASES_RELPATH,
    ChatMessage,
    CompletionRequest,
    CompletionResult,
    ModelAliasError,
    ModelCard,
    ModelCardError,
    OpenAICompatibleProvider,
    is_openrouter_endpoint,
    load_model_aliases,
    load_model_card,
    resolve_model_alias,
    usage_cost,
)

_CARD = {
    "id": "or-card",
    "endpoint": "https://openrouter.ai/api/v1",
    "api_key_env": "BUGHUNTER_TEST_OR_KEY",
    "model": "anthropic/claude-sonnet-4.6",
    "context_window": 200000,
    "max_output_tokens": 4096,
    "kv_cache_budget_tokens": 150000,
    "tool_output_max_tokens": 1500,
    "tokenizer": "approx",
    "chat_template": "generic",
    "tool_calling": "prompted",
    "reasoning": "never",
    "temperature": 0.2,
    "top_p": 0.9,
    "stop": [],
    "request_timeout_s": 60,
}

_ENV_REFERER = "BUGHUNTER_OR_REFERER"
_ENV_TITLE = "BUGHUNTER_OR_TITLE"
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


# --- model card: tokenizer approx -----------------------------------------------------------


def test_approx_card_loads_without_hf_id_or_tokenize_endpoint(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path))
    assert card.tokenizer == "approx"
    assert card.hf_tokenizer_id is None
    assert card.tokenize_endpoint == ""


def test_approx_card_null_tokenize_endpoint_is_empty(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, tokenize_endpoint=None, hf_tokenizer_id=None))
    assert card.tokenize_endpoint == ""


def test_hf_card_without_tokenize_endpoint_loads(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, tokenizer="hf", hf_tokenizer_id="org/tok"))
    assert card.tokenize_endpoint == ""


@pytest.mark.parametrize("value", [_DROP, None, ""])
def test_server_card_still_requires_tokenize_endpoint(tmp_path: Path, value: object) -> None:
    with pytest.raises(ModelCardError, match="'tokenize_endpoint' is required"):
        load_model_card(write_card(tmp_path, tokenizer="server", tokenize_endpoint=value))


def test_server_card_keeps_tokenize_endpoint(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, tokenizer="server",
                                      tokenize_endpoint="/tokenize"))
    assert card.tokenize_endpoint == "/tokenize"


def test_unknown_tokenizer_still_rejected(tmp_path: Path) -> None:
    with pytest.raises(ModelCardError, match="'tokenizer' must be one of"):
        load_model_card(write_card(tmp_path, tokenizer="heuristic"))


# --- slug aliases (DATA: <models dir>/aliases/model-aliases.yaml) ---------------------------

_SHIPPED_ALIASES = Path(__file__).resolve().parents[1] / "models" / ALIASES_RELPATH

_EXPECTED = {
    "anthropic/claude-3-opus": "anthropic/claude-opus-4.8",
    "anthropic/claude-opus-4": "anthropic/claude-opus-4.8",
    "anthropic/claude-3.5-sonnet": "anthropic/claude-sonnet-4.6",
    "anthropic/claude-3.7-sonnet": "anthropic/claude-sonnet-4.6",
    "anthropic/claude-sonnet-4": "anthropic/claude-sonnet-4.6",
    "qwen/qwen-2-72b-instruct": "qwen/qwen-2.5-72b-instruct",
    "openai/gpt-4-turbo": "openai/gpt-5",
}

_GOOD_ALIASES = (
    "kind: model-aliases\nversion: 1\naliases:\n"
    "  vendor/old-model: vendor/new-model\n"
)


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
    assert resolve_model_alias("vendor/unknown-model", aliases) == "vendor/unknown-model"
    assert resolve_model_alias(None, aliases) is None


@pytest.mark.parametrize(("text", "match"), [
    ("- a\n", "must be a YAML mapping"),
    ("kind: model-aliases\nversion: 1\n", "'aliases' is required"),
    ("version: 1\naliases: {a: b}\n", "'kind' is required"),
    ("kind: model-aliases\naliases: {a: b}\n", "'version' is required"),
    ("kind: cards\nversion: 1\naliases: {a: b}\n", "'kind' must be"),
    ("kind: model-aliases\nversion: 2\naliases: {a: b}\n", "'version' must be 1"),
    ("kind: model-aliases\nversion: true\naliases: {a: b}\n", "'version' must be 1"),
    ("kind: model-aliases\nversion: 1\naliases: {a: b}\nextra: 1\n", "unknown key 'extra'"),
    ("kind: model-aliases\nversion: 1\naliases: [a, b]\n", "'aliases' must be a mapping"),
    ("kind: model-aliases\nversion: 1\naliases: {a: ''}\n", "alias 'a' must map"),
    ("kind: model-aliases\nversion: 1\naliases: {a: 3}\n", "alias 'a' must map"),
    ("kind: model-aliases\nversion: 1\naliases: {'': b}\n", "non-empty string"),
    ("kind: model-aliases\nversion: 1\naliases: {1: b}\n", "non-empty string"),
    ("kind: model-aliases\nversion: 1\naliases: {a: a}\n", "alias 'a' maps to itself"),
    ("kind: model-aliases\nversion: 1\naliases: {a: b, b: c}\n", "alias 'a' chains"),
    ("kind: model-aliases\nversion: 1\naliases:\n  a: b\n  a: c\n", "duplicate key 'a'"),
    ("kind: model-aliases\nversion: 1\naliases: {a: [\n", "not valid YAML"),
])
def test_alias_loader_validation(tmp_path: Path, text: str, match: str) -> None:
    path = write_aliases(tmp_path, text)
    with pytest.raises(ModelAliasError, match=match):
        load_model_aliases(path)
    with pytest.raises(ModelCardError, match="model aliases: .*" + match):
        load_model_card(write_card(tmp_path))  # malformed -> never silently ignored


def test_alias_errors_never_dump_values(tmp_path: Path) -> None:
    path = write_aliases(tmp_path, "kind: model-aliases\nversion: 1\n"
                                   "aliases: {a: b, b: secret-value-xyz}\n")
    with pytest.raises(ModelAliasError) as info:
        load_model_aliases(path)
    assert "secret-value-xyz" not in str(info.value)


def test_alias_applied_on_load_when_file_beside_cards(tmp_path: Path) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    card = load_model_card(write_card(tmp_path, model="vendor/old-model"))
    assert card.model == "vendor/new-model"


def test_shipped_aliases_applied_to_card_in_models_layout(tmp_path: Path) -> None:
    write_aliases(tmp_path, _SHIPPED_ALIASES.read_text(encoding="utf-8"))
    card = load_model_card(write_card(tmp_path, model="anthropic/claude-3-opus"))
    assert card.model == _EXPECTED["anthropic/claude-3-opus"]


_TARIFF = {"currency": "USD", "input_per_mtok": "3.00", "output_per_mtok": "15.00"}


def test_alias_applied_prints_one_notice(tmp_path: Path,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    card = load_model_card(write_card(tmp_path, model="vendor/old-model"))
    assert card.model == "vendor/new-model"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ("notice: model slug vendor/old-model is retired, "
                            "using vendor/new-model (update the card)\n")


def test_retired_slug_with_tariff_refused(tmp_path: Path,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    with pytest.raises(ModelCardError) as info:
        load_model_card(write_card(tmp_path, model="vendor/old-model", tariff=_TARIFF))
    assert str(info.value) == ("model slug retired -> vendor/new-model: "
                               "update 'model' and 'tariff' in the card")
    for amount in ("3.00", "15.00", "USD"):
        assert amount not in str(info.value)
    assert capsys.readouterr().err == ""


def test_live_slug_with_tariff_loads_silently(tmp_path: Path,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    card = load_model_card(write_card(tmp_path, model="vendor/new-model", tariff=_TARIFF))
    assert card.model == "vendor/new-model" and card.tariff is not None
    assert capsys.readouterr().err == ""


def test_null_tariff_counts_as_no_tariff(tmp_path: Path,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    card = load_model_card(write_card(tmp_path, model="vendor/old-model", tariff=None))
    assert card.model == "vendor/new-model" and card.tariff is None
    assert "notice: model slug vendor/old-model is retired" in capsys.readouterr().err


def test_no_notice_when_nothing_aliased(tmp_path: Path,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    load_model_card(write_card(tmp_path, model="some/live-model"))
    load_model_card(write_card(tmp_path, model=None))
    tmp_noalias = tmp_path / "noalias"
    tmp_noalias.mkdir()
    load_model_card(write_card(tmp_noalias, model="vendor/old-model"))
    assert capsys.readouterr().err == ""


def test_no_aliasing_without_file(tmp_path: Path) -> None:
    card = load_model_card(write_card(tmp_path, model="vendor/old-model"))
    assert card.model == "vendor/old-model"


def test_unknown_slug_unchanged_on_load(tmp_path: Path) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    card = load_model_card(write_card(tmp_path, model="some/live-model"))
    assert card.model == "some/live-model"


@pytest.mark.parametrize("value", [_DROP, None])
def test_null_model_stays_none(tmp_path: Path, value: object) -> None:
    write_aliases(tmp_path, _GOOD_ALIASES)
    assert load_model_card(write_card(tmp_path, model=value)).model is None


def test_alias_file_is_not_scanned_as_a_card() -> None:
    from bughunter.doctor import scan_model_cards

    infos = scan_model_cards(_SHIPPED_ALIASES.parents[1])
    assert all("aliases" not in Path(info.path).parts for info in infos)


# --- provider: OpenRouter attribution headers ------------------------------------------------


def _card(tmp_path: Path, endpoint: str) -> ModelCard:
    return load_model_card(write_card(tmp_path, endpoint=endpoint))


_REPLY: dict[str, Any] = {
    "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 11, "completion_tokens": 2, "total_tokens": 13,
              "cost": 0.000123},
}


def _complete(card: ModelCard, reply: dict[str, Any] | None = None
              ) -> tuple[httpx.Request, CompletionResult]:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=reply if reply is not None else _REPLY)

    client = httpx.Client(transport=httpx.MockTransport(handle))
    provider = OpenAICompatibleProvider(card, client=client)
    result = provider.complete(CompletionRequest(
        messages=[ChatMessage(role="user", content="hi")], max_tokens=8, stop=[],
        temperature=0.2, top_p=0.9))
    assert len(seen) == 1
    return seen[0], result


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name in (_ENV_REFERER, _ENV_TITLE, "BUGHUNTER_TEST_OR_KEY"):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.mark.parametrize("endpoint", [
    "https://openrouter.ai/api/v1",
    "https://OpenRouter.AI/api/v1",
    "https://eu.openrouter.ai/api/v1",
    "https://openrouter.ai./api/v1",
])
def test_openrouter_endpoint_with_env_sends_both_headers(
        tmp_path: Path, env: pytest.MonkeyPatch, endpoint: str) -> None:
    env.setenv(_ENV_REFERER, "https://example.test/hunter")
    env.setenv(_ENV_TITLE, "hunter")
    env.setenv("BUGHUNTER_TEST_OR_KEY", "sk-test")
    request, _ = _complete(_card(tmp_path, endpoint))
    assert request.headers["HTTP-Referer"] == "https://example.test/hunter"
    assert request.headers["X-Title"] == "hunter"
    assert request.headers["Authorization"] == "Bearer sk-test"


def test_openrouter_endpoint_env_unset_or_empty_no_headers(
        tmp_path: Path, env: pytest.MonkeyPatch) -> None:
    request, _ = _complete(_card(tmp_path, "https://openrouter.ai/api/v1"))
    assert "HTTP-Referer" not in request.headers and "X-Title" not in request.headers
    env.setenv(_ENV_REFERER, "")
    env.setenv(_ENV_TITLE, "")
    request, _ = _complete(_card(tmp_path, "https://openrouter.ai/api/v1"))
    assert "HTTP-Referer" not in request.headers and "X-Title" not in request.headers


def test_openrouter_only_one_header_set(tmp_path: Path, env: pytest.MonkeyPatch) -> None:
    env.setenv(_ENV_TITLE, "hunter")
    request, _ = _complete(_card(tmp_path, "https://openrouter.ai/api/v1"))
    assert request.headers["X-Title"] == "hunter"
    assert "HTTP-Referer" not in request.headers


@pytest.mark.parametrize("endpoint", [
    "http://openrouter.ai/api/v1",
    "http://eu.openrouter.ai/api/v1",
    "ftp://openrouter.ai/api/v1",
    "https://openrouter.ai.evil.example/v1",
    "https://evil.example/openrouter.ai",
    "https://evil.example/v1?h=openrouter.ai",
    "https://notopenrouter.ai/v1",
    "https://openrouter.ai@evil.example/v1",
    "https://evil.example/v1#openrouter.ai",
    "http://localhost:11434/v1",
])
def test_non_openrouter_endpoint_no_headers_even_with_env(
        tmp_path: Path, env: pytest.MonkeyPatch, endpoint: str) -> None:
    env.setenv(_ENV_REFERER, "https://example.test/hunter")
    env.setenv(_ENV_TITLE, "hunter")
    assert is_openrouter_endpoint(endpoint) is False
    request, _ = _complete(_card(tmp_path, endpoint))
    assert "HTTP-Referer" not in request.headers and "X-Title" not in request.headers


@pytest.mark.parametrize("endpoint", [
    "openrouter.ai/api/v1", "//openrouter.ai/api/v1", "", "https://", "https://[bad/v1",
])
def test_is_openrouter_endpoint_rejects_schemeless_or_malformed(endpoint: str) -> None:
    assert is_openrouter_endpoint(endpoint) is False


def test_generic_endpoint_headers_byte_identical(
        tmp_path: Path, env: pytest.MonkeyPatch) -> None:
    card = _card(tmp_path, "http://llm.local/v1")
    env.setenv("BUGHUNTER_TEST_OR_KEY", "sk-test")
    bare, _ = _complete(card)
    env.setenv(_ENV_REFERER, "https://example.test/hunter")
    env.setenv(_ENV_TITLE, "hunter")
    with_env, _ = _complete(card)
    assert list(bare.headers.raw) == list(with_env.headers.raw)
    provider = OpenAICompatibleProvider(card, client=httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=_REPLY))))
    assert provider._headers() == {"Content-Type": "application/json",
                                   "Authorization": "Bearer sk-test"}


@pytest.mark.parametrize("bad", [
    "hunter\r\nX-Evil: 1", "hunter\nX-Evil: 1", "hunter\r", "a\x1bb", "a\tb", "a\x7fb", "café",
])
def test_crlf_or_control_value_never_sent(
        tmp_path: Path, env: pytest.MonkeyPatch, bad: str) -> None:
    env.setenv(_ENV_REFERER, bad)
    env.setenv(_ENV_TITLE, "hunter")
    request, _ = _complete(_card(tmp_path, "https://openrouter.ai/api/v1"))
    assert "HTTP-Referer" not in request.headers
    assert "X-Evil" not in request.headers
    assert request.headers["X-Title"] == "hunter"  # the valid one is still sent


# --- usage.cost -----------------------------------------------------------------------------


def test_usage_cost_preserved_and_readable(tmp_path: Path, env: pytest.MonkeyPatch) -> None:
    _, result = _complete(_card(tmp_path, "https://openrouter.ai/api/v1"))
    assert result.raw == _REPLY
    assert result.raw["usage"]["cost"] == 0.000123
    assert usage_cost(result) == 0.000123
    # token accounting unchanged
    assert (result.prompt_tokens, result.completion_tokens) == (11, 2)


@pytest.mark.parametrize("usage", [
    None, {}, {"cost": None}, {"cost": "0.1"}, {"cost": True}, {"cost": float("nan")},
    {"cost": float("inf")}, "not-a-dict",
])
def test_usage_cost_absent_or_non_numeric_is_none(usage: object) -> None:
    raw: dict[str, Any] = {} if usage is None else {"usage": usage}
    result = CompletionResult(text="", prompt_tokens=0, completion_tokens=0,
                              finish_reason="", tool_calls=None, raw=raw)
    assert usage_cost(result) is None


def test_usage_cost_integer_zero() -> None:
    result = CompletionResult(text="", prompt_tokens=0, completion_tokens=0,
                              finish_reason="", tool_calls=None, raw={"usage": {"cost": 0}})
    assert usage_cost(result) == 0.0
