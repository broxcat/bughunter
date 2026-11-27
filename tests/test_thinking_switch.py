"""Model-card ``disable_thinking`` switch (thinking OFF to speed up runs).

Contract under test:
- the field is OPTIONAL, default ``false`` (a card without it loads unchanged);
- when ``true`` on a thinking family (Qwen3), EVERY OpenAI-compatible request carries the
  hard switch ``chat_template_kwargs={"enable_thinking": false}`` AND the ``/no_think``
  soft-switch at the END of the system prompt (fallback for servers that drop the kwarg);
- without the field (or on a family with no thinking mode) the request is byte-for-byte
  what it was before;
- the hard KV budget counts the prompt exactly as emitted (directive included);
- the run header exposes the effective flag (``thinking=on|off``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter import cli, config
from bughunter.llm import (
    Budget,
    ChatMessage,
    CompletionRequest,
    ModelCardError,
    OpenAICompatibleProvider,
    apply_thinking_directive,
    load_model_card,
    thinking_enabled,
    thinking_label,
    thinking_request_fields,
)
from bughunter.llm.model_card import ModelCard

_BASE_CARD = """\
id: t-card
endpoint: http://llm.local/v1
api_key_env: null
model: served-name
context_window: 8192
max_output_tokens: 512
kv_cache_budget_tokens: 6000
tool_output_max_tokens: 500
tokenizer: server
hf_tokenizer_id: null
tokenize_endpoint: /tokenize
chat_template: {template}
tool_calling: prompted
reasoning: {reasoning}
temperature: 0.2
top_p: 0.9
stop: []
request_timeout_s: 30
"""

_SYSTEM = "You are an agent. Act with one tool per turn."
_USER = "TASK: probe /api"


def _card(
    tmp_path: Path,
    *,
    extra: str = "",
    template: str = "qwen3",
    reasoning: str = "hybrid",
    name: str = "card.yaml",
) -> ModelCard:
    path = tmp_path / name
    path.write_text(_BASE_CARD.format(template=template, reasoning=reasoning) + extra)
    return load_model_card(path)


def _messages() -> list[ChatMessage]:
    return [
        ChatMessage(role="system", content=_SYSTEM),
        ChatMessage(role="user", content=_USER),
    ]


def _send(card: ModelCard, req: CompletionRequest) -> tuple[bytes, dict[str, Any]]:
    """Run one ``complete`` through a mock transport; return (raw body, parsed body)."""
    captured: list[bytes] = []

    def handle(request: httpx.Request) -> httpx.Response:
        captured.append(request.content)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handle))
    with OpenAICompatibleProvider(card, client=client) as provider:
        result = provider.complete(req)
    client.close()
    assert result.text == "ok"
    assert len(captured) == 1
    body: dict[str, Any] = json.loads(captured[0])
    return captured[0], body


def _req(messages: list[ChatMessage] | None = None, **kw: Any) -> CompletionRequest:
    return CompletionRequest(
        messages=messages if messages is not None else _messages(),
        max_tokens=128,
        stop=[],
        temperature=0.2,
        top_p=0.9,
        **kw,
    )


# --- schema ----------------------------------------------------------------------------


def test_field_is_optional_and_defaults_to_false(tmp_path: Path) -> None:
    assert _card(tmp_path).disable_thinking is False
    assert _card(tmp_path, extra="disable_thinking: null\n").disable_thinking is False
    assert _card(tmp_path, extra="disable_thinking: false\n").disable_thinking is False
    assert _card(tmp_path, extra="disable_thinking: true\n").disable_thinking is True


@pytest.mark.parametrize("bad", ['"yes"', "1", "0", '"true"', "[true]"])
def test_non_boolean_value_is_rejected(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ModelCardError, match="disable_thinking"):
        _card(tmp_path, extra=f"disable_thinking: {bad}\n")


def test_shipped_cards_keep_thinking_on_by_default() -> None:
    # Backward compatibility: no committed card opts in implicitly.
    models_dir = Path(__file__).resolve().parents[1] / "models"
    cards = sorted(models_dir.glob("*.yaml"))
    assert cards, f"no model card found under {models_dir}"
    for path in cards:
        assert load_model_card(path).disable_thinking is False, path


# --- request shape: thinking OFF ---------------------------------------------------------


def test_disable_thinking_sets_enable_thinking_false_in_request_body(tmp_path: Path) -> None:
    card = _card(tmp_path, extra="disable_thinking: true\n")
    _raw, body = _send(card, _req())
    assert body["chat_template_kwargs"] == {"enable_thinking": False}


def test_disable_thinking_appends_no_think_at_end_of_system_prompt(tmp_path: Path) -> None:
    card = _card(tmp_path, extra="disable_thinking: true\n")
    _raw, body = _send(card, _req())
    system = body["messages"][0]
    assert system["role"] == "system"
    assert system["content"] == f"{_SYSTEM}\n\n/no_think"
    assert system["content"].endswith("/no_think")
    # The user turn is untouched.
    assert body["messages"][1] == {"role": "user", "content": _USER}


def test_switch_applies_to_every_request(tmp_path: Path) -> None:
    card = _card(tmp_path, extra="disable_thinking: true\n")
    for messages in (
        _messages(),
        [*_messages(), ChatMessage(role="assistant", content="{}"),
         ChatMessage(role="user", content="repair: emit JSON only")],
    ):
        _raw, body = _send(card, _req(messages))
        assert body["chat_template_kwargs"] == {"enable_thinking": False}
        assert body["messages"][0]["content"].endswith("/no_think")


def test_native_tools_path_also_carries_the_switch(tmp_path: Path) -> None:
    card = _card(tmp_path, extra="disable_thinking: true\n")
    tools = [{"type": "function", "function": {"name": "final", "parameters": {}}}]
    _raw, body = _send(card, _req(tools=tools))
    assert body["tools"] == tools
    assert body["chat_template_kwargs"] == {"enable_thinking": False}


def test_no_think_overrides_a_think_preamble_by_coming_last(tmp_path: Path) -> None:
    # reasoning: always puts '/think' in the preamble; the hard-off switch must come LAST.
    card = _card(tmp_path, extra="disable_thinking: true\n", reasoning="always")
    msgs = [ChatMessage(role="system", content=f"{_SYSTEM} /think"),
            ChatMessage(role="user", content=_USER)]
    _raw, body = _send(card, _req(msgs))
    content = body["messages"][0]["content"]
    assert content == f"{_SYSTEM} /think\n\n/no_think"
    assert content.rindex("/no_think") > content.index(" /think")


def test_directive_is_idempotent_and_inputs_are_not_mutated(tmp_path: Path) -> None:
    card = _card(tmp_path, extra="disable_thinking: true\n", reasoning="never")
    already = [ChatMessage(role="system", content=f"{_SYSTEM} /no_think"),
               ChatMessage(role="user", content=_USER)]
    assert apply_thinking_directive(already, card) is already  # not doubled

    original = _messages()
    snapshot = [(m.role, m.content) for m in original]
    out = apply_thinking_directive(original, card)
    assert out is not original
    assert [(m.role, m.content) for m in original] == snapshot


def test_no_system_message_gets_a_directive_only_system_message(tmp_path: Path) -> None:
    card = _card(tmp_path, extra="disable_thinking: true\n")
    out = apply_thinking_directive([ChatMessage(role="user", content=_USER)], card)
    assert [(m.role, m.content) for m in out] == [("system", "/no_think"), ("user", _USER)]


def test_request_fields_are_a_fresh_copy(tmp_path: Path) -> None:
    card = _card(tmp_path, extra="disable_thinking: true\n")
    first = thinking_request_fields(card)
    first["chat_template_kwargs"]["enable_thinking"] = True
    assert thinking_request_fields(card) == {"chat_template_kwargs": {"enable_thinking": False}}


# --- request shape: unchanged ------------------------------------------------------------


def test_absent_field_leaves_the_request_unchanged(tmp_path: Path) -> None:
    card = _card(tmp_path)
    _raw, body = _send(card, _req())
    assert body == {
        "messages": [
            {"role": "system", "content": _SYSTEM},
            {"role": "user", "content": _USER},
        ],
        "max_tokens": 128,
        "temperature": 0.2,
        "top_p": 0.9,
        "model": "served-name",
    }
    assert "chat_template_kwargs" not in body
    assert "/no_think" not in json.dumps(body)


def test_absent_and_explicit_false_are_byte_for_byte_identical(tmp_path: Path) -> None:
    absent = _card(tmp_path, name="a.yaml")
    explicit = _card(tmp_path, extra="disable_thinking: false\n", name="b.yaml")
    raw_absent, _ = _send(absent, _req())
    raw_false, _ = _send(explicit, _req())
    assert raw_absent == raw_false


def test_family_without_thinking_is_unchanged_even_when_disabled(tmp_path: Path) -> None:
    # 'generic' has no thinking mode: its switch is empty, so nothing is added.
    off = _card(tmp_path, extra="disable_thinking: true\n", template="generic", name="g1.yaml")
    on = _card(tmp_path, template="generic", name="g2.yaml")
    raw_off, body = _send(off, _req())
    raw_on, _ = _send(on, _req())
    assert raw_off == raw_on
    assert "chat_template_kwargs" not in body


# --- budget ------------------------------------------------------------------------------


class _WordCounter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def test_budget_counts_the_directive_exactly_as_emitted(tmp_path: Path) -> None:
    on = Budget(_card(tmp_path, name="on.yaml"), _WordCounter())
    off = Budget(_card(tmp_path, extra="disable_thinking: true\n", name="off.yaml"),
                 _WordCounter())
    assert off.count_messages(_messages()) == on.count_messages(_messages()) + 1


# --- run header --------------------------------------------------------------------------


def test_thinking_label(tmp_path: Path) -> None:
    assert thinking_label(_card(tmp_path, name="x.yaml")) == "thinking=on"
    assert thinking_label(
        _card(tmp_path, extra="disable_thinking: true\n", name="y.yaml")
    ) == "thinking=off"


def test_label_is_effective_not_declared_for_a_family_without_thinking(tmp_path: Path) -> None:
    # 'generic' sends nothing when disabled, so the header must not claim 'off'.
    card = _card(tmp_path, extra="disable_thinking: true\n", template="generic")
    assert thinking_enabled(card) is True
    assert thinking_label(card) == "thinking=on"


@pytest.mark.parametrize(("extra", "expected"), [("", "thinking=on"),
                                                 ("disable_thinking: true\n", "thinking=off")])
def test_cli_run_header_exposes_effective_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra: str,
    expected: str,
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    target = "http://localhost:3000"
    scope_file = config.scope_path(target)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [target], "exclusions": []}), encoding="utf-8")
    card_path = tmp_path / "hdr.yaml"
    card_path.write_text(_BASE_CARD.format(template="qwen3", reasoning="hybrid") + extra)

    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _WordCounter())
    monkeypatch.setattr(cli, "run_surface", lambda deps: [])

    assert cli.main(["--model", str(card_path), "surface", target]) == 0
    header = capsys.readouterr().out.splitlines()[0]
    assert header == f"target={target} model=t-card {expected}"
