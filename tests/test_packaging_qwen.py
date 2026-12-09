"""Qwen Code harness packaging: ``.qwen/settings.json`` registers the model-free bughunter
stdio server and the burp Streamable-HTTP server, ``QWEN.md`` states the engagement rules,
and the seven ``.qwen/commands/*.toml`` parse with a non-empty ``prompt``."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_QWEN = _REPO / "packaging" / "qwen-code"
_SETTINGS = _QWEN / ".qwen" / "settings.json"
_COMMANDS = _QWEN / ".qwen" / "commands"
_EXPECTED_COMMANDS = {"scope", "recon", "surface", "hunt", "validate", "report", "campaign"}


def test_settings_registers_bughunter_model_free() -> None:
    servers = json.loads(_SETTINGS.read_text(encoding="utf-8"))["mcpServers"]
    bug = servers["bughunter"]
    assert bug["command"] == "bughunter"
    args = bug["args"]
    assert "mcp" in args and "serve" in args
    assert args.index("serve") == args.index("mcp") + 1
    assert "--model" not in args  # model-free: Qwen Code is the external brain
    assert bug.get("trust") is False


def test_settings_registers_burp_streamable_http() -> None:
    servers = json.loads(_SETTINGS.read_text(encoding="utf-8"))["mcpServers"]
    burp = servers["burp"]
    # Streamable HTTP uses the `httpUrl` key (NOT `url`, which is SSE in Qwen Code).
    assert "httpUrl" in burp
    assert "url" not in burp
    assert "127.0.0.1:9876" in burp["httpUrl"]
    assert burp.get("trust") is False


def test_settings_is_fully_model_free() -> None:
    low = _SETTINGS.read_text(encoding="utf-8").lower()
    assert "--model" not in low
    assert "model_card" not in low
    assert ".yaml" not in low


def test_qwen_md_states_scope_in_code_and_commands() -> None:
    text = _QWEN.joinpath("QWEN.md").read_text(encoding="utf-8")
    low = text.lower()
    assert "scope_guard" in low or "scope is enforced in code" in low
    for name in _EXPECTED_COMMANDS:
        assert f"/{name}" in text, f"QWEN.md does not mention /{name}"


def test_seven_commands_exist() -> None:
    found = {p.stem for p in _COMMANDS.glob("*.toml")}
    assert found >= _EXPECTED_COMMANDS, f"missing commands: {_EXPECTED_COMMANDS - found}"


@pytest.mark.parametrize("name", sorted(_EXPECTED_COMMANDS))
def test_command_toml_parses_with_a_prompt(name: str) -> None:
    with (_COMMANDS / f"{name}.toml").open("rb") as fh:
        data = tomllib.load(fh)
    assert isinstance(data.get("prompt"), str) and data["prompt"].strip(), (
        f"{name}.toml: missing/empty prompt"
    )
    assert isinstance(data.get("description"), str) and data["description"].strip()
    assert "--model" not in data["prompt"]
