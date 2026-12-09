"""Packaging configs (Claude + ChatGPT) are valid JSON and drive the SAME stdio server.

A cheap guard against drift: every connector must register a stdio `bughunter` server that
runs `mcp serve`. If the CLI entrypoint or subcommand is renamed, these fall.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[1] / "packaging"

_CLAUDE = _ROOT / "claude"
_PLUGIN = _CLAUDE / "bughunter-plugin"

_CONFIGS = [
    _CLAUDE / ".mcp.json",
    _PLUGIN / ".mcp.json",
    _ROOT / "chatgpt" / "connector.json",
]

# The Claude Code flow is model-free (Claude Code is the brain): these configs must carry
# no model card. The ChatGPT connector and the systemd runner keep their cards (the
# separate OpenRouter / API flow), so they are deliberately NOT in this list.
_MODEL_FREE_CONFIGS = [
    _CLAUDE / ".mcp.json",
    _PLUGIN / ".mcp.json",
    _PLUGIN / ".claude-plugin" / "plugin.json",
]

# Slash commands shipped by the plugin (thin façades).
_EXPECTED_COMMANDS = {"scope", "recon", "surface", "hunt", "validate", "report", "campaign"}


@pytest.mark.parametrize("path", _CONFIGS, ids=lambda p: str(p.relative_to(_ROOT)))
def test_mcp_config_registers_the_stdio_bughunter_server(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    servers = data["mcpServers"]
    assert "bughunter" in servers
    server = servers["bughunter"]
    assert server["command"] == "bughunter"
    args = server["args"]
    assert "mcp" in args and "serve" in args
    # mcp then serve, in order (serve immediately follows the mcp subcommand).
    assert args.index("serve") == args.index("mcp") + 1
    # mutation stays OFF by default: no connector ships --enable-mutation.
    assert "--enable-mutation" not in args


def test_plugin_manifest_is_valid() -> None:
    manifest = json.loads(
        (_ROOT / "claude" / "bughunter-plugin" / ".claude-plugin" / "plugin.json")
        .read_text(encoding="utf-8")
    )
    assert manifest["name"] == "bughunter"  # required, kebab-case
    assert isinstance(manifest.get("author", {}).get("name"), str)
    # userConfig drives the plugin-root .mcp.json via ${user_config.*}.
    assert "target" in manifest["userConfig"]
    # Claude Code is the brain → the plugin is model-free: no `model` user config.
    assert "model" not in manifest["userConfig"]


@pytest.mark.parametrize(
    "path", _MODEL_FREE_CONFIGS, ids=lambda p: str(p.relative_to(_ROOT))
)
def test_claude_configs_are_model_free(path: Path) -> None:
    """No qwen / model-card residue in the Claude Code configs (model-free flow)."""
    text = path.read_text(encoding="utf-8")
    low = text.lower()
    assert "qwen" not in low
    assert ".yaml" not in low  # model cards are *.yaml paths
    assert "--model" not in text
    assert "model_card" not in low


@pytest.mark.parametrize(
    "path",
    [_CLAUDE / ".mcp.json", _PLUGIN / ".mcp.json"],
    ids=lambda p: str(p.relative_to(_ROOT)),
)
def test_claude_mcp_server_launches_model_free(path: Path) -> None:
    """The bughunter stdio server is started without a --model flag."""
    server = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["bughunter"]
    assert "--model" not in server["args"]
    # serve takes the target straight after `serve`, nothing wedged in between.
    args = server["args"]
    assert args[args.index("serve") + 1].startswith("${")


@pytest.mark.parametrize(
    "path",
    [_CLAUDE / ".mcp.json", _PLUGIN / ".mcp.json"],
    ids=lambda p: str(p.relative_to(_ROOT)),
)
def test_burp_mcp_entry_is_present_and_well_formed(path: Path) -> None:
    """The official PortSwigger Burp MCP server is wired alongside bughunter."""
    servers = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]
    assert "burp" in servers
    burp = servers["burp"]
    assert burp["type"] == "http"
    url = burp["url"]
    # Loopback only, default Burp MCP port, overridable via ${BURP_MCP_URL:-...}.
    assert "127.0.0.1:9876" in url
    assert url.startswith("${BURP_MCP_URL")


def test_plugin_ships_the_expected_slash_commands() -> None:
    commands_dir = _PLUGIN / "commands"
    found = {p.stem for p in commands_dir.glob("*.md")}
    assert found >= _EXPECTED_COMMANDS


@pytest.mark.parametrize("name", sorted(_EXPECTED_COMMANDS))
def test_command_file_has_valid_frontmatter(name: str) -> None:
    text = (_PLUGIN / "commands" / f"{name}.md").read_text(encoding="utf-8")
    m = re.match(r"\A---\n(.*?)\n---\n", text, re.DOTALL)
    assert m is not None, f"{name}.md: missing YAML frontmatter"
    meta = yaml.safe_load(m.group(1))
    assert isinstance(meta, dict)
    assert isinstance(meta.get("description"), str) and meta["description"].strip()
    # Thin façade: no armed payloads / methodology copied into the command markdown.
    body = text[m.end():].lower()
    # The vuln-class façades point at the existing skills instead of copying methodology;
    # scope/recon/campaign are flow/scope façades that drive tools or the CLI directly.
    assert (
        "skill" in body
        or "src/bughunter/skills" in body
        or name in {"scope", "recon", "campaign"}
    )
