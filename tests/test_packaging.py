"""Packaging configs (Claude + ChatGPT) are valid JSON and drive the SAME stdio server.

A cheap guard against drift: every connector must register a stdio `bughunter` server that
runs `mcp serve`. If the CLI entrypoint or subcommand is renamed, these fall.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1] / "packaging"

_CONFIGS = [
    _ROOT / "claude" / ".mcp.json",
    _ROOT / "claude" / "bughunter-plugin" / ".mcp.json",
    _ROOT / "chatgpt" / "connector.json",
]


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
