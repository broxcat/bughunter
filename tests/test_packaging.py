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

_REPO = Path(__file__).resolve().parents[1]
_ROOT = _REPO / "packaging"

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


# --- project bootstrap (Claude-only, native Anthropic) --------------------------------------

from bughunter.llm import load_model_card  # noqa: E402

_PROJECT_MCP = _REPO / ".mcp.json"
_MODELS = _REPO / "models"
_CLAUDE_CARDS = {
    "claude-opus.yaml": "claude-opus-5-5",
    "claude-sonnet.yaml": "claude-sonnet-5-5",
    "claude-haiku.yaml": "claude-haiku-5-5",
}


def test_project_mcp_registers_both_servers_model_free() -> None:
    servers = json.loads(_PROJECT_MCP.read_text(encoding="utf-8"))["mcpServers"]
    bug = servers["bughunter"]
    assert bug["command"] == "bughunter"
    assert bug["args"] == ["mcp", "serve", "${BUGHUNTER_TARGET}"]  # model-free
    assert "--model" not in bug["args"]
    burp = servers["burp"]
    assert burp["type"] == "http"
    assert burp["url"].startswith("${BURP_MCP_URL") and "127.0.0.1:9876" in burp["url"]


def test_setup_script_registers_both_servers() -> None:
    text = (_REPO / "scripts" / "setup.sh").read_text(encoding="utf-8")
    assert "bughunter doctor" in text
    assert '"bughunter"' in text and '"burp"' in text
    assert '"serve", "${BUGHUNTER_TARGET}"' in text and "--model" not in text
    assert (_REPO / "Makefile").read_text(encoding="utf-8").count("setup:") == 1


@pytest.mark.parametrize("name", sorted(_CLAUDE_CARDS))
def test_shipped_claude_card_is_valid_and_native(name: str) -> None:
    card = load_model_card(_MODELS / name)
    assert card.model == _CLAUDE_CARDS[name]
    assert card.endpoint == "https://api.anthropic.com"
    assert card.api_key_env == "ANTHROPIC_API_KEY"
    assert card.provider == "anthropic"
    assert card.tokenizer == "anthropic"
    assert card.tool_calling == "native"
    assert card.prompt_caching is True
    assert card.tariff is not None and card.tariff.currency == "USD"


def test_only_claude_cards_shipped() -> None:
    names = {p.name for p in _MODELS.glob("*.yaml")}
    assert names == set(_CLAUDE_CARDS)  # no or-*.yaml / deepseek / qwen / gpt left


def test_shipped_routing_is_coherent() -> None:
    from bughunter.llm.routing import load_phase_routing

    routing = load_phase_routing(_MODELS / "routing" / "example.yaml")
    assert routing.tiers["cheap"].id == "claude-haiku"
    assert routing.tiers["frontier"].id == "claude-opus"
    assert routing.default is routing.tiers["frontier"]
    assert routing.phases["surface"] is routing.tiers["cheap"]
    assert routing.phases["hunt"] is routing.tiers["frontier"]
    assert routing.phases["validate"] is routing.tiers["frontier"]


# --- anti-residue guard: no OpenRouter in code / config / cards -----------------------------

_RESIDUE = re.compile(r"openrouter|OPENROUTER|BUGHUNTER_OR_", re.IGNORECASE)
# Scanned: active code, tests, cards, scripts, packaging configs and root config files. The
# PLAN.md design ledger is excluded on purpose (it records the whole migration history).
_SCAN_DIRS = ["src", "tests", "models", "scripts", "configs", "packaging"]
_SCAN_FILES = [".env.example", "Dockerfile", "docker-compose.yml", "pyproject.toml",
               "Makefile", ".mcp.json"]
_SKIP = {".pyc"}


# This guard file necessarily contains the residue pattern (it defines it), so it excludes
# itself from the scan.
_SELF = Path(__file__).resolve()


def _iter_text_files():
    for d in _SCAN_DIRS:
        for p in (_REPO / d).rglob("*"):
            if (p.is_file() and p.resolve() != _SELF
                    and "__pycache__" not in p.parts and p.suffix not in _SKIP):
                yield p
    for f in _SCAN_FILES:
        p = _REPO / f
        if p.is_file():
            yield p


def test_no_openrouter_residue_in_code_or_config() -> None:
    offenders = []
    for p in _iter_text_files():
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if _RESIDUE.search(text):
            offenders.append(str(p.relative_to(_REPO)))
    assert offenders == [], f"OpenRouter residue in: {offenders}"
