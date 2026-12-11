"""Packaging configs (Claude + ChatGPT) are valid JSON and drive the SAME stdio server.

A cheap guard against drift: every connector must register a stdio `bughunter` server that
runs `mcp serve`. If the CLI entrypoint or subcommand is renamed, these fall.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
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
# separate API flow), so they are deliberately NOT in this list.
_MODEL_FREE_CONFIGS = [
    _CLAUDE / ".mcp.json",
    _PLUGIN / ".mcp.json",
    _PLUGIN / ".claude-plugin" / "plugin.json",
]

# Slash commands shipped by the plugin (thin façades), one per pipeline step (§S9-D.2(1)):
# /scope → /recon → /notebook → /hunt → /validate → /report, plus the /campaign relay.
_EXPECTED_COMMANDS = {"scope", "recon", "notebook", "hunt", "validate", "report", "campaign"}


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
    assert found == _EXPECTED_COMMANDS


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


# --- S5-B (§S5.10.7): embedded model cards + pyproject (I129) -------------------------------

_EMBEDDED_MODELS = _REPO / "src" / "bughunter" / "models"


def _tree(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    }


def test_embedded_models_are_a_byte_copy_of_the_root_models() -> None:
    """I129: same relative paths AND same bytes; a card edit touches BOTH trees."""
    root, embedded = _tree(_MODELS), _tree(_EMBEDDED_MODELS)
    assert sorted(embedded) == sorted(root)
    assert len(root) == 5
    differing = sorted(rel for rel in root if root[rel] != embedded[rel])
    assert differing == [], f"models/ and src/bughunter/models/ differ: {differing}"


def test_pyproject_has_no_force_include_overlapping_packages() -> None:
    """I129: a force-include source under a `packages` entry adds the same file twice and
    breaks `uv build --wheel` (fact §S5.10(1)); `packages` already ships every asset."""
    import tomllib

    data = tomllib.loads((_REPO / "pyproject.toml").read_text(encoding="utf-8"))
    build = data["tool"]["hatch"]["build"]
    wheel = build["targets"]["wheel"]
    packages = [Path(p) for p in wheel["packages"]]
    assert Path("src/bughunter") in packages
    sources = [Path(s) for s in build.get("force-include", {})]
    sources += [Path(s) for s in wheel.get("force-include", {})]
    overlapping = [
        str(s) for s in sources for p in packages if s == p or s.is_relative_to(p)
    ]
    assert overlapping == []


# --- S5-B (§S5.10.7(3)): scripts/install.sh (I137) ------------------------------------------

_INSTALL = _REPO / "scripts" / "install.sh"

# A fake installer: logs {"tool", "argv", "cwd"} as one JSON line, "installs" an executable
# bughunter into $FAKE_TOOL_BIN, answers `uv tool dir --bin`. Nothing real is installed.
_FAKE = """#!{python} -I
import json, os, sys
tool = os.path.basename(sys.argv[0])
argv = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": tool, "argv": argv, "cwd": os.getcwd()}}) + "\\n")
bin_dir = os.environ["FAKE_TOOL_BIN"]
if argv[:2] == ["tool", "dir"]:
    print(bin_dir)
elif argv[:1] == ["install"] or argv[:2] == ["tool", "install"]:
    os.makedirs(bin_dir, exist_ok=True)
    exe = os.path.join(bin_dir, "bughunter")
    with open(exe, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\\nexit 0\\n")
    os.chmod(exe, 0o755)
"""

# The only external utilities install.sh needs besides the installer (the rest is builtins).
_UTILS = ("dirname", "ln")


class _Rig:
    def __init__(self, tmp: Path, installers: tuple[str, ...]) -> None:
        self.tmp = tmp
        self.log = tmp / "argv.jsonl"
        self.tool_bin = tmp / "tool-bin"            # where the fake installer puts bughunter
        self.prefix = tmp / "prefix"
        self.home = tmp / "home"
        self.home.mkdir()
        self.sandbox = tmp / "sandbox-bin"           # PATH: fakes + needed utils ONLY
        self.sandbox.mkdir()
        for util in _UTILS:
            found = shutil.which(util)
            assert found is not None, util
            (self.sandbox / util).symlink_to(found)
        for name in installers:
            fake = self.sandbox / name
            fake.write_text(_FAKE.format(python=sys.executable), encoding="utf-8")
            fake.chmod(0o755)

    def run(
        self, *args: str, extra_path: tuple[Path, ...] = ()
    ) -> subprocess.CompletedProcess[str]:
        path = os.pathsep.join([str(self.sandbox), *(str(p) for p in extra_path)])
        env = {
            "PATH": path,
            "HOME": str(self.home),
            "PREFIX": str(self.prefix),
            "FAKE_LOG": str(self.log),
            "FAKE_TOOL_BIN": str(self.tool_bin),
        }
        bash = shutil.which("bash")
        assert bash is not None
        return subprocess.run(
            [bash, str(_INSTALL), *args], cwd=self.tmp, env=env,
            capture_output=True, text=True, timeout=60, check=False,
        )

    def calls(self) -> list[dict[str, object]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def installs(self) -> list[tuple[object, object, object]]:
        return [
            (c["tool"], c["argv"], c["cwd"]) for c in self.calls()
            if "install" in c["argv"]  # type: ignore[operator]
        ]


def test_install_script_parses_and_keeps_its_pins() -> None:
    bash = shutil.which("bash")
    assert bash is not None
    subprocess.run([bash, "-n", str(_INSTALL)], check=True, timeout=30)
    text = _INSTALL.read_text(encoding="utf-8")
    assert "set -euo pipefail" in text
    assert "uv tool install --editable ." in text
    assert "pipx install ." in text
    assert "--model" not in text  # hence no --models-dir either
    assert "sudo" not in text
    for net in ("curl", "wget", "http://", "https://"):
        assert net not in text, net
    assert "next: bughunter setup" in text
    assert os.access(_INSTALL, os.X_OK)


def test_install_uses_uv_tool_editable_and_reruns_identically(tmp_path: Path) -> None:
    rig = _Rig(tmp_path, ("uv", "pipx"))
    first = rig.run(extra_path=(rig.tool_bin,))
    assert first.returncode == 0, first.stderr
    assert first.stdout.rstrip().endswith("next: bughunter setup")
    second = rig.run(extra_path=(rig.tool_bin,))
    assert second.returncode == 0, second.stderr
    assert "already installed" in second.stdout
    one = ("uv", ["tool", "install", "--editable", "."], str(_REPO))
    assert rig.installs() == [one, one]  # uv preferred; cwd = repo root; same command twice
    assert all(c["tool"] == "uv" for c in rig.calls())
    assert not rig.prefix.exists()  # no link without --link


def test_install_falls_back_to_pipx(tmp_path: Path) -> None:
    rig = _Rig(tmp_path, ("pipx",))
    rig.tool_bin.mkdir()
    proc = rig.run(extra_path=(rig.tool_bin,))
    assert proc.returncode == 0, proc.stderr
    assert rig.installs() == [("pipx", ["install", "."], str(_REPO))]


def test_install_without_any_installer_exits_127(tmp_path: Path) -> None:
    rig = _Rig(tmp_path, ())
    proc = rig.run()
    assert proc.returncode == 127
    assert "uv" in proc.stderr and "pipx" in proc.stderr
    assert rig.calls() == []


def test_install_reports_a_missing_path_entry(tmp_path: Path) -> None:
    rig = _Rig(tmp_path, ("uv",))
    proc = rig.run()  # tool-bin NOT on PATH
    assert proc.returncode == 1
    assert str(rig.tool_bin) in proc.stderr and "PATH" in proc.stderr
    assert "next: bughunter setup" not in proc.stdout
    (tmp_path / "p").mkdir()
    pipx_rig = _Rig(tmp_path / "p", ("pipx",))
    proc = pipx_rig.run()
    assert proc.returncode == 1
    assert "pipx ensurepath" in proc.stderr
    assert str(pipx_rig.home / ".local" / "bin") in proc.stderr


def test_install_link_creates_a_symlink_under_prefix(tmp_path: Path) -> None:
    rig = _Rig(tmp_path, ("uv",))
    link_dir = rig.prefix / "bin"
    link_dir.mkdir(parents=True)
    link = link_dir / "bughunter"
    for _ in range(2):  # idempotent
        proc = rig.run("--link", extra_path=(link_dir,))  # only the LINK makes it found
        assert proc.returncode == 0, proc.stderr
        assert link.is_symlink()
        assert Path(os.readlink(link)) == rig.tool_bin / "bughunter"
    # A stale symlink is replaced.
    link.unlink()
    link.symlink_to(tmp_path / "old-bughunter")
    assert rig.run("--link", extra_path=(link_dir,)).returncode == 0
    assert Path(os.readlink(link)) == rig.tool_bin / "bughunter"


def test_install_link_refuses_a_regular_file_and_a_missing_folder(tmp_path: Path) -> None:
    rig = _Rig(tmp_path, ("uv",))
    proc = rig.run("--link", extra_path=(rig.tool_bin,))  # <prefix>/bin does not exist
    assert proc.returncode == 1
    assert "ln -sfn" in proc.stderr and not rig.prefix.exists()
    link_dir = rig.prefix / "bin"
    link_dir.mkdir(parents=True)
    (link_dir / "bughunter").write_text("mine\n", encoding="utf-8")
    proc = rig.run("--link", extra_path=(rig.tool_bin,))
    assert proc.returncode == 1
    assert not (link_dir / "bughunter").is_symlink()
    assert (link_dir / "bughunter").read_text(encoding="utf-8") == "mine\n"


@pytest.mark.parametrize("args", [("--bogus",), ("--link", "--link"), ("--link", "x")])
def test_install_rejects_other_arguments(tmp_path: Path, args: tuple[str, ...]) -> None:
    rig = _Rig(tmp_path, ("uv",))
    proc = rig.run(*args)
    assert proc.returncode == 2
    assert rig.calls() == []
