"""S9-D.2 — the Claude Code plugin follows the real pipeline (PLAN §S9-D.2, I236).

Seven slash commands, one per step of ``/scope`` → ``/recon`` → ``/notebook`` → ``/hunt`` →
``/validate`` → ``/report`` plus the ``/campaign`` relay, all aware of the workspace
``workspaces/bughunter_<target>/``. ``notebook`` is the only command that pre-approves a tool
(offline, zero egress). ``plugin.json`` 0.3.1 carries the frozen description; both Claude
``.mcp.json`` files stay byte for byte as they were.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
CLAUDE = REPO / "packaging" / "claude"
PLUGIN = CLAUDE / "bughunter-plugin"
COMMANDS = PLUGIN / "commands"
MANIFEST = PLUGIN / ".claude-plugin" / "plugin.json"
SKILLS = REPO / "src" / "bughunter" / "skills"

EXPECTED = {"scope", "recon", "notebook", "hunt", "validate", "report", "campaign"}
PIPELINE = ("/scope", "/recon", "/notebook", "/hunt", "/validate", "/report")
WORKSPACE = "workspaces/bughunter_<target>/"

REQUIRED: dict[str, tuple[str, ...]] = {
    "scope": ("scope.json", "scope.md"),
    "recon": ("assets.json", "recon.md", "endpoints.jsonl"),
    "notebook": ("bughunter notebook", "hunt.md", "findings/", "src/bughunter/skills/hunt/"),
    "hunt": ("hunt.md", "idor_probe", "src/bughunter/skills/vuln/idor/SKILL.md",
             "bughunter user-agent"),
    "validate": ("src/bughunter/skills/validate/SKILL.md", "findings/"),
    "report": ("bughunter report", "findings/"),
    "campaign": ("bughunter campaign", "campaign.json", "bughunter setup"),
}
REDACTING = ("hunt", "validate", "report")

# Exact-case substrings no command may carry (§S9-D.2(4)).
FORBIDDEN = ("state/<target>", "--enable-mutation", "--set", "--unset", "auth_login",
             "models/")
# The deleted SLASH COMMAND only (lead ruling on §S9-D.2(4)): `/surface` not preceded by a
# word char or `/`, so the skill path `src/bughunter/skills/surface/SKILL.md` stays citable.
SURFACE_COMMAND = re.compile(r"(?<![\w/])/surface\b")

ARGUMENT_HINTS = {
    "scope": "<asset>",
    "recon": "[nuclei, optional]",  # amended: MCP recon takes nuclei/crawl, no URL
    "notebook": "[--show-mutating]",
    "hunt": "[endpoint | hunt.md item, optional]",
    "validate": "<finding id or endpoint>",
    "report": "[finding id, optional]",
    "campaign": "[status|review|approve|reject]",  # unchanged
}
ALLOWED_TOOLS = "Bash(bughunter notebook:*)"

DESCRIPTION = (
    "Authorized web bug-bounty research from Claude Code: scope → recon → notebook → hunt → "
    "validate → report over the workspace workspaces/bughunter_<target>/ of the current "
    "folder. Claude Code is the brain (OAuth); the bughunter MCP server is model-free and "
    "read-only (status, "
    "recon, http_probe, idor_probe). IDOR is the only vertical exposed; mutation is OFF; scope "
    "and the workspace User-Agent are enforced in code; nothing is ever submitted."
)

# §S9-D.2(6): the two Claude .mcp.json files are frozen byte for byte (as of 49391d9).
MCP_SHA256 = {
    CLAUDE / ".mcp.json":
        "9c643cea6e4d634dc810b34b5a5fcd279c3088b19d51e6211e7ba6ddef8eae84",
    PLUGIN / ".mcp.json":
        "452d137d53fda1cb2a66ebd55fdc526757f240e55222646e69465da48f5e1f7a",
}

SKILL_REF = re.compile(r"src/bughunter/[A-Za-z0-9_./<>*-]+")


def _text(name: str) -> str:
    return (COMMANDS / f"{name}.md").read_text(encoding="utf-8")


def _frontmatter(name: str) -> dict[str, Any]:
    m = re.match(r"\A---\n(.*?)\n---\n", _text(name), re.DOTALL)
    assert m is not None, f"{name}.md: missing YAML frontmatter"
    meta = yaml.safe_load(m.group(1))
    assert isinstance(meta, dict)
    return meta


def test_the_command_set_is_exact() -> None:
    found = {p.stem for p in COMMANDS.glob("*.md")}
    assert found == EXPECTED
    assert not (COMMANDS / "surface.md").exists()
    assert sorted(p.name for p in COMMANDS.iterdir()) == sorted(f"{n}.md" for n in EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_command_names_the_workspace_and_the_ground_rules(name: str) -> None:
    text = _text(name)
    assert WORKSPACE in text
    assert "`status`" in text and "target:" in text          # active target = status line
    assert "$BUGHUNTER_STATE_DIR" in text
    assert "userConfig.target" in text                          # another target => stop
    assert "bughunter user-agent <target>" in text             # shows the UA, never sets it
    assert "never changed from this chat" in text
    assert "nothing is ever submitted" in text


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_command_carries_its_required_mentions(name: str) -> None:
    text = _text(name)
    missing = [s for s in REQUIRED[name] if s not in text]
    assert missing == [], f"{name}.md lacks {missing}"


@pytest.mark.parametrize("name", REDACTING)
def test_evidence_facing_commands_redact(name: str) -> None:
    assert "redact" in _text(name).lower()


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_no_command_carries_a_forbidden_string(name: str) -> None:
    text = _text(name)
    hits = [s for s in FORBIDDEN if s in text]
    assert hits == [], f"{name}.md carries {hits}"
    assert SURFACE_COMMAND.search(text) is None, f"{name}.md names the deleted /surface"


@pytest.mark.parametrize(
    ("text", "banned"),
    [
        ("use /surface", True),
        ("run `/surface` first", True),
        ("then /surface.", True),
        ("skills/surface/SKILL.md", False),
        ("`src/bughunter/skills/surface/SKILL.md`", False),
        ("the MCP `surface` tool", False),
        ("/surfaced", False),
    ],
)
def test_the_surface_ban_targets_the_slash_command_only(text: str, banned: bool) -> None:
    assert (SURFACE_COMMAND.search(text) is not None) is banned


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_only_notebook_pre_approves_a_tool(name: str) -> None:
    meta = _frontmatter(name)
    if name == "notebook":
        assert meta.get("allowed-tools") == ALLOWED_TOOLS
        assert _text(name).count("allowed-tools") == 1
    else:
        assert "allowed-tools" not in meta
        assert "allowed-tools" not in _text(name)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_argument_hint_is_frozen(name: str) -> None:
    assert _frontmatter(name).get("argument-hint") == ARGUMENT_HINTS[name]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_cited_engine_paths_exist(name: str) -> None:
    for ref in SKILL_REF.findall(_text(name)):
        ref = ref.rstrip(".")
        if "<id>" in ref:                    # the checklist of a hunt.md item
            parent, _, pattern = ref.rpartition("/")
            assert any((REPO / parent).glob(pattern.replace("<id>", "*"))), ref
        else:
            assert (REPO / ref).exists(), ref


def test_recon_takes_no_base_url() -> None:
    # The MCP `recon` tool accepts only `nuclei` and `crawl`; it covers the loaded scope.
    text = _text("recon")
    low = text.lower()
    assert "base url" not in low and "base-url" not in low
    assert "nuclei: true" in text and "crawl: false" in text
    assert "workspaces/bughunter_<target>/scope.json" in text


def test_hunt_cites_the_ranking_skill_path_literally() -> None:
    # Claude must be able to open it: the real path, written out in full.
    text = _text("hunt")
    assert "`src/bughunter/skills/surface/SKILL.md`" in text
    assert SURFACE_COMMAND.search(text) is None
    assert (SKILLS / "surface" / "SKILL.md").is_file()
    assert (SKILLS / "hunt" / "idor.md").is_file()


def test_plugin_manifest_version_and_description() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert manifest["version"] == "0.3.1"
    assert manifest["description"] == DESCRIPTION
    # name, author, keywords, userConfig unchanged.
    assert manifest["name"] == "bughunter"
    assert manifest["author"] == {"name": "bughunter"}
    assert manifest["keywords"] == ["security", "bug-bounty", "idor", "mcp",
                                    "authorized-testing", "claude-code"]
    assert manifest["userConfig"] == {
        "target": {
            "type": "string",
            "title": "Target",
            "description": "In-scope asset that already has "
                           "workspaces/bughunter_<target>/scope.json "
                           "(the server refuses to start without it).",
        }
    }
    assert set(manifest) == {"name", "version", "description", "author", "keywords",
                             "userConfig"}


@pytest.mark.parametrize("path", sorted(MCP_SHA256), ids=lambda p: p.parent.name)
def test_claude_mcp_configs_are_byte_identical(path: Path) -> None:
    assert hashlib.sha256(path.read_bytes()).hexdigest() == MCP_SHA256[path]


@pytest.mark.parametrize(
    "path", [PLUGIN / "README.md", CLAUDE / "README.md"],
    ids=["plugin-readme", "claude-readme"],
)
def test_plugin_readmes_follow_the_pipeline(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "/surface" not in text
    for name in sorted(EXPECTED):
        assert f"`/{name}" in text, (path.name, name)
    assert " → ".join(f"`{c}`" for c in PIPELINE) in text
    assert "no API key or card needed for this flow" in text
    for entry in ("scope.json", "scope.md", "endpoints.jsonl", "assets.json", "recon.md",
                  "hunt.md", "findings/", "raw/"):
        assert entry in text, (path.name, entry)
    assert "workspaces/bughunter_<target>/" in text
    assert "state/<target>" not in text
