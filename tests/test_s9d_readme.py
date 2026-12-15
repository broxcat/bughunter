"""S9-D.5 — the README « Get Started » (PLAN §S9-D.5, I242).

The section runs from ``## Get Started`` to the line before ``### Development checkout``: six
numbered ``###`` steps in a fixed order, the provider configurator, the CLI pipeline, the
Claude Code pipeline and the workspace tree. Every ``bughunter …`` line of its code blocks is
a real command line: it parses with ``build_parser()`` (nothing is executed). The user card is
only ever cited as a placeholder path, and no gateway residue appears anywhere in the README.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from bughunter.cli import build_parser

REPO = Path(__file__).resolve().parents[1]
README = REPO / "README.md"
START = "## Get Started\n"
END = "### Development checkout\n"

STEPS = (
    "1. Install",
    "2. Configure a provider",
    "3. Check",
    "4. Hunt from the CLI",
    "5. Drive it from Claude Code",
    "6. The workspace",
)
REQUIRED = (
    "./scripts/install.sh", "bughunter setup", "--provider anthropic",
    "--provider openai-compatible", "--endpoint", "--model-id", "--key-stdin", "/hunt",
    "bughunter notebook target.com",
)
TREE = (
    "scope.json", "scope.md", "endpoints.jsonl", "assets.json", "recon.md", "hunt.md",
    "findings/", "findings.jsonl", "escalations.jsonl", "raw/", "trajectories.jsonl",
)
CLI_STEPS = ("recon", "notebook", "hunt", "validate", "report", "user-agent")
CLAUDE_PIPELINE = ("/scope", "/recon", "/notebook", "/hunt", "/validate", "/report")

# Shell operators end the bughunter argv (`< ./key.file`, `| …`); a `<placeholder>` written
# without spaces stays one token, as argparse sees it.
SHELL_OPERATORS = {"<", ">", ">>", "|", "||", "&&", ";", "&", "2>", "2>&1"}

# Built by concatenation: the anti-residue guard of tests/test_packaging.py scans tests/.
RESIDUE = re.compile("open" + "router" + "|" + "BUGHUNTER_" + "OR_", re.IGNORECASE)
MODEL_REF = re.compile(r"models/[A-Za-z0-9_./-]+\.yaml")
USER_CARD = "~/.config/bughunter/models/<card-name>.yaml"


def _section() -> str:
    text = README.read_text(encoding="utf-8")
    start = text.index(START)
    end = text.index(END, start)
    return text[start:end]


def _code_lines(section: str) -> list[str]:
    lines: list[str] = []
    for block in re.findall(r"^```[^\n]*\n(.*?)^```", section, re.DOTALL | re.MULTILINE):
        lines.extend(line.strip() for line in block.splitlines())
    return lines


def _bughunter_lines() -> list[str]:
    return [line for line in _code_lines(_section()) if line.startswith("bughunter ")]


def _argv(line: str) -> list[str]:
    tokens = shlex.split(line, comments=True)
    for i, tok in enumerate(tokens):
        if tok in SHELL_OPERATORS:
            tokens = tokens[:i]
            break
    assert tokens[0] == "bughunter", line
    return tokens[1:]


def test_section_bounds() -> None:
    text = README.read_text(encoding="utf-8")
    assert text.count(START) == 1 and text.count(END) == 1
    assert text.index(START) < text.index(END)


def test_six_steps_in_order() -> None:
    headings = re.findall(r"^### (.+)$", _section(), re.MULTILINE)
    assert headings == list(STEPS)
    assert re.findall(r"^## (.+)$", _section(), re.MULTILINE) == ["Get Started"]


def test_required_mentions() -> None:
    section = _section()
    missing = [s for s in REQUIRED if s not in section]
    assert missing == []


def test_workspace_tree_lists_the_eleven_entries() -> None:
    section = _section()
    tree = section[section.index("### 6. The workspace"):]
    block = re.search(r"^```\n(workspaces/bughunter_target\.com/\n.*?)^```", tree,
                      re.DOTALL | re.MULTILINE)
    assert block is not None
    entries = re.findall(r"[├└]── (\S+)", block.group(1))
    assert entries == list(TREE)


def test_cli_pipeline_and_claude_pipeline() -> None:
    section = _section()
    for step in CLI_STEPS:
        assert f"bughunter {step} target.com" in section, step
    assert "bughunter doctor" in section and "bughunter status" in section
    claude = section[section.index("### 5. Drive it from Claude Code"):
                     section.index("### 6. The workspace")]
    assert "userConfig.target" in claude
    positions = [claude.index(f"`{c}") for c in CLAUDE_PIPELINE]
    assert positions == sorted(positions)
    assert "no API key and no card" in claude


def test_provider_files_modes_and_key_precedence() -> None:
    section = _section()
    for needle in ("~/.config/bughunter/", "`config.toml`", "`credentials.env`", USER_CARD,
                   "`0600`", "`0700`", "--api-key-env", "<model-tag>",
                   "http://127.0.0.1:11434/v1", "/chat/completions", "`unchanged`"):
        assert needle in section, needle
    # Precedence bullet completed with the keys: shell > ./.env > credentials.env.
    assert "API keys: the shell environment > `./.env` > `credentials.env`" in section


def test_no_option_carries_a_key() -> None:
    for line in _bughunter_lines():
        argv = _argv(line)
        assert "--key" not in argv and "--api-key" not in argv, line


def test_the_section_parses_a_real_command_set() -> None:
    commands = {_argv(line)[0] for line in _bughunter_lines()}
    assert commands >= {"setup", "doctor", "status", *CLI_STEPS}
    setups = [_argv(line) for line in _bughunter_lines() if _argv(line)[0] == "setup"]
    assert ["setup"] in setups
    assert any("--key-stdin" in argv for argv in setups)


@pytest.mark.parametrize(
    "line", _bughunter_lines(),
    ids=lambda line: "_".join(_argv(line)[:3]).replace("/", "-"),
)
def test_every_bughunter_line_parses(line: str) -> None:
    try:
        build_parser().parse_args(_argv(line))
    except SystemExit as exc:  # argparse error => exit 2
        pytest.fail(f"README line does not parse ({exc.code}): {line}")


def test_user_card_only_as_a_placeholder_and_cited_cards_exist() -> None:
    section = _section()
    assert MODEL_REF.findall(section) == []          # no concrete user card name
    assert USER_CARD in section
    # I234 over the whole README: every cited models/*.yaml exists in the repository.
    cited = set(MODEL_REF.findall(README.read_text(encoding="utf-8")))
    assert cited and all((REPO / ref).is_file() for ref in cited), cited


def test_no_gateway_residue_in_the_readme() -> None:
    assert RESIDUE.search(README.read_text(encoding="utf-8")) is None
