"""BH92 gate: the BUILD agents of ``.claude/agents/`` are exactly seven, tracked and well formed
(PLAN §AGENTS, I1198).

``verifier`` used to be added untracked for a run, then deleted. It is now a tracked file like
the six others. Adding an agent means: ``git add`` it, then add its name to ``ROSTER``.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
AGENTS = ".claude/agents"
ROSTER = ("architect", "core-engineer", "eval-engineer", "reviewer", "skill-author",
          "tooling-engineer", "verifier")
FILES = {f"{AGENTS}/{name}.md" for name in ROSTER}
READ_ONLY = ("reviewer", "verifier")  # they report, they never edit the sources


def _frontmatter(name: str) -> dict[str, str]:
    """The ``key: value`` lines between the two ``---``. Not YAML: a description holds ``: ``."""
    lines = (REPO / AGENTS / f"{name}.md").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "---", name
    head = lines[1:lines.index("---", 1)]
    return {key.strip(): value.strip() for key, _, value in (ln.partition(":") for ln in head)}


def _tools(name: str) -> set[str]:
    return {tool.strip() for tool in _frontmatter(name)["tools"].split(",") if tool.strip()}


def test_i1198_the_agents_on_disk_are_the_roster() -> None:
    on_disk = {p.relative_to(REPO).as_posix() for p in (REPO / AGENTS).rglob("*.md")}
    assert on_disk == FILES


def test_i1198_the_tracked_agents_are_the_roster() -> None:
    try:
        out = subprocess.run(["git", "ls-files", "--", AGENTS], cwd=REPO, capture_output=True,
                             timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        pytest.skip("git unavailable: the on-disk check above is the guard")
    if out.returncode != 0:
        pytest.skip("not a git checkout: the on-disk check above is the guard")
    tracked = {ln for ln in out.stdout.decode("utf-8").splitlines() if ln.endswith(".md")}
    assert tracked == FILES


@pytest.mark.parametrize("name", ROSTER)
def test_i1198_each_agent_declares_its_name_description_and_tools(name: str) -> None:
    head = _frontmatter(name)
    assert head["name"] == name
    assert head["description"]
    assert _tools(name)


@pytest.mark.parametrize("name", READ_ONLY)
def test_i1198_the_two_gatekeepers_cannot_write(name: str) -> None:
    assert not _tools(name) & {"Write", "Edit"}
