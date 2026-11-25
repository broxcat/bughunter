"""Fresh, minimal context assembly for a runtime subtask.

Constraint 3: we never grow a context, we REBUILD it. A subtask's context is
AGENTS.md (thin) + the triggered SKILL.md + a filtered state slice + the task, plus
the tool catalog. The ReAct loop re-assembles this each step and trims oldest history
to stay under the model-bound budget.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bughunter.llm import ChatMessage, ChatTemplate, ToolSpec

# Minimal rules-of-engagement used until skills/AGENTS.md exist (P1 skill-author).
_FALLBACK_AGENTS_MD = (
    "You are a bughunter RUNTIME agent on an AUTHORIZED target. Work ONLY through the "
    "provided tools; every request is scope-enforced in code. Capture evidence — no "
    "raw evidence, no finding. Respond with EXACTLY ONE tool-call JSON object."
)


@dataclass
class Task:
    """One runtime subtask handed to the ReAct loop."""

    agent: str
    skill: str
    goal: str
    state_slice: dict[str, Any] = field(default_factory=dict)
    max_steps: int = 6


def load_agents_md(root: Path) -> str:
    path = root / "AGENTS.md"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return _FALLBACK_AGENTS_MD


def load_skill_md(skills_root: Path, skill: str) -> str:
    """Progressive disclosure: inject a SKILL.md body only when its skill is triggered."""
    for candidate in (
        skills_root / skill / "SKILL.md",
        skills_root / "vuln" / skill / "SKILL.md",
    ):
        if candidate.exists():
            return candidate.read_text(encoding="utf-8").strip()
    return ""


def render_task(task: Task) -> str:
    slice_json = json.dumps(task.state_slice, indent=2, ensure_ascii=False)
    return (
        f"TASK ({task.agent} / skill:{task.skill})\n{task.goal}\n\n"
        f"STATE SLICE:\n{slice_json}\n\n"
        'Respond with ONE JSON object: {"thought": "...", "action": {"tool": "<name>", '
        '"args": {...}}}. When done, use {"action": {"tool": "final", "args": '
        '{"summary": "..."}}}.'
    )


def build_context(
    task: Task,
    *,
    template: ChatTemplate,
    tool_specs: list[ToolSpec],
    agents_md: str,
    skill_md: str,
    reasoning: str,
) -> list[ChatMessage]:
    """The base (history-free) message list for a subtask."""
    system_parts = [
        template.system_preamble(reasoning),
        agents_md,
        skill_md,
        template.wrap_tool_catalog(tool_specs),
    ]
    system = "\n\n".join(part for part in system_parts if part)
    return [
        ChatMessage(role="system", content=system),
        ChatMessage(role="user", content=render_task(task)),
    ]
