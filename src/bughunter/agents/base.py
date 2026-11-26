"""Runtime agents (RUNTIME layer). Thin wrappers that build a Task for the ReAct loop.

The behaviour lives in the triggered SKILL.md + the shared loop; an agent is just an
identity + its default skill. Recon/Hunter/Validator/Reporter gain real skills in P1+.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from bughunter.orchestrator.context import Task


@dataclass(frozen=True)
class RuntimeAgent:
    name: str
    skill: str

    def make_task(
        self, goal: str, state_slice: dict[str, Any] | None = None, max_steps: int = 6
    ) -> Task:
        return Task(
            agent=self.name,
            skill=self.skill,
            goal=goal,
            state_slice=state_slice or {},
            max_steps=max_steps,
        )


RECON = RuntimeAgent("recon", "recon")
SURFACE = RuntimeAgent("surface", "surface")
HUNTER = RuntimeAgent("hunter", "idor")
VALIDATOR = RuntimeAgent("validator", "validate")
REPORTER = RuntimeAgent("reporter", "report")
