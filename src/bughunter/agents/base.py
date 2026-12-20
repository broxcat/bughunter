"""Runtime agents (RUNTIME layer). Thin wrappers that build a Task for the ReAct loop.

The behaviour lives in the triggered SKILL.md + the shared loop; an agent is just an
identity + its default skill. Recon/Hunter/Validator/Reporter gain real skills in P1+.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from bughunter.orchestrator.context import Task

# The ReAct step budget of a subtask when the caller passes none (PLAN §S1.5.3). Equal to
# ``CampaignConfig().max_steps`` (a test pins it): a default campaign emits today's Task.
DEFAULT_MAX_STEPS = 6
# Upper bound of a configured step budget (PLAN §S2.7, S2-5; symmetric with
# ``campaign.model.MAX_ATTEMPTS_CAP``): ``RuntimeAgent.make_task`` (the choke point),
# ``validate_config``, ``pipeline._step_budget`` and ``hunt --max-steps`` refuse more.
# Beyond ~20 steps the ReAct history is trimmed oldest-first on a 32-64K card, and the
# provider cost per subtask stays bounded.
MAX_STEPS_CAP = 20


@dataclass(frozen=True)
class RuntimeAgent:
    name: str
    skill: str

    def make_task(
        self, goal: str, state_slice: dict[str, Any] | None = None,
        max_steps: int = DEFAULT_MAX_STEPS, operator_context: str = "",
    ) -> Task:
        """``ValueError`` unless ``max_steps`` is an ``int`` in ``1..MAX_STEPS_CAP`` (``bool``
        refused): the single choke point of every runtime Task (CLI hunt, MCP hunt, the
        ``*_one`` via ``pipeline._step_budget``). ``bench`` builds its Task directly.

        GUIDE1 (PLAN §GUIDE1.3): ``operator_context`` carries the operator steering onto the
        Task verbatim; the default ``""`` yields a Task byte-for-byte identical to before."""
        if (isinstance(max_steps, bool) or not isinstance(max_steps, int)
                or not 1 <= max_steps <= MAX_STEPS_CAP):
            raise ValueError(f"max_steps must be an int in 1..{MAX_STEPS_CAP}, got {max_steps!r}")
        return Task(
            agent=self.name,
            skill=self.skill,
            goal=goal,
            state_slice=state_slice or {},
            max_steps=max_steps,
            operator_context=operator_context,
        )


RECON = RuntimeAgent("recon", "recon")
SURFACE = RuntimeAgent("surface", "surface")
HUNTER = RuntimeAgent("hunter", "idor")
VALIDATOR = RuntimeAgent("validator", "validate")
REPORTER = RuntimeAgent("reporter", "report")
