"""Build the FILTERED context of a lane specialist (PLAN §BH85.5).

The invariant: a specialist sees ONLY its own lane's leads + its own ``SKILL.md`` — never the
global view, never another lane's leads or SKILL. ``build_lane_task`` returns a
``context.Task`` whose ``state_slice`` carries only this lane's ``wstg_id`` and the leads that
match its selector; the runner then assembles ``build_context`` with ``skill_md`` loaded from
``lane.skill_path`` ALONE (``registry.load_lane_skill_md``).
"""

from __future__ import annotations

from collections.abc import Sequence

from bughunter.orchestrator.context import Task

from .router import matches
from .schema import Lane, LaneLead


def _lead_payload(lead: LaneLead) -> dict[str, object]:
    """A minimal, serialisable projection of a lead for the filtered state slice."""
    return {
        "host": lead.host,
        "path": lead.path,
        "param": lead.param,
        "vuln_class": lead.vuln_class,
        "signal": lead.signal,
    }


def _goal(lane: Lane) -> str:
    """A NARROW goal, scoped to the lane's class (never the global hunt)."""
    return (
        f"Test ONLY the {lane.category} / {lane.wstg_id} class on the leads in this slice, "
        f"following the {lane.name} skill. Confirm with the inert '{lane.signal}' signal and "
        "capture evidence; escalate anything beyond a benign in-band proof to a human."
    )


def build_lane_task(
    lane: Lane, leads: Sequence[LaneLead], *, max_steps: int, operator_context: str = ""
) -> Task:
    """A ``Task`` with a context filtered to ``lane`` (PLAN §BH85.5; filtered-context invariant).

    ``leads`` may be the GLOBAL list: ``build_lane_task`` keeps ONLY the leads whose selector
    matches ``lane`` in ``state_slice['leads']``, so no other lane's lead can leak. The runner
    pairs this with ``load_lane_skill_md(skills_root, lane)`` for ``skill_md`` — only this
    lane's SKILL body.
    """
    lane_leads = [lead for lead in leads if matches(lane, lead)]
    return Task(
        agent=f"lane:{lane.name}",
        skill=lane.name,
        goal=_goal(lane),
        state_slice={
            "wstg_id": lane.wstg_id,
            "leads": [_lead_payload(lead) for lead in lane_leads],
        },
        max_steps=max_steps,
        operator_context=operator_context,
    )
