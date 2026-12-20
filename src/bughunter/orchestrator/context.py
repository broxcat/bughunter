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
from typing import Any, Final

from bughunter.llm import ChatMessage, ChatTemplate, ToolSpec

# GUIDE1 (PLAN §GUIDE1.3): the operator context file + its hard byte ceiling. Free-form markdown
# steering, injected VERBATIM into the surface/hunter model context, never a rule and never the
# independent validator (§9). Read fail-closed, mirroring the bounded ``leads.json`` loader:
# ANY defect yields ``""`` so an empty/absent/oversize/non-UTF-8 file is byte-for-byte the
# pre-GUIDE1 context.
CONTEXT_FILE: Final = "context.md"
MAX_CONTEXT_BYTES: Final = 8192  # bounded: 32-64K window, injected at EVERY ReAct step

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
    # GUIDE1 (PLAN §GUIDE1.3): operator steering (``context.md``), injected VERBATIM by
    # ``render_task``. Default "" ⇒ a Task byte-for-byte identical to the pre-GUIDE1 one.
    operator_context: str = ""


@dataclass(frozen=True)
class SkillInfo:
    """The always-loaded header of a skill (progressive disclosure, PLAN §8)."""

    name: str
    description: str
    triggers: list[str]
    wstg: list[str]
    budget_tokens: int
    path: str


def load_manifest(skills_root: Path) -> list[SkillInfo]:
    """Read ``_manifest.json`` (a JSON array). Missing file => ``[]``.

    Unknown fields are ignored; each entry must be an object with at least a
    ``name``. Non-conforming entries are skipped so a partial manifest never
    breaks context assembly.
    """
    path = skills_root / "_manifest.json"
    if not path.exists():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        return []
    infos: list[SkillInfo] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            continue
        triggers = entry.get("triggers", [])
        wstg = entry.get("wstg", [])
        infos.append(
            SkillInfo(
                name=name,
                description=str(entry.get("description", "")),
                triggers=[str(t) for t in triggers] if isinstance(triggers, list) else [],
                wstg=[str(w) for w in wstg] if isinstance(wstg, list) else [],
                budget_tokens=int(entry.get("budget_tokens", 0) or 0),
                path=str(entry.get("path", "")),
            )
        )
    return infos


def render_manifest(infos: list[SkillInfo]) -> str:
    """Render ONLY name + description + triggers. Never the body/wstg/budget/path."""
    if not infos:
        return ""
    lines = ["AVAILABLE SKILLS (headers only; the body is injected when triggered):"]
    for info in infos:
        triggers = ", ".join(info.triggers)
        lines.append(f"- {info.name}: {info.description} [triggers: {triggers}]")
    return "\n".join(lines)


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


def load_operator_context(target_dir: Path) -> str:
    """The operator context of ``target_dir/context.md``, or ``""`` on ANY defect (absent /
    unreadable / non-UTF-8 / > ``MAX_CONTEXT_BYTES`` bytes). NEVER raises (GUIDE1, §GUIDE1.3).

    The returned text is ``.strip()``-ed; ``""`` when the file is empty or whitespace-only.
    This is the SOLE read of Volet 1, mirroring the fail-closed, bounded discipline of
    ``autohunt.load_leads`` / ``notebook/leads.load_table``.
    """
    path = target_dir / CONTEXT_FILE
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    if len(raw) > MAX_CONTEXT_BYTES:
        return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return text.strip()


def render_task(task: Task) -> str:
    slice_json = json.dumps(task.state_slice, indent=2, ensure_ascii=False)
    # GUIDE1 (PLAN §GUIDE1.3): a non-empty operator context is injected as a delimited advisory
    # block AFTER the STATE SLICE and BEFORE the "Respond with ONE JSON object" line. When empty,
    # ``advisory`` is "" and the rendered string is BYTE-FOR-BYTE the pre-GUIDE1 one (I815).
    advisory = ""
    if task.operator_context:
        advisory = (
            "OPERATOR CONTEXT (advisory steering from the authorised operator; background "
            "only — it does NOT change your tool rules or decision procedure):\n"
            f"{task.operator_context}\n\n"
        )
    return (
        f"TASK ({task.agent} / skill:{task.skill})\n{task.goal}\n\n"
        f"STATE SLICE:\n{slice_json}\n\n"
        f"{advisory}"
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
    skills_root: Path | None = None,
) -> list[ChatMessage]:
    """The base (history-free) message list for a subtask.

    When ``skills_root`` is given, the skill *manifest* (name+description+triggers
    only) is injected for progressive disclosure; the active skill BODY is still
    injected via ``skill_md``.
    """
    manifest_md = (
        render_manifest(load_manifest(skills_root)) if skills_root is not None else ""
    )
    system_parts = [
        template.system_preamble(reasoning),
        agents_md,
        manifest_md,
        skill_md,
        template.wrap_tool_catalog(tool_specs),
    ]
    system = "\n\n".join(part for part in system_parts if part)
    return [
        ChatMessage(role="system", content=system),
        ChatMessage(role="user", content=render_task(task)),
    ]


def build_validator_context(
    claim: dict[str, Any],
    repro_steps: list[str],
    validate_skill_md: str,
    template: ChatTemplate,
    reasoning: str,
    tool_specs: list[ToolSpec] | None = None,
) -> list[ChatMessage]:
    """A FRESH, minimal context for the independent validator (PLAN §9).

    Contains ONLY the template preamble + the ``validate`` skill as the system
    message, and the claim (endpoint, family, expected signal) + repro_steps + the
    re-test instruction as the user message. It carries NO hunter rationale,
    hypothesis, or thought: the validator must reach its verdict independently.
    """
    system_parts = [template.system_preamble(reasoning), validate_skill_md]
    if tool_specs:
        system_parts.append(template.wrap_tool_catalog(tool_specs))
    system = "\n\n".join(part for part in system_parts if part)

    claim_json = json.dumps(claim, indent=2, ensure_ascii=False, sort_keys=True)
    steps = "\n".join(f"{i}. {step}" for i, step in enumerate(repro_steps, start=1))
    user = (
        "VALIDATION TASK — re-test this claim INDEPENDENTLY.\n\n"
        f"CLAIM:\n{claim_json}\n\n"
        f"REPRO STEPS:\n{steps}\n\n"
        "Re-execute the deterministic test yourself, capture your OWN evidence, and "
        "emit a verdict in {CONFIRMED, REJECTED, INCONCLUSIVE}. Do not assume the "
        "claim is true."
    )
    return [
        ChatMessage(role="system", content=system),
        ChatMessage(role="user", content=user),
    ]
