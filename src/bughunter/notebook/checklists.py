"""Checklist index and selection (PLAN §S8-B.5(3)–(4)).

The index is ``<hunt_root>/_manifest.json`` (``hunt_root = assets.skills_root() / "hunt"``),
never the CWD. ``risk_rules`` only supplies the rule TEXTS: the floor is in code — ``passive``
and ``active`` may be listed by default, every other risk (``mutating``, unknown) is opt-in
only, whatever the index's ``selection`` says.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .scoring import AssetScore

RISKS: Final = ("passive", "active", "mutating")
DEFAULT_RISKS: Final = ("passive", "active")
MAX_BODY_BYTES: Final = 64 * 1024
_ID: Final = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")


@dataclass(frozen=True)
class Checklist:
    id: str
    risk: str  # passive | active | mutating (any other risk is floored to mutating)
    stack: frozenset[str]
    surface: frozenset[str]
    checks: tuple[str, ...]

    def applies_to(self, asset: AssetScore) -> bool:
        if asset.priority == "clone":
            return False
        stack_ok = "any" in self.stack or bool(self.stack & set(asset.stacks))
        return stack_ok and bool(self.surface & set(asset.surfaces))

    @property
    def order(self) -> tuple[int, str]:
        return (RISKS.index(self.risk), self.id)


@dataclass(frozen=True)
class ChecklistIndex:
    rules: dict[str, str]
    checklists: tuple[Checklist, ...]


def _checks(path: Path) -> tuple[str, ...]:
    """The non-empty ``## Checks`` section of a checklist body, else ``()``."""
    try:
        if path.stat().st_size > MAX_BODY_BYTES:
            return ()
        data = path.read_bytes()
        if len(data) > MAX_BODY_BYTES:
            return ()
        text = data.decode("utf-8")
    except (OSError, ValueError):
        return ()
    section: list[str] | None = None
    for raw in text.split("\n"):
        line = raw.removesuffix("\r")
        if section is None:
            if line.rstrip() == "## Checks":
                section = []
        elif line.startswith("## "):
            break
        else:
            section.append(line)
    if not section:
        return ()
    while section and not section[-1].strip():
        section.pop()
    while section and not section[0].strip():
        section.pop(0)
    return tuple(section)


def load_index(hunt_root: Path) -> ChecklistIndex | str:
    """The usable index, else a fixed reason (no value of the file, no path)."""
    try:
        data = json.loads((hunt_root / "_manifest.json").read_bytes().decode("utf-8"))
    except FileNotFoundError:
        return "no hunt/_manifest.json in the skills tree"
    except (OSError, ValueError, RecursionError):
        return "hunt/_manifest.json is unreadable"
    if not isinstance(data, dict):
        return "hunt/_manifest.json is not a JSON object"
    schema = data.get("schema")
    if not isinstance(schema, int) or isinstance(schema, bool) or schema != 2:
        return "hunt/_manifest.json schema is not 2"
    rules_raw = data.get("risk_rules")
    if not isinstance(rules_raw, dict) or set(rules_raw) != set(RISKS):
        return "risk_rules must have exactly passive, active and mutating"
    rules: dict[str, str] = {}
    for risk in RISKS:
        entry = rules_raw[risk]
        rule = entry.get("rule") if isinstance(entry, dict) else None
        if not isinstance(rule, str) or not rule:
            return "a risk_rules entry has no rule text"
        rules[risk] = rule
    entries = data.get("checklists")
    if not isinstance(entries, list):
        return "hunt/_manifest.json checklists is not a list"
    found: dict[str, Checklist] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cid, stack, surface, level = (entry.get(k) for k in ("id", "stack", "surface", "risk"))
        if not (isinstance(cid, str) and _ID.fullmatch(cid)) or cid in found:
            continue
        if not isinstance(stack, list) or not isinstance(surface, list):
            continue
        if not isinstance(level, str):
            continue
        checks = _checks(hunt_root / f"{cid}.md")  # the entry's `path` is never used
        if not checks:
            continue
        found[cid] = Checklist(
            id=cid, risk=level if level in DEFAULT_RISKS else "mutating",
            stack=frozenset(s for s in stack if isinstance(s, str)),
            surface=frozenset(s for s in surface if isinstance(s, str)), checks=checks)
    return ChecklistIndex(rules=rules,
                          checklists=tuple(sorted(found.values(), key=lambda c: c.order)))
