"""Load the lane registry from ``skills/lanes/`` (PLAN §BH85.5).

``load_lane_registry`` mirrors the fail-closed, bounded discipline of
``context.load_manifest`` / ``autohunt.load_leads``: it reads ``_lanes_manifest.json`` for the
set of lanes (progressive disclosure, headers only) and the YAML frontmatter of each
``SKILL.md`` for the full :class:`Lane`. A lane whose ``benign`` is not ``True``, whose signal
or scope is unknown, or whose frontmatter is unreadable/invalid is IGNORED — never an
exception. The returned list is deterministically ordered by ``wstg_id``.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import yaml

from .schema import LANE_SCOPES, SIGNALS, Lane, LaneScope, LaneSelector, Signal

LANES_MANIFEST: Final = "_lanes_manifest.json"
MANIFEST_SUBDIR: Final = "lanes"  # ``skill_path`` is relative to ``skills/``
MAX_MANIFEST_BYTES: Final = 262_144
MAX_SKILL_BYTES: Final = 262_144
_SEVERITIES: Final = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})


def _read_bounded(path: Path, limit: int) -> str | None:
    """UTF-8 text of ``path`` under ``limit`` bytes, else ``None`` (fail-closed, never raises)."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > limit:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _frontmatter(text: str) -> dict[str, Any] | None:
    """The YAML mapping between the first two ``---`` fences of a ``SKILL.md``, or ``None``."""
    if not text.startswith("---"):
        return None
    rest = text[3:]
    end = rest.find("\n---")
    if end == -1:
        return None
    block = rest[:end]
    try:
        doc: object = yaml.safe_load(block)
    except (yaml.YAMLError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _str_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    out: list[str] = []
    for item in value:
        if isinstance(item, str) and item:
            out.append(item)
    return tuple(out)


def _selector(value: object) -> LaneSelector | None:
    if not isinstance(value, dict):
        return None
    classes = _str_tuple(value.get("vuln_classes"))
    if not classes:
        return None
    return LaneSelector(
        vuln_classes=classes,
        require_param=bool(value.get("require_param", False)),
        require_path=bool(value.get("require_path", False)),
        require_config=bool(value.get("require_config", False)),
        param_hints=_str_tuple(value.get("param_hints")),
        tags=_str_tuple(value.get("tags")),
    )


def _lane_from_frontmatter(front: dict[str, Any], skill_path: str) -> Lane | None:
    """Build a :class:`Lane` from a validated frontmatter mapping, else ``None`` (ignored)."""
    if front.get("benign") is not True:  # invariant: a non-benign lane is refused
        return None
    name = _str(front.get("name"))
    wstg_id = _str(front.get("wstg_id"))
    category = _str(front.get("category"))
    ref = _str(front.get("owasp_wstg_ref"))
    severity = _str(front.get("severity"))
    signal = front.get("signal")
    scope = front.get("scope")
    cwe = _str_tuple(front.get("cwe"))
    selector = _selector(front.get("lead_selector"))
    if name is None or wstg_id is None or category is None or ref is None:
        return None
    if severity not in _SEVERITIES:
        return None
    if not isinstance(signal, str) or signal not in SIGNALS:
        return None
    if not isinstance(scope, str) or scope not in LANE_SCOPES:
        return None
    if not cwe or selector is None:
        return None
    budget = front.get("budget_tokens")
    if type(budget) is not int or budget <= 0:  # a bool is not a budget
        return None
    model = front.get("model")
    if model is not None and not (isinstance(model, str) and model):
        return None
    return Lane(
        name=name,
        wstg_id=wstg_id,
        category=category,
        cwe=cwe,
        owasp_wstg_ref=ref,
        tags=_str_tuple(front.get("tags")),
        signal=_signal(signal),
        scope=_scope(scope),
        lead_selector=selector,
        prerequisites=_str_tuple(front.get("prerequisites")),
        chains_with=_str_tuple(front.get("chains_with")),
        severity=severity,
        benign=True,
        model=model,
        skill_path=skill_path,
        budget_tokens=budget,
    )


def _signal(value: str) -> Signal:
    # Validated against SIGNALS by the caller; this narrows the type for mypy.
    assert value in SIGNALS
    return value  # type: ignore[return-value]


def _scope(value: str) -> LaneScope:
    assert value in LANE_SCOPES
    return value  # type: ignore[return-value]


def _manifest_paths(lanes_root: Path) -> list[str] | None:
    """The ``path`` of each manifest entry (relative to ``skills/``), fail-closed.

    Mirrors ``context.load_manifest``: a missing / oversize / invalid manifest yields ``None``
    (no lane), a malformed entry is skipped.
    """
    text = _read_bounded(lanes_root / LANES_MANIFEST, MAX_MANIFEST_BYTES)
    if text is None:
        return None
    try:
        doc: object = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, list):
        return None
    paths: list[str] = []
    for entry in doc:
        if not isinstance(entry, dict):
            continue
        path = _str(entry.get("path"))
        if path is not None:
            paths.append(path)
    return paths


def load_lane_registry(lanes_root: Path) -> list[Lane]:
    """Load every valid lane under ``lanes_root`` (= ``skills/lanes``), ordered by ``wstg_id``.

    ``_lanes_manifest.json`` lists the lanes (headers only); the full :class:`Lane` comes from
    each ``SKILL.md`` frontmatter, which is authoritative. Fail-closed and bounded: any defect
    in one lane drops ONLY that lane, never raises. ``skills_root = lanes_root.parent``.
    """
    paths = _manifest_paths(lanes_root)
    if not paths:
        return []
    skills_root = lanes_root.parent
    lanes: list[Lane] = []
    seen: set[str] = set()
    for rel in paths:
        skill_file = (skills_root / rel).resolve()
        try:
            skill_file.relative_to(skills_root.resolve())  # no path escape
        except ValueError:
            continue
        text = _read_bounded(skill_file, MAX_SKILL_BYTES)
        if text is None:
            continue
        front = _frontmatter(text)
        if front is None:
            continue
        lane = _lane_from_frontmatter(front, rel)
        if lane is None or lane.wstg_id in seen:
            continue
        seen.add(lane.wstg_id)
        lanes.append(lane)
    return sorted(lanes, key=lambda lane: lane.wstg_id)


def lane_by_wstg(registry: Sequence[Lane], wstg_id: str) -> Lane | None:
    """The lane whose ``wstg_id`` matches, or ``None``."""
    for lane in registry:
        if lane.wstg_id == wstg_id:
            return lane
    return None


def load_lane_skill_md(skills_root: Path, lane: Lane) -> str:
    """The BODY (methodology) of ONE lane's ``SKILL.md``, read via its ``skill_path``.

    This is injected ONLY for the active lane (progressive disclosure, PLAN §BH85.4) — never a
    global view, never another lane's SKILL. ``""`` on any defect (fail-closed, bounded).
    """
    text = _read_bounded((skills_root / lane.skill_path), MAX_SKILL_BYTES)
    return "" if text is None else text.strip()
