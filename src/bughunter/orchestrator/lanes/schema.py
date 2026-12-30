"""Frozen dataclasses + Literals for the WSTG lane architecture (PLAN §BH85.5).

A *lane* is one WSTG vulnerability class with its own methodology (``SKILL.md``) and its own
PROVABLE signal. Everything here is pure data: no I/O, no clock, no model. The schema is
model-agnostic by construction — ``Lane.model`` is a routing tier/phase name (or ``None``),
never a hard-coded model name.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

# The six signals bughunter knows how to PROVE in band (or config-driven / passive).
Signal = Literal[
    "marker_raw_reflection",
    "boolean_differential",
    "timing_differential",
    "operator_differential",
    "config_vertical",
    "passive_observation",
]
SIGNALS: frozenset[str] = frozenset(
    {
        "marker_raw_reflection",
        "boolean_differential",
        "timing_differential",
        "operator_differential",
        "config_vertical",
        "passive_observation",
    }
)

LaneScope = Literal["in-band", "config-driven", "passive"]
LANE_SCOPES: frozenset[str] = frozenset({"in-band", "config-driven", "passive"})


@dataclass(frozen=True)
class LaneSelector:
    """How a lead is recognised for a lane (PLAN §BH85.5). ``param_hints``/``tags`` are
    ADDITIVE signals — they raise confidence, they never gate the match on their own."""

    vuln_classes: tuple[str, ...]
    require_param: bool = False
    require_path: bool = False
    require_config: bool = False
    param_hints: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Lane:
    """One WSTG lane, loaded from a ``SKILL.md`` frontmatter (PLAN §BH85.4/§BH85.5)."""

    name: str
    wstg_id: str
    category: str
    cwe: tuple[str, ...]
    owasp_wstg_ref: str
    tags: tuple[str, ...]
    signal: Signal
    scope: LaneScope
    lead_selector: LaneSelector
    prerequisites: tuple[str, ...]
    chains_with: tuple[str, ...]
    severity: str
    benign: bool
    model: str | None
    skill_path: str
    budget_tokens: int


@dataclass(frozen=True)
class LaneLead:
    """A normalised ``leads.json`` entry (or a config-driven point) for the router.

    A fine normalisation of ONE raw lead — ``leads.json`` itself stays ``@1`` and untouched
    (PLAN §BH85.11, hyp. 1497).
    """

    host: str
    path: str | None
    param: str | None
    vuln_class: str
    signal: str
    tags: tuple[str, ...] = field(default_factory=tuple)
    endpoint_ids: tuple[str, ...] = field(default_factory=tuple)
