"""WSTG lane architecture (PLAN §BH85): router + dispatcher + filtered-context specialists.

A BETA layer behind ``BUGHUNTER_LANES_BETA``: OFF (default) leaves the existing hunt strictly
unchanged. ON routes each lead to the lanes whose signal bughunter can PROVE, dispatches a
per-lane specialist that sees ONLY its own filtered context, and reports a full WSTG coverage
index.
"""

from __future__ import annotations

from .coverage import (
    WSTG_CATEGORIES,
    CoverageItem,
    WstgCategory,
    render_coverage,
    wstg_coverage,
)
from .dispatcher import DispatchResult, LaneDispatch, RunSpecialist, dispatch_lanes
from .registry import (
    LANES_MANIFEST,
    lane_by_wstg,
    load_lane_registry,
    load_lane_skill_md,
)
from .router import (
    Provability,
    build_provability,
    matches,
    normalize_lead,
    normalize_leads,
    resolve,
)
from .schema import Lane, LaneLead, LaneScope, LaneSelector, Signal
from .specialist import build_lane_task

__all__ = [
    "LANES_MANIFEST",
    "WSTG_CATEGORIES",
    "CoverageItem",
    "DispatchResult",
    "Lane",
    "LaneDispatch",
    "LaneLead",
    "LaneScope",
    "LaneSelector",
    "Provability",
    "RunSpecialist",
    "Signal",
    "WstgCategory",
    "build_lane_task",
    "build_provability",
    "dispatch_lanes",
    "lane_by_wstg",
    "load_lane_registry",
    "load_lane_skill_md",
    "matches",
    "normalize_lead",
    "normalize_leads",
    "render_coverage",
    "resolve",
    "wstg_coverage",
]
