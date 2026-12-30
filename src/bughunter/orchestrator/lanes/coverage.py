"""The WSTG coverage index (PLAN §BH85.5/§BH85.8, I1139).

Honesty, not completeness: the report enumerates the FULL WSTG 4.2 taxonomy (12 categories)
and states, per item, whether it was ``tested`` (and by which lane), is ``not-applicable``
(bughunter has no provable lane / no applicable surface this run), or is ``out-of-scope``. The
point is to say plainly what bughunter does NOT test.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from .schema import Lane


@dataclass(frozen=True)
class WstgCategory:
    id: str
    title: str


# The 12 OWASP WSTG 4.2 categories (GELÉES, PLAN §BH85.8).
WSTG_CATEGORIES: tuple[WstgCategory, ...] = (
    WstgCategory("INFO", "Information Gathering"),
    WstgCategory("CONF", "Configuration and Deployment Management"),
    WstgCategory("IDNT", "Identity Management"),
    WstgCategory("ATHN", "Authentication"),
    WstgCategory("ATHZ", "Authorization"),
    WstgCategory("SESS", "Session Management"),
    WstgCategory("INPV", "Input Validation"),
    WstgCategory("ERRH", "Error Handling"),
    WstgCategory("CRYP", "Cryptography"),
    WstgCategory("BUSL", "Business Logic"),
    WstgCategory("CLNT", "Client-side"),
    WstgCategory("APIT", "API Testing"),
)

CoverageStatus = Literal["tested", "not-applicable", "out-of-scope"]


@dataclass(frozen=True)
class CoverageItem:
    wstg_id: str
    category: str
    status: CoverageStatus
    lane: str | None  # the lane that covers the item, else None


def wstg_coverage(lanes: Sequence[Lane], dispatched: Sequence[str]) -> list[CoverageItem]:
    """Enumerate the FULL 12-category taxonomy with a status per item (PLAN §BH85.5).

    An item is ``tested`` iff a DISPATCHED lane (``dispatched`` = the wstg_ids actually
    dispatched) covers it; a known-but-not-dispatched lane is ``not-applicable`` (no applicable
    surface this run); a category with no lane at all gets a single ``not-applicable`` placeholder
    (bughunter has no provable lane for that class). Ordered by category (taxonomy order) then
    ``wstg_id``.
    """
    done = set(dispatched)
    order = {cat.id: index for index, cat in enumerate(WSTG_CATEGORIES)}
    items: list[CoverageItem] = []
    categories_with_lanes: set[str] = set()
    for lane in lanes:
        categories_with_lanes.add(lane.category)
        tested = lane.wstg_id in done
        items.append(
            CoverageItem(
                wstg_id=lane.wstg_id,
                category=lane.category,
                status="tested" if tested else "not-applicable",
                lane=lane.name if tested else None,
            )
        )
    for category in WSTG_CATEGORIES:
        if category.id not in categories_with_lanes:
            items.append(
                CoverageItem(
                    wstg_id=f"WSTG-{category.id}-*",
                    category=category.id,
                    status="not-applicable",
                    lane=None,
                )
            )
    return sorted(items, key=lambda item: (order.get(item.category, len(order)), item.wstg_id))


_STATUS_LABEL: dict[CoverageStatus, str] = {
    "tested": "tested",
    "not-applicable": "not applicable (no provable lane / no applicable surface)",
    "out-of-scope": "out of scope",
}


def render_coverage(items: Sequence[CoverageItem]) -> str:
    """A markdown block for the report (PLAN §BH85.5). Explicitly names what is NOT tested."""
    titles = {cat.id: cat.title for cat in WSTG_CATEGORIES}
    tested = sum(1 for item in items if item.status == "tested")
    lines = [
        "## WSTG coverage index",
        "",
        f"OWASP WSTG 4.2 — {len(WSTG_CATEGORIES)} categories; {tested} item(s) tested this run. "
        "Everything else is listed as not tested, on purpose.",
        "",
        "| WSTG | category | status | lane |",
        "|---|---|---|---|",
    ]
    for item in items:
        category = f"{item.category} ({titles.get(item.category, item.category)})"
        lane = item.lane or "-"
        lines.append(f"| {item.wstg_id} | {category} | {_STATUS_LABEL[item.status]} | {lane} |")
    return "\n".join(lines) + "\n"
