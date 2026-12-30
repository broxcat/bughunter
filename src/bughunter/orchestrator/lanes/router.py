"""Route a lead to its applicable lanes (PLAN §BH85.5). PURE: no I/O, no clock, no model.

``resolve`` returns the lanes whose ``lead_selector`` MATCHES the lead AND whose signal is
PROVABLE in this context. The provability gate is the anti-noise guarantee: a lane whose
signal bughunter cannot prove is NEVER routed, even if its selector matches (e.g. the IDOR
config-vertical lane is refused when no id_map is configured). A lead may touch several lanes;
the result is deterministically ordered by ``wstg_id``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Protocol

from .schema import Lane, LaneLead


def matches(lane: Lane, lead: LaneLead) -> bool:
    """Whether ``lead`` fits ``lane``'s selector (PURE). The primary gate is the vuln class;
    ``require_param`` / ``require_path`` are hard shape gates; ``param_hints`` and ``tags`` are
    ADDITIVE signals and never exclude a lead on their own (PLAN §BH85.4)."""
    selector = lane.lead_selector
    if lead.vuln_class not in selector.vuln_classes:
        return False
    if selector.require_param and lead.param is None:
        return False
    return not (selector.require_path and lead.path is None)


class Provability(Protocol):
    """Is a lane's signal provable by bughunter in the current context?"""

    def __call__(self, lane: Lane) -> bool: ...


def build_provability(
    *, has_param_probe: Callable[[str], bool], configured: frozenset[str]
) -> Provability:
    """Build the provability gate (PLAN §BH85.5).

    ``in-band``: provable iff an inert probe exists for the lane's class (``has_param_probe``).
    ``config-driven``: provable iff the required config is present (``lane.name`` or
    ``lane.category`` ∈ ``configured`` — e.g. the idor id_map from accounts.json), so AUTHZ-04 is
    routed ONLY when the id_map exists. ``passive``: provable (an in-band observation).
    """

    def provable(lane: Lane) -> bool:
        if lane.scope == "in-band":
            classes = lane.lead_selector.vuln_classes or (lane.name,)
            return any(has_param_probe(cls) for cls in classes)
        if lane.scope == "config-driven":
            return lane.name in configured or lane.category in configured
        return True  # passive

    return provable


def resolve(
    lead: LaneLead, lanes: Sequence[Lane], *, provable: Callable[[Lane], bool]
) -> list[Lane]:
    """The lanes a lead routes to: selector MATCH and ``provable`` (PLAN §BH85.5). PURE.

    Deterministically ordered by ``wstg_id``. The provability gate wins over a bare match:
    a matched-but-unprovable lane is dropped (anti-noise).
    """
    out = [lane for lane in lanes if matches(lane, lead) and provable(lane)]
    return sorted(out, key=lambda lane: lane.wstg_id)


# --- lead normalisation (PURE; leads.json stays @1, untouched) --------------------------------


def normalize_lead(entry: Mapping[str, object]) -> LaneLead | None:
    """Normalise one raw ``leads.json`` entry to a :class:`LaneLead`, or ``None`` if unusable.

    Mirrors the projection of ``autohunt.eligible_leads`` without its family mapping: a lead
    needs a ``target`` dict with a host and a string ``vuln_class``. PURE — it never reads a
    file and never mutates the entry.
    """
    vuln_class = entry.get("vuln_class")
    if not isinstance(vuln_class, str) or not vuln_class:
        return None
    target = entry.get("target")
    if not isinstance(target, dict):
        return None
    host = target.get("host")
    if not isinstance(host, str) or not host:
        return None
    path = target.get("path")
    param = target.get("param")
    signal = entry.get("signal")
    endpoint_ids = entry.get("endpoint_ids")
    ids: tuple[str, ...] = ()
    if isinstance(endpoint_ids, list):
        ids = tuple(i for i in endpoint_ids if isinstance(i, str) and i)
    tags = entry.get("tags")
    lead_tags: tuple[str, ...] = ()
    if isinstance(tags, list):
        lead_tags = tuple(t for t in tags if isinstance(t, str) and t)
    return LaneLead(
        host=host,
        path=path if isinstance(path, str) and path else None,
        param=param if isinstance(param, str) and param else None,
        vuln_class=vuln_class,
        signal=signal if isinstance(signal, str) else "",
        tags=lead_tags,
        endpoint_ids=ids,
    )


def normalize_leads(raw: Sequence[Mapping[str, object]]) -> list[LaneLead]:
    """Normalise a raw leads list to the usable :class:`LaneLead` set (order preserved)."""
    out: list[LaneLead] = []
    for entry in raw:
        lead = normalize_lead(entry)
        if lead is not None:
            out.append(lead)
    return out
