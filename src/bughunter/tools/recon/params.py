"""Parameter NAMES of discovered endpoints (PLAN §S10-PD.2).

Pure and deterministic: no I/O, no scope guard, no network, no model. An item is exactly
``{"name", "in", "source"}``; a VALUE is never extracted nor stored — query values are thrown
away the moment a query string is split. :func:`merge_params` is the single fusion rule:
invalid items dropped, one item per ``(name, in)`` keeping the most specific provenance
(lowest index in :data:`PARAM_SOURCES`), sorted ``(in, name)``, capped after the sort — so its
output never depends on the order of its input.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Final, TypedDict
from urllib.parse import parse_qsl, urlsplit

# "in" is a Python keyword => the functional TypedDict form.
ParamItem = TypedDict("ParamItem", {"name": str, "in": str, "source": str})


class DiscoveredEndpoint(TypedDict):
    url: str
    method: str
    params: list[ParamItem]


PARAM_LOCATIONS: Final = ("body", "form", "path", "query")
# PRIORITY ORDER: on a (name, in) collision the source with the LOWEST index wins.
# "js-extract" (S17, passive extraction from the in-scope .js bodies) comes after every
# pre-existing recon provenance, so pre-S17 fusions are byte-identical (hyp. 734), and wins
# over "burp" (S11, Burp proxy history), which stays LAST (I346).
PARAM_SOURCES: Final = ("katana-js", "form", "url-query", "path-id", "openapi", "js-extract",
                        "burp")
# Sources produced by discovery; everything else (no source, "path-id", …) is configuration.
DISCOVERY_SOURCES: Final = frozenset({"katana-js", "form", "url-query", "openapi", "burp",
                                      "js-extract"})
PARAM_NAME_RE: Final = re.compile(r"[A-Za-z0-9_.:$\[\]-]{1,64}")  # fullmatch only
MAX_PARAMS_PER_ENDPOINT: Final = 50

_TEMPLATE_MARKERS: Final = frozenset("{}`<>\"'")


def valid_param_name(name: object) -> bool:
    """A ``str`` fullmatching :data:`PARAM_NAME_RE` (ASCII, 1..64 chars)."""
    return isinstance(name, str) and PARAM_NAME_RE.fullmatch(name) is not None


def make_param(name: object, where: str, source: str) -> ParamItem | None:
    """A NEW ``{"name", "in", "source"}`` dict, or None unless the name is valid, ``where`` is
    in :data:`PARAM_LOCATIONS` and ``source`` in :data:`PARAM_SOURCES`."""
    if not isinstance(name, str) or not valid_param_name(name):
        return None
    if not isinstance(where, str) or where not in PARAM_LOCATIONS:
        return None
    if not isinstance(source, str) or source not in PARAM_SOURCES:
        return None
    return {"name": name, "in": where, "source": source}


def path_id_param() -> ParamItem:
    """The legacy numeric/UUID path segment item, a new dict on every call."""
    return {"name": "id", "in": "path", "source": "path-id"}


def query_params(url: str, source: str) -> list[ParamItem]:
    """The query-string NAMES of ``url`` (``in: "query"``), merged; values are discarded.

    Same decoding as the lead router (``parse_qsl(..., keep_blank_values=True)``) so both
    sides see the same names. A ``ValueError`` while splitting => ``[]``."""
    try:
        names = [name for name, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    except ValueError:
        return []
    return merge_params({"name": name, "in": "query", "source": source} for name in names)


def merge_params(items: Iterable[Mapping[str, object]]) -> list[ParamItem]:
    """(1) drop every item :func:`make_param` would refuse (extra keys ignored); (2) one item
    per ``(name, in)``, keeping the source of MINIMAL index in :data:`PARAM_SOURCES`;
    (3) sort by ``(in, name)``; (4) keep the first :data:`MAX_PARAMS_PER_ENDPOINT`. New dicts;
    the output is independent of the input order."""
    best: dict[tuple[str, str], int] = {}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        where, source = item.get("in"), item.get("source")
        if not isinstance(where, str) or not isinstance(source, str):
            continue
        param = make_param(item.get("name"), where, source)
        if param is None:
            continue
        key = (param["name"], param["in"])
        rank = PARAM_SOURCES.index(param["source"])
        if key not in best or rank < best[key]:
            best[key] = rank
    ordered = sorted(best, key=lambda k: (k[1], k[0]))[:MAX_PARAMS_PER_ENDPOINT]
    return [{"name": name, "in": where, "source": PARAM_SOURCES[best[(name, where)]]}
            for name, where in ordered]


def config_params(params: object) -> list[dict[str, Any]]:
    """The items of a ``params`` list that are NOT discovery output (their ``source`` is not
    in :data:`DISCOVERY_SOURCES`), order and objects preserved; ``[]`` for a non-list."""
    if not isinstance(params, list):
        return []
    kept: list[dict[str, Any]] = []
    for item in params:
        if not isinstance(item, dict):
            continue
        source = item.get("source")
        if isinstance(source, str) and source in DISCOVERY_SOURCES:
            continue
        kept.append(item)
    return kept


def has_template_markers(url: str) -> bool:
    """True iff ``url`` holds one of ``{ } ` < > " '`` (an unexpanded JS template, a quoted
    fragment, markup): such a string is not a real URL to persist."""
    return any(ch in _TEMPLATE_MARKERS for ch in url)
