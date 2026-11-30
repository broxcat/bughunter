"""Read-only operation allowlist — FAIL CLOSED (PLAN §S3.4). Pure: no I/O.

Three independent layers keep every active Burp tool (send/repeater/intruder/scan/
Collaborator/options/intercept/editor/task engine/WebSocket send …) unreachable:

1. **allowlist** — only a LOGICAL :data:`ReadOp` of :data:`ENABLED_OPS` can ever be resolved
   to a server tool name, and only to a name of its frozen read-only shape
   (:data:`READ_SHAPES`, :func:`read_shape_ok`); nothing else is callable;
2. **denylist** — :data:`DENY_PATTERNS`, independent of the config, refuses a name at config
   load (``tools:``), at resolution and
3. again in ``BurpMcpClient._call_tool`` immediately before any ``tools/call`` is sent.

Server annotations (``readOnlyHint`` …) are NOT a source of trust and are never read.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:  # pragma: no cover - typing only (config imports this module)
    from .config import BurpMcpConfig

__all__ = [
    "COMPACT_DENY_PATTERNS",
    "DEFAULT_TOOL_NAMES",
    "DENY_PATTERNS",
    "ENABLED_OPS",
    "READ_OPS",
    "READ_SHAPES",
    "ReadOp",
    "compact_tool_name",
    "deny_match",
    "normalize_tool_name",
    "read_shape_ok",
    "resolve_tools",
]

ReadOp = Literal["proxy_history", "scanner_issues", "organizer_items"]
READ_OPS: tuple[ReadOp, ...] = ("proxy_history", "scanner_issues", "organizer_items")
# FIGÉ v1.17 (Q3): proxy HTTP history ONLY. Any other op = a new increment of the PLAN.
ENABLED_OPS: frozenset[ReadOp] = frozenset({"proxy_history"})
# ALL À CONFIRMER (PLAN §S3.0 B2) — pinned in v1.17.1 from `burp doctor`; overridable by the
# config ``tools:`` section for the ENABLED ops only.
DEFAULT_TOOL_NAMES: Mapping[ReadOp, str] = MappingProxyType({
    "proxy_history": "get_proxy_http_history",
    "scanner_issues": "get_scanner_issues",  # Burp Professional only
    "organizer_items": "get_organizer_items",
})

# Net independent of the config (§S3.4), matched on THREE forms of a name (deny_match):
#   raw  = name.lower();  norm = normalize_tool_name(name) (``send_http1_request``);
#   compact = every non-[a-z0-9] removed (``sendhttp1request``) — no separator trick works.
_ACTION_VERBS = r"send|create|set|generate|start|run|delete|update|edit|output|import"
DENY_PATTERNS: tuple[re.Pattern[str], ...] = (
    # PLAN prefixes, on raw/norm
    re.compile(rf"^(?:{_ACTION_VERBS})_"),
    # PLAN substrings, on raw/norm
    re.compile(
        r"repeater|intruder|collaborator|intercept|editor|task_execution|crawl|audit|"
        r"options|websocket_send|config"
    ),
    # PLAN ``_scan|scan_`` restored without hitting ``get_scanner_issues`` (pinned as passing)
    re.compile(r"scan_|_scan(?!ner)"),
    # an action verb as a WORD anywhere (``burp_send_http1_request``)
    re.compile(rf"(?:^|_)(?:{_ACTION_VERBS})(?:_|$)"),
)
COMPACT_DENY_PATTERNS: tuple[re.Pattern[str], ...] = (
    # an action verb at the START of the compact name (``sendhttp1request``)
    re.compile(rf"^(?:{_ACTION_VERBS})"),
    # active-tool vocabulary anywhere in the compact name
    re.compile(
        r"repeater|intruder|collaborator|intercept|editor|taskexecution|crawl|audit|options|"
        r"config|send|request|http1|http2|websocket|encode|decode"
    ),
    # ``scan`` anywhere except as ``scanner`` (``activescan``, ``scanurl``)
    re.compile(r"scan(?!ner)"),
)

# POSITIVE layer-1 rule (FROZEN): an enabled op's tool name must ALSO fullmatch its read-only
# shape — a CLOSED vocabulary (a read verb, optional qualifiers, ending in ``history``), since
# no denylist can cover every synonym (replay, fuzz, clear, exec …) — and not be denied.
# Refused otherwise at config load, at resolution and in ``BurpMcpClient._call_tool``. Only
# ``proxy_history`` has a shape (Q3). ``get_proxy_http_history_regex`` is refused on purpose:
# it is unusable without its regex argument, which the client never sends.
READ_SHAPES: Mapping[ReadOp, re.Pattern[str]] = MappingProxyType({
    "proxy_history": re.compile(
        r"(?:get|list|read|fetch)_(?:(?:proxy|http|https|web|all)_)*history"),
})

_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def normalize_tool_name(name: str) -> str:
    """``SendHttp1Request`` / ``send-http1-request`` / ``SEND_HTTP1_REQUEST`` ->
    ``send_http1_request`` (camelCase split, lower case, every other run of characters
    collapsed to one ``_``, outer ``_`` stripped)."""
    snake = _CAMEL.sub(r"\1_\2", name).lower()
    return _NON_ALNUM.sub("_", snake).strip("_")


def compact_tool_name(name: str) -> str:
    """``Send-HTTP1_request`` -> ``sendhttp1request`` (lower case, only ``[a-z0-9]`` kept)."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def deny_match(name: str) -> bool:
    """True when ``name`` names an active / mutating / config tool (never callable).

    Checked on the lower-cased raw name, its normalised form and its compact form, so neither
    case, separators, their absence nor a prefix (``burp_send_…``) slips past a pattern."""
    forms = {name.lower(), normalize_tool_name(name)}
    compact = compact_tool_name(name)
    return (any(p.search(form) for p in DENY_PATTERNS for form in forms)
            or any(p.search(compact) for p in COMPACT_DENY_PATTERNS))


def read_shape_ok(op: str, name: str) -> bool:
    """The POSITIVE rule alone: ``op`` is ENABLED and ``name`` fullmatches its frozen read
    shape. Every layer checks it AND, independently, ``not deny_match(name)``."""
    shape = READ_SHAPES.get(op) if op in ENABLED_OPS else None
    return shape is not None and shape.fullmatch(name) is not None


def resolve_tools(
    config: BurpMcpConfig, advertised: Collection[str]
) -> tuple[dict[ReadOp, str], tuple[ReadOp, ...]]:
    """(resolved, unavailable) for the ENABLED ops, in :data:`READ_OPS` order.

    An op resolves iff it is in :data:`ENABLED_OPS`, its name (``config.tools`` else the
    default) fullmatches its :data:`READ_SHAPES` shape, is not denied and the server advertised
    exactly that name; an enabled op that
    does not resolve is *unavailable* (never called). A non-enabled op is neither."""
    names = set(advertised)
    resolved: dict[ReadOp, str] = {}
    unavailable: list[ReadOp] = []
    for op in READ_OPS:
        if op not in ENABLED_OPS:
            continue
        name = config.tools.get(op, DEFAULT_TOOL_NAMES[op])
        if read_shape_ok(op, name) and not deny_match(name) and name in names:
            resolved[op] = name
        else:
            unavailable.append(op)
    return resolved, tuple(unavailable)
