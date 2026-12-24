"""Deterministic surface-to-class routing of the hunt notebook: candidate leads (PLAN §S10-C2).

The rules of ``skills/vuln/_class_map.json`` are evaluated on the recon ALREADY captured
(``assets.json`` @1|@2 and ``endpoints.jsonl``); every target is re-checked against
``scope.json`` and dropped when it is not provably in scope (fail closed). No request, no
clock, no model: :func:`load_table` is the ONE read of this module, everything else is pure.
A candidate lead is not a finding and selects nothing (the table stays advisory). No class
name nor rule id is written here: they all come from the table.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import parse_qsl, urlsplit

from bughunter.memory import Endpoint
from bughunter.security.scope import Scope, is_excluded, is_port_excluded

from .markers import cell
from .scoring import endpoint_usable, usable_assets

TABLE_FILE: Final = "_class_map.json"
MAX_TABLE_BYTES: Final = 262_144
MAX_PATTERN_CHARS: Final = 200
LEADS_FILE: Final = "leads.json"
LEADS_SCHEMA: Final = "bughunter/leads@1"
MAX_ENDPOINT_IDS: Final = 5
MAX_LEAD_ROWS: Final = 50
STATES: Final = ("ok", "no_scope", "no_table")
SOURCE_ENDPOINTS: Final = "endpoints.jsonl"
SOURCE_ASSETS: Final = "assets.json"

# signal kind -> (target granularity, confidence). The confidence here is the kind's DEFAULT: a
# granularity label of the signal (a parameter names a precise point, a header / tech / CNAME
# only a host), overridable per rule via an optional rule `confidence`. It stays a discrete
# label, NEVER a numeric score (§S10-A.6(4)).
KIND_TARGET: Final[Mapping[str, tuple[str, str]]] = {
    "param_name": ("param", "high"),
    "path": ("endpoint", "medium"),
    "request_content_type": ("endpoint", "medium"),
    "response_content_type": ("endpoint", "medium"),
    "response_header": ("host", "low"),
    "tech": ("host", "low"),
    "dns_cname": ("host", "low"),
}
CONFIDENCE_RANK: Final = {"high": 0, "medium": 1, "low": 2}

HEADING: Final = "## Candidate leads (generated)"
INTRO: Final = ("> Candidates routed by code from recon signals only: not findings, nothing was "
                "sent. Each target was re-checked against scope.json; full list: leads.json.")
TEXT_NO_SCOPE: Final = "scope.json is absent or invalid: no candidate lead (fail closed)."
NOTE_NO_SCOPE: Final = "leads: scope.json absent or invalid: no candidate lead (fail closed)"
TABLE_HEADER: Final = ("| # | confidence | host | path | param | classes (signals) |",
                       "|---|---|---|---|---|---|")

_TOKEN: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_HEADER_KIND: Final = "response_header"
_RULE_KEYS: Final = frozenset({"id", "kind", "pattern", "classes"})
_HEADER_RULE_KEYS: Final = _RULE_KEYS | {"header"}

# (host, path, param, vuln_class, signal)
_Key = tuple[str, str | None, str | None, str, str]


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    header: str | None
    rx: re.Pattern[str]
    classes: tuple[str, ...]
    confidence: str | None


@dataclass(frozen=True)
class RouteTable:
    rules: tuple[Rule, ...]
    produced: Mapping[str, bool]


@dataclass(frozen=True)
class CandidateLead:
    """A candidate (target, class) routed from a recon signal: NOT a finding."""

    host: str
    path: str | None
    param: str | None
    vuln_class: str
    signal: str
    source: str
    confidence: str
    endpoint_ids: tuple[str, ...]


@dataclass(frozen=True)
class LeadsReport:
    state: str
    leads: tuple[CandidateLead, ...]
    dropped_out_of_scope: int
    notes: tuple[str, ...]
    reason: str | None
    # S18: the hosts of the dropped keys minus the explicit exclusions (sorted, unique); only
    # carried to the caller, never written by this module (leads.json / hunt.md unchanged).
    ambiguous_hosts: tuple[str, ...] = ()


# --- the table (the ONE read) ----------------------------------------------------------------

def load_table(vuln_root: Path) -> RouteTable | str:
    """The surface table of ``vuln_root``, or the reason it is not used: ``"absent"``,
    ``"unreadable"`` or ``"invalid"`` (refused WHOLE at its first defect, never partially)."""
    try:
        raw = (vuln_root / TABLE_FILE).read_bytes()
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"
    if len(raw) > MAX_TABLE_BYTES:
        return "invalid"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "unreadable"
    try:
        doc: object = json.loads(text)
    except (ValueError, RecursionError):
        return "invalid"
    table = _parse_table(doc)
    return "invalid" if table is None else table


def _is_token(value: object) -> bool:
    return isinstance(value, str) and _TOKEN.fullmatch(value) is not None


def _parse_table(doc: object) -> RouteTable | None:
    if not isinstance(doc, dict):
        return None
    schema = doc.get("schema")
    if type(schema) is not int or schema != 1:  # a bool is not a schema
        return None
    kinds = doc.get("signal_kinds")
    if not isinstance(kinds, dict):
        return None
    produced: dict[str, bool] = {}
    for name, spec in kinds.items():
        if not isinstance(spec, dict) or not isinstance(spec.get("produced"), bool):
            return None
        produced[str(name)] = spec["produced"]
    raw_rules = doc.get("rules")
    if not isinstance(raw_rules, list):
        return None
    rules: list[Rule] = []
    for raw in raw_rules:
        rule = _parse_rule(raw, produced)
        if rule is None or any(r.id == rule.id for r in rules):
            return None
        rules.append(rule)
    return RouteTable(rules=tuple(rules), produced=produced)


def _parse_rule(raw: object, kinds: Mapping[str, bool]) -> Rule | None:
    if not isinstance(raw, dict):
        return None
    kind = raw.get("kind")
    if not isinstance(kind, str) or kind not in kinds or kind not in KIND_TARGET:
        return None
    is_header = kind == _HEADER_KIND
    base = _HEADER_RULE_KEYS if is_header else _RULE_KEYS
    if not (base <= set(raw) and set(raw) - base <= {"confidence"}):
        return None
    conf = raw.get("confidence")
    if "confidence" in raw and (not isinstance(conf, str) or conf not in CONFIDENCE_RANK):
        return None
    rid, header, pattern, classes = raw["id"], raw.get("header"), raw["pattern"], raw["classes"]
    if not _is_token(rid) or (is_header and not _is_token(header)):
        return None
    if not isinstance(classes, list) or not classes or not all(map(_is_token, classes)):
        return None
    if not isinstance(pattern, str) or not 1 <= len(pattern) <= MAX_PATTERN_CHARS:
        return None
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except (re.error, OverflowError, RecursionError, ValueError):
        return None
    if rx.search("") is not None:  # a rule firing on an empty value would route everything
        return None
    return Rule(id=str(rid), kind=kind, header=str(header) if is_header else None, rx=rx,
                classes=tuple(str(c) for c in classes), confidence=raw.get("confidence"))


# --- scope (fail closed) ---------------------------------------------------------------------

def _url_in_scope(scope: Scope, url: str) -> bool:
    """Boolean mirror of the writer's asset-in-scope check: deny wins, then an asset must
    authorise the full URL."""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return False
    if (not host or is_excluded(host, scope.exclusions)
            or is_port_excluded(url, scope.exclusions)):
        return False
    return scope.allows_url(url)


def _host_ports_excluded(scope: Scope, host: str, urls: Sequence[str]) -> bool:
    """Whether EVERY port observed on ``host`` is excluded by a host:port rule (BH68). Judged:
    the ``urls`` read as being on ``host``; none => its two default roots."""
    shown = f"[{host}]" if ":" in host else host
    judged: list[str] = []
    for observed in urls:
        try:
            split = urlsplit(observed)
            _ = split.port  # an unreadable port raises: not an observation
        except ValueError:
            continue
        if split.hostname == host:
            judged.append(observed)
    return all(is_port_excluded(url, scope.exclusions)
               for url in judged or [f"https://{shown}/", f"http://{shown}/"])


def _host_in_scope(scope: Scope, host: str, urls: Sequence[str]) -> bool:
    """A host is targetable when its ``https://`` or ``http://`` root, or the root of one of
    the ``urls`` observed on it (non-standard port), is in scope. The observed path is dropped:
    a ``URL`` asset restricted to a path prefix does not authorise the whole host. A host only
    seen on ports excluded by a host:port rule is refused first (BH68)."""
    if _host_ports_excluded(scope, host, urls):
        return False
    shown = f"[{host}]" if ":" in host else host
    roots = [f"https://{shown}/", f"http://{shown}/"]
    for observed in urls:
        try:
            split = urlsplit(observed)
        except ValueError:
            continue
        # netloc AS IS, never rebuilt: credentials or a bad port stay visible and are refused
        roots.append(f"{split.scheme}://{split.netloc}/")
    for url in roots:
        try:
            bound = urlsplit(url).hostname == host
        except ValueError:
            bound = False
        if bound and _url_in_scope(scope, url):
            return True
    return False


# --- subjects --------------------------------------------------------------------------------

def _strs(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _endpoint_keys(rules: Sequence[Rule], scope: Scope,
                   ep: Endpoint) -> tuple[set[_Key], bool]:
    """The candidate keys of one endpoint record and whether the record is kept (bound to its
    URL and in scope)."""
    host = ep.host.lower()
    names: list[str] = []
    kept = False
    try:
        split = urlsplit(ep.url)
        names = [k for k, _ in parse_qsl(split.query, keep_blank_values=True)]
    except ValueError:
        pass
    else:
        host = split.hostname or host
        kept = (split.hostname == ep.host.lower() and (split.path or "/") == ep.path
                and _url_in_scope(scope, ep.url))
    params = ep.params if isinstance(ep.params, list) else []
    names += [p["name"] for p in params if isinstance(p, dict) and isinstance(p.get("name"), str)]
    ctype = (ep.content_type.split(";", 1)[0].strip().lower()
             if isinstance(ep.content_type, str) else "")
    values: dict[str, list[str]] = {
        "param_name": names,
        "path": [ep.path],
        "response_content_type": [ctype] if ctype else [],
    }
    keys: set[_Key] = set()
    for rule in rules:
        granularity = KIND_TARGET[rule.kind][0]
        if granularity == "host":
            continue
        hits: list[str | None] = [v for v in values.get(rule.kind, []) if rule.rx.search(v)]
        targets = hits if granularity == "param" else [None] if hits else []
        for param in targets:
            keys.update((host, ep.path, param, c, rule.id) for c in rule.classes)
    return keys, kept


def _host_subjects(
        assets_doc: object) -> dict[str, tuple[dict[str, list[str]], dict[str, str], list[str]]]:
    """host -> (values per kind, lower-cased headers, observed URLs); the first entry of a
    host wins."""
    if usable_assets(assets_doc) is None or not isinstance(assets_doc, dict):
        return {}
    out: dict[str, tuple[dict[str, list[str]], dict[str, str], list[str]]] = {}
    for entry in _entries(assets_doc.get("assets")):
        host = entry.get("host")
        if not isinstance(host, str) or not host or host.lower() in out:
            continue
        raw_headers = entry.get("headers")
        headers = ({k.lower(): v for k, v in raw_headers.items()
                    if isinstance(k, str) and isinstance(v, str)}
                   if isinstance(raw_headers, dict) else {})
        values = {"tech": _strs(entry.get("tech")), "dns_cname": _strs(entry.get("cname"))}
        out[host.lower()] = (values, headers, _strs(entry.get("urls")))
    return out


def _entries(value: object) -> list[dict[str, object]]:
    return [e for e in value if isinstance(e, dict)] if isinstance(value, list) else []


def _host_keys(rules: Sequence[Rule], host: str, values: Mapping[str, list[str]],
               headers: Mapping[str, str]) -> set[_Key]:
    keys: set[_Key] = set()
    for rule in rules:
        if KIND_TARGET[rule.kind][0] != "host":
            continue
        if rule.kind == _HEADER_KIND:
            value = headers.get(rule.header or "")
            seen = [] if value is None else [value]
        else:
            seen = values.get(rule.kind, [])
        if any(rule.rx.search(v) for v in seen):
            keys.update((host, None, None, c, rule.id) for c in rule.classes)
    return keys


# --- routing (PURE) --------------------------------------------------------------------------

def _order(lead: CandidateLead) -> tuple[str, str, str, str, str]:
    return (lead.host, lead.path or "", lead.param or "", lead.vuln_class, lead.signal)


def route_leads(table: RouteTable | str, scope: Scope | None, assets_doc: object,
                endpoints: Sequence[Endpoint]) -> LeadsReport:
    """Evaluate the table on the captured recon; every target re-checked against the scope.
    No I/O, no clock, no network."""
    if scope is None:
        return LeadsReport("no_scope", (), 0, (NOTE_NO_SCOPE,), None)
    if isinstance(table, str):
        return LeadsReport("no_table", (),
                           0, (f"leads: skills/vuln surface table {table}: no candidate lead",),
                           table)
    rules = tuple(r for r in table.rules if table.produced.get(r.kind) is True)
    rule_of = {r.id: r for r in rules}
    kept: dict[_Key, set[str]] = {}
    dropped: set[_Key] = set()
    unexplained: set[_Key] = set()  # dropped at least once for another reason than a port rule
    for ep in endpoints:
        if not endpoint_usable(ep):
            continue
        keys, in_scope = _endpoint_keys(rules, scope, ep)
        if not in_scope:
            dropped |= keys
            if not is_port_excluded(ep.url, scope.exclusions):
                unexplained |= keys
            continue
        for key in keys:
            ids = kept.setdefault(key, set())
            if isinstance(ep.id, str) and ep.id:
                ids.add(ep.id)
    for host, (values, headers, urls) in _host_subjects(assets_doc).items():
        keys = _host_keys(rules, host, values, headers)
        if not _host_in_scope(scope, host, urls):
            dropped |= keys
            if not _host_ports_excluded(scope, host, urls):
                unexplained |= keys
            continue
        for key in keys:
            kept.setdefault(key, set())
    leads: list[CandidateLead] = []
    for (host, path, param, vuln_class, signal), ids in kept.items():
        rule = rule_of[signal]
        granularity, default_conf = KIND_TARGET[rule.kind]
        confidence = rule.confidence or default_conf
        leads.append(CandidateLead(
            host=host, path=path, param=param, vuln_class=vuln_class, signal=signal,
            source=SOURCE_ASSETS if granularity == "host" else SOURCE_ENDPOINTS,
            confidence=confidence, endpoint_ids=tuple(sorted(ids)[:MAX_ENDPOINT_IDS])))
    gone = dropped - kept.keys()
    count = len(gone)
    notes = (f"leads: {count} candidate lead(s) dropped: target out of scope",) if count else ()
    ambiguous = tuple(sorted({host for host, *_ in gone & unexplained
                              if not is_excluded(host, scope.exclusions)}))
    return LeadsReport("ok", tuple(sorted(leads, key=_order)), count, notes, None, ambiguous)


# --- outputs (PURE) --------------------------------------------------------------------------

def leads_json(report: LeadsReport) -> str:
    """``leads.json`` (``bughunter/leads@1``): targets, classes and rule ids only — no observed
    value (header, tech, CNAME, query value) is ever copied."""
    doc = {
        "schema": LEADS_SCHEMA,
        "state": report.state,
        "dropped_out_of_scope": report.dropped_out_of_scope,
        "leads": [
            {"target": {"host": lead.host, "path": lead.path, "param": lead.param},
             "vuln_class": lead.vuln_class, "signal": lead.signal, "source": lead.source,
             "confidence": lead.confidence, "endpoint_ids": list(lead.endpoint_ids)}
            for lead in report.leads
        ],
    }
    return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def _rows(leads: Sequence[CandidateLead]) -> list[tuple[str, str, str | None, str | None, str]]:
    """One row per target (host, path, param): (confidence, host, path, param, classes)."""
    grouped: dict[tuple[str, str | None, str | None], dict[str, set[str]]] = {}
    rank: dict[tuple[str, str | None, str | None], int] = {}
    for lead in leads:
        target = (lead.host, lead.path, lead.param)
        grouped.setdefault(target, {}).setdefault(lead.vuln_class, set()).add(lead.signal)
        level = CONFIDENCE_RANK.get(lead.confidence, len(CONFIDENCE_RANK))
        rank[target] = min(rank.get(target, level), level)
    labels = {v: k for k, v in CONFIDENCE_RANK.items()}
    ordered = sorted(grouped, key=lambda t: (rank[t], t[0], t[1] or "", t[2] or ""))
    rows = []
    for target in ordered:
        classes = "; ".join(f"{cell(c)} ({', '.join(sorted(signals))})"
                            for c, signals in sorted(grouped[target].items()))
        host, path, param = target
        rows.append((labels.get(rank[target], "-"), host, path, param, classes))
    return rows


def render_leads_block(report: LeadsReport) -> str:
    """The content of the ``leads`` block of ``hunt.md``."""
    lines = [HEADING, "", INTRO, ""]
    if report.state == "no_scope":
        lines.append(TEXT_NO_SCOPE)
    elif report.state == "no_table":
        lines.append(f"The skills/vuln surface table is {report.reason}: no candidate lead.")
    else:
        rows = _rows(report.leads)
        if not rows:
            lines.append("- none")
        else:
            lines += TABLE_HEADER
            for number, (conf, host, path, param, classes) in enumerate(rows[:MAX_LEAD_ROWS],
                                                                       start=1):
                shown_path = "-" if path is None else cell(path)
                shown_param = "-" if param is None else cell(param)
                lines.append(f"| {number} | {conf} | {cell(host)} | {shown_path} | "
                             f"{shown_param} | {classes} |")
            if len(rows) > MAX_LEAD_ROWS:
                lines += ["", f"… {len(rows) - MAX_LEAD_ROWS} more"]
        lines += ["", f"Dropped out of scope: {report.dropped_out_of_scope}."]
    return "\n".join(lines) + "\n"
