"""Deterministic recon-style auto-hunt layer: *what to probe from a lead* (PLAN §S10-C3).

This module is the DETERMINISTIC, ZERO-MODEL layer of ``bughunter hunt``'s autonomy: it
reads ``leads.json`` (``bughunter/leads@1``, produced by ``bughunter notebook``), decides
— by code, never by a model — which leads route to the eight auto-pilotable injection
families, and BUILDS the exact ``<Family>Point`` / probe-arg / seed-endpoint objects a
probe needs. It mirrors the discipline of ``cmd_recon`` and ``notebook/leads.py``: one
fail-closed read of ``leads.json``, everything else pure. It constructs NO ``Provider``,
resolves NO ``ModelCard`` and imports nothing from ``bughunter.llm`` / ``bughunter.agents``
(I300).

Scope boundary (PLAN §S10-C3.8): this file owns the ``load_leads`` / ``eligible_leads``
reader + the per-family synthesis seam (``reconstruct_url``, ``synth_point``,
``probe_category``, ``build_probe``, ``probe_args``, ``seed_endpoint``). The sequential
``run_autohunt`` / ``run_autovalidate`` loop and the CLI wiring are appended by
core-engineer; they consume the names below verbatim. The authoritative scope gate remains
core's single ``guard.check_url`` at probe time — ``reconstruct_url`` only derives a
reasonable in-scope candidate origin, it does NOT duplicate the guard.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import urlsplit

import httpx

from bughunter import config
from bughunter.memory import Endpoint, Finding, Memory, draft_findings
from bughunter.notebook.scoring import FAMILY_SEVERITY, lead_priority, score_assets  # noqa: F401
from bughunter.orchestrator.pipeline import (
    CmdiPoint,
    CorsPoint,
    Family,
    HuntOutcome,
    NosqliPoint,
    OpenRedirectPoint,
    PathTraversalPoint,
    SqliPoint,
    SstiPoint,
    ValidateOutcome,
    XssPoint,
    _endpoint_param,
    decide_hunt_cmdi,
    decide_hunt_cors,
    decide_hunt_nosqli,
    decide_hunt_open_redirect,
    decide_hunt_path_traversal,
    decide_hunt_sqli,
    decide_hunt_ssti,
    decide_hunt_xss,
    decide_validate_cmdi,
    decide_validate_cors,
    decide_validate_nosqli,
    decide_validate_open_redirect,
    decide_validate_path_traversal,
    decide_validate_sqli,
    decide_validate_ssti,
    decide_validate_xss,
)
from bughunter.security import Scope, ScopeGuard
from bughunter.security.policy import TestCategory
from bughunter.security.scope import is_excluded
from bughunter.tools.base import RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient, OriginQuarantined
from bughunter.tools.vuln.cmdi_probe import CmdiProbe
from bughunter.tools.vuln.cors_probe import CorsProbe
from bughunter.tools.vuln.nosqli_probe import NosqliProbe
from bughunter.tools.vuln.open_redirect_probe import OpenRedirectProbe
from bughunter.tools.vuln.path_traversal_probe import PathTraversalProbe
from bughunter.tools.vuln.sqli_probe import SqliProbe
from bughunter.tools.vuln.ssti_probe import SstiProbe
from bughunter.tools.vuln.xss_probe import XssProbe

# --- constants (PLAN §S10-C3.4) --------------------------------------------------------------

# Canonical execution order of the auto-pilotable families.
AUTO_FAMILIES: Final[tuple[Family, ...]] = (
    "ssti", "open_redirect", "cors", "path_traversal", "nosqli", "sqli", "xss", "cmdi",
)
# Sentinel ``model_id`` carried into Hypothesis/Verdict by the auto path (never a real card id).
AUTO_MODEL_ID: Final[str] = "deterministic/auto-hunt"
DEFAULT_MAX_LEADS: Final[int] = 50
DEFAULT_MAX_PER_CLASS: Final[int] = 10
# S16 (§S16.4): per-request RATE_LIMITED wait budget of the auto pass (one window suffices
# in-process; the rest absorbs another writer of the shared .ratelimit; then the lead is skipped).
AUTO_RATE_LIMIT_MAX_WAITS: Final[int] = 3
# Benign public marker for path-traversal (FROZEN; leads.json carries no ``known_file``).
AUTO_KNOWN_FILE: Final[str] = "/robots.txt"
# S11-B (§S11-B.4): the single benign, inert placeholder value given to EVERY resolved sibling
# co-field of a form/body probe request. Never an observed value, never a payload — the co-field
# only needs to EXIST so the server-side handler runs (like ``{"Submit": "Submit"}``).
AUTO_SIBLING_VALUE: Final[str] = "test"
# BH62 (§BH62.4): the nosqli GROUP variant ("all body params hit by the operator together") is
# synthesised ONLY when the member count n = 1 + len(body_siblings) is in [MIN, MAX]. n < 2 means
# no body sibling => the group degenerates to mono (useless); n > 4 is a wide form (noise/heavy
# body). STRICT bounds = anti-explosion (garde-fou 1); general (count only, never param names).
NOSQLI_GROUP_MIN_PARAMS: Final[int] = 2
NOSQLI_GROUP_MAX_PARAMS: Final[int] = 4

LEADS_FILE: Final[str] = "leads.json"
LEADS_SCHEMA: Final[str] = "bughunter/leads@1"
MAX_LEADS_BYTES: Final[int] = 262_144

# GUIDE1 (PLAN §GUIDE1.4): the host-importance input of ``lead_priority`` is reused from
# ``score_assets``, which reads ``assets.json`` (fail-closed, bounded — mirror of ``load_leads``).
ASSETS_FILE: Final[str] = "assets.json"
MAX_ASSETS_BYTES: Final[int] = 262_144

# The ONLY auto table: hyphenated lead vuln_class -> underscore Family. Everything else
# (jwt, csrf, idor, ssrf, subdomain-takeover, xxe, unknown) is NON-PILOTABLE and dropped.
LEAD_FAMILY_MAP: Final[dict[str, Family]] = {
    "cmdi": "cmdi",
    "xss": "xss",
    "sqli": "sqli",
    "ssti": "ssti",
    "open-redirect": "open_redirect",
    "cors": "cors",
    "path-traversal": "path_traversal",
    "nosqli": "nosqli",
}

# Families whose probe needs a parameter (cors analyses headers, so it needs a path instead).
PARAM_FAMILIES: Final[frozenset[Family]] = frozenset(
    {"ssti", "open_redirect", "xss", "cmdi", "sqli", "nosqli", "path_traversal"}
)

# confidence -> sort rank; an unknown/absent confidence sorts LAST.
CONFIDENCE_RANK: Final[dict[str, int]] = {"high": 0, "medium": 1, "low": 2}

# Unions of the point / probe types this module builds (the eight auto families only).
AutoPoint = (
    CmdiPoint | XssPoint | SstiPoint | OpenRedirectPoint
    | CorsPoint | PathTraversalPoint | NosqliPoint | SqliPoint
)
AutoProbe = (
    SstiProbe | OpenRedirectProbe | CorsProbe | PathTraversalProbe
    | NosqliProbe | SqliProbe | XssProbe | CmdiProbe
)

# family -> probe class (single dispatch; ``category`` is read off the class).
PROBE_CLASSES: Final[dict[Family, type[AutoProbe]]] = {
    "ssti": SstiProbe,
    "open_redirect": OpenRedirectProbe,
    "cors": CorsProbe,
    "path_traversal": PathTraversalProbe,
    "nosqli": NosqliProbe,
    "sqli": SqliProbe,
    "xss": XssProbe,
    "cmdi": CmdiProbe,
}


# --- typed projections (PLAN §S10-C3.4) ------------------------------------------------------

@dataclass(frozen=True)
class AutoLead:
    """A ``leads.json`` entry already mapped to an auto-pilotable :data:`Family`."""

    host: str
    path: str | None
    param: str | None
    vuln_class: str
    family: Family
    signal: str
    source: str
    confidence: str
    # S11-B: the ledger endpoint ids this lead was routed from (already sorted, <= 5 by the
    # writer). Used to recover the target param's ``in`` + sibling fields from
    # ``memory.endpoints()``; ``()`` when absent/malformed. Does NOT affect eligibility or sort.
    endpoint_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class UnreachableSkip:
    """A lead skipped because its probe hit an ``httpx.TransportError`` (PLAN §S15.3).

    Secret-free by construction: ``origin`` is the netloc ONLY (``host:port`` or ``host`` — no
    path, no query, no userinfo) and ``error`` is the exception CLASS name, never ``str(exc)``.
    """

    family: Family
    origin: str
    error: str


@dataclass(frozen=True)
class AutoResult:
    """Outcome of an auto-hunt/validate pass (core populates it; built incrementally)."""

    probed: int = 0
    findings: list[Finding] = field(default_factory=list)
    skipped_non_pilotable: int = 0
    skipped_out_of_scope: int = 0
    skipped_no_config_room: int = 0
    by_family: dict[Family, int] = field(default_factory=dict)
    skipped_unreachable: int = 0
    unreachable: list[UnreachableSkip] = field(default_factory=list)
    skipped_rate_limited: int = 0  # S16: leads whose probe exhausted the RATE_LIMITED waits
    rate_limit_waits: int = 0  # S16: delta of ``http.rate_limit_waits`` over the pass
    skipped_quarantined: int = 0  # S18-E: leads skipped because their origin is quarantined
    capped_hosts: int = 0  # MH1: distinct hosts with >= 1 item dropped by a budget cap


# --- the ONE read: leads.json (fail closed) --------------------------------------------------

def load_leads(target: str) -> list[dict[str, object]]:
    """Return the raw list of ``leads.json`` entries, or ``[]`` on ANY defect.

    Fail-closed (PLAN §S10-C3.2): absent / unreadable / non-UTF-8 / invalid JSON / wrong or
    unknown ``schema`` / non-list ``leads`` all yield ``[]`` and never raise. Each entry is
    minimally validated (a dict carrying a ``target`` dict and a string ``vuln_class``);
    malformed entries are skipped. Mirrors ``notebook/leads.py::load_table``.
    """
    path = config.target_dir(target) / LEADS_FILE
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if len(raw) > MAX_LEADS_BYTES:
        return []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return []
    try:
        doc: object = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(doc, dict) or doc.get("schema") != LEADS_SCHEMA:
        return []
    entries = doc.get("leads")
    if not isinstance(entries, list):
        return []
    out: list[dict[str, object]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if not isinstance(entry.get("target"), dict):
            continue
        if not isinstance(entry.get("vuln_class"), str):
            continue
        out.append(entry)
    return out


def load_assets_doc(target: str) -> object | None:
    """The raw ``assets.json`` doc of ``target`` or ``None`` on ANY defect (GUIDE1, §GUIDE1.4).

    Fail-closed, bounded, never raises (mirror of :func:`load_leads`): absent / unreadable /
    non-UTF-8 / oversize / invalid JSON all yield ``None``. The returned doc is handed to
    :func:`score_assets`, which already validates its own schema; this loader only guards the
    read itself.
    """
    path = config.target_dir(target) / ASSETS_FILE
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > MAX_ASSETS_BYTES:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        doc: object = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return doc


# --- eligibility (PURE; no scope, no I/O) ----------------------------------------------------

def _str_or_none(value: object) -> str | None:
    """A non-empty string, else ``None``."""
    return value if isinstance(value, str) and value else None


def _endpoint_ids(value: object) -> tuple[str, ...]:
    """Project a raw ``endpoint_ids`` field to a tuple of non-empty ``str`` (order preserved).

    ``()`` on absent / non-list / any non-``str`` or empty element (S11-B.3). The writer stores
    a sorted ``tuple(sorted(ids)[:5])``, so the order is already deterministic; we preserve it.
    """
    if not isinstance(value, list):
        return ()
    ids: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            return ()
        ids.append(item)
    return tuple(ids)


def _confidence_rank(lead: AutoLead) -> int:
    return CONFIDENCE_RANK.get(lead.confidence, len(CONFIDENCE_RANK))


def eligible_leads(
    raw: list[dict[str, object]], *, configured_families: frozenset[Family],
    host_scores: Mapping[str, int] | None = None,
) -> list[AutoLead]:
    """Project the raw leads to the auto-pilotable :class:`AutoLead` set (PLAN §S10-C3.2(c)).

    PURE: no scope re-check, no I/O, no clock. For each lead, in order: map ``vuln_class`` to
    a :data:`Family` (drop if unmapped — idor/jwt/csrf/ssrf/subdomain-takeover/xxe/unknown);
    drop if the family already has an ``accounts.json`` config (``configured_families``);
    enforce the probe's required inputs (param-families need ``param``; ``cors`` needs
    ``path``). The scope re-check (§.3(d)) and the budget caps are applied by core at probe
    time, NOT here.

    GUIDE1 (PLAN §GUIDE1.4): consumed by ``lead_priority`` DESCENDING first (importance ×
    expected severity, a DERIVED score — ``leads.json`` stays ``@1``), then the ORIGINAL
    deterministic key (``confidence`` → ``(host, path, param, family)``) as a stable tie-break.
    ``host_scores`` maps a host to its ``score_assets`` importance (default ``{}`` ⇒ 0 for
    every host); it is the ONLY new input and never touches the operator context (I817).
    """
    scores: Mapping[str, int] = {} if host_scores is None else host_scores
    leads: list[AutoLead] = []
    for entry in raw:
        vuln_class = entry.get("vuln_class")
        if not isinstance(vuln_class, str):
            continue
        family = LEAD_FAMILY_MAP.get(vuln_class)
        if family is None or family in configured_families:
            continue
        target = entry.get("target")
        if not isinstance(target, dict):
            continue
        host = _str_or_none(target.get("host"))
        if host is None:
            continue
        path = _str_or_none(target.get("path"))
        param = _str_or_none(target.get("param"))
        if family in PARAM_FAMILIES:
            if param is None:
                continue
        elif path is None:  # cors: needs a path, param ignored
            continue
        leads.append(AutoLead(
            host=host,
            path=path,
            param=param,
            vuln_class=vuln_class,
            family=family,
            signal=_str_or_none(entry.get("signal")) or "",
            source=_str_or_none(entry.get("source")) or "",
            confidence=_str_or_none(entry.get("confidence")) or "",
            endpoint_ids=_endpoint_ids(entry.get("endpoint_ids")),
        ))
    leads.sort(key=lambda ld: (
        -lead_priority(vuln_class=ld.vuln_class, path=ld.path, param=ld.param,
                       confidence=ld.confidence, host_score=scores.get(ld.host, 0)),
        _confidence_rank(ld), ld.host, ld.path or "", ld.param or "", ld.family,
    ))
    return leads


# --- MH1 (PLAN §MH1.4): host-fair order of a capped pass -------------------------------------

def round_robin_order(hosts: Sequence[str]) -> list[int]:
    """MH1 (PLAN §MH1.4): a permutation of ``range(len(hosts))`` — STABLE sort by (rank of the
    item within ITS host's group, original index). Round r takes the r-th item of every host,
    in the original (priority) order. PURE. One distinct host => the identity."""
    seen: dict[str, int] = {}
    ranks: list[int] = []
    for host in hosts:
        rank = seen.get(host, 0)
        ranks.append(rank)
        seen[host] = rank + 1
    return sorted(range(len(hosts)), key=lambda i: (ranks[i], i))


def cap_fair_order(hosts: Sequence[str], families: Sequence[str], *, max_leads: int,
                   max_per_class: int) -> list[int]:
    """MH1: the identity ``list(range(n))`` when NO cap can truncate — ``n <= max_leads`` AND
    every family occurs at most ``max_per_class`` times in ``families`` — else
    ``round_robin_order(hosts)``. PURE. ``len(hosts) == len(families)``."""
    n = len(hosts)
    counts: dict[str, int] = {}
    for family in families:
        counts[family] = counts.get(family, 0) + 1
    if n <= max_leads and all(c <= max_per_class for c in counts.values()):
        return list(range(n))
    return round_robin_order(hosts)


# --- URL reconstruction (candidate origin from the LEAD's host, I302) ------------------------

def _url_in_scope(scope: Scope, url: str) -> bool:
    """Boolean mirror of the writer's asset-in-scope check (``notebook/leads.py``): deny
    wins, then an asset must authorise the full URL."""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return False
    if not host or is_excluded(host, scope.exclusions):
        return False
    return scope.allows_url(url)


_DEFAULT_PORTS: Final[dict[str, int]] = {"http": 80, "https": 443}


def _bracket(host: str) -> str:
    """An IPv6 literal is bracketed in a URL authority; any other host is shown as-is."""
    return f"[{host}]" if ":" in host else host


def known_origins(memory: Memory) -> tuple[str, ...]:
    """Distinct ``scheme://host[:port]`` origins of the KNOWN ledger endpoints (PLAN §S15.2).

    In ledger order (``memory.endpoints()``: fold-last-wins, append order). An endpoint whose
    ``source`` ends with ``_autohunt`` (seeded by :func:`seed_endpoint`) is EXCLUDED, so a
    wrong-origin seed left by an aborted run can never win the resolution (poison immunity).
    The port is omitted when absent or the scheme default; a hostname is required. Pure: no
    network I/O, no scope check (that is :func:`reconstruct_url`'s job).
    """
    out: list[str] = []
    for ep in memory.endpoints():
        if ep.source.endswith("_autohunt"):
            continue
        try:
            parts = urlsplit(ep.url)
            host = parts.hostname or ""
            port = parts.port
        except ValueError:
            continue
        scheme = parts.scheme.lower()
        if not scheme or not host:
            continue
        origin = f"{scheme}://{_bracket(host)}"
        if port is not None and port != _DEFAULT_PORTS.get(scheme):
            origin = f"{origin}:{port}"
        if origin not in out:
            out.append(origin)
    return tuple(out)


def _netloc(url: str) -> str:
    """``host:port`` (or ``host``) of ``url`` — never a path, query or userinfo."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    shown = _bracket(host)
    return f"{shown}:{port}" if port is not None else shown


def reconstruct_url(
    scope: Scope, host: str, path: str | None, *, known: Sequence[str] = ()
) -> str | None:
    """Rebuild ``scheme://host[:port]<path>`` for the LEAD's host (PLAN §S10-C3, §S15.2).

    The origin comes from the LEAD's host (I302) — NEVER ``config.seed_urls(scope)[0]``, which
    is the first seed's host and may be a different in-scope host than the lead's. ``path is
    None`` (cors) uses ``/``. FIRST, the first ``known`` origin (see :func:`known_origins`, in
    ledger order) whose hostname equals the lead's host (case-insensitive) and whose rebuilt
    URL the scope authorises wins — it keeps the port recon actually reached. Otherwise https
    is preferred over http; the first form that binds and that the scope authorises wins.
    Returns ``None`` when no in-scope origin can be derived. This is only a CANDIDATE: the
    authoritative gate is the probe's ``HttpClient`` (``guard.check_url``) at send time.
    """
    if not host:
        return None
    rel = path if path else "/"
    if not rel.startswith("/"):
        rel = "/" + rel
    wanted = host.lower()
    for origin in known:
        try:
            origin_host = urlsplit(origin).hostname
        except ValueError:
            continue
        if origin_host and origin_host.lower() == wanted and _url_in_scope(scope, origin + rel):
            return origin + rel
    shown = f"[{host}]" if ":" in host else host
    for scheme in ("https", "http"):
        url = f"{scheme}://{shown}{rel}"
        try:
            bound = urlsplit(url).hostname == host
        except ValueError:
            bound = False
        if bound and _url_in_scope(scope, url):
            return url
    return None


# --- `in`-aware request resolution from the ledger endpoints (S11-B.3/.4; PURE) --------------

def _param_item_name(item: object) -> str:
    """The ``name`` of a ``ep.params`` item, or ``""`` when absent/non-str."""
    if isinstance(item, dict):
        name = item.get("name")
        if isinstance(name, str):
            return name
    return ""


def _param_item_in(item: object) -> str:
    """The ``in`` of a ``ep.params`` item, or ``""`` when absent/non-str."""
    if isinstance(item, dict):
        loc = item.get("in")
        if isinstance(loc, str):
            return loc
    return ""


def _resolve_in(param: str, endpoint_ids: tuple[str, ...], by_id: dict[str, Endpoint]) -> str:
    """Resolve the target ``param``'s ``in`` across the referenced endpoints (S11-B.3; PURE).

    Scan the FULL ``ep.params`` (all sources, NEVER ``config_params``) of every referenced
    endpoint present in ``by_id`` and collect the ``in`` of each item named ``param``. Priority
    (deterministic, set-based): ``query`` anywhere OR the param is found nowhere => ``query``
    (byte-for-byte GET — anything ever a query/url param is unchanged); else ``form``; else
    ``body``; else (only ``path`` / an unknown ``in``) => ``query`` (fail-to-GET).
    """
    found: set[str] = set()
    for ep_id in endpoint_ids:
        ep = by_id.get(ep_id)
        if ep is None:
            continue
        for item in ep.params:
            if _param_item_name(item) == param:
                loc = _param_item_in(item)
                if loc:
                    found.add(loc)
    if "query" in found or not found:
        return "query"
    if "form" in found:
        return "form"
    if "body" in found:
        return "body"
    return "query"


def _resolve_siblings(
    param: str, resolved_in: str, endpoint_ids: tuple[str, ...], by_id: dict[str, Endpoint]
) -> tuple[str, ...]:
    """Sibling co-field NAMES for a ``form``/``body`` target (S11-B.4; PURE).

    The siblings come from the FIRST endpoint (in SORTED ``endpoint_ids`` order) that holds the
    target ``param`` with the CHOSEN ``in``: its OTHER params (``name != param``, valid name) of
    the SAME ``in``, in ``ep.params`` order, de-duped by name. Names only — no values. ``()`` for
    a ``query`` target (query injects ZERO siblings) or when no such endpoint exists.
    """
    if resolved_in not in ("form", "body"):
        return ()
    for ep_id in sorted(endpoint_ids):
        ep = by_id.get(ep_id)
        if ep is None:
            continue
        if not any(
            _param_item_name(item) == param and _param_item_in(item) == resolved_in
            for item in ep.params
        ):
            continue
        siblings: list[str] = []
        seen: set[str] = set()
        for item in ep.params:
            name = _param_item_name(item)
            if not name or name == param or _param_item_in(item) != resolved_in or name in seen:
                continue
            seen.add(name)
            siblings.append(name)
        return tuple(siblings)
    return ()


def resolve_request(
    family: Family, param: str | None, endpoint_ids: tuple[str, ...], by_id: dict[str, Endpoint]
) -> tuple[str, tuple[str, ...]]:
    """Resolve ``(in, siblings)`` for a lead's target ``param`` (S11-B.3/.4; PURE).

    ``query`` + no siblings for a param-less family (cors) or an absent param. nosqli has no
    urlencoded body-operator mode, so a nosqli ``form`` target DEGRADES to ``query`` (I580, GET
    bracket, no sibling) — a documented limit, never a false positive.
    """
    if param is None:
        return "query", ()
    resolved = _resolve_in(param, endpoint_ids, by_id)
    if family == "nosqli" and resolved == "form":
        resolved = "query"
    return resolved, _resolve_siblings(param, resolved, endpoint_ids, by_id)


def _is_api_path(path: str) -> bool:
    """``path`` is under ``/api/`` (``== "/api"`` or ``startswith("/api/")``, casefolded)."""
    low = path.lower()
    return low == "/api" or low.startswith("/api/")


def is_json_api_endpoint(
    path: str, endpoint_ids: tuple[str, ...], by_id: dict[str, Endpoint]
) -> bool:
    """Heuristique « API JSON » GENERALE et documentee (BH61 ; PURE, TOTALE).

    True ssi AU MOINS un de :
    (a) le chemin de requete ``path`` est sous ``/api/`` (``== "/api"`` ou
        ``startswith("/api/")``, compare en minuscules) ;
    (b) un endpoint reference (``endpoint_ids`` -> ``by_id``) a un ``content_type`` de
        reponse OBSERVE dont le type media (avant un eventuel ``;``) est, casse ignoree,
        ``application/json`` ;
    (c) un endpoint reference a lui-meme un ``path`` sous ``/api/`` (un form HTML dont
        l'``action`` cible une route ``/api/`` est enregistre comme un tel endpoint — ce
        signal se replie sur (a) applique au ``path`` de l'endpoint).

    N'inspecte JAMAIS un NOM ou une VALEUR de param, un hote, ni rien de specifique a une
    cible. Un ``endpoint_ids`` vide / absent de ``by_id`` => seul (a) peut valoir."""
    if _is_api_path(path):  # (a)
        return True
    for ep_id in endpoint_ids:
        ep = by_id.get(ep_id)
        if ep is None:
            continue
        media = ep.content_type.split(";", 1)[0].strip().lower()
        if media == "application/json":  # (b)
            return True
        if _is_api_path(ep.path):  # (c) folds onto (a) applied to the endpoint's own path
            return True
    return False


def body_candidate_params(
    path: str, param: str, endpoint_ids: tuple[str, ...], by_id: dict[str, Endpoint]
) -> tuple[str, ...]:
    """Noms des params « candidats body » freres d'un endpoint JSON-API POST (BH63 ; PURE, TOTALE).

    L'UNIQUE definition des « params candidats body » consommee par le chemin GROUPE nosqli
    (§BH63.3(2)). Pour un endpoint juge JSON-API par l'EXISTANT ``is_json_api_endpoint`` (BH61 —
    chemin sous ``/api/``, reponse ``application/json`` observee, ou un endpoint reference sous
    ``/api/``), renvoie le tuple ORDONNE et dedupe par nom de TOUS les AUTRES params decouverts
    (``name != param``, nom str valide), QUELLE QUE SOIT leur location declaree (query/form/body).
    ``param`` est le REPRESENTANT et n'est PAS dans le tuple renvoye (miroir de
    ``_resolve_siblings`` : ``synth_point(resolved_in="body-group")`` garde
    ``members = (param, *siblings)``). Ordre DETERMINISTE : endpoints dans l'ordre
    ``sorted(endpoint_ids)``, puis l'ordre ``ep.params`` de chaque endpoint, 1re occurrence
    gagnante, dedup globale par nom. Renvoie ``()`` quand l'endpoint n'est PAS JSON-API (aucun
    candidat promu — anti-sur-sondage, §BH63.2(2)) ou n'a aucun autre param. ZERO inspection de
    NOM / VALEUR / hote de param — purement STRUCTUREL (§BH63.2(4))."""
    if not is_json_api_endpoint(path, endpoint_ids, by_id):
        return ()
    siblings: list[str] = []
    seen: set[str] = {param}        # param = representant, exclu + amorce de dedup
    for ep_id in sorted(endpoint_ids):
        ep = by_id.get(ep_id)
        if ep is None:
            continue
        for item in ep.params:
            name = _param_item_name(item)
            if not name or name in seen:
                continue
            seen.add(name)
            siblings.append(name)
    return tuple(siblings)


def _endpoint_param_in(ep: Endpoint, param: str | None) -> str:
    """The ``in`` recorded on ``ep`` for the item named ``param`` (``""`` if absent/param-less).

    BH61 (§BH61.3(b)): run_autovalidate reads the draft's LOCATION off its own auto-seeded
    endpoint; a ``body`` draft is re-tested in body, everything else keeps ``resolve_request``.
    """
    if param is None:
        return ""
    for item in ep.params:
        if _param_item_name(item) == param:
            loc = _param_item_in(item)
            if loc:
                return loc
    return ""


# --- per-family synthesis seam (what to SEND; core calls probe.run) --------------------------

def synth_point(
    family: Family, *, path: str, param: str | None,
    resolved_in: str = "query", siblings: Sequence[str] = (),
) -> AutoPoint:
    """Build the family's ``<Family>Point`` from an eligible lead, aware of the resolved ``in``.

    Defaults (``resolved_in="query"``, ``siblings=()``) reproduce the pre-S11-B GET/query point
    BYTE-for-BYTE: ``method="GET"``, ``extra_params={}`` (nosqli ``body=None``). ``form``/``body``
    set ``method="POST"``; the 6 non-nosqli families carry the siblings (each
    :data:`AUTO_SIBLING_VALUE`) as ``extra_params`` (the JSON vs urlencoded choice is made in
    :func:`probe_args` via ``json_body``, NOT here — it is not a Point field). For a ``body``
    nosqli target the operator template goes in ``NosqliPoint.body``; ``extra_params`` stays empty.
    path_traversal also carries ``known_file=AUTO_KNOWN_FILE``; sqli keeps ``setter=None`` (auto is
    a SIMPLE read-only request — never second-order). cors carries no param. By the time core
    calls this the lead is eligible, so ``param`` is a valid str for the param-families.
    """
    if family == "cors":
        return CorsPoint(endpoint=path, method="GET")
    if param is None:  # defensive: eligible_leads guarantees a param for these families
        raise ValueError(f"{family} auto-point requires a non-empty param")

    sibling_fields = {name: AUTO_SIBLING_VALUE for name in siblings}

    if family == "nosqli":
        if resolved_in == "body-group":
            # BH62: the GROUP point — the operator will hit ALL members together. ``param`` is
            # the representative (title/identity) AND the first member; siblings follow in order
            # (``_resolve_siblings`` already excludes ``param``, so no duplicate). Body template
            # names every member at a benign literal; ``extra_params`` stays empty.
            members = (param, *siblings)
            body = json.dumps({name: AUTO_SIBLING_VALUE for name in members})
            return NosqliPoint(
                endpoint=path, param=param, method="POST", body=body, extra_params={},
                params=members,
            )
        if resolved_in == "body":
            body = json.dumps({param: AUTO_SIBLING_VALUE, **sibling_fields})
            return NosqliPoint(
                endpoint=path, param=param, method="POST", body=body, extra_params={},
            )
        return NosqliPoint(
            endpoint=path, param=param, method="GET", body=None, extra_params={},
        )

    if resolved_in in ("form", "body"):
        method, extra = "POST", sibling_fields
    else:
        method, extra = "GET", {}

    if family == "path_traversal":
        return PathTraversalPoint(
            endpoint=path, param=param, known_file=AUTO_KNOWN_FILE, method=method,
            extra_params=extra,
        )
    if family == "sqli":
        return SqliPoint(
            endpoint=path, param=param, method=method, extra_params=extra, setter=None,
        )
    if family == "ssti":
        return SstiPoint(endpoint=path, param=param, method=method, extra_params=extra)
    if family == "open_redirect":
        return OpenRedirectPoint(endpoint=path, param=param, method=method, extra_params=extra)
    if family == "xss":
        return XssPoint(endpoint=path, param=param, method=method, extra_params=extra)
    if family == "cmdi":
        return CmdiPoint(endpoint=path, param=param, method=method, extra_params=extra)
    raise ValueError(f"not an auto-pilotable family: {family}")


def probe_category(family: Family) -> TestCategory:
    """The probe's ``category`` class attribute — core's pre-probe ``guard.check_url`` key."""
    return PROBE_CLASSES[family].category


def build_probe(family: Family, http: HttpClient, sessions: SessionStore) -> AutoProbe:
    """Construct the family's probe object (``<Family>Probe(http, sessions)``)."""
    return PROBE_CLASSES[family](http, sessions)


def probe_args(
    family: Family, *, url: str, point: AutoPoint, json_body: bool = False
) -> dict[str, object]:
    """The ``args`` dict for ``probe.run(args, guard, ctx)`` (auto is identity-less).

    ``identity=None``, ``method`` from the point. cors omits ``param``/``extra_params`` (header
    analysis); the param-families add ``param`` + ``extra_params``; path_traversal adds
    ``known_file``; nosqli adds ``body``. sqli stays a SIMPLE request (no ``setter``, timing
    off by default). S11-B: ``json_body`` is set to ``True`` ONLY for an ``in:body`` target of
    a non-nosqli family (the key is OMITTED otherwise, so query/form args stay byte-identical);
    it is NOT a Point field — it only travels through the auto pass's ``probe_args``.
    BH62: a GROUP nosqli point (``point.params`` non-empty) adds ``group_params``; the key is
    OMITTED for a mono point, so mono args stay byte-identical.
    """
    args: dict[str, object] = {"url": url, "method": point.method, "identity": None}
    if isinstance(point, CorsPoint):
        return args
    args["param"] = point.param
    args["extra_params"] = dict(point.extra_params)
    if isinstance(point, PathTraversalPoint):
        args["known_file"] = point.known_file
    elif isinstance(point, NosqliPoint):
        args["body"] = point.body
        if point.params:  # BH62: group mode — OMITTED when empty so mono args stay byte-identical
            args["group_params"] = list(point.params)
    if json_body:
        args["json_body"] = True
    return args


def seed_endpoint(
    memory: Memory, *, url: str, path: str, param: str | None, method: str,
    resolved_in: str, family: Family,
) -> Endpoint:
    """Record the reconstructed endpoint (host = the LEAD's host, from ``url``) and return it.

    Identity-less (``auth=False``); ``params`` carries the single injected param when set, with
    its RESOLVED ``in`` (query/form/body — S11-B.6, replacing the old ``"query" if GET else
    "body"`` guess); ``source`` marks the auto origin. The resolved sibling co-fields are NOT
    seeded (benign transient co-fields, not discovered params). Unlike the historical
    ``_seed_<family>_endpoints``, the host comes from the LEAD's reconstructed URL, not
    ``seed_urls(scope)[0]`` (I302).
    """
    params: list[dict[str, Any]] = []
    if param:
        params = [{"name": param, "in": resolved_in}]
    endpoint = Endpoint(
        id=memory.new_id("ep"),
        ts="",
        method=method,
        url=url,
        host=urlsplit(url).hostname or "",
        path=path,
        params=params,
        auth=False,
        source=f"{family}_autohunt",
        tested_for=[],
    )
    return memory.add_endpoint(endpoint)


# --- the sequential runner (PLAN §S10-C3.4, core-engineer) -----------------------------------

# family -> the PURE decision tail extracted from pipeline (PLAN §S10-C3.5). Shared verbatim
# with the model path; the ONLY variation point is the ``model_id`` (``AUTO_MODEL_ID`` here).
_DECIDE_HUNT: Final[dict[Family, Callable[..., HuntOutcome]]] = {
    "ssti": decide_hunt_ssti,
    "open_redirect": decide_hunt_open_redirect,
    "cors": decide_hunt_cors,
    "path_traversal": decide_hunt_path_traversal,
    "nosqli": decide_hunt_nosqli,
    "sqli": decide_hunt_sqli,
    "xss": decide_hunt_xss,
    "cmdi": decide_hunt_cmdi,
}
_DECIDE_VALIDATE: Final[dict[Family, Callable[..., ValidateOutcome]]] = {
    "ssti": decide_validate_ssti,
    "open_redirect": decide_validate_open_redirect,
    "cors": decide_validate_cors,
    "path_traversal": decide_validate_path_traversal,
    "nosqli": decide_validate_nosqli,
    "sqli": decide_validate_sqli,
    "xss": decide_validate_xss,
    "cmdi": decide_validate_cmdi,
}


def _count_non_pilotable(
    raw: list[dict[str, object]], configured_families: frozenset[Family]
) -> int:
    """Count leads SKIPPED as non-pilotable, mirroring :func:`eligible_leads`' drop logic.

    Mirrors §S10-C3.2 exactly so the counter stays consistent with what ``eligible_leads``
    drops (I304/I305): an unmapped ``vuln_class`` (idor/jwt/csrf/ssrf/…), or a mapped-and-not-
    configured family missing its required probe input (cors without ``path``; a param-family
    without ``param``). A family already in ``configured_families`` is skipped SILENTLY (not
    counted — accounts.json owns it, §I303). Does NOT re-check scope (that is the per-probe
    gate) and does NOT count host-less leads (``eligible_leads`` drops those silently too).
    """
    count = 0
    for entry in raw:
        vuln_class = entry.get("vuln_class")
        family = LEAD_FAMILY_MAP.get(vuln_class) if isinstance(vuln_class, str) else None
        if family is None:
            count += 1
            continue
        if family in configured_families:
            continue
        target = entry.get("target")
        path = _str_or_none(target.get("path")) if isinstance(target, dict) else None
        param = _str_or_none(target.get("param")) if isinstance(target, dict) else None
        if family == "cors":
            pilotable = path is not None
        elif family in PARAM_FAMILIES:
            pilotable = param is not None
        else:
            pilotable = False
        if not pilotable:
            count += 1
    return count


def run_autohunt(
    *,
    target: str,
    scope: Scope,
    memory: Memory,
    http: HttpClient,
    guard: ScopeGuard,
    sessions: SessionStore,
    ctx: RunCtx,
    configured_families: frozenset[Family],
    max_leads: int = DEFAULT_MAX_LEADS,
    max_per_class: int = DEFAULT_MAX_PER_CLASS,
    on_unreachable: Callable[[UnreachableSkip], None] | None = None,
) -> AutoResult:
    """Deterministically probe the eligible ``leads.json`` leads (PLAN §S10-C3.4), ZERO model.

    STRICTLY SEQUENTIAL (no concurrency primitive): the eligible leads are already priority-
    sorted (``confidence`` then ``(host, path, param, family)``). For each, until the budget
    caps are hit, reconstruct the URL from the LEAD's host (I302), re-check scope MEMBERSHIP with
    EXACTLY one ``guard.covers_url`` (I301) — a NON-consuming check (no rate/category/time/read-
    safety/halt), so it never injects a phantom event into the RateLimiter and the S-RATE-1 pacer
    stays the sole rate authority (I307) — then run the family probe DIRECTLY (``probe.run`` —
    never a model call, I300) and route the raw facts through the shared ``decide_hunt_<family>``
    tail (I299) carrying ``AUTO_MODEL_ID``. The probe's own ``HttpClient`` still applies the FULL
    authoritative gate (rate limit included) at send time. Every probe goes through the ONE paced
    ``HttpClient`` (I307).

    S15 (§S15.2/§S15.3): the URL reuses the ORIGIN of a known (non auto-seeded) ledger endpoint
    of the lead's host first. A probe raising ``httpx.TransportError`` SKIPS only that lead
    (recorded in ``unreachable``, reported via ``on_unreachable``, counted in neither ``probed``
    nor ``by_family``); anything else (``ScopeViolation``, ``Halt``, …) propagates. The endpoint
    is seeded only AFTER a successful probe.

    S16 (§S16.4): the lead loop runs under ``http.rate_limit_waiting(AUTO_RATE_LIMIT_MAX_WAITS)``
    (a ``RATE_LIMITED`` send waits one window, re-checked by the guard). A probe whose waits are
    exhausted (``ScopeViolation`` [RATE_LIMITED]) SKIPS only that lead (``skipped_rate_limited``;
    not probed, not seeded, no decide); any other ``ScopeViolation`` and ``Halt`` propagate.

    S18-E (§S18E.5): a probe refused because its origin is quarantined by an armed client
    (``OriginQuarantined``, caught BEFORE any other ``ScopeViolation``) SKIPS only that lead
    (``skipped_quarantined``; not probed, not seeded, no decide, outside the budget caps,
    ``on_unreachable`` never called); the pass goes on with the other leads and never aborts.

    MH1 (§MH1.4): when a budget cap CAN truncate (:func:`cap_fair_order`), the eligible leads
    are taken in ROUND-ROBIN by host (the priority order still ranks each host's leads and
    breaks ties within a round), so no host is starved by the alphabetical order; otherwise the
    order is unchanged. ``capped_hosts`` counts the distinct hosts with >= 1 capped lead.
    """
    raw = load_leads(target)
    # GUIDE1 (§GUIDE1.4): the host-importance map is computed ONCE per pass from assets.json
    # (reused from score_assets) and fed to eligible_leads so the leads are consumed by score.
    host_scores = {s.host: s.score for s in score_assets(load_assets_doc(target),
                                                          memory.endpoints())}
    eligibles = eligible_leads(raw, configured_families=configured_families,
                               host_scores=host_scores)
    eligibles = [eligibles[i] for i in cap_fair_order(  # MH1 (§MH1.4): host-fair when capped
        [ld.host for ld in eligibles], [ld.family for ld in eligibles],
        max_leads=max_leads, max_per_class=max_per_class,
    )]
    capped: set[str] = set()
    findings: list[Finding] = []
    by_family: dict[Family, int] = {}
    probed = 0
    skipped_out_of_scope = 0
    skipped_no_config_room = 0
    skipped_non_pilotable = _count_non_pilotable(raw, configured_families)
    unreachable: list[UnreachableSkip] = []
    skipped_rate_limited = 0
    skipped_quarantined = 0
    known = known_origins(memory)  # ONE snapshot per pass (S15.2)
    by_id = {e.id: e for e in memory.endpoints()}  # S11-B: ONE map per pass for `in` resolution
    waits_before = http.rate_limit_waits
    with http.rate_limit_waiting(AUTO_RATE_LIMIT_MAX_WAITS):  # S16: scoped to the lead loop
        for lead in eligibles:
            family = lead.family
            if probed >= max_leads or by_family.get(family, 0) >= max_per_class:
                skipped_no_config_room += 1
                capped.add(lead.host)
                continue
            url = reconstruct_url(scope, lead.host, lead.path, known=known)
            if url is None:
                skipped_out_of_scope += 1
                continue
            if not guard.covers_url(url):
                skipped_out_of_scope += 1
                continue
            ep_path = urlsplit(url).path or "/"
            resolved_in, siblings = resolve_request(family, lead.param, lead.endpoint_ids, by_id)
            point = synth_point(
                family, path=ep_path, param=lead.param, resolved_in=resolved_in, siblings=siblings,
            )
            json_body = resolved_in == "body" and family != "nosqli"
            probe = build_probe(family, http, sessions)
            try:
                run = probe.run(
                    probe_args(family, url=url, point=point, json_body=json_body), guard, ctx,
                )
            except httpx.TransportError as exc:
                _record_unreachable(unreachable, family, url, exc, on_unreachable)
                continue
            except OriginQuarantined:
                skipped_quarantined += 1  # S18-E: origin quarantined => skip THIS lead only
                continue
            except ScopeViolation as exc:
                if exc.decision.reason != "RATE_LIMITED":
                    raise  # a real scope refusal stays fatal (fail closed)
                skipped_rate_limited += 1  # S16: waits exhausted => skip THIS lead only
                continue
            ep = seed_endpoint(
                memory, url=url, path=ep_path, param=lead.param, method=point.method,
                resolved_in=resolved_in, family=family,
            )
            outcome = _DECIDE_HUNT[family](memory, AUTO_MODEL_ID, ep, point, run.facts_with_proof())
            probed += 1
            by_family[family] = by_family.get(family, 0) + 1
            if outcome.finding is not None:
                findings.append(outcome.finding)
            # BH61 (§BH61.3(b)): for a POST endpoint judged "JSON API" by a GENERAL
            # endpoint-only heuristic, probe ONE ADDITIONAL body (JSON) variant of the SAME
            # param in the SAME iteration (2nd Point, 2nd seed, 2nd decide). Additive, benign
            # (reuses synth_point(resolved_in="body") + probe_args), capped (caps RE-checked
            # after the primary bumped them). It never replaces the query/form primary, and a
            # failure of this body probe skips ONLY the body variant — the primary is acquired.
            if (
                lead.param is not None
                and family in PARAM_FAMILIES
                and resolved_in != "body"
                and is_json_api_endpoint(ep_path, lead.endpoint_ids, by_id)
                and probed < max_leads
                and by_family.get(family, 0) < max_per_class
            ):
                body_siblings = _resolve_siblings(
                    lead.param, "body", lead.endpoint_ids, by_id,
                )
                point_body = synth_point(
                    family, path=ep_path, param=lead.param,
                    resolved_in="body", siblings=body_siblings,
                )
                try:
                    run_body = probe.run(
                        probe_args(
                            family, url=url, point=point_body, json_body=family != "nosqli",
                        ),
                        guard, ctx,
                    )
                except httpx.TransportError as exc:
                    # EXACTEMENT the same except arms as the primary (§BH61.3(b)); the body
                    # variant is the LAST statement of the loop, so ``continue`` skips ONLY it.
                    _record_unreachable(unreachable, family, url, exc, on_unreachable)
                    continue
                except OriginQuarantined:
                    skipped_quarantined += 1  # S18-E: origin quarantined => skip the body only
                    continue
                except ScopeViolation as exc:
                    if exc.decision.reason != "RATE_LIMITED":
                        raise  # a real scope refusal stays fatal (fail closed)
                    skipped_rate_limited += 1  # S16: waits exhausted => skip the body only
                    continue
                else:
                    ep_body = seed_endpoint(
                        memory, url=url, path=ep_path, param=lead.param,
                        method=point_body.method, resolved_in="body", family=family,
                    )
                    outcome_body = _DECIDE_HUNT[family](
                        memory, AUTO_MODEL_ID, ep_body, point_body, run_body.facts_with_proof(),
                    )
                    probed += 1
                    by_family[family] = by_family.get(family, 0) + 1
                    if outcome_body.finding is not None:
                        findings.append(outcome_body.finding)
            # BH62 (§BH62.3(c)): for a NOSQLI lead on a "JSON API" POST endpoint with a SMALL
            # number of CANDIDATE body params (2..4), probe ONE ADDITIONAL "group" variant in the
            # SAME iteration — the operator hits ALL candidate params TOGETHER, to catch a
            # multi-field bypass (typically auth) invisible to the mono/body probes. BH63: the
            # candidates are ``body_candidate_params`` — EVERY discovered param, ANY declared
            # location (query/form/body) — so the group fires on query/form-declared params too,
            # not only ``in:body``. Additive, benign, capped (caps RE-checked AFTER the primary
            # AND the BH61 body variant already bumped them); nosqli-only; INDEPENDENT of the BH61
            # ``resolved_in != "body"`` gate (primary + BH61 body + group can all three fire,
            # <= 3 probes, all capped). One group per endpoint.
            if (
                family == "nosqli"
                and lead.param is not None
                and is_json_api_endpoint(ep_path, lead.endpoint_ids, by_id)
                and probed < max_leads
                and by_family.get("nosqli", 0) < max_per_class
            ):
                # BH63: replaces _resolve_siblings(…, "body", …) — ALL candidates, ANY location.
                candidate_siblings = body_candidate_params(
                    ep_path, lead.param, lead.endpoint_ids, by_id,
                )
                n = 1 + len(candidate_siblings)
                if NOSQLI_GROUP_MIN_PARAMS <= n <= NOSQLI_GROUP_MAX_PARAMS:
                    point_group = synth_point(
                        "nosqli", path=ep_path, param=lead.param,
                        resolved_in="body-group", siblings=candidate_siblings,  # BH63: candidates
                    )
                    try:
                        run_group = probe.run(
                            probe_args("nosqli", url=url, point=point_group), guard, ctx,
                        )
                    except httpx.TransportError as exc:
                        # SAME except arms as the primary; the group variant is the LAST
                        # statement of the loop, so ``continue`` skips ONLY it.
                        _record_unreachable(unreachable, family, url, exc, on_unreachable)
                        continue
                    except OriginQuarantined:
                        skipped_quarantined += 1  # origin quarantined => skip the group only
                        continue
                    except ScopeViolation as exc:
                        if exc.decision.reason != "RATE_LIMITED":
                            raise  # a real scope refusal stays fatal (fail closed)
                        skipped_rate_limited += 1  # waits exhausted => skip the group only
                        continue
                    else:
                        ep_group = seed_endpoint(
                            memory, url=url, path=ep_path, param=lead.param, method="POST",
                            resolved_in="body-group", family="nosqli",
                        )
                        outcome_group = _DECIDE_HUNT["nosqli"](
                            memory, AUTO_MODEL_ID, ep_group, point_group,
                            run_group.facts_with_proof(),
                        )
                        probed += 1
                        by_family["nosqli"] = by_family.get("nosqli", 0) + 1
                        if outcome_group.finding is not None:
                            findings.append(outcome_group.finding)
    return AutoResult(
        probed=probed,
        findings=findings,
        skipped_non_pilotable=skipped_non_pilotable,
        skipped_out_of_scope=skipped_out_of_scope,
        skipped_no_config_room=skipped_no_config_room,
        by_family=by_family,
        skipped_unreachable=len(unreachable),
        unreachable=unreachable,
        skipped_rate_limited=skipped_rate_limited,
        rate_limit_waits=http.rate_limit_waits - waits_before,
        skipped_quarantined=skipped_quarantined,
        capped_hosts=len(capped),
    )


def _record_unreachable(
    sink: list[UnreachableSkip],
    family: Family,
    url: str,
    exc: httpx.TransportError,
    on_unreachable: Callable[[UnreachableSkip], None] | None,
) -> None:
    """Record one transport-skipped lead (netloc + exception class only, never ``str(exc)``)."""
    skip = UnreachableSkip(family=family, origin=_netloc(url), error=type(exc).__name__)
    sink.append(skip)
    if on_unreachable is not None:
        on_unreachable(skip)


def _lead_matches_endpoint(lead: AutoLead, ep: Endpoint) -> bool:
    """Does this eligible lead correspond to a draft's seeded endpoint? (host/path/param)."""
    return (
        lead.host == ep.host
        and (lead.path or "/") == (ep.path or "/")
        and (lead.param or "") == _endpoint_param(ep)
    )


def run_autovalidate(
    *,
    target: str,
    scope: Scope,
    memory: Memory,
    http: HttpClient,
    guard: ScopeGuard,
    sessions: SessionStore,
    ctx: RunCtx,
    configured_families: frozenset[Family],
    max_leads: int = DEFAULT_MAX_LEADS,
    max_per_class: int = DEFAULT_MAX_PER_CLASS,
    on_unreachable: Callable[[UnreachableSkip], None] | None = None,
) -> AutoResult:
    """Re-test each auto draft finding independently (PLAN §S10-C3.4), symmetric to hunt.

    For every draft finding whose linked hypothesis names an auto family NOT owned by
    accounts.json, rebuild the Point/URL from the matching ``leads.json`` lead (same synthesis
    as hunt), re-check scope MEMBERSHIP with one NON-consuming ``guard.covers_url`` (I301/I307),
    run the probe DIRECTLY (whose HttpClient still applies the full gate at send time) and route
    the facts through ``decide_validate_<family>`` with ``persist_unprobed=True`` and
    ``AUTO_MODEL_ID``. A draft with no current matching lead is skipped (non-pilotable).
    Same S15 origin resolution and transport-only per-lead skip as :func:`run_autohunt`, and the
    same S16 bounded RATE_LIMITED wait + per-lead skip (the draft is left as is); it never seeds
    an endpoint.

    S18-E (§S18E.5): a re-test refused because its origin is quarantined by an armed client
    (``OriginQuarantined``) SKIPS only that draft (``skipped_quarantined``; no decide, the draft
    is left as is, never retracted); the pass goes on and never aborts.

    MH1 (§MH1.4): the DRAFTS are iterated host-fair (round-robin by their endpoint's host,
    :func:`cap_fair_order`) when a budget cap can truncate, else in ``draft_findings`` order;
    ``capped_hosts`` counts the distinct lead hosts with >= 1 capped draft.
    """
    # GUIDE1 (§GUIDE1.4): same per-pass host-importance map as run_autohunt, so a draft is re-
    # tested in the same score-descending order it was hunted.
    host_scores = {s.host: s.score for s in score_assets(load_assets_doc(target),
                                                         memory.endpoints())}
    eligibles = eligible_leads(load_leads(target), configured_families=configured_families,
                               host_scores=host_scores)
    endpoints = {e.id: e for e in memory.endpoints()}
    hypotheses = {h.id: h for h in memory.hypotheses()}
    findings: list[Finding] = []
    by_family: dict[Family, int] = {}
    probed = 0
    skipped_non_pilotable = 0
    skipped_out_of_scope = 0
    skipped_no_config_room = 0
    unreachable: list[UnreachableSkip] = []
    skipped_rate_limited = 0
    skipped_quarantined = 0
    known = known_origins(memory)  # ONE snapshot per pass (S15.2)
    drafts = draft_findings(memory)
    # MH1 (§MH1.4): drafts re-ordered host-fair (endpoint host; "" when unresolvable) when a cap
    # can truncate; ``eligibles`` is untouched, so the lead <-> draft pairing is unchanged.
    draft_hyps = [hypotheses.get(f.hypothesis_id) for f in drafts]
    draft_eps = [None if h is None else endpoints.get(h.endpoint_id) for h in draft_hyps]
    drafts = [drafts[i] for i in cap_fair_order(
        ["" if e is None else e.host for e in draft_eps],
        ["" if h is None else h.family for h in draft_hyps],
        max_leads=max_leads, max_per_class=max_per_class,
    )]
    capped: set[str] = set()
    waits_before = http.rate_limit_waits
    with http.rate_limit_waiting(AUTO_RATE_LIMIT_MAX_WAITS):  # S16: scoped to the lead loop
        for finding in drafts:
            hyp = hypotheses.get(finding.hypothesis_id)
            if hyp is None:
                continue
            family = hyp.family
            if family not in AUTO_FAMILIES or family in configured_families:
                continue
            ep = endpoints.get(hyp.endpoint_id)
            if ep is None:
                continue
            lead = next(
                (ld for ld in eligibles
                 if ld.family == family and _lead_matches_endpoint(ld, ep)),
                None,
            )
            if lead is None:
                skipped_non_pilotable += 1
                continue
            if probed >= max_leads or by_family.get(family, 0) >= max_per_class:
                skipped_no_config_room += 1
                capped.add(lead.host)
                continue
            url = reconstruct_url(scope, lead.host, lead.path, known=known)
            if url is None:
                skipped_out_of_scope += 1
                continue
            if not guard.covers_url(url):
                skipped_out_of_scope += 1
                continue
            ep_path = urlsplit(url).path or "/"
            # BH61 (§BH61.3(b)): NO new synthesis here — validate re-tests existing drafts. A
            # body draft was auto-seeded with an ``in:body`` endpoint, so read the draft's
            # LOCATION off its own endpoint: ``in:body`` => re-test in body; anything else
            # (every pre-BH61 draft, always query/form) keeps ``resolve_request`` BYTE-for-BYTE.
            # BH62 (§BH62.3(c)): a GROUP draft was seeded with ``in:body-group`` (nosqli only) =>
            # re-test the WHOLE group idempotently, deriving the members exactly as on the way
            # out (BH63: ``body_candidate_params(param,…)``), so it re-emits on the SAME id.
            ep_in = _endpoint_param_in(ep, lead.param)
            if ep_in == "body-group" and family == "nosqli" and lead.param is not None:
                resolved_in = "body-group"
                siblings = body_candidate_params(
                    ep_path, lead.param, lead.endpoint_ids, endpoints,
                )  # BH63 : MÊME accesseur que le hunt => membres identiques => même id
            elif (
                ep_in == "body"
                and family in PARAM_FAMILIES
                and lead.param is not None
            ):
                resolved_in = "body"
                siblings = _resolve_siblings(lead.param, "body", lead.endpoint_ids, endpoints)
            else:
                resolved_in, siblings = resolve_request(
                    family, lead.param, lead.endpoint_ids, endpoints,
                )
            point = synth_point(
                family, path=ep_path, param=lead.param, resolved_in=resolved_in, siblings=siblings,
            )
            json_body = resolved_in == "body" and family != "nosqli"
            probe = build_probe(family, http, sessions)
            try:
                run = probe.run(
                    probe_args(family, url=url, point=point, json_body=json_body), guard, ctx,
                )
            except httpx.TransportError as exc:
                _record_unreachable(unreachable, family, url, exc, on_unreachable)
                continue
            except OriginQuarantined:
                skipped_quarantined += 1  # S18-E: origin quarantined => skip; draft untouched
                continue
            except ScopeViolation as exc:
                if exc.decision.reason != "RATE_LIMITED":
                    raise  # a real scope refusal stays fatal (fail closed)
                skipped_rate_limited += 1  # S16: waits exhausted => skip; the draft is untouched
                continue
            outcome = _DECIDE_VALIDATE[family](
                memory, AUTO_MODEL_ID, finding, ep, point, run.facts, persist_unprobed=True,
            )
            probed += 1
            by_family[family] = by_family.get(family, 0) + 1
            if outcome.finding is not None:
                findings.append(outcome.finding)
    return AutoResult(
        probed=probed,
        findings=findings,
        skipped_non_pilotable=skipped_non_pilotable,
        skipped_out_of_scope=skipped_out_of_scope,
        skipped_no_config_room=skipped_no_config_room,
        by_family=by_family,
        skipped_unreachable=len(unreachable),
        unreachable=unreachable,
        skipped_rate_limited=skipped_rate_limited,
        rate_limit_waits=http.rate_limit_waits - waits_before,
        skipped_quarantined=skipped_quarantined,
        capped_hosts=len(capped),
    )
