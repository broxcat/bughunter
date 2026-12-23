"""Deterministic asset scoring and stack / surface derivation (PLAN §S8-B.4, §S8-B.5(1)–(2)).

Integers only, pure functions, explicit sort keys. ``has_id`` is read where recon persists it
(``params == [{"name": "id", "in": "path"}]``) and nuclei signals in ``notes`` (F1, F2).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final
from urllib.parse import parse_qsl, urlsplit

from bughunter.memory import Endpoint

# S10-C1.6: @2 is a strict superset of @1 (the notebook reads only the @1 keys).
ASSETS_SCHEMAS: Final = ("bughunter/assets@1", "bughunter/assets@2")

STACK_RULES: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("django", ("django",)),
    ("laravel", ("laravel",)),
    ("php", ("php", "laravel", "wordpress", "drupal", "joomla", "symfony")),
    ("python", ("python", "django", "flask", "fastapi")),
    ("react", ("react", "next.js")),
    ("spa", ("react", "next.js", "angular", "vue", "nuxt", "svelte", "ember")),
    ("wordpress", ("wordpress",)),
    ("proxy-cdn", ("cloudflare", "cloudfront", "akamai", "fastly", "varnish", "haproxy",
                   "envoy", "squid")),
)
REDIRECT_NAMES: Final = frozenset({
    "callback", "continue", "dest", "destination", "goto", "next", "redirect", "redirect_uri",
    "redirect_url", "return", "return_to", "returnurl", "url"})
API_SEGMENTS: Final = frozenset({"api", "graphql", "rest"})
AUTH_WORDS: Final = ("login", "logout", "signin", "oauth", "sso", "saml", "auth", "session",
                     "password", "token")
STATIC_SUFFIXES: Final = (".js", ".mjs", ".css", ".map", ".txt", ".ico", ".png", ".jpg",
                          ".jpeg", ".gif", ".svg", ".woff", ".woff2")
WRITE_METHODS: Final = frozenset({"POST", "PUT", "PATCH", "DELETE"})
FREE_SURFACES: Final = frozenset({"url-path", "header"})
_VERSION: Final = re.compile(r"v[0-9]+")

# GUIDE1 (PLAN §GUIDE1.4): the GENERAL lead-priority signals, co-located with ``score_assets``
# (the home of the general signal vocabulary). NO target host/endpoint anywhere — every token is
# a generic English word and every severity is a vuln-class expectation.
# Expected severity of a vuln class (GENERAL; key = HYPHENATED ``vuln_class`` of leads.json).
# Higher = worse.
FAMILY_SEVERITY: Final[dict[str, int]] = {
    "cmdi": 10, "sqli": 9, "ssti": 9, "ssrf": 9, "xxe": 8, "idor": 8,
    "path-traversal": 7, "nosqli": 7, "jwt": 7, "xss": 6, "csrf": 6,
    "subdomain-takeover": 6, "open-redirect": 4, "cors": 4,
}
DEFAULT_FAMILY_SEVERITY: Final = 3
# Generic importance tokens of a path/param (never a target host/endpoint).
MONEY_PII_WORDS: Final = frozenset({"pay", "payment", "checkout", "billing", "invoice",
    "card", "order", "account", "profile", "user", "customer", "wallet", "balance"})
UPLOAD_WORDS: Final = frozenset({"upload", "import", "attachment", "avatar", "file", "media"})
# confidence (targeting precision) as a minor booster on top of the severity/importance signal.
_CONFIDENCE_BOOST: Final[dict[str, int]] = {"high": 2, "medium": 1, "low": 0}


@dataclass(frozen=True)
class AssetScore:
    host: str
    score: int
    priority: str
    stacks: tuple[str, ...]
    surfaces: tuple[str, ...]
    signals: tuple[tuple[str, int], ...]
    clones: int


@dataclass(frozen=True)
class AssetFacts:
    """One usable ``assets.json`` entry, every invalid field at its default (§S8-B.4(1))."""

    host: str
    status: int | None = None
    tech: tuple[str, ...] = ()
    cdn: bool = False
    clone_of: str | None = None
    ports: tuple[int, ...] = ()


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def usable_assets(doc: object | None) -> list[AssetFacts] | None:
    """The entries of a usable ``assets.json`` (first entry of a host wins), else ``None``."""
    if not isinstance(doc, dict) or doc.get("schema") not in ASSETS_SCHEMAS:
        return None
    entries = doc.get("assets")
    if not isinstance(entries, list):
        return None
    out: dict[str, AssetFacts] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        host = entry.get("host")
        if not isinstance(host, str) or not host or host.lower() in out:
            continue
        status, tech, clone_of = entry.get("status"), entry.get("tech"), entry.get("clone_of")
        ports = entry.get("ports")
        out[host.lower()] = AssetFacts(
            host=host.lower(),
            status=status if isinstance(status, int) and _is_int(status) else None,
            tech=tuple(t for t in tech if isinstance(t, str)) if isinstance(tech, list) else (),
            cdn=entry.get("cdn") is True,
            clone_of=clone_of.lower() if isinstance(clone_of, str) and clone_of else None,
            ports=(tuple(p for p in ports if isinstance(p, int) and _is_int(p))
                   if isinstance(ports, list) else ()),
        )
    return list(out.values())


def endpoint_usable(ep: Endpoint) -> bool:
    """A ledger record typed well enough to be read (the ledger does not validate types)."""
    return all(isinstance(v, str) for v in (ep.host, ep.path, ep.url, ep.method)) and bool(ep.host)


def stacks_of(tech: Sequence[str], cdn: bool) -> frozenset[str]:
    lowered = [t.lower() for t in tech]
    stacks = {"any"}
    for stack, needles in STACK_RULES:
        if any(n in t for t in lowered for n in needles):
            stacks.add(stack)
    if cdn:
        stacks.add("proxy-cdn")
    return frozenset(stacks)


def surfaces_of(ep: Endpoint, stacks: frozenset[str]) -> frozenset[str]:
    path = ep.path.split("?", 1)[0]
    segments = [s.lower() for s in path.split("/") if s]
    last = segments[-1] if segments else ""
    try:
        names = {k.lower() for k, _ in parse_qsl(urlsplit(ep.url).query, keep_blank_values=True)}
    except ValueError:
        names = set()
    ctype = ep.content_type.lower() if isinstance(ep.content_type, str) else ""
    method = ep.method.upper()
    found = set(FREE_SURFACES)
    if names:
        found.add("query-param")
    if names & REDIRECT_NAMES:
        found.add("redirect-param")
    if any(s in API_SEGMENTS or _VERSION.fullmatch(s) for s in segments) or "json" in ctype:
        found |= {"api", "json-body"}
    if ep.auth is True or any(w in s for s in segments for w in AUTH_WORDS):
        found |= {"auth-flow", "cookie", "form-body"}
    if method == "POST" or "form" in ctype:
        found.add("form-body")
    if ("xml" in ctype or last.endswith((".xml", ".wsdl"))
            or any(s in ("soap", "xmlrpc.php") for s in segments)):
        found.add("xml-body")
    if last.endswith(STATIC_SUFFIXES):
        found.add("static-file")
    if stacks & {"react", "spa"} or last.endswith((".js", ".mjs")):
        found.add("dom")
    if "proxy-cdn" in stacks:
        found.add("raw-request")
    if method in WRITE_METHODS:
        found.add("state-change")
    return frozenset(found)


def has_id(ep: Endpoint) -> bool:
    params = ep.params if isinstance(ep.params, list) else []
    return any(isinstance(p, dict) and p.get("name") == "id" and p.get("in") == "path"
               for p in params)


def nuclei_tokens(ep: Endpoint) -> set[str]:
    notes = ep.notes if isinstance(ep.notes, str) else ""
    return {t.strip() for t in notes.split(";") if t.strip().startswith("nuclei:")}


def priority_of(score: int) -> str:
    return "P1" if score >= 12 else "P2" if score >= 6 else "P3"


def lead_priority(
    *, vuln_class: str, path: str | None, param: str | None,
    confidence: str, host_score: int = 0,
) -> int:
    """Integer priority of a lead = importance × expected severity (GUIDE1, PLAN §GUIDE1.4).

    PURE; GENERAL signals only (never a target host/endpoint). Primitive params (NOT
    ``AutoLead``) to avoid a notebook↔orchestrator import cycle. Higher = probe sooner::

        FAMILY_SEVERITY[vuln_class]  (default DEFAULT_FAMILY_SEVERITY; vuln_class HYPHENATED)
      + importance of the path+param tokens (EACH category counted ONCE):
          +3 an AUTH_WORDS token, +2 an API_SEGMENTS / ``vN`` segment, +2 a MONEY_PII_WORDS
          token, +2 an UPLOAD_WORDS token, +1 iff ``param is not None`` (a parameter exists)
      + {"high":2,"medium":1,"low":0}.get(confidence, 0)   # precision as a minor booster
      + host_score                                          # reused from ``score_assets``
    """
    tokens = [seg.lower() for seg in (path or "").split("/") if seg]
    if param:
        tokens.append(param.lower())
    score = FAMILY_SEVERITY.get(vuln_class, DEFAULT_FAMILY_SEVERITY)
    if any(word in tok for tok in tokens for word in AUTH_WORDS):
        score += 3
    if any(tok in API_SEGMENTS or _VERSION.fullmatch(tok) for tok in tokens):
        score += 2
    if any(word in tok for tok in tokens for word in MONEY_PII_WORDS):
        score += 2
    if any(word in tok for tok in tokens for word in UPLOAD_WORDS):
        score += 2
    if param is not None:
        score += 1
    score += _CONFIDENCE_BOOST.get(confidence, 0)
    score += host_score
    return score


def score_assets(assets_doc: object | None, endpoints: Sequence[Endpoint]) -> list[AssetScore]:
    """Score every asset (pseudo-assets from the endpoint hosts when ``assets.json`` is not
    usable); sorted by ``(-score, host)``."""
    by_host: dict[str, list[Endpoint]] = {}
    for ep in endpoints:
        if endpoint_usable(ep):
            by_host.setdefault(ep.host.lower(), []).append(ep)
    facts = usable_assets(assets_doc)
    if facts is None:
        facts = [AssetFacts(host=h) for h in sorted(by_host)]
    listed = {a.host for a in facts}
    rep_of = {a.host: a.clone_of for a in facts
              if a.clone_of is not None and a.clone_of in listed and a.clone_of != a.host}
    clone_counts = Counter(rep_of.values())
    out: list[AssetScore] = []
    for asset in facts:
        eps = by_host.get(asset.host, [])
        stacks = stacks_of(asset.tech, asset.cdn)
        surfaces: set[str] = set()
        for ep in eps:
            surfaces |= surfaces_of(ep, stacks)
        if asset.host in rep_of:
            out.append(AssetScore(asset.host, 0, "clone", tuple(sorted(stacks)),
                                  tuple(sorted(surfaces)), (), 0))
            continue
        tokens: set[str] = set()
        for ep in eps:
            tokens |= nuclei_tokens(ep)
        weighted = (
            ("live", 2 if asset.status is not None else 0),
            ("auth", 3 if any(ep.auth is True for ep in eps) else 0),
            ("id", min(2 * sum(1 for ep in eps if has_id(ep)), 6)),
            ("nuclei", min(2 * len(tokens), 6)),
            ("stack", min(len(stacks - {"any"}), 3)),
            ("surface", min(len(surfaces - FREE_SURFACES), 5)),
            ("ports", min(len({p for p in asset.ports if p not in (80, 443)}), 2)),
        )
        signals = tuple((name, pts) for name, pts in weighted if pts)
        score = sum(pts for _, pts in signals)
        out.append(AssetScore(asset.host, score, priority_of(score), tuple(sorted(stacks)),
                              tuple(sorted(surfaces)), signals, clone_counts[asset.host]))
    return sorted(out, key=lambda s: (-s.score, s.host))


# --- BH65 (PLAN §BH65.3): surface triage ------------------------------------------------------
# One PURE, TOTAL, deterministic verdict per host, on top of :func:`score_assets` (never a second
# score). ``skip`` is a POSITIVE claim: something looked at the host and saw nothing to hunt.
# Missing, malformed or contradictory evidence yields ``unknown``, never ``skip``.

TIERS: Final = ("surface", "unknown", "dup-of", "skip")  # display order
UNKNOWN_ORDER: Final = ("login-redirect", "not-crawled", "no-surface-seen", "redirect",
                        "only-files-seen", "forbidden", "http-", "no-status",
                        "no-response")  # display order
KINDS: Final = ("params", "forms", "api", "auth", "write")  # order inside a surface verdict
REDIRECT_CLASSES: Final = ("upgrade", "same-host", "cross-host", "login", "unusable")
MIN_DENIED_PROBES: Final = 3
_DEAD: Final = frozenset({403, 404, 410})
_FILE_SUFFIXES: Final = tuple(s for s in STATIC_SUFFIXES if s not in (".js", ".mjs", ".map")) + (
    ".html", ".htm", ".pdf", ".webp", ".ttf", ".otf", ".eot")


@dataclass(frozen=True)
class HostTriage:
    """The triage of one host: its tier, the EXACT verdict string, and the existing score."""

    host: str
    tier: str
    verdict: str
    score: int
    priority: str


@dataclass(frozen=True)
class _Seen:
    """One answer recon already received from the host, ``redirect`` being ``None`` or one of
    :data:`REDIRECT_CLASSES`."""

    path: str
    port: int | None
    status: int | None
    redirect: str | None
    plain: bool


@dataclass(frozen=True)
class _Evidence:
    """The ``evidence`` key of an ``assets.json`` entry, every invalid field at the value that
    proves the LEAST (§BH65.3(2))."""

    answers: tuple[_Seen, ...]
    probes: tuple[_Seen, ...]
    crawled: bool
    openapi: bool
    partial: bool


def _int(value: object) -> int | None:
    """``value`` when it is an ``int`` (never a ``bool``), else ``None``: always hashable."""
    return value if type(value) is int else None


def _maps(value: object) -> list[Mapping[str, object]]:
    """The mappings of a list; ``[]`` for anything else."""
    return [v for v in value if isinstance(v, Mapping)] if isinstance(value, list) else []


def _seen(item: Mapping[str, object]) -> _Seen:
    """Total reader of one ``answers`` / ``probes`` item; an unknown redirect is ``unusable``."""
    redirect = item.get("redirect")
    path = item.get("path")
    return _Seen(
        path=path if isinstance(path, str) and path else "/", port=_int(item.get("port")),
        status=_int(item.get("status")),
        redirect=None if redirect is None else
        redirect if isinstance(redirect, str) and redirect in REDIRECT_CLASSES else "unusable",
        plain=item.get("plain") is True)


def _evidence(entry: Mapping[str, object]) -> _Evidence:
    """The host's evidence. Without the key (older inventory) the ``status`` alone is kept as one
    not plain answer, which can never support a ``skip``."""
    raw = entry.get("evidence")
    if isinstance(raw, Mapping):
        return _Evidence(tuple(_seen(i) for i in _maps(raw.get("answers"))),
                         tuple(_seen(i) for i in _maps(raw.get("probes"))),
                         raw.get("crawled") is True, raw.get("openapi") is True,
                         raw.get("partial") is not False)
    status = _int(entry.get("status"))
    if status is None:
        return _Evidence((), (), False, False, True)
    redirect = "unusable" if 300 <= status < 400 else None
    return _Evidence((_Seen("/", None, status, redirect, False),), (), False, False, True)


def _path(ep: Endpoint) -> str:
    """The endpoint path without its query, ``/`` when empty."""
    return ep.path.split("?", 1)[0] or "/"


def surface_kinds(ep: Endpoint) -> frozenset[str]:
    """The :data:`KINDS` one ledger endpoint proves (§BH65.3(3)); empty when it proves none.

    A path ALONE (``api``, ``auth``) does not count on a 403 / 404 / 410, and a static file read
    with ``GET`` gives nothing. ``ep.auth`` is NEVER read: recon sets it on a 403 too, so a wall
    would look like a login (§BH65.1(3))."""
    path = _path(ep).lower()
    if path.endswith(STATIC_SUFFIXES) and ep.method.upper() not in WRITE_METHODS:
        return frozenset()
    params = [p for p in ep.params if isinstance(p, dict)] if isinstance(ep.params, list) else []
    where = {str(p.get("in")) for p in params}
    sources = {str(p.get("source")) for p in params}
    surfaces = surfaces_of(ep, frozenset())
    json_type = isinstance(ep.content_type, str) and "json" in ep.content_type.lower()
    status = _int(ep.status)
    alive = status not in _DEAD
    kinds: set[str] = set()
    if where & {"query", "path"} or "query-param" in surfaces:
        kinds.add("params")
    if "form" in where or "form" in sources:
        kinds.add("forms")
    if json_type or "body" in where or "openapi" in sources or ("api" in surfaces and alive):
        kinds.add("api")
    if status == 401 or (alive and any(w in path for w in AUTH_WORDS)):
        kinds.add("auth")
    if ep.method.upper() in WRITE_METHODS and not kinds & {"forms", "api"}:
        kinds.add("write")
    return frozenset(kinds)


def _same_page(entry: Mapping[str, object], other: Mapping[str, object] | None) -> bool:
    """Whether ``entry`` serves the same REAL root page (2xx, titled, non-empty) as ``other``,
    another listed host: identical error pages are not a duplicate."""
    if other is None or other is entry:
        return False
    status, length, title = (_int(entry.get("status")), _int(entry.get("content_length")),
                             entry.get("title"))
    return (status is not None and 200 <= status < 300 and length is not None and length > 0
            and isinstance(title, str) and bool(title.strip())
            and all(entry.get(k) == other.get(k) for k in
                    ("status", "content_length", "title", "favicon_hash", "tech",
                     "content_type")))


def _known(ep: Endpoint, facts: Sequence[_Seen]) -> bool:
    """Whether a ledger record says nothing more than ``facts``: written by recon, never touched
    since, a bare ``GET`` of a URL that answered, with the status it answered."""
    if not endpoint_usable(ep):
        return False
    try:
        split = urlsplit(ep.url)
        port = split.port or {"http": 80, "https": 443}.get(split.scheme.lower())
    except ValueError:
        return False
    status = _int(ep.status)
    return (not set("?#@") & set(ep.url)
            and (split.hostname, split.path or "/") == (ep.host.lower(), _path(ep))
            and (ep.source, ep.method, ep.params, ep.tested_for, ep.notes) == (
                "recon", "GET", [], [], "")
            and ep.content_type in ("", "text/html") and (ep.auth is False or status == 403)
            and any((s.port, s.path) == (port, split.path or "/")
                    and (ep.status is None or status == s.status) for s in facts))


def _uniform(entry: Mapping[str, object], ev: _Evidence, eps: Sequence[Endpoint]) -> bool:
    """The precondition of EVERY ``skip`` (§BH65.3(3)): all that was received about the host is
    plain — a 403 or a redirect elsewhere — every open port answered, and the ledger knows
    nothing more."""
    facts, ports = (*ev.answers, *ev.probes), entry.get("ports")
    answered = {s.port for s in ev.answers} - {None}
    return (not ev.partial and isinstance(ports, list)
            and all(s.plain and (s.status == 403 or s.redirect in ("cross-host", "upgrade"))
                    for s in facts)
            and all(_int(p) in answered for p in ports) and all(_known(ep, facts) for ep in eps))


def _only_files(ev: _Evidence, live: Sequence[_Seen], eps: Sequence[Endpoint]) -> bool:
    """Whether a crawled host showed pages and files only. NEVER a ``skip``: no tool hands recon
    the content of a page, so nothing says what its scripts do."""
    return all(s.status == 200 for s in live) and all(
        endpoint_usable(ep) and ep.method.upper() == "GET" and "?" not in ep.url
        and (_path(ep) == "/" or _path(ep).lower().endswith(_FILE_SUFFIXES)) for ep in eps)


def classify_host(entry: Mapping[str, object], eps: Sequence[Endpoint],
                  others: Mapping[str, Mapping[str, object]]) -> tuple[str, str]:
    """``(tier, verdict)`` — first matching row of §BH65.3(3). PURE and TOTAL.

    ``entry`` is the host's ``assets.json`` entry, ``eps`` its usable ledger endpoints, ``others``
    every triaged entry by lowercase host. Each ``skip`` needs a complete set of POSITIVE
    evidence; whatever is missing falls back to the ``unknown`` of the same row."""
    ev = _evidence(entry)
    kinds: set[str] = {"api"} if ev.openapi else set()
    for ep in filter(endpoint_usable, eps):
        kinds |= surface_kinds(ep)
    if kinds:
        return "surface", "surface: " + ",".join(k for k in KINDS if k in kinds)
    if not ev.answers:
        return "unknown", "unknown: no-response"
    rep = entry.get("clone_of")
    if isinstance(rep, str) and _same_page(entry, others.get(rep.lower())):
        return "dup-of", f"dup-of {rep.lower()}"
    live = [s for s in ev.answers if s.redirect != "upgrade"] or list(ev.answers)
    uniform = _uniform(entry, ev, eps)
    if any(s.redirect == "login" for s in live):
        return "unknown", "unknown: login-redirect"
    away = {p.port for p in ev.probes if p.redirect == "cross-host"}
    # Each answering port is judged on its OWN probes: another port may serve something else.
    walled = {s.port for s in live if len(
        {p.path for p in ev.probes if p.status == 403 and p.port == s.port}) >= MIN_DENIED_PROBES}
    if all(s.status == 403 for s in live):
        wall = uniform and not away and all(s.port in walled for s in live)
        return ("skip", "skip: waf-wall") if wall else ("unknown", "unknown: forbidden")
    if all(s.redirect is not None for s in live):
        gone = (uniform and all(s.redirect == "cross-host" for s in live)
                and all(s.port in away | walled for s in live))
        return ("skip", "skip: redirect-only") if gone else ("unknown", "unknown: redirect")
    if any(s.status is not None and 200 <= s.status < 300 for s in live):
        if not ev.crawled:
            return "unknown", "unknown: not-crawled"
        return "unknown", ("unknown: only-files-seen" if _only_files(ev, live, eps)
                           else "unknown: no-surface-seen")
    status = next((s.status for s in live if s.status is not None and s.redirect is None), None)
    return "unknown", "unknown: no-status" if status is None else f"unknown: http-{status}"


def _unknown_rank(row: HostTriage) -> int:
    """The position of an ``unknown`` reason in :data:`UNKNOWN_ORDER`; 0 for any other tier."""
    reason = row.verdict.removeprefix("unknown: ")
    return next((i for i, r in enumerate(UNKNOWN_ORDER)
                 if row.tier == "unknown" and reason.startswith(r)), 0)


def triage_hosts(assets_doc: object | None,
                 endpoints: Sequence[Endpoint]) -> list[HostTriage] | None:
    """One :class:`HostTriage` per in-scope host, sorted by (tier, verdict group, -score, host);
    ``None`` when ``assets_doc`` is not a usable inventory. PURE, TOTAL, independent of the order
    of the assets. A host only the ledger knows (gau, Burp) is triaged too. A final dot names the
    same host, as for the guard: one row, never a ``skip``."""
    if not isinstance(assets_doc, Mapping) or usable_assets(assets_doc) is None:
        return None
    endpoints = [replace(ep, host=ep.host.rstrip(".")) if isinstance(ep.host, str)
                 and ep.host.endswith(".") else ep for ep in endpoints]
    by_host: dict[str, list[Endpoint]] = {}
    for ep in endpoints:
        if isinstance(ep.host, str) and ep.host:  # an unreadable record still forbids a skip
            by_host.setdefault(ep.host.lower(), []).append(ep)
    entries: dict[str, Mapping[str, object]] = {}
    dotted: dict[str, Mapping[str, object]] = {}
    for entry in _maps(assets_doc.get("assets")):
        host = entry.get("host")
        if isinstance(host, str) and (name := host.lower().rstrip(".")):
            (dotted if host.endswith(".") else entries).setdefault(name, entry)
    for name, entry in dotted.items():
        kept = entries.get(name, entry)
        raw = kept.get("evidence")
        entries[name] = {**kept, "evidence": {**raw, "partial": True}
                         if isinstance(raw, Mapping) else None}
    # A resolved IP that no scope asset admits (fmt "") is not a host of the scope.
    entries = {h: e for h, e in entries.items() if e.get("fmt") != "" or h in by_host}
    for host in by_host:
        entries.setdefault(host, {"host": host})
    verdicts = {h: classify_host(e, by_host.get(h, []), entries) for h, e in entries.items()}
    # A clone with a surface of its own is scored as itself.
    doc = {**assets_doc, "assets": [
        {**e, "host": h, "clone_of": None if verdicts[h][0] == "surface" else e.get("clone_of")}
        for h, e in sorted(entries.items())]}
    scores = {s.host: s for s in score_assets(doc, endpoints)}
    rows = [HostTriage(h, tier, verdict, scores[h].score, scores[h].priority)
            for h, (tier, verdict) in verdicts.items()]
    return sorted(rows, key=lambda r: (TIERS.index(r.tier), _unknown_rank(r),
                                       "" if r.tier == "surface" else r.verdict,
                                       -r.score, r.host))
