"""Deterministic asset scoring and stack / surface derivation (PLAN §S8-B.4, §S8-B.5(1)–(2)).

Integers only, pure functions, explicit sort keys. ``has_id`` is read where recon persists it
(``params == [{"name": "id", "in": "path"}]``) and nuclei signals in ``notes`` (F1, F2).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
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
