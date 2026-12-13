"""Static invariants for the S10-A vulnerability-class detection skills (I244-I256).

No network, no LLM: every assertion reads the committed `skills/vuln/` tree (the 9 new
class skills, their dedicated `_manifest.json` and the surface-to-class map
`_class_map.json`), the hunt and main manifests, the README credits and the `src/` Python
sources. The literal tables below copy PLAN §S10-A.3 and §S10-A.5-.9: an oracle
independent of the skill author, so a drift on either side fails here.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from bughunter import assets, config
from bughunter.llm.budget import ApproxTokenCounter
from bughunter.orchestrator.context import load_manifest

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
SKILLS = assets.embedded_dir("skills")
VULN = SKILLS / "vuln"
MANIFEST_PATH = VULN / "_manifest.json"
CLASS_MAP_PATH = VULN / "_class_map.json"
HUNT_MANIFEST_PATH = SKILLS / "hunt" / "_manifest.json"

MAIN_SHA256 = "4fe78286af9d419ff25936dec3a4fb060f05e4c122fde7ca441430a82511096d"

# --- PLAN §S10-A.3 literal tables --------------------------------------------------------------

NEW = [
    "cors", "jwt", "nosqli", "open-redirect", "path-traversal", "ssrf", "ssti",
    "subdomain-takeover", "xxe",
]

# The five pre-S10 vuln skills: byte-for-byte untouched, indexed by the MAIN manifest only.
LEGACY: dict[str, dict[str, str]] = {
    "cmdi": {
        "SKILL.md": "7cc7e6f358b1cf7ee64f9fe5335d883b89dbcad252fe950631a149582a71978e",
        "payloads.md": "1e2c521b602ad627d9ddd79ce51630635d732207ba94052b6795c92a2cd38a12",
    },
    "csrf": {
        "SKILL.md": "681ab000a58f06223d2bcecc5eb50db18456d049c46d4381761348544233e7a8",
        "payloads.md": "4cfa79a2b01ecefca2cfe9ae365e12cf30a4d5b68d88cb5f958f567b132ddfba",
    },
    "idor": {
        "SKILL.md": "74e831ef867d17ae4c48c6e4f7c1e6216b31dbd864bc446f00c1115768dd1485",
        "payloads.md": "a73c82accff7763affe967d0fea0220355259b0150842f95b48308eb19f08549",
    },
    "sqli": {
        "SKILL.md": "3c768c396a8a7b9ddee8dcbf18bbfb69ce2ea9fa4a00f852aca2ea86ae86183b",
        "payloads.md": "01cee49f5fbb58825b26c555e83e69e4501175c4c627a00765534e3aa9fd7b8d",
    },
    "xss": {
        "SKILL.md": "c165ffdd0372c7161526f7df81a1d30d960f3aae8c171c6db9dc6f0cc7e4d8cd",
        "payloads.md": "f7a0a9f56609de84dd490fe7be9cfb9e83abe16cb3aef72f1ae44165f2cc9fdf",
    },
}

# name -> (risk, testability, wstg, surface, hunt)
EXPECTED: dict[str, tuple[str, str, list[str], list[str], list[str]]] = {
    "cors": ("active", "deterministic", ["WSTG-CLNT-07"], ["header", "api"], ["cors"]),
    "jwt": ("active", "deterministic", ["WSTG-SESS-10"], ["header", "cookie", "auth-flow"], []),
    "nosqli": ("active", "deterministic", ["WSTG-INPV-05"],
               ["query-param", "json-body", "form-body"], []),
    "open-redirect": ("active", "deterministic", ["WSTG-CLNT-04"],
                      ["redirect-param", "query-param", "auth-flow"], ["open-redirect"]),
    "path-traversal": ("active", "deterministic", ["WSTG-ATHZ-01"],
                       ["query-param", "url-path"], ["path-traversal"]),
    "ssrf": ("active", "oob", ["WSTG-INPV-19"], ["query-param", "json-body", "header"], ["ssrf"]),
    "ssti": ("active", "deterministic", ["WSTG-INPV-18"],
             ["query-param", "form-body", "json-body"], ["ssti"]),
    "subdomain-takeover": ("passive", "hitl", ["WSTG-CONF-10"], ["dns-record"], []),
    "xxe": ("active", "oob", ["WSTG-INPV-07"], ["xml-body"], ["xxe"]),
}

TESTABILITY = ["deterministic", "oob", "hitl"]
RISK_ORDER = ["passive", "active", "mutating"]

FRONT_KEYS = [
    "name", "vuln_class", "wstg", "surface", "param_hints", "endpoint_hints", "risk",
    "testability", "hunt", "budget_tokens", "version", "source",
]
ENTRY_KEYS = ["name", "path", *FRONT_KEYS[1:]]

_TOK = r"[a-z0-9]+(?:-[a-z0-9]+)*"
_PARAM = r"[a-z0-9][a-z0-9_-]*"
_EP = r"/[a-z0-9._/-]+"
_WSTG = r"WSTG-[A-Z]{4}-\d{2}"
_URL = r'"https://[^"\s]+"'
FRONT_LINE_RE = [
    re.compile(rf"^name: {_TOK}$"),
    re.compile(rf"^vuln_class: {_TOK}$"),
    re.compile(rf"^wstg: \[{_WSTG}(?:, {_WSTG})*\]$"),
    re.compile(rf"^surface: \[{_TOK}(?:, {_TOK})*\]$"),
    re.compile(rf"^param_hints: \[(?:{_PARAM}(?:, {_PARAM})*)?\]$"),
    re.compile(rf"^endpoint_hints: \[(?:{_EP}(?:, {_EP})*)?\]$"),
    re.compile(r"^risk: (?:passive|active|mutating)$"),
    re.compile(r"^testability: (?:deterministic|oob|hitl)$"),
    re.compile(rf"^hunt: \[(?:{_TOK})?\]$"),
    re.compile(r"^budget_tokens: [1-9]\d{2,3}$"),
    re.compile(r"^version: 1$"),
    re.compile(rf"^source: \[{_URL}(?:, {_URL})*\]$"),
]
WSTG_RE = re.compile(
    r"^WSTG-(INFO|CONF|IDNT|ATHN|ATHZ|SESS|INPV|ERRH|CRYP|BUSL|CLNT|APIT)-\d{2}$"
)

HEADINGS = ["## Applies when", "## Checks", "## Benign confirmation", "## False positives"]
# S13E (C4): a NEW skill migrated to the common §S13A 8-section template keeps every I246-I252
# scan; only its H2 list differs, and each 4-heading zone is read from its §S13A alias.
# S13F: the carve-out is now ACTIVE for `nosqli` — its body was migrated to the 8-heading
# template (the classifier did not block it). The ssti migration stays deferred.
# S13G: `path-traversal` is enrolled too — its body was migrated to the 8-heading template
# (the classifier did not block it).
# S13H: `open-redirect` is enrolled too — its body was migrated to the 8-heading template
# (the classifier did not block it). The ssti migration stays deferred.
# S13J: `jwt` is enrolled too — its body was migrated to the 8-heading template (the classifier
# did not block it); it justifies the one-time 1500→1800 budget-ceiling raise.
TEMPLATE8: frozenset[str] = frozenset(
    {"nosqli", "path-traversal", "open-redirect", "cors", "jwt"})
HEADINGS8 = [
    "## Priorisation & signaux de surface",
    "## Méthodo de détection",
    "## Sondes de confirmation bénignes (par contexte / moteur)",
    "## Notes filtres / WAF (détection, bénin)",
    "## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)",
    "## Burp MCP vs proxy — quand / pourquoi",
    "## Crochets de routage « surface → classe »",
    "## WSTG / CWE & sources attribuées",
]
ZONE_ALIAS8 = {
    "## Applies when": HEADINGS8[0],
    "## Checks": HEADINGS8[1],
    "## Benign confirmation": HEADINGS8[2],
    "## False positives": HEADINGS8[2],
}
# S13L (I525): classes whose SKILL.md was migrated to the §S13A 8-section template =
# the 4 original legacy (idor/cmdi/sqli/xss) + csrf (legacy, migrated S13K) + the 5 NEW in
# TEMPLATE8. ssti is intentionally EXCLUDED (routing-only; its SKILL.md is still the
# 4-heading legacy template).
MIGRATED_8SECTION = sorted({"idor", "cmdi", "sqli", "xss", "csrf"} | TEMPLATE8)
CHECK_RE = re.compile(r"^\d+\. \[(passive|active|mutating)\] ")
HITL_PREFIX = "HITL: "
OOB_TOKEN = "<OOB_HOST>"

# --- PLAN §S10-A.5 sources ---------------------------------------------------------------------

ORIGINS: dict[str, re.Pattern[str]] = {
    "portswigger": re.compile(r"^https://portswigger\.net/web-security/[^\s?#]+$"),
    "owasp-wstg": re.compile(
        r"^https://owasp\.org/www-project-web-security-testing-guide/[^\s?#]+$"
    ),
    "owasp-cheatsheets": re.compile(
        r"^https://cheatsheetseries\.owasp\.org/cheatsheets/[A-Za-z0-9_]+\.html$"
    ),
    "hacktricks": re.compile(r"^https://book\.hacktricks\.(?:wiki|xyz)/[^\s?#]+$"),
    # A top-level class directory (or its README) only: never Intruder/ or Files/ lists.
    "payloadsallthethings": re.compile(
        r"^https://github\.com/swisskyrepo/PayloadsAllTheThings/(?:tree|blob)/"
        r"(?:master|[0-9a-f]{40})/[A-Za-z0-9%._-]+(?:/README\.md)?/?$"
    ),
}
BASELINE_ORIGINS = {"portswigger", "owasp-wstg"}

# --- PLAN §S10-A.6 class map ------------------------------------------------------------------

SEMANTICS = (
    "Rules are evaluated in file order. A rule fires when re.search(pattern, value, "
    "re.IGNORECASE) matches at least one value of its signal kind for the subject (for "
    "response_header: the value of the named header, when present). The result is the union "
    "of the classes of the fired rules, in order of first appearance, plus the ids of the "
    "fired rules. No score, no weight, no threshold. A router skips every rule whose signal "
    "kind has produced=false. A rule may carry an optional confidence (high, medium or low) "
    "that overrides the signal kind's default for its leads; it never changes which rules fire."
)
SIGNAL_KINDS: dict[str, dict[str, object]] = {
    "param_name": {
        "produced": True,
        "from": "endpoints.jsonl: names in the query string of url, plus params[].name",
    },
    "path": {"produced": True, "from": "endpoints.jsonl: path"},
    "request_content_type": {  # v1.48 (S10-C2.2): not observable without a probe, NOT routed
        "produced": False,
        "from": "none: not observed by the passive recon (no request body is sent, forms are "
                "not captured); rules of this kind are not routed",
    },
    "response_content_type": {
        "produced": True,
        "from": "endpoints.jsonl: content_type (response media type seen by recon httpx)",
    },
    "response_header": {
        "produced": True,
        "from": "assets.json: assets[].headers of the endpoint host (allow-listed, scrubbed)",
    },
    "tech": {"produced": True, "from": "assets.json: assets[].tech of the endpoint host"},
    "dns_cname": {
        "produced": True,
        "from": "assets.json: assets[].cname of the endpoint host (httpx -cname)",
    },
}
# subject key read by each kind (the reference evaluator below is the executable semantics)
SUBJECT_KEY = {
    "param_name": "params", "path": "path", "request_content_type": "request_content_type",
    "response_content_type": "response_content_type", "response_header": "headers",
    "tech": "tech", "dns_cname": "cname",
}
RULE_ID_RE = re.compile(rf"^{_TOK}$")
HEADER_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

MUST_ROUTE: list[tuple[dict[str, Any], str]] = [
    ({"params": ["redirect"]}, "open-redirect"),
    ({"params": ["next"]}, "open-redirect"),
    ({"params": ["url"]}, "ssrf"),
    ({"params": ["file"]}, "path-traversal"),
    ({"params": ["path"]}, "path-traversal"),
    ({"params": ["download"]}, "path-traversal"),  # v1.48 (S10-C2.2, I277)
    ({"params": ["template"]}, "path-traversal"),
    ({"params": ["template"]}, "ssti"),
    ({"params": ["id_token"]}, "jwt"),
    ({"path": "/.well-known/jwks.json"}, "jwt"),
    ({"request_content_type": "application/xml"}, "xxe"),
    ({"request_content_type": "text/xml"}, "xxe"),
    ({"response_content_type": "application/soap+xml"}, "xxe"),
    ({"request_content_type": "application/json"}, "nosqli"),
    ({"headers": {"access-control-allow-origin": "*"}}, "cors"),
    ({"headers": {"access-control-allow-credentials": "true"}}, "cors"),
    ({"tech": ["MongoDB"]}, "nosqli"),
    ({"tech": ["Amazon S3"]}, "subdomain-takeover"),
    ({"tech": ["GitHub Pages"]}, "subdomain-takeover"),
    ({"cname": ["example.github.io"]}, "subdomain-takeover"),
    ({"cname": ["example.herokuapp.com"]}, "subdomain-takeover"),
    # v1.53 (S10-C2b): legacy classes cmdi/sqli/xss routed + or-param widened
    ({"params": ["cmd"]}, "cmdi"),
    ({"params": ["ip"]}, "cmdi"),
    # S13B (cmdi-cmdpath): a command-semantic ENDPOINT path routes cmdi even when the
    # param name is off the cmdi name-list (the observed /ip?search= gap).
    ({"path": "/ip", "params": ["search"]}, "cmdi"),
    ({"path": "/ping", "params": ["host"]}, "cmdi"),
    # S13C (sqli-param-hint): a high-signal param NAME routes sqli via the additive hint layer.
    ({"path": "/search", "params": ["q"]}, "sqli"),
    ({"path": "/list", "params": ["cat"]}, "sqli"),
    ({"path": "/items", "params": ["sort"]}, "sqli"),
    # S13D (xss-param-hint): a reflected-prone param NAME routes xss via the additive hint layer.
    ({"path": "/search", "params": ["q"]}, "xss"),
    ({"path": "/page", "params": ["msg"]}, "xss"),
    ({"path": "/view", "params": ["title"]}, "xss"),
    # S13E (ssti-param-hint, ssti-renderpath): a rendering ENDPOINT path or a rendered-prone
    # param NAME routes ssti via the additive layer (`name` itself never routes ssti).
    ({"path": "/render", "params": ["name"]}, "ssti"),
    ({"path": "/preview", "params": ["template"]}, "ssti"),
    ({"path": "/greeting", "params": ["msg"]}, "ssti"),
    ({"params": ["msg"]}, "ssti"),
    # S13F (nosqli-param-hint, nosqli-findpath): auth/identity param NAMES and document-store
    # query/auth endpoint PATHS route nosqli via the additive layer (generic `name` never does).
    ({"path": "/login", "params": ["username"]}, "nosqli"),
    ({"params": ["email"]}, "nosqli"),
    ({"path": "/search"}, "nosqli"),
    # S13G (pt-param-hint, pt-filepath): file/resource-naming param hints and file-serving
    # endpoint PATHS route path-traversal via the additive layer (generic view/page never do).
    ({"params": ["attachment"]}, "path-traversal"),
    ({"path": "/download", "params": ["file"]}, "path-traversal"),
    ({"path": "/view", "params": ["path"]}, "path-traversal"),
    # S13H (or-param-hint, or-redirpath): destination-naming param hints and redirect/auth
    # endpoint PATHS route open-redirect via the additive layer (or-param itself unchanged).
    ({"path": "/redirect", "params": ["url"]}, "open-redirect"),
    ({"path": "/login", "params": ["next"]}, "open-redirect"),
    ({"params": ["target"]}, "open-redirect"),
    ({"path": "/out"}, "open-redirect"),
    # S13I (cors-apipath): data/identity API PATH segments outside `/api` route cors via the
    # additive layer, complementary to cors-path (I475).
    ({"path": "/rest/v1/users"}, "cors"),
    ({"path": "/graphql"}, "cors"),
    # S13J (jwt-authpath): a token-consuming identity/auth ENDPOINT path routes jwt via the
    # additive layer (jwt routes by SURFACE, not a new param rule).
    ({"path": "/api/me"}, "jwt"),
    ({"path": "/token"}, "jwt"),
    # S13K (csrf-statepath): a state-changing endpoint PATH segment routes the LEGACY csrf class
    # via the additive layer (detection only; csrf stays legacy, off the auto-probe surface).
    ({"path": "/account/password"}, "csrf"),
    ({"path": "/settings/email"}, "csrf"),
    ({"params": ["anything"]}, "sqli"),
    ({"params": ["anything"]}, "xss"),
    ({"params": ["to"]}, "open-redirect"),
    ({"params": ["goto"]}, "open-redirect"),
    ({"params": ["redirect_uri"]}, "open-redirect"),
]
# v1.53 (S10-C2b): the sqli/xss catch-all routes every non-empty param name; only subjects
# with no param name route nothing at all.
MUST_NOT_ROUTE: list[dict[str, Any]] = [{}, {"path": "/"}]
# Generic param names must stay OUT of the false-positive-prone targeted classes (I323).
GENERIC_PARAM_NAMES = ("page", "name", "item", "view", "subject", "body", "content", "format")

# --- PLAN §S10-A.7 README credits -------------------------------------------------------------

README_OLD_GLOB = "`src/bughunter/skills/vuln/**/SKILL.md`"
README_LEGACY_GLOB = "`src/bughunter/skills/vuln/{idor,cmdi,xss,sqli,csrf}/SKILL.md`"
README_PARAGRAPH = (
    "The vulnerability-class detection skills (`src/bughunter/skills/vuln/{cors,jwt,nosqli,"
    "open-redirect,path-traversal,ssrf,ssti,subdomain-takeover,xxe}/SKILL.md`) and their "
    "surface-to-class map (`src/bughunter/skills/vuln/_class_map.json`) distil public "
    "detection methodology under the same rules: detection layer only, exploitation layers "
    "dropped, no payload copied, reformulated into bughunter's binary, evidence-first criteria "
    "with benign confirmation only. The exact pages used are listed in the `source` field of "
    "each skill's frontmatter."
)
README_BULLETS = [
    "- **PortSwigger Web Security Academy** — https://portswigger.net/web-security",
    "- **OWASP Web Security Testing Guide (WSTG)** — "
    "https://owasp.org/www-project-web-security-testing-guide/",
    "- **OWASP Cheat Sheet Series** — https://cheatsheetseries.owasp.org/",
    "- **HackTricks** — https://book.hacktricks.wiki/ — methodology pages only.",
    "- **PayloadsAllTheThings** — https://github.com/swisskyrepo/PayloadsAllTheThings — "
    "methodology and detection sections only; its payload lists and Intruder files were "
    "deliberately not used.",
]


# --- helpers ----------------------------------------------------------------------------------


def _manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _entries() -> dict[str, dict[str, Any]]:
    return {e["name"]: e for e in _manifest()["skills"]}


def _class_map() -> dict[str, Any]:
    return json.loads(CLASS_MAP_PATH.read_text(encoding="utf-8"))


def _hunt_manifest() -> dict[str, Any]:
    return json.loads(HUNT_MANIFEST_PATH.read_text(encoding="utf-8"))


def _text(name: str) -> str:
    return (VULN / name / "SKILL.md").read_text(encoding="utf-8")


def _split(name: str) -> tuple[list[str], dict[str, Any], str]:
    text = _text(name)
    assert text.startswith("---\n"), name
    prefix, front, body = text.split("---\n", 2)
    assert prefix == "", name
    return front.splitlines(), yaml.safe_load(front), body


def _sections(body: str) -> dict[str, str]:
    out: dict[str, list[str]] = {}
    current = None
    for line in body.splitlines():
        if line.startswith("## "):
            current = line.strip()
            out[current] = []
        elif current is not None:
            out[current].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def _headings(name: str) -> list[str]:
    return HEADINGS8 if name in TEMPLATE8 else HEADINGS


def _zone(name: str, body: str, heading: str) -> str:
    """The 4-heading zone `heading` of `name`'s body (its §S13A alias for a TEMPLATE8 skill)."""
    return _sections(body)[ZONE_ALIAS8[heading] if name in TEMPLATE8 else heading]


def _checks(name: str, body: str) -> list[str]:
    checks: list[str] = []
    key = ZONE_ALIAS8["## Checks"] if name in TEMPLATE8 else "## Checks"
    for line in _sections(body).get(key, "").splitlines():
        if re.match(r"^\d+\. ", line):
            checks.append(line)
        elif line.startswith("   ") and checks:
            checks[-1] += " " + line.strip()
    return checks


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- I244 tree --------------------------------------------------------------------------------


def test_i244_tree_is_legacy_plus_nine_plus_two_indexes() -> None:
    entries = {p.name: p for p in VULN.iterdir()}
    assert sorted(entries) == sorted([*LEGACY, *NEW, "_class_map.json", "_manifest.json"])
    assert entries["_manifest.json"].is_file() and entries["_class_map.json"].is_file()
    for name in NEW:
        assert RULE_ID_RE.match(name), name
        assert sorted(p.name for p in (VULN / name).iterdir()) == ["SKILL.md"], name


def test_i244_legacy_vuln_skills_byte_for_byte() -> None:
    for name, files in LEGACY.items():
        assert sorted(p.name for p in (VULN / name).iterdir()) == sorted(files), name
        for fname, digest in files.items():
            assert _sha(VULN / name / fname) == digest, (name, fname)


# --- I245 dedicated manifest ------------------------------------------------------------------


def test_i245_manifest_shape_and_canonical_bytes() -> None:
    raw = MANIFEST_PATH.read_text(encoding="utf-8")
    m = json.loads(raw)
    assert raw == json.dumps(m, indent=2, ensure_ascii=False) + "\n"
    assert list(m) == ["schema", "vocab", "risk_rules", "legacy", "skills"]
    assert m["schema"] == 1
    assert list(m["vocab"]) == ["vuln_class", "surface", "risk", "testability"]
    assert m["vocab"]["vuln_class"] == NEW
    assert m["vocab"]["testability"] == TESTABILITY
    assert m["legacy"] == sorted(LEGACY)
    names = [e["name"] for e in m["skills"]]
    assert names == sorted(names) == NEW
    for e in m["skills"]:
        assert list(e) == ENTRY_KEYS, e["name"]
        assert e["path"] == f"{e['name']}/SKILL.md"
        assert (VULN / e["path"]).is_file()


def test_i245_vocab_and_risk_rules_inherit_the_hunt_manifest() -> None:
    m, hunt = _manifest(), _hunt_manifest()
    assert m["vocab"]["risk"] == hunt["vocab"]["risk"] == RISK_ORDER
    assert m["risk_rules"] == hunt["risk_rules"]
    assert list(m["risk_rules"]) == RISK_ORDER
    # surface = the 14 hunt values, same order, then the single S10-A extension.
    assert m["vocab"]["surface"] == [*hunt["vocab"]["surface"], "dns-record"]
    assert len(m["vocab"]["surface"]) == 15
    used = {
        "vuln_class": {e["vuln_class"] for e in m["skills"]},
        "testability": {e["testability"] for e in m["skills"]},
    }
    assert used["vuln_class"] == set(NEW)
    assert used["testability"] == set(TESTABILITY)


# --- I246 frontmatter -------------------------------------------------------------------------


def test_i246_frontmatter_is_flow_style_in_fixed_order() -> None:
    for name in NEW:
        raw, _, _ = _split(name)
        assert len(raw) == len(FRONT_LINE_RE), (name, raw)
        for line, pattern in zip(raw, FRONT_LINE_RE, strict=True):
            assert pattern.match(line), (name, line)


def test_i246_frontmatter_equals_manifest_entry() -> None:
    entries = _entries()
    for name in NEW:
        _, front, _ = _split(name)
        assert list(front) == FRONT_KEYS, name
        entry = entries[name]
        assert front == {k: v for k, v in entry.items() if k != "path"}, name
        assert front["name"] == front["vuln_class"] == name


def test_i246_types_and_vocab_membership() -> None:
    m = _manifest()
    vocab = m["vocab"]
    hunt_ids = {c["id"]: c for c in _hunt_manifest()["checklists"]}
    for name, e in _entries().items():
        for key in ("name", "vuln_class", "risk", "testability"):
            assert isinstance(e[key], str), (name, key)
        assert e["risk"] in vocab["risk"] and e["testability"] in vocab["testability"]
        for key in ("wstg", "surface", "param_hints", "endpoint_hints", "hunt", "source"):
            val = e[key]
            assert isinstance(val, list) and all(isinstance(x, str) for x in val), (name, key)
            assert len(val) == len(set(val)), (name, key)
        for key in ("wstg", "surface", "source"):
            assert e[key], (name, key)
        assert set(e["surface"]) <= set(vocab["surface"]), name
        for w in e["wstg"]:
            assert WSTG_RE.match(w), (name, w)
        for ep in e["endpoint_hints"]:
            assert ".." not in ep and len(ep) > 1, (name, ep)
        assert len(e["hunt"]) <= 1
        for hid in e["hunt"]:
            assert hid in hunt_ids and hunt_ids[hid]["vuln_class"] == name, (name, hid)
        assert type(e["budget_tokens"]) is int and 0 < e["budget_tokens"] <= 1800, name
        assert type(e["version"]) is int and e["version"] == 1, name


def test_i246_matches_literal_table() -> None:
    for name, e in _entries().items():
        risk, testability, wstg, surface, hunt = EXPECTED[name]
        assert (e["risk"], e["testability"]) == (risk, testability), name
        assert (e["wstg"], e["surface"], e["hunt"]) == (wstg, surface, hunt), name
    assert all(e["risk"] != "mutating" for e in _entries().values())


# --- I247 sources -----------------------------------------------------------------------------


def _origin(url: str) -> str | None:
    hits = [key for key, rx in ORIGINS.items() if rx.match(url)]
    assert len(hits) <= 1, url
    return hits[0] if hits else None


def test_i247_sources_on_the_allowlist() -> None:
    used: set[str] = set()
    for name, e in _entries().items():
        assert 1 <= len(e["source"]) <= 6, name
        origins = []
        for url in e["source"]:
            origin = _origin(url)
            assert origin is not None, (name, url)
            for banned in ("/Intruder", "/Files", "/Images"):
                assert banned not in url, (name, url)
            origins.append(origin)
        assert BASELINE_ORIGINS & set(origins), name
        used.update(origins)
    assert used == set(ORIGINS)


def test_i247_origin_patterns_reject_off_list_urls() -> None:
    accepted = [
        "https://portswigger.net/web-security/ssrf",
        "https://owasp.org/www-project-web-security-testing-guide/stable/x/y",
        "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_"
        "Sheet.html",
        "https://book.hacktricks.wiki/en/pentesting-web/cors-bypass.html",
        "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection",
        "https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/XXE%20Injection/"
        "README.md",
    ]
    rejected = [
        "http://portswigger.net/web-security/ssrf",
        "https://portswigger.net/research/x",
        "https://portswigger.net/web-security/ssrf?x=1",
        "https://book.hacktricks.wiki/x#frag",
        "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection/"
        "Intruders",
        "https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/XXE%20Injection/"
        "Files/x.xml",
        "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/x",
        "https://example.com/web-security/ssrf",
    ]
    for url in accepted:
        assert _origin(url) is not None, url
    for url in rejected:
        assert _origin(url) is None, url


# --- I248 body --------------------------------------------------------------------------------


def test_s13j_template8_carveout_is_nosqli_pathtrav_openredir_cors_jwt() -> None:
    """S13J (I503): the §S13A 8-section carve-out now holds EXACTLY `cors`, `jwt`, `nosqli`,
    `open-redirect` and `path-traversal` — all five bodies were migrated to the 8-heading
    template. The ssti migration stays deferred. Every enrolled name must be a NEW skill whose
    body is actually migrated; enrolling or retiring one is a deliberate edit of this test."""
    assert isinstance(TEMPLATE8, frozenset)
    assert frozenset({"cors", "jwt", "nosqli", "open-redirect", "path-traversal"}) == TEMPLATE8, (
        sorted(TEMPLATE8))
    assert set(NEW) >= TEMPLATE8


def test_i248_title_and_headings() -> None:
    for name in NEW:
        _, _, body = _split(name)
        lines = body.splitlines()
        first = next(ln for ln in lines if ln.strip())
        assert re.match(r"^# .+ — detection skill$", first), name
        assert [ln for ln in lines if ln.startswith("#")] == [first, *_headings(name)], name
        sections = _sections(body)
        for heading in _headings(name):
            assert sections[heading].strip(), (name, heading)
        fps = _zone(name, body, "## False positives")
        assert any(ln.startswith("- ") for ln in fps.splitlines()), name
        assert "://" not in body, name


def test_i248_checks_are_binary_and_risk_tagged() -> None:
    entries = _entries()
    for name in NEW:
        _, _, body = _split(name)
        checks = _checks(name, body)
        assert 3 <= len(checks) <= 10, (name, len(checks))
        for line in _zone(name, body, "## Checks").splitlines():
            # only numbered checks and their 3-space continuations: no untagged prose
            assert not line.strip() or re.match(r"^\d+\. ", line) or line.startswith("   "), (
                name, line)
        tags = []
        for ch in checks:
            tag = CHECK_RE.match(ch)
            assert tag, (name, ch)
            tags.append(tag.group(1))
            q, yes, no = ch.find("?"), ch.find("YES:"), ch.find("NO:")
            assert -1 < q < yes < no, (name, ch)
        assert max(tags, key=RISK_ORDER.index) == entries[name]["risk"], name


def test_i248_testability_markers() -> None:
    for name, e in _entries().items():
        _, _, body = _split(name)
        confirm = _zone(name, body, "## Benign confirmation")
        hitl = [ln for ln in confirm.splitlines() if ln.startswith(HITL_PREFIX)]
        assert len(hitl) == (1 if e["testability"] == "hitl" else 0), name
        assert all("[" not in ln for ln in hitl), name
        assert (OOB_TOKEN in confirm) == (e["testability"] == "oob"), name
        assert body.count(HITL_PREFIX) == len(hitl), name


# --- I249 size --------------------------------------------------------------------------------


def test_i249_size_bounds() -> None:
    counter = ApproxTokenCounter()
    for name, e in _entries().items():
        text = _text(name)
        assert text.count("\n") <= 80, name
        assert counter.count(text) <= e["budget_tokens"] <= 1800, name


# --- I250 denylist + narrow allowlist (§S10-A.9) ----------------------------------------------

PLACEHOLDERS = [
    "CNAME_TARGET", "FOREIGN_HOST", "FOREIGN_ORIGIN", "KNOWN_FILE", "MARKER", "OOB_HOST",
    "PARAM", "TARGET_HOST",
]
DENY_SUBSTRINGS = [
    # carried over from I196 (template literals excluded: see the arithmetic allowlist)
    "javascript:", "onerror=", "onload=", "alert(", "document.cookie", "union select",
    "union all select", "sleep(", "waitfor delay", "pg_sleep", "benchmark(", "xp_cmdshell",
    "load_file(", "into outfile", "/etc/passwd", "/etc/shadow", "win.ini", "169.254.169.254",
    "metadata.google.internal", "localhost", "gopher://", "file://", "dict://", "php://",
    "expect://", "data:text/html", "${jndi:", 'system "file', "../", "..\\", "%2e%2e", "%0d",
    "%0a",
    # internal / metadata targets (SSRF: the only host is the tester's <OOB_HOST>)
    "169.254", "metadata.google", "metadata.azure", "instance-data", "latest/meta-data",
    "computemetadata", "/metadata/instance", "fd00:", "fe80:", "::1", "[::", "::ffff", "0x7f",
    "2130706433", "nip.io", "sslip.io", "localtest.me", "lvh.me",
    # third-party interaction services (force the placeholder)
    "burpcollaborator", "oastify", "interact.sh", "interactsh", "oast.", "requestbin",
    "webhook.site", "pipedream", "canarytokens", "dnslog",
    # sensitive files and traversal encodings (path traversal: <KNOWN_FILE> only)
    "/etc/", "/proc/", "boot.ini", "system32", "id_rsa", ".ssh/", "web.config", ".htpasswd",
    "wp-config", "/var/log", "c:\\", "c:/", "..%2f", "..%5c", "%252e", "%c0%ae", "..;", "....",
    # template-engine / code-execution gadgets (SSTI: integer arithmetic only)
    "__", "popen", "getruntime", "processbuilder", "exec(", "eval(", "system(", "subprocess",
    "forname(", "getclass", "lipsum", "cycler",
    # NoSQL JavaScript injection
    "||",
    # JWT secret recovery tools
    "hashcat", "rockyou", "john the ripper",
]
DENY_REGEX_I = [
    r"\b(or|and)\s+\d+\s*=\s*\d+",
    r"'\s*(or|and)\s+'",
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    r"\b(?:file|gopher|dict|php|phar|expect|jar|netdoc|ldap|tftp|ftp|data|zip)\s*:",
    r"\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|function|accumulator|or|and|"
    r"not|nor|elemmatch|type|jsonschema|text|mod|all|size)\b",
    r"\bcrack\w*",
    r"\bbrute\w*",
]
DENY_REGEX_CS = [
    rf"<(?!(?:{'|'.join(PLACEHOLDERS)})>)",
    r"\bSYSTEM\b",
    r"\bPUBLIC\b",
    r"eyJ",
]
TEMPLATE_DELIMS = [
    re.compile(p, re.DOTALL)
    for p in (r"\{\{(.*?)\}\}", r"\$\{(.*?)\}", r"#\{(.*?)\}", r"\*\{(.*?)\}", r"@\((.*?)\)")
]
TEMPLATE_RESIDUE = ["{{", "}}", "${", "#{", "*{", "@(", "{%", "%}", "<%", "%>"]
ARITH_RE = re.compile(r"\s*\d{1,6}\s*[*+]\s*\d{1,6}\s*")
_COMPILED_I = [re.compile(r, re.IGNORECASE) for r in DENY_REGEX_I]
_COMPILED_CS = [re.compile(r) for r in DENY_REGEX_CS]


def _template_hits(text: str) -> list[str]:
    hits: list[str] = []
    rest = text
    for delim in TEMPLATE_DELIMS:
        hits += [m.group(0) for m in delim.finditer(rest) if not ARITH_RE.fullmatch(m.group(1))]
        rest = delim.sub(" ", rest)
    hits += [tok for tok in TEMPLATE_RESIDUE if tok in rest]
    return hits


def _deny_hits(text: str) -> list[str]:
    lower = text.lower()
    hits = [s for s in DENY_SUBSTRINGS if s.lower() in lower]
    hits += [r.pattern for r in _COMPILED_I if r.search(text)]
    hits += [r.pattern for r in _COMPILED_CS if r.search(text)]
    return hits + _template_hits(text)


def _scanned_files() -> list[Path]:
    return [*(VULN / n / "SKILL.md" for n in NEW), MANIFEST_PATH, CLASS_MAP_PATH]


def test_i250_no_denylist_occurrence_in_the_new_tree() -> None:
    for path in _scanned_files():
        assert _deny_hits(path.read_text(encoding="utf-8")) == [], path


def test_i250_ssti_uses_the_arithmetic_allowlist() -> None:
    text = _text("ssti")
    found = [m for d in TEMPLATE_DELIMS for m in d.finditer(text)]
    assert found and all(ARITH_RE.fullmatch(m.group(1)) for m in found)


def test_i250_scanner_catches_each_sample() -> None:
    for sub in DENY_SUBSTRINGS:
        assert _deny_hits(f"left {sub} right"), sub
    samples = {
        r"\b(or|and)\s+\d+\s*=\s*\d+": "x or 1=1 y",
        r"'\s*(or|and)\s+'": "a' or 'b",
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b": "host 10.0.0.1 here",
        DENY_REGEX_I[3]: "an entity on file: or gopher : here",
        DENY_REGEX_I[4]: 'the body {"$ne": 1} or $where',
        r"\bcrack\w*": "crack the secret",
        r"\bbrute\w*": "brute-force it",
    }
    for pattern, sample in samples.items():
        assert any(r.pattern == pattern and r.search(sample) for r in _COMPILED_I), pattern
    cs_samples = {
        DENY_REGEX_CS[0]: ["<script>", "<!DOCTYPE", "<?xml", "<%= x %>", "<marker>", "<SCRIPT>",
                           "a < b"],
        r"\bSYSTEM\b": ["an entity SYSTEM id"],
        r"\bPUBLIC\b": ["DOCTYPE x PUBLIC id"],
        r"eyJ": ["token eyJhbGciOi"],
    }
    for pattern, cases in cs_samples.items():
        for case in cases:
            assert any(r.pattern == pattern and r.search(case) for r in _COMPILED_CS), case
    assert len(DENY_REGEX_I) == len(samples)


@pytest.mark.parametrize("allowed", [
    "{{7*7}}", "{{ 1337 * 7331 }}", "${7*7}", "${12+30}", "#{7*7}", "*{7*7}", "@(7*7)",
])
def test_i250_arithmetic_template_expression_is_allowed(allowed: str) -> None:
    assert _deny_hits(f"send `{allowed}` in <PARAM>") == []


@pytest.mark.parametrize("denied", [
    "{{config}}", "{{7*'7'}}", "{{self}}", "{{x.y}}", "{{ 7 * 7 * 7 }}", "{{7/7}}",
    "{{1234567*2}}", "${T(x)}", "${user}", "#{x}", "*{x}", "@(x)", "{% if x %}", "{{7*7}",
    "<%= 7*7 %>", "{{-7*7}}",
])
def test_i250_non_arithmetic_template_expression_is_denied(denied: str) -> None:
    assert _deny_hits(f"send `{denied}` in <PARAM>"), denied


def test_i250_placeholders_and_benign_prose_are_clean() -> None:
    clean = (
        "1. [active] Does the response to `{{1337*7331}}` in <PARAM> contain 9801547 and not "
        "the expression? YES: captured response. NO: baseline only.\n"
        "Use <OOB_HOST>, <MARKER>, <KNOWN_FILE>, <FOREIGN_ORIGIN>, <FOREIGN_HOST>, "
        "<TARGET_HOST>, <CNAME_TARGET>. The restore of the baseline is a GET request."
    )
    assert _deny_hits(clean) == []


# --- I251 side effects => mutating (Chantier 2 guard, §S10-A.8) -------------------------------

LEXICON = [
    re.compile(r"\b(?:POST|PUT|PATCH|DELETE|TRACE|CONNECT)\b"),  # case-SENSITIVE
    *(re.compile(p, re.IGNORECASE) for p in (
        r"\bupload\w*",
        r"\bdelet(?:e|es|ed|ing|ion)\b",
        r"\bdeposit\w*",
        r"\bregistration\b",
        r"\bregister(?:s|ed|ing)?\W+(?:\w+\W+){0,2}?"
        r"(?:account|user|resource|bucket|domain|app|name)s?\b",
        r"\bsign(?:s|ed|ing)?[- ]?up\b",
        r"\bcreat(?:e|es|ed|ing|ion)\W+(?:\w+\W+){0,2}?"
        r"(?:account|record|user|entry|post|comment|order|resource|bucket|file)s?\b",
        r"\b(?:send|sends|sending|sent|trigger|triggers|triggered|triggering)\W+"
        r"(?:\w+\W+){0,3}?(?:e-?mail|sms|text message|notification)s?\b",
        r"\b(?:e-?mail|sms|text message|notification)s?\W+(?:\w+\W+){0,2}?(?:sent|delivered)\b",
        r"\breset\w*",
        r"\bover-?writ\w*",
        r"\bwrit(?:e|es|ing|ten)\b",
        r"\bsubscri(?:be|bes|bed|bing|ption)\b",
        r"\binvit(?:e|es|ed|ing|ation)\b",
        r"\block(?:s|ed|ing|out)?\b",
        r"\bstor(?:e|es|ed|ing)\b",
        r"\bsav(?:e|es|ed|ing)\b",
        r"\bpersist\w*",
        r"\bimport(?:s|ed|ing)?\b",
        r"\bclaim\w*",
        r"\bpoison\w*",
        r"\b(?:purg|evict)\w*",
        r"\b(?:purchas|payment|transfer)\w*",
    )),
]
LEXICON_SAMPLES = [
    ["send a POST", "a PUT call", "PATCH it", "DELETE it", "TRACE it", "CONNECT to it"],
    ["uploads a file"],
    ["deleted the record"],
    ["deposits a file"],
    ["the registration form"],
    ["register a new account", "register the dangling bucket"],
    ["the sign-up flow", "signs up"],
    ["create a test account", "create the missing bucket"],
    ["sends a confirmation email"],
    ["an email is sent"],
    ["password reset"],
    ["overwrites the file"],
    ["write a value"],
    ["subscribe the address"],
    ["invite a member"],
    ["lock the account", "a lockout"],
    ["the server stored the url"],
    ["save the settings"],
    ["the value persists"],
    ["import from a url"],
    ["claim the resource"],
    ["cache poisoning"],
    ["purge the cache", "evicts the entry"],
    ["a purchase", "the payment flow", "transfer funds"],
]
LEXICON_NEGATIVES = [
    "send an OPTIONS request",
    "a GET request",
    "a HEAD request",
    "registers a handler",
    "put the marker",
    "a patched build",
    "an email address appears in the bundle",
    "restores the baseline",
    "the important header",
    "a subdomain-takeover candidate",
    "the token held in localStorage",
    "the blocked request",
    "a dangling record",
]
LEXICON_ZONES = ("## Applies when", "## Benign confirmation")


def _lexicon_hits(text: str) -> list[str]:
    return [m.group(0) for pattern in LEXICON for m in pattern.finditer(text)]


def test_i251_no_side_effect_wording_outside_mutating() -> None:
    hits = []
    for name, e in _entries().items():
        _, _, body = _split(name)
        for ch in _checks(name, body):
            tag = CHECK_RE.match(ch)
            if tag and tag.group(1) != "mutating":
                hits += [(name, "check", h) for h in _lexicon_hits(ch)]
        if e["risk"] == "mutating":
            continue
        for zone in LEXICON_ZONES:  # TEMPLATE8: §1 + §3 (its FP bullets included)
            kept = "\n".join(ln for ln in _zone(name, body, zone).splitlines()
                             if not ln.startswith(HITL_PREFIX))
            hits += [(name, zone, h) for h in _lexicon_hits(kept)]
    assert hits == []


def test_i251_lexicon_catches_samples_and_spares_negatives() -> None:
    assert len(LEXICON) == len(LEXICON_SAMPLES) == 24
    for pattern, samples in zip(LEXICON, LEXICON_SAMPLES, strict=True):
        for sample in samples:
            assert pattern.search(sample), (pattern.pattern, sample)
    for negative in LEXICON_NEGATIVES:
        assert _lexicon_hits(negative) == [], negative


def test_i251_read_only_skills_have_no_side_effect_surface() -> None:
    for name, e in _entries().items():
        if e["risk"] != "mutating":
            assert "state-change" not in e["surface"], name


# --- I252 surface-to-class map (§S10-A.6) -----------------------------------------------------


def evaluate(table: dict[str, Any], subject: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Reference semantics of `_class_map.json` (PLAN §S10-A.6): ordered union, no score."""
    classes: list[str] = []
    fired: list[str] = []
    for rule in table["rules"]:
        kind = rule["kind"]
        raw = subject.get(SUBJECT_KEY[kind])
        if kind == "response_header":
            headers = {k.lower(): v for k, v in (raw or {}).items()}
            values = [headers[rule["header"]]] if rule["header"] in headers else []
        elif isinstance(raw, str):
            values = [raw] if raw else []
        else:
            values = list(raw or [])
        rx = re.compile(rule["pattern"], re.IGNORECASE)
        if any(rx.search(v) for v in values):
            fired.append(rule["id"])
            classes += [c for c in rule["classes"] if c not in classes]
    return classes, fired


def test_i252_class_map_shape_and_canonical_bytes() -> None:
    raw = CLASS_MAP_PATH.read_text(encoding="utf-8")
    t = json.loads(raw)
    assert raw == json.dumps(t, indent=2, ensure_ascii=False) + "\n"
    assert list(t) == ["schema", "semantics", "signal_kinds", "rules"]
    assert t["schema"] == 1
    assert t["semantics"] == SEMANTICS
    assert t["signal_kinds"] == SIGNAL_KINDS
    assert list(t["signal_kinds"]) == list(SIGNAL_KINDS)
    for kind in SIGNAL_KINDS.values():
        assert list(kind) == ["produced", "from"]


def test_i273_signal_kinds_produced_flags() -> None:
    """S10-C1.7: recon now produces 3 of the 4 formerly inert kinds; request_content_type
    stays unobservable from a recon GET."""
    t = _class_map()
    assert {k: v["produced"] for k, v in t["signal_kinds"].items()} == {
        "param_name": True, "path": True, "request_content_type": False,
        "response_content_type": True, "response_header": True, "tech": True,
        "dns_cname": True,
    }


def test_i252_rules_are_well_formed() -> None:
    t = _class_map()
    m = _manifest()
    vocab = set(m["vocab"]["vuln_class"]) | set(m["legacy"])
    ids = [r["id"] for r in t["rules"]]
    assert ids and len(ids) == len(set(ids))
    for rule in t["rules"]:
        rid = rule["id"]
        assert RULE_ID_RE.match(rid), rid
        assert rule["kind"] in SIGNAL_KINDS, rid
        if rule["kind"] == "response_header":
            base = ["id", "kind", "header", "pattern", "classes"]
            assert HEADER_RE.match(rule["header"]), rid
        else:
            base = ["id", "kind", "pattern", "classes"]
        assert list(rule) == base or list(rule) == [*base, "confidence"], rid
        pattern = rule["pattern"]
        assert isinstance(pattern, str) and 0 < len(pattern) <= 200, rid
        rx = re.compile(pattern, re.IGNORECASE)
        assert rx.search("") is None, rid  # never fires on an empty value
        classes = rule["classes"]
        assert classes and classes == sorted(set(classes)), rid
        for c in classes:
            assert c in vocab and (VULN / c / "SKILL.md").is_file(), (rid, c)


def test_i252_coverage_of_kinds_and_classes() -> None:
    t = _class_map()
    assert {r["kind"] for r in t["rules"]} == set(SIGNAL_KINDS)
    for name in NEW:
        kinds = {r["kind"] for r in t["rules"] if name in r["classes"]}
        assert kinds, name
        assert any(SIGNAL_KINDS[k]["produced"] for k in kinds), name  # routable today


def test_i252_frontmatter_hints_route_to_their_class() -> None:
    t = _class_map()
    for name, e in _entries().items():
        for hint in e["param_hints"]:
            assert name in evaluate(t, {"params": [hint]})[0], (name, hint)
        for hint in e["endpoint_hints"]:
            assert name in evaluate(t, {"path": hint})[0], (name, hint)


@pytest.mark.parametrize(("subject", "klass"), MUST_ROUTE)
def test_i252_canonical_signals_route(subject: dict[str, Any], klass: str) -> None:
    classes, fired = evaluate(_class_map(), subject)
    assert klass in classes, (subject, classes)
    assert fired


@pytest.mark.parametrize("subject", MUST_NOT_ROUTE)
def test_i252_no_signal_routes_nothing(subject: dict[str, Any]) -> None:
    assert evaluate(_class_map(), subject) == ([], [])


@pytest.mark.parametrize("name", GENERIC_PARAM_NAMES)
def test_s10c2b_generic_names_route_only_sqli_xss(name: str) -> None:
    """I323: a purely generic param name routes the universal sqli/xss catch-all ONLY — never
    a false-positive-prone targeted class such as path-traversal or ssti."""
    classes = set(evaluate(_class_map(), {"params": [name]})[0])
    assert classes <= {"sqli", "xss"}, (name, classes)
    assert not classes & {"path-traversal", "ssti"}


def test_s13b_cmdi_cmdpath_routes_command_paths_without_overmatch() -> None:
    """S13B (I374): the cmdi-cmdpath path rule fires on command-semantic endpoints — even
    when the param name is off the cmdi name-list — and is segment-bounded, so a token
    appearing only as a substring never fires it."""
    t = _class_map()
    assert "cmdi" in evaluate(t, {"path": "/ip", "params": ["search"]})[0]
    assert "cmdi" in evaluate(t, {"path": "/ping", "params": ["host"]})[0]
    for p in ("/ip", "/ping", "/exec", "/cmd", "/dns", "/nslookup", "/traceroute", "/netstat",
              "/whois", "/api/ping", "/vulnerabilities/exec/"):
        assert "cmdi-cmdpath" in evaluate(t, {"path": p})[1], p
    for p in ("", "/", "/logout", "/static/main.js", "/runner", "/clipboard", "/description"):
        assert "cmdi-cmdpath" not in evaluate(t, {"path": p})[1], p


def test_s13c_sqli_param_hint_routes_high_signal_names_without_overmatch() -> None:
    """S13C (I385): the additive sqli-param-hint param_name rule fires on high-signal names
    and is anchored segment-exact, so a name off the hint-list never fires it — while the
    low sqli-param catch-all still fires on those names (nothing dropped)."""
    t = _class_map()
    hints = ("id", "pid", "uid", "cat", "category", "search", "q", "query", "filter", "sort",
             "order", "orderby", "name", "user", "username", "page", "item", "product", "year")
    for name in hints:
        fired = evaluate(t, {"params": [name]})[1]
        assert "sqli-param-hint" in fired, name
    for name in ("next", "url", "csrftoken", "submit", "idx", "userid", "category_id"):
        fired = evaluate(t, {"params": [name]})[1]
        assert "sqli-param-hint" not in fired, name
        assert "sqli-param" in fired, name  # the low catch-all still fires (additive)
    assert "sqli" in evaluate(t, {"path": "/search", "params": ["q"]})[0]
    assert "sqli" in evaluate(t, {"path": "/list", "params": ["cat"]})[0]
    assert "sqli" in evaluate(t, {"path": "/items", "params": ["sort"]})[0]


def test_s13d_xss_param_hint_routes_reflected_names_without_overmatch() -> None:
    """S13D: the additive xss-param-hint param_name rule fires on reflected-prone names and
    is anchored segment-exact, so a name off the hint-list never fires it — while the low
    xss-param catch-all still fires on those names (nothing dropped)."""
    t = _class_map()
    hints = ("search", "q", "query", "keyword", "name", "message", "comment", "msg", "title",
             "subject", "text", "content", "lang", "ref", "redirect", "return", "url",
             "callback", "jsonp", "input", "value")
    for name in hints:
        fired = evaluate(t, {"params": [name]})[1]
        assert "xss-param-hint" in fired, name
    for name in ("id", "pid", "csrftoken", "submit", "searching", "names", "urls", "next"):
        fired = evaluate(t, {"params": [name]})[1]
        assert "xss-param-hint" not in fired, name
        assert "xss-param" in fired, name  # the low catch-all still fires (additive)
    assert "xss" in evaluate(t, {"path": "/search", "params": ["q"]})[0]
    assert "xss" in evaluate(t, {"path": "/page", "params": ["msg"]})[0]
    assert "xss" in evaluate(t, {"path": "/view", "params": ["title"]})[0]


SSTI_R2: dict[str, Any] = {"id": "ssti-param-hint", "kind": "param_name",
                           "pattern": "^(?:msg|greeting|title|text|lang|locale|value|input)$",
                           "classes": ["ssti"], "confidence": "medium"}
SSTI_R3: dict[str, Any] = {"id": "ssti-renderpath", "kind": "path",
                           "pattern": "(?:^|/)(?:render|preview|template|greeting)(?:/|$)",
                           "classes": ["ssti"]}


def test_s13e_ssti_routes_render_surfaces_without_overmatch() -> None:
    """S13E (I412, I413): the additive ssti-param-hint (param_name, medium) and
    ssti-renderpath (path, segment-bounded, kind default) rules route rendering surfaces;
    R2 is disjoint from ssti-param and from the generic names, R3 never fires on a token that
    is only a substring of a segment, and the generic names alone never route ssti."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    assert rules["ssti-param-hint"] == SSTI_R2
    assert rules["ssti-renderpath"] == SSTI_R3
    assert ids.index("ssti-param-hint") == ids.index("ssti-param") + 1
    assert ids.index("ssti-renderpath") == ids.index("cmdi-cmdpath") + 1
    assert rules["ssti-param"]["pattern"] == "^(?:template|tpl|tmpl|preview|theme|layout|render)$"
    # positive: the three canonical rendering surfaces
    for subject, fired_ssti in (
        ({"path": "/render", "params": ["name"]}, {"ssti-renderpath"}),
        ({"path": "/preview", "params": ["template"]}, {"ssti-param", "ssti-renderpath"}),
        ({"path": "/greeting", "params": ["msg"]}, {"ssti-param-hint", "ssti-renderpath"}),
    ):
        classes, fired = evaluate(t, subject)
        assert "ssti" in classes, subject
        assert {f for f in fired if f.startswith("ssti-")} == fired_ssti, (subject, fired)
    # R2 fire / no-fire (anchored: plurals and longer names never fire it)
    for name in ("msg", "greeting", "title", "text", "lang", "locale", "value", "input", "MSG"):
        fired = evaluate(t, {"params": [name]})[1]
        assert "ssti-param-hint" in fired and "ssti-param" not in fired, name
    for name in ("", "message", "titles", "msgs", "language", "values", "inputs", "template",
                 "name", "page", "subject", "content"):
        assert "ssti-param-hint" not in evaluate(t, {"params": [name]})[1], name
    # R3 fire / no-fire (segment-bounded)
    for p in ("/render", "/preview", "/template", "/greeting", "/api/render", "/render/x",
              "/v1/preview/", "/Template"):
        assert "ssti-renderpath" in evaluate(t, {"path": p})[1], p
    for p in ("", "/", "/page", "/rendering", "/previews", "/templates", "/api/renderer",
              "/prerender", "/greetings", "/logout"):
        assert "ssti-renderpath" not in evaluate(t, {"path": p})[1], p
    # the generic names (prose-only signals) never route ssti, alone or on /page
    assert "ssti" not in evaluate(t, {"path": "/page", "params": ["name"]})[0]
    for name in ("name", "page", "subject", "content", *GENERIC_PARAM_NAMES):
        assert "ssti" not in evaluate(t, {"params": [name]})[0], name


def test_s13f_nosqli_routes_auth_surfaces_without_overmatch() -> None:
    """S13F: the additive nosqli-param-hint (param_name, medium) and nosqli-findpath (path,
    segment-bounded, kind default) route document-store auth/query surfaces; the hint list is
    anchored segment-exact (plurals/longer names never fire), the path rule is segment-bounded,
    the generic names never route nosqli, and the existing nosqli-param stays intact."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    assert rules["nosqli-param-hint"] == {
        "id": "nosqli-param-hint", "kind": "param_name",
        "pattern": "^(?:username|user|email|login|uid|userid|passwd|pwd|password)$",
        "classes": ["nosqli"], "confidence": "medium"}
    assert rules["nosqli-findpath"] == {
        "id": "nosqli-findpath", "kind": "path",
        "pattern": "(?:^|/)(?:search|find|query|login|signin|authenticate|lookup)(?:/|$)",
        "classes": ["nosqli"]}
    assert ids.index("nosqli-param-hint") == ids.index("nosqli-param") + 1
    for name in ("username", "user", "email", "login", "uid", "userid", "passwd", "pwd",
                 "password", "LOGIN"):
        assert "nosqli-param-hint" in evaluate(t, {"params": [name]})[1], name
    for name in ("", "name", "usernames", "emails", "logins", "id", "next", "filter"):
        assert "nosqli-param-hint" not in evaluate(t, {"params": [name]})[1], name
    for name in ("filter", "search", "q", "query", "where", "find", "sort", "lookup"):
        assert "nosqli-param" in evaluate(t, {"params": [name]})[1], name  # nothing dropped
    for p in ("/search", "/find", "/query", "/login", "/signin", "/authenticate", "/lookup",
              "/api/search", "/search/x", "/v1/find/", "/Login"):
        assert "nosqli-findpath" in evaluate(t, {"path": p})[1], p
    for p in ("", "/", "/logout", "/searching", "/api/finder", "/overquery", "/queries",
              "/logins"):
        assert "nosqli-findpath" not in evaluate(t, {"path": p})[1], p
    assert "nosqli" in evaluate(t, {"path": "/login", "params": ["username"]})[0]
    assert "nosqli" in evaluate(t, {"params": ["email"]})[0]
    assert "nosqli" in evaluate(t, {"path": "/search"})[0]
    for name in GENERIC_PARAM_NAMES:
        assert "nosqli" not in evaluate(t, {"params": [name]})[0], name


def test_s13g_pathtrav_routes_file_surfaces_without_overmatch() -> None:
    """S13G: the additive pt-param-hint (param_name, medium) and pt-filepath (path,
    segment-bounded, kind default) route file-serving surfaces; the hint list is anchored
    segment-exact (plurals/longer names never fire), the path rule is segment-bounded, the
    generic names never route path-traversal, and the existing pt-param stays intact."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    assert rules["pt-param-hint"] == {
        "id": "pt-param-hint", "kind": "param_name",
        "pattern": "^(?:load|read|img|image|attachment)$",
        "classes": ["path-traversal"], "confidence": "medium"}
    assert rules["pt-filepath"] == {
        "id": "pt-filepath", "kind": "path",
        "pattern": "(?:^|/)(?:download|file|read|view|fetch|include)(?:/|$)",
        "classes": ["path-traversal"]}
    assert ids.index("pt-param-hint") == ids.index("pt-param") + 1
    assert rules["pt-param"]["pattern"] == (
        "^(?:file|filename|filepath|path|dir|directory|folder|doc|document|download|template|"
        "include|inc)$")  # pinned by test_i277 (leads tests): additive-only
    for name in ("load", "read", "img", "image", "attachment", "IMG"):
        assert "pt-param-hint" in evaluate(t, {"params": [name]})[1], name
    for name in ("", "loads", "reads", "images", "attachments", "readme", "file", "path",
                 "download", "view", "page", "name"):
        assert "pt-param-hint" not in evaluate(t, {"params": [name]})[1], name
    for name in ("file", "filename", "path", "download", "template", "include", "doc"):
        assert "pt-param" in evaluate(t, {"params": [name]})[1], name  # nothing dropped
    for p in ("/download", "/file", "/read", "/view", "/fetch", "/include", "/api/download",
              "/download/x", "/v1/file/", "/View"):
        assert "pt-filepath" in evaluate(t, {"path": p})[1], p
    for p in ("", "/", "/downloads", "/fileserver", "/reader", "/viewer", "/overview",
              "/review", "/preview", "/prefetch", "/includes", "/logout", "/page"):
        assert "pt-filepath" not in evaluate(t, {"path": p})[1], p
    assert "path-traversal" in evaluate(t, {"path": "/download", "params": ["file"]})[0]
    assert "path-traversal" in evaluate(t, {"path": "/view", "params": ["path"]})[0]
    assert "path-traversal" in evaluate(t, {"params": ["attachment"]})[0]
    for name in GENERIC_PARAM_NAMES:
        assert "path-traversal" not in evaluate(t, {"params": [name]})[0], name
    assert "path-traversal" not in evaluate(t, {"path": "/page", "params": ["name"]})[0]


OR_R1: dict[str, Any] = {
    "id": "or-param", "kind": "param_name",
    "pattern": "^(?:redirect|redir|redirect-url|redirect_url|redirect-uri|redirect_uri|return|"
               "returnurl|returnto|return_to|next|dest|destination|continue|goto|forward|to|url|"
               "callback|rurl|back-url|r|u)$",
    "classes": ["open-redirect"]}
OR_R2: dict[str, Any] = {
    "id": "or-param-hint", "kind": "param_name",
    "pattern": "^(?:target|redirect_to|redirectto|return_url|return_path|returnpath|next_url|"
               "nexturl|success_url|continue_url)$",
    "classes": ["open-redirect"], "confidence": "medium"}
OR_R3: dict[str, Any] = {
    "id": "or-redirpath", "kind": "path",
    "pattern": "(?:^|/)(?:redirect|out|go|link|logout|login)(?:/|$)",
    "classes": ["open-redirect"]}
OR_IDS = {"or-param", "or-param-hint", "or-redirpath"}


def test_s13h_openredir_routes_redirect_surfaces_without_overmatch() -> None:
    """S13H (I450-I455): the additive or-param-hint (param_name, medium) and or-redirpath
    (path, segment-bounded, kind default) route redirect/auth-flow surfaces; the hint list is
    anchored segment-exact and disjoint from or-param and the generic names, the path rule is
    segment-bounded, or-param stays byte-for-byte, and every other class's fired rules are
    unchanged on the same subjects (the new rules only ever add open-redirect)."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    # I451: R1 pinned verbatim at index 0 (first byte pin of or-param), neighbours untouched
    assert rules["or-param"] == OR_R1
    assert ids.index("or-param") == 0
    assert rules["ssrf-param"]["pattern"] == (
        "^(?:url|uri|link|src|source|host|target|domain|site|feed|fetch|proxy|resource|webhook|"
        "callback|remote|u)$")
    assert rules["cmdi-param"]["pattern"] == (
        "^(?:cmd|exec|command|run|ping|host|hostname|ip|addr|domain|target|url|dns|lookup)$")
    assert rules["xxe-xml-request"]["pattern"] == "^(?:application|text)/(?:[a-z0-9.+-]*\\+)?xml$"
    assert {r["kind"] for r in t["rules"]} == set(SIGNAL_KINDS)  # no new signal kind
    # I452 / I454: R2 and R3 verbatim + placement
    assert rules["or-param-hint"] == OR_R2
    assert rules["or-redirpath"] == OR_R3
    assert "confidence" not in rules["or-redirpath"]
    assert ids.index("or-param-hint") == ids.index("or-param") + 1
    assert ids.index("or-redirpath") == ids.index("pt-filepath") + 1
    assert ids.index("or-redirpath") < ids.index("xxe-xml-request")
    # R2 fire / no-fire (anchored: plurals, suffixes and R1 names never fire it)
    r2_names = ("target", "redirect_to", "redirectto", "return_url", "return_path", "returnpath",
                "next_url", "nexturl", "success_url", "continue_url")
    for name in (*r2_names, *(n.upper() for n in r2_names), "Redirect_To"):
        fired = evaluate(t, {"params": [name]})[1]
        assert "or-param-hint" in fired and "or-param" not in fired, name
    for name in ("", "targets", "target_id", "redirect_tos", "redirect", "return", "next", "url",
                 "page", "name", "view"):
        assert "or-param-hint" not in evaluate(t, {"params": [name]})[1], name
    for name in ("redirect", "next", "to", "goto", "redirect_uri", "url", "return", "r", "u"):
        assert "or-param" in evaluate(t, {"params": [name]})[1], name  # nothing dropped
    # R3 fire / no-fire (segment-bounded)
    for p in ("/redirect", "/out", "/go", "/link", "/logout", "/login", "/api/redirect",
              "/redirect/x", "/auth/login", "/auth/login/", "/Login", "/Logout"):
        assert "or-redirpath" in evaluate(t, {"path": p})[1], p
    for p in ("", "/", "/redirects", "/outbound", "/output", "/about", "/google", "/goto",
              "/golang", "/links", "/linkedin", "/logins", "/logout-all", "/blogout",
              "/redirect.php", "/download"):
        assert "or-redirpath" not in evaluate(t, {"path": p})[1], p
    # I453: the generic names never route open-redirect (alone or on /page)
    for name in GENERIC_PARAM_NAMES:
        assert "open-redirect" not in evaluate(t, {"params": [name]})[0], name
    assert "open-redirect" not in evaluate(t, {"path": "/page", "params": ["view"]})[0]
    # end-to-end leads of §S13H.3
    for subject, fired_or in (
        ({"path": "/redirect", "params": ["url"]}, {"or-param", "or-redirpath"}),
        ({"path": "/login", "params": ["next"]}, {"or-param", "or-redirpath"}),
        ({"path": "/x", "params": ["target"]}, {"or-param-hint"}),
        ({"path": "/out"}, {"or-redirpath"}),
    ):
        classes, fired = evaluate(t, subject)
        assert "open-redirect" in classes, subject
        assert {f for f in fired if f in OR_IDS} == fired_or, (subject, fired)
    # additive only: the other classes' fired rules are unchanged on the same subjects
    for subject, others in (
        ({"path": "/login", "params": ["username"]},
         ["nosqli-param-hint", "sqli-param-hint", "sqli-param", "xss-param", "nosqli-findpath"]),
        ({"path": "/login", "params": ["next"]}, ["sqli-param", "xss-param", "nosqli-findpath"]),
        ({"path": "/redirect", "params": ["url"]},
         ["ssrf-param", "cmdi-param", "sqli-param", "xss-param-hint", "xss-param"]),
        ({"params": ["target"]}, ["ssrf-param", "cmdi-param", "sqli-param", "xss-param"]),
    ):
        fired = evaluate(t, subject)[1]
        assert [f for f in fired if f not in OR_IDS] == others, (subject, fired)
    assert {"nosqli", "open-redirect"} <= set(
        evaluate(t, {"path": "/login", "params": ["username"]})[0])
    # target co-fires ssrf/cmdi by design (distinct semantics, union wanted)
    assert {"open-redirect", "ssrf", "cmdi"} <= set(evaluate(t, {"params": ["target"]})[0])


CORS_PATH: dict[str, Any] = {
    "id": "cors-path", "kind": "path", "pattern": "^/api(?:/|$)", "classes": ["cors"]}
CORS_ACAO: dict[str, Any] = {
    "id": "cors-acao", "kind": "response_header", "header": "access-control-allow-origin",
    "pattern": "^\\*$|^https?://|^null$", "classes": ["cors"]}
CORS_ACAC: dict[str, Any] = {
    "id": "cors-acac", "kind": "response_header", "header": "access-control-allow-credentials",
    "pattern": "^true$", "classes": ["cors"]}
CORS_APIPATH: dict[str, Any] = {
    "id": "cors-apipath", "kind": "path",
    "pattern": "^(?!/api(?:/|$))(?:.*/)?(?:api|rest|v[0-9]+|graphql|json|auth|oauth2?|token|"
               "userinfo|me|whoami|session)(?:/|$)",
    "classes": ["cors"]}
CORS_APIPATH_FIRE = ("/rest/v1/users", "/graphql", "/v2/items", "/foo/api/x", "/oauth/token",
                     "/oauth2/authorize", "/auth/login", "/me", "/token", "/userinfo", "/whoami",
                     "/session", "/json", "/REST/x")
CORS_APIPATH_NO_FIRE = ("", "/", "/apis", "/restaurant", "/v1beta", "/json.php", "/tokens",
                        "/memo", "/sessions", "/authors", "/graphiql")
CORS_PATH_ONLY = ("/api", "/api/data", "/api/v1/x", "/API/x", "/api/session", "/api/v1/users/123")


def test_s13i_cors_routes_api_surfaces_without_overmatch() -> None:
    """S13I (I470-I478): the additive cors-apipath (path, segment-bounded, kind default)
    routes data/identity API surfaces OUTSIDE `/api`; its negative lookahead is the exact
    negation of cors-path, so an endpoint carries at most ONE cors path signal (zero ripple on
    the `/api…` demo). cors-path/cors-acao/cors-acac stay byte-for-byte, no param_name rule
    carries cors, and every other class's fired rules are unchanged on the same subjects."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    # I470: HEAD cors rules pinned verbatim + relative order
    assert rules["cors-path"] == CORS_PATH
    assert rules["cors-acao"] == CORS_ACAO
    assert rules["cors-acac"] == CORS_ACAC
    assert (ids.index("cors-path") < ids.index("cors-apipath") < ids.index("cors-acao")
            < ids.index("cors-acac"))
    # I471: R verbatim (no confidence key) + placement
    assert rules["cors-apipath"] == CORS_APIPATH
    assert "confidence" not in rules["cors-apipath"]
    assert ids.index("cors-apipath") == ids.index("or-redirpath") + 1
    assert ids.index("cors-apipath") < ids.index("xxe-xml-request")
    for p in CORS_APIPATH_FIRE:
        classes, fired = evaluate(t, {"path": p})
        assert "cors-apipath" in fired and "cors" in classes, p
    for p in (*CORS_APIPATH_NO_FIRE, *CORS_PATH_ONLY):
        assert "cors-apipath" not in evaluate(t, {"path": p})[1], p
    # I472: complementarity — never both cors path rules; the `/api…` paths fire cors-path ONLY
    subjects = [{"path": p} for p in (*CORS_APIPATH_FIRE, *CORS_APIPATH_NO_FIRE, *CORS_PATH_ONLY)]
    for subject in subjects:
        assert not {"cors-path", "cors-apipath"} <= set(evaluate(t, subject)[1]), subject
    for p in CORS_PATH_ONLY:
        fired = evaluate(t, {"path": p})[1]
        assert [f for f in fired if f.startswith("cors-")] == ["cors-path"], (p, fired)
    # I473: additive only — without cors-apipath, the diff is at most {cors-apipath}/{cors}
    t_without = {**t, "rules": [r for r in t["rules"] if r["id"] != "cors-apipath"]}
    for subject in subjects:
        classes, fired = evaluate(t, subject)
        classes0, fired0 = evaluate(t_without, subject)
        assert [f for f in fired if f != "cors-apipath"] == fired0, subject
        assert set(classes) - set(classes0) <= {"cors"}, subject
        assert [c for c in classes if c != "cors"] == [c for c in classes0 if c != "cors"], subject
    assert {"nosqli-findpath", "or-redirpath", "cors-apipath"} <= set(
        evaluate(t, {"path": "/auth/login"})[1])
    # I474: surface, not param — no param_name rule carries cors; no new signal kind
    assert not [r["id"] for r in t["rules"]
                if r["kind"] == "param_name" and "cors" in r["classes"]]
    assert {r["kind"] for r in t["rules"]} == set(SIGNAL_KINDS)
    # I478: determinism (classes + fired-rule order), across a fresh load of the map
    t2 = _class_map()
    for subject in subjects:
        assert evaluate(t, subject) == evaluate(t2, subject) == evaluate(t, subject), subject


JWT_PARAM: dict[str, Any] = {
    "id": "jwt-param", "kind": "param_name",
    "pattern": "^(?:id_token|access_token|refresh_token|jwt|token|bearer|assertion|auth_token|"
               "session_token)$",
    "classes": ["jwt"]}
JWT_PATH: dict[str, Any] = {
    "id": "jwt-path", "kind": "path",
    "pattern": "^/\\.well-known/(?:jwks\\.json|openid-configuration)", "classes": ["jwt"]}
JWT_AUTHPATH: dict[str, Any] = {
    "id": "jwt-authpath", "kind": "path",
    "pattern": "(?:^|/)(?:me|whoami|userinfo|session|auth|oauth2?|token|refresh|introspect|"
               "revoke)(?:/|$)",
    "classes": ["jwt"]}
CSRF_STATEPATH: dict[str, Any] = {
    "id": "csrf-statepath", "kind": "path",
    "pattern": "(?:^|/)(?:account|settings|profile|password|passwd|email|change|update|edit|"
               "delete|remove|create|add|transfer|admin)(?:/|$)",
    "classes": ["csrf"]}


def test_s13j_jwt_routes_token_surfaces_without_overmatch() -> None:
    """S13J (I490-I499): the additive jwt-authpath (path, segment-bounded, kind default medium)
    routes token-consuming endpoint surfaces; jwt routes by SURFACE, not by a new param rule, so
    jwt-param/jwt-path stay byte-for-byte; the path rule is segment-bounded (plurals/suffixes
    never fire); it co-fires with cors on shared identity paths BY DESIGN; and it only ever adds
    jwt — every other class's fired rules are unchanged on the same subjects."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    assert rules["jwt-param"] == JWT_PARAM
    assert rules["jwt-path"] == JWT_PATH
    assert rules["jwt-authpath"] == JWT_AUTHPATH
    assert "confidence" not in rules["jwt-authpath"]
    assert ids.index("jwt-authpath") == ids.index("jwt-path") + 1
    assert ids.index("jwt-authpath") < ids.index("xxe-xml-request")
    assert {r["kind"] for r in t["rules"]} == set(SIGNAL_KINDS)  # no new signal kind
    for p in ("/api/me", "/me", "/token", "/refresh", "/userinfo", "/whoami", "/session",
              "/api/session", "/oauth", "/oauth/token", "/oauth2/authorize", "/auth",
              "/auth/login", "/introspect", "/revoke", "/Token"):
        assert "jwt-authpath" in evaluate(t, {"path": p})[1], p
    for p in ("", "/", "/home", "/readme", "/sessions", "/tokens", "/authors", "/author",
              "/refreshed", "/revoked", "/logout", "/static/main.js", "/api/v1/users/123"):
        assert "jwt-authpath" not in evaluate(t, {"path": p})[1], p
    # surface, not a new param rule: jwt-param is the ONLY param_name rule carrying jwt, unchanged
    assert [r["id"] for r in t["rules"]
            if r["kind"] == "param_name" and "jwt" in r["classes"]] == ["jwt-param"]
    assert "jwt" in evaluate(t, {"params": ["id_token"]})[0]  # frontmatter hint still routes
    # additive only: diff with/without jwt-authpath is at most {jwt-authpath} rules / {jwt} classes
    t_without = {**t, "rules": [r for r in t["rules"] if r["id"] != "jwt-authpath"]}
    subjects = [{"path": p} for p in ("/api/me", "/token", "/refresh", "/session", "/api/session",
                "/auth/login", "/oauth/token", "/me", "/userinfo", "/whoami", "/introspect",
                "/revoke", "/", "/logout", "/api/v1/users/123")]
    for subject in subjects:
        classes, fired = evaluate(t, subject)
        classes0, fired0 = evaluate(t_without, subject)
        assert [f for f in fired if f != "jwt-authpath"] == fired0, subject
        assert set(classes) - set(classes0) <= {"jwt"}, subject
        assert [c for c in classes if c != "jwt"] == [c for c in classes0 if c != "jwt"], subject
    # co-fires with cors on shared identity paths (both advisory, by design)
    assert {"cors", "jwt"} <= set(evaluate(t, {"path": "/api/session"})[0])
    assert {"cors", "jwt"} <= set(evaluate(t, {"path": "/auth/login"})[0])
    t2 = _class_map()
    for subject in subjects:
        assert evaluate(t, subject) == evaluate(t2, subject), subject


def test_s13k_csrf_routes_state_change_surfaces_without_overmatch() -> None:
    """S13K (I513-I523): the additive csrf-statepath (path, segment-bounded, kind default medium)
    routes state-changing endpoint surfaces of the LEGACY csrf class; segment-bounded (plurals/
    suffixes never fire); disjoint from idor (numeric/uuid) and open-redirect (redirect/login);
    additive-only; csrf stays legacy (not NEW, not in TEMPLATE8)."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    assert rules["csrf-statepath"] == CSRF_STATEPATH
    assert "confidence" not in rules["csrf-statepath"]
    assert ids.index("csrf-statepath") == ids.index("cors-apipath") + 1
    assert ids.index("csrf-statepath") < ids.index("xxe-xml-request")
    assert {r["kind"] for r in t["rules"]} == set(SIGNAL_KINDS)  # no new signal kind
    assert "csrf" in set(_manifest()["legacy"])
    assert "csrf" not in NEW and "csrf" not in TEMPLATE8
    for p in ("/account/password", "/settings/email", "/account", "/settings", "/profile",
              "/profile/edit", "/password", "/email", "/change", "/update", "/edit", "/delete",
              "/remove", "/create", "/add", "/transfer", "/admin", "/admin/users",
              "/user/account/delete", "/CHANGE"):
        assert "csrf-statepath" in evaluate(t, {"path": p})[1], p
    for p in ("", "/", "/accounts", "/settings-page", "/profiles", "/passwords", "/emails",
              "/updated", "/deleted", "/created", "/removed", "/administrator", "/home",
              "/static/main.js", "/logout", "/api/v1/users/123"):
        assert "csrf-statepath" not in evaluate(t, {"path": p})[1], p
    # a pure state-change path routes ONLY csrf (distinct from idor / open-redirect)
    assert set(evaluate(t, {"path": "/account/password"})[0]) == {"csrf"}
    assert set(evaluate(t, {"path": "/settings/email"})[0]) == {"csrf"}
    # co-exists with idor when a numeric id is present (both advisory, union)
    assert {"csrf", "idor"} <= set(evaluate(t, {"path": "/account/42/delete"})[0])
    # additive only: diff with/without csrf-statepath is at most {csrf-statepath}/{csrf}
    t_without = {**t, "rules": [r for r in t["rules"] if r["id"] != "csrf-statepath"]}
    subjects = [{"path": p} for p in ("/account/password", "/settings/email", "/account",
                "/admin", "/transfer", "/account/42/delete", "/", "/logout",
                "/api/v1/users/123", "/profile/edit")]
    for subject in subjects:
        classes, fired = evaluate(t, subject)
        classes0, fired0 = evaluate(t_without, subject)
        assert [f for f in fired if f != "csrf-statepath"] == fired0, subject
        assert set(classes) - set(classes0) <= {"csrf"}, subject
        assert [c for c in classes if c != "csrf"] == [c for c in classes0 if c != "csrf"], subject
    t2 = _class_map()
    for subject in subjects:
        assert evaluate(t, subject) == evaluate(t2, subject), subject


def test_i252_reference_semantics_ordered_union() -> None:
    table = {"rules": [
        {"id": "a", "kind": "param_name", "pattern": "^p$", "classes": ["x"]},
        {"id": "b", "kind": "path", "pattern": "^/q", "classes": ["x", "y"]},
        {"id": "c", "kind": "tech", "pattern": "never", "classes": ["z"]},
        {"id": "d", "kind": "response_header", "header": "h", "pattern": ".",
         "classes": ["w"]},
    ]}
    subject = {"params": ["P"], "path": "/Q/r", "tech": ["other"], "headers": {"H": "1"}}
    assert evaluate(table, subject) == (["x", "y", "w"], ["a", "b", "d"])
    assert evaluate(table, {"headers": {"other": "1"}}) == ([], [])


# --- I253 inert to the loaders ----------------------------------------------------------------

# S10-B1: ssti/open-redirect/cors are now WIRED into the hunt loop (their SKILL dirs are
# hyphenated), so a code path IS allowed to name them. The rest of NEW stays INERT.
WIRED = {"ssti", "open-redirect", "cors", "path-traversal", "nosqli", "jwt"}
LOADER_NAMES = {"recon", "surface", "idor", "validate", "report", "cmdi", "xss", "csrf", "sqli",
                *WIRED}
DYNAMIC_OK = {"task.skill", "skill", "self.skill"}
# Every call that can choose WHICH skill body is loaded: the loader itself, the pipeline's
# subtask helper, the agent definitions, and the Task they build (keyword or position).
_SKILL_ARG: dict[str, int | None] = {
    "load_skill_md": 1, "_subtask": 2, "RuntimeAgent": 1, "Task": None,
}


def _skill_name_uses() -> tuple[set[str], list[str]]:
    literals: set[str] = set()
    dynamic: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            fname = (func.id if isinstance(func, ast.Name)
                     else func.attr if isinstance(func, ast.Attribute) else "")
            if fname not in _SKILL_ARG:
                continue
            args = [kw.value for kw in node.keywords if kw.arg == "skill"]
            pos = _SKILL_ARG[fname]
            if pos is not None and len(node.args) > pos:
                args.append(node.args[pos])
            for arg in args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    literals.add(arg.value)
                else:
                    dynamic.append(ast.unparse(arg))
    return literals, dynamic


def test_i253_no_code_path_names_a_new_class_skill() -> None:
    literals, dynamic = _skill_name_uses()
    assert literals, "the scan found no skill name at all"
    assert literals <= LOADER_NAMES, sorted(literals - LOADER_NAMES)
    assert not literals & (set(NEW) - WIRED)      # no code path names a STILL-INERT class skill
    assert set(dynamic) <= DYNAMIC_OK, sorted(set(dynamic) - DYNAMIC_OK)


def test_i253_indexes_are_invisible_to_the_main_loader() -> None:
    raw = (SKILLS / "_manifest.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == MAIN_SHA256
    main = json.loads(raw)
    assert all(e["name"] not in NEW for e in main)
    assert all(not e.get("path", "").startswith(tuple(f"vuln/{n}/" for n in NEW))
               for e in main)
    assert load_manifest(VULN) == []  # an OBJECT index: the array-only loader yields nothing


# --- I254 resolution without the CWD ----------------------------------------------------------


def test_i254_resolution_ignores_cwd_and_whole_tree_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    foreign = tmp_path / "foreign"
    (foreign / "skills" / "vuln").mkdir(parents=True)
    (foreign / "skills" / "_manifest.json").write_text("[]", encoding="utf-8")
    homonym = b'{"schema": 999, "rules": []}\n'
    (foreign / "skills" / "vuln" / "_class_map.json").write_bytes(homonym)
    (foreign / "skills" / "vuln" / "_manifest.json").write_bytes(homonym)
    monkeypatch.chdir(foreign)
    empty_cfg = tmp_path / "empty-config"
    empty_cfg.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(empty_cfg))

    assert assets.skills_root() == SKILLS
    for rel, embedded in (("_class_map.json", CLASS_MAP_PATH), ("_manifest.json", MANIFEST_PATH)):
        resolved = assets.skills_root() / "vuln" / rel
        assert resolved.read_bytes() == embedded.read_bytes() != homonym

    user_cfg = tmp_path / "user-config"
    user_skills = user_cfg / "bughunter" / "skills"
    user_skills.mkdir(parents=True)
    (user_skills / assets.SKILLS_MANIFEST).write_text("[]", encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(user_cfg))
    assert config.user_config_dir() / "skills" == user_skills
    assert assets.skills_root() == user_skills
    assert not (assets.skills_root() / "vuln" / "_class_map.json").exists()


# --- I255 no source reference, no consumer in src/**.py ---------------------------------------


CLASS_MAP_CONSUMER = "src/bughunter/notebook/leads.py"  # v1.48 (S10-C2, I278): the ONE reader


def test_i255_no_source_url_nor_class_map_consumer_in_src_python() -> None:
    """I255 amended by I278: no source URL anywhere in src/**.py; the `_class_map` substring
    appears in exactly ONE module, the notebook router."""
    needles = ("portswigger", "owasp.org", "hacktricks", "payloadsallthethings", "swisskyrepo")
    texts = {str(path.relative_to(REPO)): path.read_text(encoding="utf-8").lower()
             for path in sorted(SRC.rglob("*.py"))}
    assert texts, "the scan found no source file"
    offenders = [rel for rel, text in texts.items() if any(n in text for n in needles)]
    assert offenders == []
    consumers = sorted(rel for rel, text in texts.items() if "_class_map" in text)
    assert consumers == [CLASS_MAP_CONSUMER]


# --- I256 README credits ----------------------------------------------------------------------


def test_i256_readme_credits() -> None:
    text = (REPO / "README.md").read_text(encoding="utf-8")
    section = text.split("## Acknowledgements / Crédits", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(section.split())
    assert README_OLD_GLOB not in text
    assert README_LEGACY_GLOB in flat
    assert README_PARAGRAPH in flat
    for bullet in README_BULLETS:
        assert " ".join(bullet.split()) in flat, bullet
    # The new credits come after the BugHunterMethodology entry, before ## License.
    assert flat.index("BugHunterMethodology") < flat.index(README_PARAGRAPH)


# --- S13L (I525) structural lock on migrated 8-section skills ----------------------------------


def test_s13l_migrated_skills_have_eight_section_titles_in_order() -> None:
    """S13L (I525): every MIGRATED vuln skill's SKILL.md carries the 8 §S13A section
    titles (== HEADINGS8) in order. Closes the gap that the legacy SHA256 pin guards bytes
    but not structure, and the NEW TEMPLATE8 skills weren't locked on the ordered 8 titles.
    Fails if any migrated skill drops, renames, reorders, or duplicates a section. ssti is
    excluded on purpose (routing-only, still the 4-heading legacy template)."""
    # guard the list itself so it can't silently drift
    assert set(MIGRATED_8SECTION) == {"idor", "cmdi", "sqli", "xss", "csrf"} | set(TEMPLATE8)
    assert "ssti" not in MIGRATED_8SECTION
    assert len(MIGRATED_8SECTION) == 10
    for name in MIGRATED_8SECTION:
        body = (VULN / name / "SKILL.md").read_text(encoding="utf-8")
        titles = re.findall(r"^## .*", body, flags=re.M)
        assert titles == HEADINGS8, (name, titles)
    # sanity: ssti is genuinely different (would fail the assertion above), proving the
    # exclusion is meaningful and the check actually discriminates.
    ssti = (VULN / "ssti" / "SKILL.md").read_text(encoding="utf-8")
    assert re.findall(r"^## .*", ssti, flags=re.M) != HEADINGS8
