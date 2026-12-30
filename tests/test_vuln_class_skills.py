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
import math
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
    # S14 (bl-flowpath, bl-param, bl-stateparam): transactional endpoint PATHS and amount/state
    # param NAMES route the ADVISORY business-logic class (leads only, never auto-probed).
    ({"path": "/checkout"}, "business-logic"),
    ({"path": "/api/v1/orders/77"}, "business-logic"),
    ({"params": ["price"]}, "business-logic"),
    ({"params": ["state"]}, "business-logic"),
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

# --- PLAN §S14.3 advisory class `business-logic` (verbatim oracle) ---------------------------
# A THIRD category of the vuln index, declared POSITIVELY by `_manifest.json["advisory"]`:
# neither NEW (absent from vocab.vuln_class / skills[]) nor legacy (absent from the main
# manifest). Methodology only: no probe, never auto-probed, no automatic finding. Exempt from
# TEMPLATE8 / I525 / I248 / I251, with its own stricter guards (I526-I542). Values copied
# verbatim from PLAN §S14.3 (only the line wrapping differs, to fit the 100-column lint).
ADVISORY: frozenset[str] = frozenset({"business-logic"})
ADVISORY_TITLE = "# Business logic — advisory methodology skill"
ADVISORY_DECLARATION = (
    "> ADVISORY — méthodologie seule. L'outil n'envoie, ne rejoue, ne modifie et ne confirme "
    "RIEN pour cette classe : aucune sonde, jamais auto-sondée, aucun finding automatique. Le "
    "modèle de hunt LIT des flux déjà capturés et n'envoie aucune requête tirée de ce "
    "catalogue ; tout test décrit ici est mené, s'il l'est, par un humain autorisé, hors de "
    "l'outil."
)
ADVISORY_HEADINGS = [
    "## Priorisation & surfaces candidates",
    "## Catalogue de motifs (décrits, jamais exécutés)",
    "## Détection par motif — POUR L'HUMAIN / LE MODÈLE (observation seule)",
    "## Signaux d'une faille & faux positifs",
    "## Escalade — POUR L'HUMAIN seul (décrite, jamais tirée par l'outil)",
    "## Burp — observer les flux (lecture seule)",
    "## WSTG / CWE & sources attribuées",
]
# (label, WSTG ids, CWE ids) — §2 line i starts with f"{i}. {label} — " and cites every id of row i
ADVISORY_PATTERNS: list[tuple[str, list[str], list[str]]] = [
    ("Manipulation de prix / quantité / identifiant", ["WSTG-BUSL-01", "WSTG-BUSL-03"],
     ["CWE-472"]),
    ("Contournement d'étape / de workflow", ["WSTG-BUSL-06"], ["CWE-841"]),
    ("Rejeu", ["WSTG-BUSL-05"], ["CWE-837"]),
    ("Condition de course", ["WSTG-BUSL-04"], ["CWE-362"]),
    ("Abus de machine à états", ["WSTG-BUSL-06"], ["CWE-642"]),
    ("Coupons / quotas", ["WSTG-BUSL-05"], ["CWE-799"]),
    ("Autorisation décidée par un paramètre client", ["WSTG-BUSL-02"], ["CWE-807"]),
    ("Valeurs négatives / débordement", ["WSTG-BUSL-01"], ["CWE-1284", "CWE-190"]),
]
ADVISORY_SOURCES = [
    "https://portswigger.net/web-security/logic-flaws",
    "https://portswigger.net/web-security/logic-flaws/examples",
    "https://portswigger.net/web-security/race-conditions",
    "https://owasp.org/www-project-web-security-testing-guide/v42/"
    "4-Web_Application_Security_Testing/10-Business_Logic_Testing/"
    "00-Introduction_to_Business_Logic",
    "https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html",
]
# the parsed frontmatter minus budget_tokens (budget: I535)
ADVISORY_FRONT: dict[str, Any] = {
    "name": "business-logic", "vuln_class": "business-logic",
    "wstg": [f"WSTG-BUSL-0{i}" for i in range(1, 10)],
    "surface": ["url-path", "query-param", "form-body", "json-body"],
    "param_hints": ["price", "quantity", "coupon"],
    "endpoint_hints": ["/checkout", "/cart", "/orders"],
    "risk": "passive", "testability": "hitl", "hunt": [], "version": 1,
    "source": ADVISORY_SOURCES,
}
ADVISORY_BUDGET_CEILING = 2800
ADVISORY_MAX_LINES = 90
ADVISORY_DETECTION_HUMAN = "   Humain : "  # exactly 3 spaces
# "unarmed" guard (I534), applied to the BODY (after the frontmatter)
ADVISORY_TOOL_DENY_I = [  # re.IGNORECASE
    r"_probe\b", r"\bauth_login\b", r"\brunner_status\b", r"--", r"enable.mutation", r"autohunt",
    r"\bbughunter\s+(?:hunt|recon|notebook|burp|validate|report|setup|serve|mcp|campaign|run)\b",
    r"\b(?:curl|wget|httpie|python|xmlhttprequest)\b", r"fetch\(",
    r"\b(?:intruder|turbo|repeater)\b",
    r"single.packet", r"last.byte", r"`{3}", r"[{}]", r"\w\s*=",
]
ADVISORY_TOOL_DENY_CS = [  # case-sensitive; the second one with re.MULTILINE
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/", r"^(?: {4,}|\t)",
]
# strip, then no digit may remain
ADVISORY_DIGIT_OK = re.compile(r"WSTG-BUSL-0[1-9]|CWE-\d{1,4}|^\d+\. ", re.MULTILINE)
ADVISORY_ARMED_SAMPLES = [
    "price=0", "qty = -1", '{"total": 0}', "POST /cart", "use http_probe", "--enable-mutation",
    "Turbo Intruder", "single-packet attack", "send it to Repeater", "curl the endpoint",
    "card 4111 1111", "send 20 requests", "`" * 3, "    indented code",
]
ADVISORY_BENIGN_SAMPLES = [
    "Sources (= clé `source:`)", "formulaire POST capturé",
    "1. Rejeu — (WSTG-BUSL-05 ; CWE-837)",
    "Lead : candidat", "CWE-1284, CWE-190", "   Humain : vérifier si la limite tient.",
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
    """I244, amended by S14 (I528): the tree also holds the ADVISORY class directories, each
    holding EXACTLY one SKILL.md (no payloads, no probe material)."""
    entries = {p.name: p for p in VULN.iterdir()}
    assert sorted(entries) == sorted(
        [*LEGACY, *NEW, *ADVISORY, "_class_map.json", "_manifest.json"])
    assert entries["_manifest.json"].is_file() and entries["_class_map.json"].is_file()
    for name in [*NEW, *sorted(ADVISORY)]:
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
    # S14 (I526): the ADVISORY category key sits right after `legacy`, before `skills`.
    assert list(m) == ["schema", "vocab", "risk_rules", "legacy", "advisory", "skills"]
    assert m["schema"] == 1
    assert list(m["vocab"]) == ["vuln_class", "surface", "risk", "testability"]
    assert m["vocab"]["vuln_class"] == NEW
    assert m["vocab"]["testability"] == TESTABILITY
    assert m["legacy"] == sorted(LEGACY)
    assert m["advisory"] == ["business-logic"] == sorted(ADVISORY)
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
    # S14 (I534): the ADVISORY skills are scanned too (whole file, frontmatter included).
    return [*(VULN / n / "SKILL.md" for n in [*NEW, *sorted(ADVISORY)]), MANIFEST_PATH,
            CLASS_MAP_PATH]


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
    # S14 (I537): a rule may also name an ADVISORY class (declared by the manifest's key).
    vocab = set(m["vocab"]["vuln_class"]) | set(m["legacy"]) | set(m["advisory"])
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
    # S14 (I540): every ADVISORY class is routable today too (>= 1 rule of a produced kind).
    assert set(_manifest()["advisory"]) == ADVISORY
    for name in [*NEW, *sorted(ADVISORY)]:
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
# BH85 (PLAN §BH85.2): ``build_lane_task`` passes the lane's OWN skill name (``lane.name``) as the
# Task skill — a dynamic source, like ``task.skill``; it never names an inert/advisory class.
DYNAMIC_OK = {"task.skill", "skill", "self.skill", "lane.name"}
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
    assert not literals & ADVISORY                # S14 (I542): nor an ADVISORY class skill
    assert set(dynamic) <= DYNAMIC_OK, sorted(set(dynamic) - DYNAMIC_OK)
    # S14 (I542): no src/ Python text names an advisory class at all (either spelling), so no
    # probe module, MCP tool, family or loader call can exist for it.
    spellings = {s for a in ADVISORY for s in (a, a.replace("-", "_"))}
    offenders = sorted(str(p.relative_to(SRC)) for p in SRC.rglob("*.py")
                       if any(s in p.read_text(encoding="utf-8") for s in spellings))
    assert offenders == ["escalation/emit.py"]


def test_i253_indexes_are_invisible_to_the_main_loader() -> None:
    raw = (SKILLS / "_manifest.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == MAIN_SHA256
    main = json.loads(raw)
    # S14 (I542): an ADVISORY class is as invisible to the main loader as a NEW one.
    hidden = [*NEW, *sorted(ADVISORY)]
    assert all(e["name"] not in hidden for e in main)
    assert all(not e.get("path", "").startswith(tuple(f"vuln/{n}/" for n in hidden))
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


# --- S14 (I526-I540) ADVISORY class `business-logic` ------------------------------------------

BL = "business-logic"


def _bl_sections() -> dict[str, str]:
    return _sections(_split(BL)[2])


def _nonempty(zone: str) -> list[str]:
    return [ln for ln in zone.splitlines() if ln.strip()]


def test_s14_advisory_category_is_explicit_and_disjoint() -> None:
    """S14 (I526): the ADVISORY category is declared POSITIVELY by the `advisory` key of the vuln
    index (right after `legacy`), sorted, without duplicate, canonical JSON; it is a THIRD
    category, disjoint from NEW and legacy, whose lists stay strictly unchanged."""
    raw = MANIFEST_PATH.read_text(encoding="utf-8")
    m = json.loads(raw)
    assert raw == json.dumps(m, indent=2, ensure_ascii=False) + "\n"
    assert list(m) == ["schema", "vocab", "risk_rules", "legacy", "advisory", "skills"]
    assert isinstance(ADVISORY, frozenset)
    assert m["advisory"] == [BL] == sorted(ADVISORY) == sorted(set(m["advisory"]))
    assert m["vocab"]["vuln_class"] == NEW
    assert [e["name"] for e in m["skills"]] == NEW
    assert m["legacy"] == sorted(LEGACY) and len(m["legacy"]) == 5
    assert ADVISORY.isdisjoint({*NEW, *LEGACY, *m["vocab"]["vuln_class"], *m["legacy"]})
    assert ADVISORY.isdisjoint(_entries())  # so I246-I249/I251 never iterate it
    for name in m["advisory"]:
        assert RULE_ID_RE.match(name), name  # hyphenated: `_is_token` would refuse `_`
        assert (VULN / name / "SKILL.md").is_file(), name


def test_s14_advisory_class_is_exempt_from_template8_and_i525() -> None:
    """S14 (I527): the exemption from the §S13A 8-section template and from I525 is EXPLICIT and
    TESTED, not a mere non-enrolment: TEMPLATE8 (5) and MIGRATED_8SECTION (10) are unchanged,
    the advisory class is in neither, and its H2 titles are its own (sanity, like ssti)."""
    assert ADVISORY.isdisjoint({*NEW, *LEGACY, *TEMPLATE8, *MIGRATED_8SECTION})
    assert ADVISORY.isdisjoint(_entries())
    assert frozenset({"cors", "jwt", "nosqli", "open-redirect", "path-traversal"}) == TEMPLATE8
    assert MIGRATED_8SECTION == ["cmdi", "cors", "csrf", "idor", "jwt", "nosqli", "open-redirect",
                                 "path-traversal", "sqli", "xss"]
    assert len(MIGRATED_8SECTION) == 10
    for name in sorted(ADVISORY):
        titles = re.findall(r"^## .*", _text(name), flags=re.M)
        assert titles == ADVISORY_HEADINGS, (name, titles)
        assert titles != HEADINGS8 and titles != HEADINGS, name


def test_s14_business_logic_frontmatter() -> None:
    """S14 (I529): the same 12-line flow-style frontmatter as a NEW skill (FRONT_LINE_RE, order
    FRONT_KEYS), equal to the literal ADVISORY_FRONT minus the measured budget; the declared
    surface is where signals are READ (no `state-change`: nothing is mutated)."""
    raw, front, _ = _split(BL)
    assert len(raw) == len(FRONT_LINE_RE) == 12, raw
    for line, pattern in zip(raw, FRONT_LINE_RE, strict=True):
        assert pattern.match(line), line
    assert list(front) == FRONT_KEYS
    assert {k: v for k, v in front.items() if k != "budget_tokens"} == ADVISORY_FRONT
    assert front["name"] == front["vuln_class"] == BL
    vocab = _manifest()["vocab"]
    assert set(front["surface"]) <= set(vocab["surface"])
    assert "state-change" not in front["surface"]
    assert front["risk"] == "passive" and front["risk"] in vocab["risk"]
    assert front["testability"] == "hitl" and front["testability"] in vocab["testability"]
    for w in front["wstg"]:
        assert WSTG_RE.match(w), w


def test_s14_business_logic_title_declaration_and_headings() -> None:
    """S14 (I530): title, ADVISORY declaration and first heading open the body; the only `#`
    lines are the title and the 7 frozen H2 titles (no H3); every section is non-empty; §1
    names the three routing rules by their literal id."""
    _, _, body = _split(BL)
    lines = body.splitlines()
    assert _nonempty(body)[:3] == [ADVISORY_TITLE, ADVISORY_DECLARATION, ADVISORY_HEADINGS[0]]
    assert [ln for ln in lines if ln.startswith("#")] == [ADVISORY_TITLE, *ADVISORY_HEADINGS]
    assert re.findall(r"^## .*", body, flags=re.M) == ADVISORY_HEADINGS != HEADINGS8
    sections = _sections(body)
    assert list(sections) == ADVISORY_HEADINGS
    for heading in ADVISORY_HEADINGS:
        assert sections[heading].strip(), heading
    for rid in ("bl-flowpath", "bl-param", "bl-stateparam"):
        assert f"`{rid}`" in sections[ADVISORY_HEADINGS[0]], rid


def test_s14_business_logic_pattern_catalogue() -> None:
    """S14 (I531): §2 is EXACTLY the 8 numbered patterns of ADVISORY_PATTERNS, in order, no
    continuation line; line i opens with `i. <label> — ` and cites every WSTG and CWE id of
    row i (whole id: CWE-12 never satisfies CWE-1284)."""
    rows = _nonempty(_bl_sections()[ADVISORY_HEADINGS[1]])
    assert len(rows) == len(ADVISORY_PATTERNS) == 8, rows
    for i, (line, (label, wstg, cwe)) in enumerate(
            zip(rows, ADVISORY_PATTERNS, strict=True), start=1):
        assert line.startswith(f"{i}. {label} — "), (i, line)
        for ident in (*wstg, *cwe):
            assert re.search(rf"{ident}(?!\d)", line), (i, ident)


def test_s14_business_logic_detection_is_passive_observation() -> None:
    """S14 (I532): §3 is EXACTLY 8 pairs (16 non-empty lines, 0-based indexes 2(k-1) and
    2(k-1)+1 for pattern k): a `k. [passive] ` observation question answerable from captures
    (`?` < `YES:` < `NO:`), then the human test line opening with exactly 3 spaces + `Humain : `.
    No `[active]` / `[mutating]` tag anywhere in the body."""
    _, _, body = _split(BL)
    rows = _nonempty(_sections(body)[ADVISORY_HEADINGS[2]])
    assert len(rows) == 2 * len(ADVISORY_PATTERNS) == 16, rows
    assert ADVISORY_DETECTION_HUMAN == "   Humain : "
    for k in range(1, len(ADVISORY_PATTERNS) + 1):
        observe, human = rows[2 * (k - 1)], rows[2 * (k - 1) + 1]
        assert observe.startswith(f"{k}. [passive] "), (k, observe)
        q, yes, no = observe.find("?"), observe.find("YES:"), observe.find("NO:")
        assert -1 < q < yes < no, (k, observe)
        assert human.startswith(ADVISORY_DETECTION_HUMAN), (k, human)
        assert not human.startswith("    "), (k, human)
    # every numbered risk-tagged line of the WHOLE body is one of the 8 `[passive]` checks
    tags = [m.group(1) for ln in body.splitlines() if (m := CHECK_RE.match(ln))]
    assert tags == ["passive"] * len(ADVISORY_PATTERNS), tags
    for tag in ("[active]", "[mutating]"):
        assert tag not in body, tag
    assert re.search(r"\[(?:active|mutating)\]", body, re.IGNORECASE) is None


def test_s14_business_logic_hitl_fp_and_attribution() -> None:
    """S14 (I533): EXACTLY one `HITL: ` line in the body, in §5, without `[`; §4 documents the
    OAuth `state` false positive in a `- FP : ` bullet; §7 attributes CWE-840 and puts the
    upload tests WSTG-BUSL-08 / -09 explicitly out of the catalogue."""
    _, _, body = _split(BL)
    sections = _sections(body)
    assert body.count(HITL_PREFIX) == 1
    hitl = [ln for ln in sections[ADVISORY_HEADINGS[4]].splitlines()
            if ln.startswith(HITL_PREFIX)]
    assert len(hitl) == 1 and "[" not in hitl[0], hitl
    fps = [ln for ln in sections[ADVISORY_HEADINGS[3]].splitlines() if ln.startswith("- FP : ")]
    assert fps, "no `- FP : ` bullet"
    assert any("`state`" in ln and "OAuth" in ln for ln in fps), fps
    s7 = sections[ADVISORY_HEADINGS[6]]
    for ident in ("CWE-840", "WSTG-BUSL-08", "WSTG-BUSL-09"):
        assert re.search(rf"{ident}(?!\d)", s7), ident


_ADV_DENY_I = [re.compile(p, re.IGNORECASE) for p in ADVISORY_TOOL_DENY_I]
_ADV_DENY_CS = [re.compile(ADVISORY_TOOL_DENY_CS[0]),
                re.compile(ADVISORY_TOOL_DENY_CS[1], re.MULTILINE)]
# one dedicated sample per unarmed-guard pattern (ADVISORY_TOOL_DENY_I then _CS, in order)
_ADV_PER_PATTERN = [
    "use http_probe", "call auth_login first", "poll runner_status", "a --flag",
    "enable_mutation on", "the AutoHunt pass", "bughunter  hunt the target", "curl the endpoint",
    "fetch(url)", "send it to Repeater", "single-packet attack", "last-byte sync", "`" * 3,
    "a {x}", "price=0",
    "POST /cart", "ok\n    indented code",
]


def _unarmed_hits(text: str) -> list[str]:
    """Hits of the advisory "unarmed" guard (I534) on `text` (a skill BODY or a sample): the
    tool / request / code denylists, any URL scheme, and every digit left once the WSTG-BUSL
    ids, CWE ids and line numbering are stripped."""
    hits = [r.pattern for r in (*_ADV_DENY_I, *_ADV_DENY_CS) if r.search(text)]
    if "://" in text:
        hits.append("://")
    return hits + re.findall(r"\d", ADVISORY_DIGIT_OK.sub("", text))


def test_s14_business_logic_is_unarmed() -> None:
    """S14 (I534): the whole file passes the I250 denylist (via `_scanned_files`), and the BODY
    carries no URL, no request line, no request body, no concrete value, no CLI flag, no tool /
    probe / command name and no code block."""
    path = VULN / BL / "SKILL.md"
    assert path in _scanned_files()
    assert _deny_hits(_text(BL)) == []
    _, _, body = _split(BL)
    assert "://" not in body
    assert _unarmed_hits(body) == []


def test_s14_unarmed_guard_catches_samples_and_spares_benign() -> None:
    """S14 (I534): the unarmed guard bites — every frozen armed sample is caught, alone AND
    embedded after a first line; every benign sample passes; each pattern bites on its own
    sample; the indentation anchor is MULTILINE (an indented SECOND line is caught by it
    alone, and would be missed without the flag)."""
    assert all(r.flags & re.IGNORECASE for r in _ADV_DENY_I)
    assert not _ADV_DENY_CS[0].flags & (re.IGNORECASE | re.MULTILINE)
    assert _ADV_DENY_CS[1].flags & re.MULTILINE and not _ADV_DENY_CS[1].flags & re.IGNORECASE
    for sample in ADVISORY_ARMED_SAMPLES:
        assert _unarmed_hits(sample), sample
        assert _unarmed_hits(f"Lead : candidat\n{sample}\nfin"), sample
    for sample in ADVISORY_BENIGN_SAMPLES:
        assert _unarmed_hits(sample) == [], sample
        assert _deny_hits(sample) == [], sample
    assert _unarmed_hits("\n".join(ADVISORY_BENIGN_SAMPLES)) == []
    # MULTILINE is load-bearing
    late = "ok\n    indented code"
    assert _unarmed_hits(late) == [ADVISORY_TOOL_DENY_CS[1]]
    assert re.compile(ADVISORY_TOOL_DENY_CS[1]).search(late) is None
    assert _unarmed_hits("ok\n\tindented") == [ADVISORY_TOOL_DENY_CS[1]]
    assert _unarmed_hits("   Humain : trois espaces") == []
    # case-sensitive request line: only the upper-case method is a request line
    assert _unarmed_hits("un post / un commentaire") == []
    # each pattern bites on its dedicated sample
    patterns = [*ADVISORY_TOOL_DENY_I, *ADVISORY_TOOL_DENY_CS]
    for pattern, sample in zip(patterns, _ADV_PER_PATTERN, strict=True):
        assert pattern in _unarmed_hits(sample), (pattern, sample)
    # the digit rule: ids and numbering are stripped, any other digit survives
    for clean in ("1. x (WSTG-BUSL-05 ; CWE-837)", "CWE-1284, CWE-190", "WSTG-BUSL-09"):
        assert _unarmed_hits(clean) == [], clean
    for dirty in ("card 4111 1111", "send 20 requests", "voir 2. ici", "WSTG-BUSL-10",
                  "CWE-12345", "WSTG-INPV-05", "https://x"):
        assert _unarmed_hits(dirty), dirty


def test_s14_business_logic_size_and_budget() -> None:
    """S14 (I535): <= 90 lines; budget_tokens is the MEASURED count rounded up to the next
    hundred, within the advisory ceiling (2800, idor's legacy budget; not the NEW 1800)."""
    text = _text(BL)
    _, front, _ = _split(BL)
    assert text.count("\n") <= ADVISORY_MAX_LINES == 90
    count = ApproxTokenCounter().count(text)
    budget = front["budget_tokens"]
    assert type(budget) is int
    assert count <= budget == math.ceil(count / 100) * 100 <= ADVISORY_BUDGET_CEILING == 2800


def test_s14_business_logic_sources() -> None:
    """S14 (I536): the five frozen sources, all on the I247 allowlist, PortSwigger AND OWASP
    WSTG among them; CWE ids are cited by id only (no cwe.mitre.org origin); ORIGINS unchanged."""
    _, front, _ = _split(BL)
    assert front["source"] == ADVISORY_SOURCES
    assert 1 <= len(ADVISORY_SOURCES) == len(set(ADVISORY_SOURCES)) <= 6
    origins = [_origin(url) for url in front["source"]]
    assert None not in origins, origins
    assert {o for o in origins if o} >= BASELINE_ORIGINS == {"portswigger", "owasp-wstg"}
    for url in front["source"]:
        assert "cwe.mitre.org" not in url, url
        for banned in ("/Intruder", "/Files", "/Images"):
            assert banned not in url, url
    assert list(ORIGINS) == ["portswigger", "owasp-wstg", "owasp-cheatsheets", "hacktricks",
                             "payloadsallthethings"]


BL_PARAM: dict[str, Any] = {
    "id": "bl-param", "kind": "param_name",
    "pattern": "^(?:price|amount|qty|quantity|total|cost|discount|coupon|balance|credit|points)$",
    "classes": ["business-logic"], "confidence": "medium"}
BL_STATEPARAM: dict[str, Any] = {
    "id": "bl-stateparam", "kind": "param_name", "pattern": "^(?:status|state|step)$",
    "classes": ["business-logic"], "confidence": "low"}
BL_FLOWPATH: dict[str, Any] = {
    "id": "bl-flowpath", "kind": "path",
    "pattern": "(?:^|/)(?:checkouts?|carts?|orders?|payments?|pay|purchases?|transfers?|withdraw|"
               "redeem|apply|coupons?|discounts?|confirm|approve|subscribe|upgrade)(?:/|$)",
    "classes": ["business-logic"]}
BL_IDS = ("bl-param", "bl-stateparam", "bl-flowpath")
BL_FLOWPATH_FIRE = (
    "/checkout", "/checkouts", "/cart", "/carts", "/order", "/orders", "/api/v1/orders/77",
    "/payment", "/payments", "/pay", "/purchase", "/purchases", "/transfer", "/transfers",
    "/withdraw", "/redeem", "/apply", "/coupon", "/coupons", "/discount", "/discounts",
    "/confirm", "/approve", "/subscribe", "/upgrade", "/rest/basket/6/checkout", "/cart/apply",
    "/v1/payments/", "/CHECKOUT", "/Orders/12", "/api/cart")
BL_FLOWPATH_NO_FIRE = (
    "", "/", "/orderly", "/ordering", "/reorder", "/order-history", "/orders.json",
    "/cartography", "/carton", "/payload", "/paypal", "/pays", "/payroll", "/repay", "/prepay",
    "/payments-api", "/purchased", "/transferred", "/withdrawals", "/redeemed", "/application",
    "/applying", "/applies", "/couponing", "/discounted", "/confirmation", "/confirmed",
    "/approved", "/approval", "/subscribers", "/subscription", "/subscriptions", "/unsubscribe",
    "/upgrades", "/upgraded", "/checkout.php", "/logout", "/static/main.js", "/api/v1/users/123",
    "/api/session", "/xmlrpc.php", "/basket", "/lib.js", "/account/password", "/settings/email")
BL_PARAM_FIRE = ("price", "amount", "qty", "quantity", "total", "cost", "discount", "coupon",
                 "balance", "credit", "points", "PRICE", "Qty")
BL_PARAM_NO_FIRE = (
    "", "prices", "amounts", "unit_price", "price_id", "totals", "subtotal", "total_pages",
    "costs", "discounts", "coupons", "coupon_code", "balances", "credits", "credit_card", "point",
    "order", "id", "next", "quantity2", "state", "status", "step", *GENERIC_PARAM_NAMES)
BL_STATEPARAM_FIRE = ("status", "state", "step", "STATE", "Status")
BL_STATEPARAM_NO_FIRE = (
    "", "states", "statuses", "steps", "stage", "statement", "stats", "stat", "state_id",
    "oauth_state", "price", "order", *GENERIC_PARAM_NAMES)
# §S14.4 co-fires, compared as SETS of `evaluate` classes
BL_COFIRES: list[tuple[dict[str, Any], set[str]]] = [
    ({"path": "/checkout"}, {"business-logic"}),
    ({"path": "/orders"}, {"business-logic"}),
    ({"path": "/transfer"}, {"csrf", "business-logic"}),
    ({"path": "/api/v1/orders/77"}, {"cors", "idor", "business-logic"}),
    ({"path": "/api/cart"}, {"cors", "business-logic"}),
    ({"path": "/account/42/delete"}, {"idor", "csrf"}),
    ({"params": ["order"]}, {"nosqli", "sqli", "xss"}),
]
BL_OAUTH = {"path": "/oauth/authorize", "params": ["state", "redirect_uri"]}


def test_s14_bl_routes_business_surfaces_without_overmatch() -> None:
    """S14 (I537-I540): the three additive bl-* rules are verbatim and placed at the end of their
    kind block; they fire on EXACTLY the §S14.4 lists (segment-bounded path, anchored names);
    they only ever ADD business-logic (every other class's fired rules and classes unchanged);
    the co-fires are exact; the sort param `order` and the I323 generic names never route
    business-logic; the frontmatter hints route it; evaluation is deterministic."""
    t = _class_map()
    ids = [r["id"] for r in t["rules"]]
    rules = {r["id"]: r for r in t["rules"]}
    # I537: verbatim (values AND key order), placement, no new signal kind
    for expected in (BL_PARAM, BL_STATEPARAM, BL_FLOWPATH):
        got = rules[expected["id"]]
        assert json.dumps(got, ensure_ascii=False) == json.dumps(expected, ensure_ascii=False)
    assert "confidence" not in rules["bl-flowpath"]
    assert rules["bl-param"]["confidence"] == "medium"  # never high for an advisory name
    assert len(ids) == 38
    assert ids.index("bl-param") == ids.index("xss-param") + 1
    assert ids.index("bl-stateparam") == ids.index("bl-param") + 1
    assert ids.index("bl-stateparam") < ids.index("cors-path")
    assert ids.index("bl-flowpath") == ids.index("csrf-statepath") + 1
    assert ids.index("bl-flowpath") < ids.index("xxe-xml-request")
    assert {r["kind"] for r in t["rules"]} == set(SIGNAL_KINDS)
    assert [r["id"] for r in t["rules"] if BL in r["classes"]] == list(BL_IDS)
    # I538: fire / no-fire, exact lists
    for p in BL_FLOWPATH_FIRE:
        classes, fired = evaluate(t, {"path": p})
        assert "bl-flowpath" in fired and BL in classes, p
    for p in BL_FLOWPATH_NO_FIRE:
        assert "bl-flowpath" not in evaluate(t, {"path": p})[1], p
    for name in BL_PARAM_FIRE:
        fired = evaluate(t, {"params": [name]})[1]
        assert "bl-param" in fired and "bl-stateparam" not in fired, name
    for name in BL_PARAM_NO_FIRE:
        assert "bl-param" not in evaluate(t, {"params": [name]})[1], name
    for name in BL_STATEPARAM_FIRE:
        fired = evaluate(t, {"params": [name]})[1]
        assert "bl-stateparam" in fired and "bl-param" not in fired, name
    for name in BL_STATEPARAM_NO_FIRE:
        assert "bl-stateparam" not in evaluate(t, {"params": [name]})[1], name
    # I539: exact co-fires (sets), the sort param never routes business-logic, OAuth state FP
    for subject, expected_classes in BL_COFIRES:
        assert set(evaluate(t, subject)[0]) == expected_classes, subject
    assert {"csrf-statepath", "bl-flowpath"} <= set(evaluate(t, {"path": "/transfer"})[1])
    assert BL not in evaluate(t, {"params": ["order"]})[0]
    classes, fired = evaluate(t, BL_OAUTH)
    assert BL in classes
    assert [f for f in fired if f in BL_IDS] == ["bl-stateparam"], fired
    for name in GENERIC_PARAM_NAMES:  # I323 unchanged
        classes, fired = evaluate(t, {"params": [name]})
        assert set(classes) <= {"sqli", "xss"} and BL not in classes, (name, classes)
        assert not set(fired) & set(BL_IDS), (name, fired)
    # I539: additive only — with/without bl-*, the diff is at most ({bl-*}, {business-logic})
    t_without = {**t, "rules": [r for r in t["rules"] if r["id"] not in BL_IDS]}
    subjects: list[dict[str, Any]] = [
        *({"path": p} for p in (*BL_FLOWPATH_FIRE, *BL_FLOWPATH_NO_FIRE)),
        *({"params": [n]} for n in (*BL_PARAM_FIRE, *BL_PARAM_NO_FIRE, *BL_STATEPARAM_FIRE,
                                   *BL_STATEPARAM_NO_FIRE)),
        *(subject for subject, _ in BL_COFIRES), BL_OAUTH,
    ]
    for subject in subjects:
        classes, fired = evaluate(t, subject)
        classes0, fired0 = evaluate(t_without, subject)
        assert [f for f in fired if f not in BL_IDS] == fired0, subject
        assert set(classes) - set(classes0) <= {BL}, subject
        assert [c for c in classes if c != BL] == [c for c in classes0 if c != BL], subject
    # I540: the frontmatter hints route business-logic
    _, front, _ = _split(BL)
    assert front["param_hints"] and front["endpoint_hints"]
    for hint in front["param_hints"]:
        assert BL in evaluate(t, {"params": [hint]})[0], hint
    for hint in front["endpoint_hints"]:
        assert BL in evaluate(t, {"path": hint})[0], hint
    # I539: determinism across two fresh loads
    t2 = _class_map()
    for subject in subjects:
        assert evaluate(t, subject) == evaluate(t2, subject) == evaluate(t, subject), subject
