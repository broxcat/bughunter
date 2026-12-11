"""Static invariants for the S8-A hunt checklists (I190-I199).

No network, no LLM: every assertion reads the committed `skills/hunt/` tree, the main
skills manifest, and resolves `assets.skills_root()`. The expected table below is a LITERAL
copy of PLAN §S8-A.3, an oracle independent of the generator, so a drift in either side
fails here.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import quote

import pytest
import yaml

from bughunter import assets, config
from bughunter.llm.budget import ApproxTokenCounter
from bughunter.orchestrator.context import load_manifest, load_skill_md

SKILLS = assets.embedded_dir("skills")
HUNT = SKILLS / "hunt"
MANIFEST_PATH = HUNT / "_manifest.json"

COMMIT_PREFIX = (
    "https://github.com/alihussainzada/BugHunterMethodology/blob/"
    "d192319c328bad446f339eb05ef11eec53072e40/"
)
FLOW = "Methodology/Methodology Flow/"

ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
WSTG_RE = re.compile(
    r"^WSTG-(INFO|CONF|IDNT|ATHN|ATHZ|SESS|INPV|ERRH|CRYP|BUSL|CLNT|APIT)-\d{2}$"
)

MAIN_SHA256 = "4fe78286af9d419ff25936dec3a4fb060f05e4c122fde7ca441430a82511096d"
MAIN_NAMES = ["recon", "surface", "idor", "cmdi", "xss", "sqli", "csrf", "validate"]

VOCAB = {
    "vuln_class": [
        "auth", "cors", "csrf", "idor", "mass-assignment", "misconfig", "open-redirect",
        "path-traversal", "recon", "request-smuggling", "sqli", "ssrf", "ssti", "xss", "xxe",
    ],
    "stack": [
        "any", "django", "laravel", "php", "proxy-cdn", "python", "react", "spa", "wordpress",
    ],
    "surface": [
        "api", "auth-flow", "cookie", "dom", "form-body", "header", "json-body", "query-param",
        "raw-request", "redirect-param", "state-change", "static-file", "url-path", "xml-body",
    ],
    "risk": ["passive", "active", "mutating"],
}

HEADINGS = [
    "## Applies when",
    "## Checks",
    "## Benign confirmation",
    "## Out of bounds",
    "## Hand-off",
]

STUB_LINE = (
    "> Source page is a stub: this checklist is bughunter's own generic detection reformulation."
)
STUB_IDS = {"path-traversal", "sqli", "ssti", "xxe"}

# PLAN §S8-A.3 table, LITERAL: id -> (vuln_class, risk, stack, surface, wstg, pages)
EXPECTED: dict[str, tuple[str, str, list[str], list[str], list[str], list[str]]] = {
    "auth": ("auth", "mutating", ["any"], ["auth-flow", "header", "cookie"],
             ["WSTG-ATHN-04", "WSTG-ATHN-09", "WSTG-IDNT-04", "WSTG-INPV-17"],
             ["Authentication Class.md"]),
    "cms-wordpress": ("misconfig", "active", ["wordpress", "php"],
                      ["url-path", "api", "static-file"],
                      ["WSTG-INFO-08", "WSTG-IDNT-04", "WSTG-CONF-04"],
                      ["Technologies and CMS.md", "Technologies and CMS/WordPress.md"]),
    "cors": ("cors", "active", ["any"], ["header", "api"], ["WSTG-CLNT-07"],
             ["CORS Misconfigure.md"]),
    "csrf": ("csrf", "active", ["any"], ["form-body", "json-body", "cookie"],
             ["WSTG-SESS-05", "WSTG-SESS-02"], ["Cross Site Request Forgery.md"]),
    "fw-django": ("misconfig", "active", ["django", "python"],
                  ["url-path", "header", "form-body"], ["WSTG-INFO-08", "WSTG-ERRH-01"],
                  ["Technologies and CMS.md", "Technologies and CMS/Django.md"]),
    "fw-laravel": ("misconfig", "active", ["laravel", "php"],
                   ["url-path", "header", "static-file"], ["WSTG-INFO-08", "WSTG-ERRH-01"],
                   ["Technologies and CMS.md", "Technologies and CMS/Laravel.md"]),
    "idor": ("idor", "active", ["any"], ["url-path", "query-param", "json-body", "api"],
             ["WSTG-ATHZ-04", "WSTG-ATHZ-02"],
             ["Insecure direct Object Reference (IDOR).md"]),
    "mass-assignment": ("mass-assignment", "mutating", ["any"],
                        ["json-body", "form-body", "api", "state-change"],
                        ["WSTG-BUSL-02", "WSTG-ATHZ-03"], ["Mass assignment.md"]),
    "open-redirect": ("open-redirect", "active", ["any"],
                      ["redirect-param", "query-param", "auth-flow"], ["WSTG-CLNT-04"],
                      ["Open Redirect.md"]),
    "path-traversal": ("path-traversal", "active", ["any"], ["query-param", "url-path"],
                       ["WSTG-ATHZ-01"], ["LFI Directory Traversal.md"]),
    "recon": ("recon", "active", ["any"],
              ["url-path", "query-param", "header", "cookie", "static-file"],
              ["WSTG-INFO-02", "WSTG-INFO-06", "WSTG-INFO-07", "WSTG-INFO-08",
               "WSTG-CONF-04", "WSTG-CONF-06"],
              ["What to do.md", "Fuzzing on various properities.md"]),
    "request-smuggling": ("request-smuggling", "mutating", ["proxy-cdn"],
                          ["raw-request", "header"], ["WSTG-INPV-15"],
                          ["HTTP Request Smuggling.md"]),
    "spa-react": ("misconfig", "passive", ["react", "spa"], ["dom", "static-file", "api"],
                  ["WSTG-INFO-05", "WSTG-CLNT-12"],
                  ["Technologies and CMS.md", "Technologies and CMS/React.md"]),
    "sqli": ("sqli", "active", ["any"],
             ["query-param", "form-body", "json-body", "url-path", "header", "cookie"],
             ["WSTG-INPV-05"], ["SQL Injection.md"]),
    "ssrf": ("ssrf", "active", ["any"],
             ["query-param", "json-body", "header"], ["WSTG-INPV-19"],
             ["Server Site Request Forgery (SSRF).md"]),
    "ssti": ("ssti", "active", ["any"], ["query-param", "form-body", "json-body"],
             ["WSTG-INPV-18"], ["Sever Site Template Injection (SSTI).md"]),
    "xss": ("xss", "active", ["any"],
            ["query-param", "url-path", "form-body", "json-body", "header", "dom"],
            ["WSTG-INPV-01", "WSTG-CLNT-01", "WSTG-CLNT-11"],
            ["Cross Site Scripting (XSS).md", "Cross Site Scripting (XSS)/XSS Discovery.md",
             "Cross Site Scripting (XSS)/Dom Based XSS.md",
             "Cross Site Scripting (XSS)/Methodology.md"]),
    "xxe": ("xxe", "active", ["any"], ["xml-body"], ["WSTG-INPV-07"],
            ["XXE.md"]),
}

ALL_PAGES = {p for _, _, _, _, _, pages in EXPECTED.values() for p in pages}


def _manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _entries() -> dict[str, dict]:
    return {e["id"]: e for e in _manifest()["checklists"]}


def _front_and_body(cid: str) -> tuple[dict, str]:
    text = (HUNT / f"{cid}.md").read_text(encoding="utf-8")
    assert text.startswith("---\n"), cid  # frontmatter at the very start (§S8-A.2(4))
    prefix, front, body = text.split("---\n", 2)
    assert prefix == "", cid
    return yaml.safe_load(front), body


# Raw frontmatter lines, in order: scalars plain, lists in FLOW style, sources double-quoted.
_FLOW = r"\[[a-zA-Z0-9-]+(, [a-zA-Z0-9-]+)*\]"
FRONT_LINE_RE = [
    re.compile(r"^vuln_class: [a-z-]+$"),
    re.compile(rf"^stack: {_FLOW}$"),
    re.compile(rf"^surface: {_FLOW}$"),
    re.compile(rf"^wstg: {_FLOW}$"),
    re.compile(r"^risk: [a-z]+$"),
    re.compile(r'^source: \["[^"\s]+"(, "[^"\s]+")*\]$'),
]


# --- I190 tree --------------------------------------------------------------------------------


def test_i190_tree_is_manifest_plus_18_literal_ids() -> None:
    present = sorted(p.name for p in HUNT.iterdir())
    expected = sorted([f"{cid}.md" for cid in EXPECTED] + ["_manifest.json"])
    assert present == expected
    assert len(EXPECTED) == 18
    assert all(p.is_file() for p in HUNT.iterdir())
    for cid in EXPECTED:
        assert ID_RE.match(cid)


def test_i190_bijection_files_entries() -> None:
    entries = _entries()
    assert set(entries) == set(EXPECTED)
    for cid in EXPECTED:
        assert (HUNT / f"{cid}.md").is_file()


# --- I191 index -------------------------------------------------------------------------------


def test_i191_index_shape() -> None:
    m = _manifest()
    assert list(m) == ["schema", "vocab", "risk_rules", "checklists"]
    assert m["schema"] == 2
    assert len(m["vocab"]["surface"]) == 14
    assert set(m["vocab"]) == {"vuln_class", "stack", "surface", "risk"}
    assert m["vocab"] == VOCAB
    ids = [e["id"] for e in m["checklists"]]
    assert ids == sorted(ids) == sorted(EXPECTED)
    for e in m["checklists"]:
        assert set(e) == {"id", "path", "vuln_class", "stack", "surface", "wstg",
                          "risk", "source", "budget_tokens"}
        assert e["path"] == f"{e['id']}.md"
        assert isinstance(e["budget_tokens"], int) and e["budget_tokens"] <= 1500


def test_i191_every_vocab_value_is_used() -> None:
    entries = _entries().values()
    used = {
        "vuln_class": {e["vuln_class"] for e in entries},
        "stack": {s for e in entries for s in e["stack"]},
        "surface": {s for e in entries for s in e["surface"]},
        "risk": {e["risk"] for e in entries},
    }
    for key, values in VOCAB.items():
        assert used[key] == set(values), key


# --- I192 frontmatter -------------------------------------------------------------------------


def test_i192_frontmatter_equals_private_entry() -> None:
    entries = _entries()
    for cid, entry in entries.items():
        front, _ = _front_and_body(cid)
        private = {k: entry[k] for k in ("vuln_class", "stack", "surface", "wstg",
                                         "risk", "source")}
        assert front == private, cid
        assert list(front) == ["vuln_class", "stack", "surface", "wstg", "risk", "source"]


def test_i192_frontmatter_is_flow_style() -> None:
    for cid in EXPECTED:
        text = (HUNT / f"{cid}.md").read_text(encoding="utf-8")
        assert text.startswith("---\n"), cid
        raw = text.split("---\n", 2)[1].splitlines()
        assert len(raw) == len(FRONT_LINE_RE), (cid, raw)
        for line, pattern in zip(raw, FRONT_LINE_RE, strict=True):
            assert pattern.match(line), (cid, line)


def test_i192_tags_and_types() -> None:
    for cid, entry in _entries().items():
        assert isinstance(entry["vuln_class"], str) and entry["vuln_class"] in VOCAB["vuln_class"]
        assert isinstance(entry["risk"], str) and entry["risk"] in VOCAB["risk"]
        for key in ("stack", "surface", "wstg", "source"):
            val = entry[key]
            assert isinstance(val, list) and val and len(val) == len(set(val)), (cid, key)
        assert set(entry["stack"]) <= set(VOCAB["stack"])
        assert set(entry["surface"]) <= set(VOCAB["surface"])
        assert ("any" in entry["stack"]) == (entry["stack"] == ["any"])
        for w in entry["wstg"]:
            assert WSTG_RE.match(w), (cid, w)


def test_i192_matches_literal_table() -> None:
    for cid, entry in _entries().items():
        vuln_class, risk, stack, surface, wstg, _ = EXPECTED[cid]
        assert (entry["vuln_class"], entry["risk"]) == (vuln_class, risk), cid
        assert (entry["stack"], entry["surface"], entry["wstg"]) == (stack, surface, wstg), cid


def test_i192_mutating_safety_set() -> None:
    entries = _entries()
    assert entries["request-smuggling"]["risk"] == "mutating"
    assert entries["mass-assignment"]["risk"] == "mutating"
    assert entries["auth"]["risk"] == "mutating"
    assert entries["spa-react"]["risk"] == "passive"


# --- I193 sources -----------------------------------------------------------------------------


def test_i193_sources_pinned_to_commit() -> None:
    seen_pages: set[str] = set()
    for cid, entry in _entries().items():
        _, _, _, _, _, pages = EXPECTED[cid]
        expected_urls = [COMMIT_PREFIX + quote(FLOW + p, safe="/") for p in pages]
        assert entry["source"] == expected_urls, cid
        for p in pages:
            assert p in ALL_PAGES
        seen_pages.update(pages)
    assert seen_pages == ALL_PAGES
    assert len(ALL_PAGES) == 23
    for url in {u for e in _entries().values() for u in e["source"]}:
        assert url.startswith(COMMIT_PREFIX)
        for banned in ("README.md", "Payloads.md", "WAF%20Bypass.md", "WAF Bypass.md"):
            assert not url.endswith(banned)


# --- I194 body --------------------------------------------------------------------------------


def _checks(body: str) -> list[str]:
    checks: list[str] = []
    in_checks = False
    for line in body.splitlines():
        if line.rstrip() == "## Checks":
            in_checks = True
            continue
        if in_checks and line.startswith("## "):
            break
        if in_checks:
            if re.match(r"^\d+\. ", line):
                checks.append(line)
            elif line.startswith("   ") and checks:
                checks[-1] += " " + line.strip()
    return checks


def test_i194_title_and_headings() -> None:
    for cid in EXPECTED:
        body = (HUNT / f"{cid}.md").read_text(encoding="utf-8").split("---\n", 2)[2]
        lines = body.splitlines()
        first = next(ln for ln in lines if ln.strip())
        assert re.match(r"^# .+ — hunt checklist$", first), cid
        # Every line opening with '#' (any level, '###' included) is the title or one of the
        # five fixed headings, in order, once each.
        assert [ln for ln in lines if ln.startswith("#")] == [first, *HEADINGS], cid
        assert (STUB_LINE in body) == (cid in STUB_IDS), cid


def test_i194_checks_shape() -> None:
    for cid in EXPECTED:
        body = (HUNT / f"{cid}.md").read_text(encoding="utf-8").split("---\n", 2)[2]
        checks = _checks(body)
        assert 3 <= len(checks) <= 12, (cid, len(checks))
        for ch in checks:
            q, yes, no = ch.find("?"), ch.find("YES:"), ch.find("NO:")
            assert -1 < q < yes < no, (cid, ch)


def test_i194_handoff_and_no_urls() -> None:
    for cid in EXPECTED:
        body = (HUNT / f"{cid}.md").read_text(encoding="utf-8").split("---\n", 2)[2]
        assert "://" not in body, cid
        handoff = body.split("## Hand-off", 1)[1]
        refs = any(f"`{name}`" in handoff for name in MAIN_NAMES)
        assert refs or "candidate lead" in handoff, cid


# --- I195 size --------------------------------------------------------------------------------


def test_i195_size_bounds() -> None:
    counter = ApproxTokenCounter()
    for cid, entry in _entries().items():
        text = (HUNT / f"{cid}.md").read_text(encoding="utf-8")
        assert text.count("\n") <= 80, cid
        assert counter.count(text) <= entry["budget_tokens"], cid


# --- I196 denylist ----------------------------------------------------------------------------

DENY_SUBSTRINGS = [
    "javascript:", "onerror=", "onload=", "alert(", "document.cookie", "union select",
    "union all select", "sleep(", "waitfor delay", "pg_sleep", "benchmark(", "xp_cmdshell",
    "load_file(", "into outfile", "/etc/passwd", "/etc/shadow", "win.ini", "169.254.169.254",
    "metadata.google.internal", "localhost", "gopher://", "file://", "dict://", "php://",
    "expect://", "data:text/html", "${jndi:", "{{7*7}}", "${7*7}", 'system "file',
    "../", "..\\", "%2e%2e", "%0d", "%0a",
]
DENY_REGEX = [
    r"<[a-z!?%/]", r"\{\{.*?\}\}", r"\$\{.*?\}", r"#\{.*?\}",
    r"\b(or|and)\s+\d+\s*=\s*\d+", r"'\s*(or|and)\s+'", r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
]
_COMPILED = [re.compile(r, re.IGNORECASE) for r in DENY_REGEX]


def _deny_hits(text: str) -> list[str]:
    lower = text.lower()
    hits = [s for s in DENY_SUBSTRINGS if s.lower() in lower]
    hits += [r.pattern for r in _COMPILED if r.search(text)]
    return hits


def test_i196_no_denylist_occurrence_in_hunt_tree() -> None:
    for path in sorted(HUNT.iterdir()):
        assert _deny_hits(path.read_text(encoding="utf-8")) == [], path.name


def test_i196_scanner_catches_each_sample() -> None:
    for sub in DENY_SUBSTRINGS:
        assert _deny_hits(f"left {sub} right"), sub
    samples = {
        r"<[a-z!?%/]": "<a href",
        r"\{\{.*?\}\}": "value {{x}} end",
        r"\$\{.*?\}": "value ${x} end",
        r"#\{.*?\}": "value #{x} end",
        r"\b(or|and)\s+\d+\s*=\s*\d+": "x or 1=1 y",
        r"'\s*(or|and)\s+'": "a' or 'b",
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b": "host 1.2.3.4 here",
    }
    for pattern, sample in samples.items():
        assert any(r.pattern == pattern and r.search(sample) for r in _COMPILED), pattern


# --- I197 resolution --------------------------------------------------------------------------


def test_i197_resolution_ignores_cwd_and_whole_tree_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A foreign CWD carrying a namesake skills/hunt tree with DIFFERENT bytes.
    foreign = tmp_path / "foreign"
    (foreign / "skills" / "hunt").mkdir(parents=True)
    (foreign / "skills" / "_manifest.json").write_text("[]", encoding="utf-8")
    homonym = b'{"schema": 999, "checklists": []}\n'
    (foreign / "skills" / "hunt" / "_manifest.json").write_bytes(homonym)
    monkeypatch.chdir(foreign)

    empty_cfg = tmp_path / "empty-config"
    empty_cfg.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(empty_cfg))

    assert assets.skills_root() == SKILLS
    resolved = assets.skills_root() / "hunt" / "_manifest.json"
    assert resolved.read_bytes() == MANIFEST_PATH.read_bytes()
    assert resolved.read_bytes() != homonym

    # A user override WITHOUT a hunt/ subtree: the whole tree replaces the embedded one,
    # so hunt/ is simply absent (never merged).
    user_cfg = tmp_path / "user-config"
    user_skills = user_cfg / "bughunter" / "skills"
    user_skills.mkdir(parents=True)
    (user_skills / assets.SKILLS_MANIFEST).write_text("[]", encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(user_cfg))
    assert config.user_config_dir() / "skills" == user_skills
    assert assets.skills_root() == user_skills
    assert not (assets.skills_root() / "hunt").exists()


# --- I198 main-manifest isolation -------------------------------------------------------------


def test_i198_main_manifest_untouched() -> None:
    raw = (SKILLS / "_manifest.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == MAIN_SHA256
    main = json.loads(raw)
    assert [e["name"] for e in main] == MAIN_NAMES
    assert all(not e.get("path", "").startswith("hunt/") for e in main)


def test_i198_hunt_is_inert_to_the_loaders() -> None:
    # The hunt index is an OBJECT, so the array-only loader yields nothing.
    assert load_manifest(HUNT) == []
    assert load_skill_md(SKILLS, "hunt") == ""
    for cid in EXPECTED:
        body = (HUNT / f"{cid}.md").read_text(encoding="utf-8").strip()
        assert load_skill_md(SKILLS, cid) != body


# --- I199 no runtime fetch --------------------------------------------------------------------


def test_i199_no_source_reference_in_src_python() -> None:
    src = Path(__file__).resolve().parents[1] / "src" / "bughunter"
    needles = ("bughuntermethodology", "alihussainzada", "raw.githubusercontent")
    offenders = []
    for path in src.rglob("*.py"):
        text = path.read_text(encoding="utf-8").lower()
        if any(n in text for n in needles):
            offenders.append(str(path))
    assert offenders == []


# --- I200 risk_rules (§S8-A.10(2), frozen literal) --------------------------------------------

RISK_RULES = {
    "passive": {
        "selection": "always",
        "rule": (
            "Observe only what the target already serves: requests a normal visitor's browser "
            "sends, and GETs of resources the served content references; no forged input."
        ),
    },
    "active": {
        "selection": "default",
        "rule": (
            "Read-only: benign probes (inert marker, header variant, discovery) carried only by "
            "requests whose normal effect changes no server state; method probing limited to "
            "OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked."
        ),
    },
    "mutating": {
        "selection": "human-opt-in",
        "rule": (
            "May change server state (write, upload or deposit a file, create an account or "
            "record, send an email or SMS, reset or lock, touch a shared cache, connection or "
            "another user): tester-owned, reversible, explicit human opt-in only, never "
            "auto-selected."
        ),
    },
}


def test_i200_risk_rules_frozen() -> None:
    rules = _manifest()["risk_rules"]
    assert rules == RISK_RULES
    assert list(rules) == VOCAB["risk"] == _manifest()["vocab"]["risk"]
    for entry in rules.values():
        assert list(entry) == ["selection", "rule"]
    assert rules["mutating"]["selection"] == "human-opt-in"


# --- I201 side-effect lexicon (§S8-A.10(6)) ---------------------------------------------------

LEXICON = [
    re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|TRACE|CONNECT)\b"),  # case-SENSITIVE
    *(re.compile(p, re.IGNORECASE) for p in (
        r"\bupload\w*",
        r"\bdelet(?:e|es|ed|ing|ion)\b",
        r"\bdeposit\w*",
        r"\bregistration\b",
        r"\bregister(?:s|ed|ing)?\W+(?:\w+\W+){0,2}?(?:account|user)s?\b",
        r"\bsign(?:s|ed|ing)?[- ]?up\b",
        r"\bcreat(?:e|es|ed|ing|ion)\W+(?:\w+\W+){0,2}?"
        r"(?:account|record|user|entry|post|comment|order)s?\b",
        r"\b(?:send|sends|sending|sent|trigger|triggers|triggered|triggering)\W+"
        r"(?:\w+\W+){0,3}?(?:e-?mail|sms|text message|notification)s?\b",
        r"\b(?:e-?mail|sms|text message|notification)s?\W+(?:\w+\W+){0,2}?(?:sent|delivered)\b",
        r"\breset\w*",
        r"\bover-?writ\w*",
        r"\bwrit(?:e|es|ing|ten)\b",
        r"\bsubscri(?:be|bes|bed|bing|ption)\b",
        r"\binvit(?:e|es|ed|ing|ation)\b",
        r"\block(?:s|ed|ing|out)?\b",
    )),
]
LEXICON_SAMPLES = [
    ["send a POST", "a PUT call", "PATCH it", "DELETE it", "GET the page", "TRACE it",
     "CONNECT to it"],
    ["uploads a file"],
    ["deleted the record"],
    ["deposits a file"],
    ["the registration form"],
    ["register a new account"],
    ["the sign-up flow", "signs up"],
    ["create a test account"],
    ["sends a confirmation email"],
    ["an email is sent"],
    ["password reset"],
    ["overwrites the file"],
    ["write a value"],
    ["subscribe the address"],
    ["invite a member"],
    ["lock the account"],
]
LEXICON_NEGATIVES = [
    "send an OPTIONS request",
    "registers a handler",
    "put the marker",
    "a patched build",
    "an email address appears in the bundle",
]
LEXICON_ZONES = ("## Applies when", "## Checks", "## Benign confirmation")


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


def test_i201_no_side_effect_wording_in_read_only_checklists() -> None:
    hits = []
    for cid, entry in _entries().items():
        if entry["risk"] == "mutating":
            continue
        body = (HUNT / f"{cid}.md").read_text(encoding="utf-8").split("---\n", 2)[2]
        sections = _sections(body)
        for zone in LEXICON_ZONES:
            for pattern in LEXICON:
                hits += [(cid, zone, m.group(0)) for m in pattern.finditer(sections[zone])]
    assert hits == []


def test_i201_lexicon_catches_samples_and_spares_negatives() -> None:
    assert len(LEXICON) == len(LEXICON_SAMPLES) == 16
    for pattern, samples in zip(LEXICON, LEXICON_SAMPLES, strict=True):
        for sample in samples:
            assert pattern.search(sample), (pattern.pattern, sample)
    for negative in LEXICON_NEGATIVES:
        assert not any(p.search(negative) for p in LEXICON), negative


# --- I202 no side-effect surface on read-only checklists --------------------------------------


def test_i202_read_only_checklists_have_no_side_effect_surface() -> None:
    for cid, entry in _entries().items():
        if entry["risk"] in ("passive", "active"):
            assert "file-upload" not in entry["surface"], cid
            assert "state-change" not in entry["surface"], cid
