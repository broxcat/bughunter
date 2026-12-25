"""S10-C2 — deterministic surface-to-class routing: candidate leads (PLAN « Incrément S10-C2 »,
§S10-C2.9 I279–I288, plus the literal patterns of I277).

``bughunter notebook`` evaluates the rules of the skills/vuln surface table on the recon
already captured and writes ``<t>/leads.json`` (``bughunter/leads@1``) + the generated
``leads`` block of ``hunt.md``. Hermetic: the demo fixture is copied per test (as in
``test_notebook.py``); no request, no model.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bughunter import cli
from bughunter.memory import Endpoint
from bughunter.notebook import HUNT_BLOCKS, NotebookResult, write_notebook
from bughunter.notebook.leads import (
    CONFIDENCE_RANK,
    KIND_TARGET,
    LEADS_SCHEMA,
    MAX_ENDPOINT_IDS,
    MAX_LEAD_ROWS,
    MAX_TABLE_BYTES,
    CandidateLead,
    LeadsReport,
    RouteTable,
    leads_json,
    load_table,
    render_leads_block,
    route_leads,
)
from bughunter.notebook.markers import MARKER_RE
from bughunter.notebook.writer import ABSENT_NOTES
from bughunter.orchestrator.autohunt import eligible_leads
from bughunter.security.scope import Scope, parse_scope

_REPO = Path(__file__).resolve().parents[1]
SRC = _REPO / "src" / "bughunter"
LEADS_PY = SRC / "notebook" / "leads.py"
VULN = SRC / "skills" / "vuln"
HUNT_ROOT = SRC / "skills" / "hunt"
TABLE_PATH = VULN / "_class_map.json"
TABLE_DOC: dict[str, Any] = json.loads(TABLE_PATH.read_text(encoding="utf-8"))
VULN_MANIFEST = json.loads((VULN / "_manifest.json").read_text(encoding="utf-8"))
FIXTURE = _REPO / "tests" / "fixtures" / "notebook_ws" / "demo.example"
EXPECTED = _REPO / "tests" / "fixtures" / "notebook_ws" / "expected"
TDIR = "bughunter_demo.example"
DRAFT = "findings/fd_1a2b3c4d5e6f708192a3b4c5.md"

NOTE_NO_SCOPE = "leads: scope.json absent or invalid: no candidate lead (fail closed)"
INTRO = ("> Candidates routed by code from recon signals only: not findings, nothing was sent. "
         "Each target was re-checked against scope.json; full list: leads.json.")
ABSENT_LEADS_NOTE = ('hunt.md: block "leads" is absent (hunt.md predates it or it was removed '
                     "by hand); not inserted: paste a bare leads marker pair to show it; "
                     "leads.json is written regardless")
DEMO_ROWS = [
    "| # | confidence | host | path | param | classes (signals) |",
    "|---|---|---|---|---|---|",
    "| 1 | high | app.demo.example | /logout | next | open-redirect (or-param); sqli "
    "(sqli-param); xss (xss-param) |",
    "| 2 | medium | api.demo.example | /api/session | - | cors (cors-path); jwt (jwt-authpath) |",
    # v1.68 (S14): bl-flowpath adds the ADVISORY business-logic class on `/api/v1/orders/77`.
    "| 3 | medium | api.demo.example | /api/v1/orders/77 | - | business-logic (bl-flowpath); "
    "cors (cors-path); idor (idor-objpath) |",
    "| 4 | medium | api.demo.example | /api/v1/orders/77 | id | sqli (sqli-param, "
    "sqli-param-hint); xss (xss-param) |",
    "| 5 | medium | api.demo.example | /api/v1/users/123 | - | cors (cors-path); idor "
    "(idor-objpath) |",
    "| 6 | medium | api.demo.example | /api/v1/users/123 | id | sqli (sqli-param, "
    "sqli-param-hint); xss (xss-param) |",
    # v1.63 (S13H): or-redirpath fires on the demo `/logout` path (new endpoint lead, rank 7).
    "| 7 | medium | app.demo.example | /logout | - | open-redirect (or-redirpath) |",
    "| 8 | medium | blog.demo.example | /xmlrpc.php | - | xxe (xxe-path) |",
]
# (host, path, param, vuln_class, signal, confidence, endpoint_ids) — §S10-C2.6, in order
DEMO_LEADS = [
    ("api.demo.example", "/api/session", None, "cors", "cors-path", "medium", ["ep_api_login"]),
    ("api.demo.example", "/api/session", None, "jwt", "jwt-authpath", "medium", ["ep_api_login"]),
    # v1.68 (S14): bl-flowpath adds an ADVISORY endpoint lead (never auto-probed) on the demo
    # `/api/v1/orders/77` path (segment `orders`); `business-logic` sorts before `cors`.
    ("api.demo.example", "/api/v1/orders/77", None, "business-logic", "bl-flowpath", "medium",
     ["ep_api_orders"]),
    ("api.demo.example", "/api/v1/orders/77", None, "cors", "cors-path", "medium",
     ["ep_api_orders"]),
    ("api.demo.example", "/api/v1/orders/77", None, "idor", "idor-objpath", "medium",
     ["ep_api_orders"]),
    ("api.demo.example", "/api/v1/orders/77", "id", "sqli", "sqli-param", "low",
     ["ep_api_orders"]),
    ("api.demo.example", "/api/v1/orders/77", "id", "sqli", "sqli-param-hint", "medium",
     ["ep_api_orders"]),
    ("api.demo.example", "/api/v1/orders/77", "id", "xss", "xss-param", "low",
     ["ep_api_orders"]),
    ("api.demo.example", "/api/v1/users/123", None, "cors", "cors-path", "medium",
     ["ep_api_users"]),
    ("api.demo.example", "/api/v1/users/123", None, "idor", "idor-objpath", "medium",
     ["ep_api_users"]),
    ("api.demo.example", "/api/v1/users/123", "id", "sqli", "sqli-param", "low",
     ["ep_api_users"]),
    ("api.demo.example", "/api/v1/users/123", "id", "sqli", "sqli-param-hint", "medium",
     ["ep_api_users"]),
    ("api.demo.example", "/api/v1/users/123", "id", "xss", "xss-param", "low",
     ["ep_api_users"]),
    # v1.63 (S13H): or-redirpath adds an advisory endpoint lead on the demo `/logout` path.
    ("app.demo.example", "/logout", None, "open-redirect", "or-redirpath", "medium",
     ["ep_app_redirect"]),
    ("app.demo.example", "/logout", "next", "open-redirect", "or-param", "high",
     ["ep_app_redirect"]),
    ("app.demo.example", "/logout", "next", "sqli", "sqli-param", "low", ["ep_app_redirect"]),
    ("app.demo.example", "/logout", "next", "xss", "xss-param", "low", ["ep_app_redirect"]),
    ("blog.demo.example", "/xmlrpc.php", None, "xxe", "xxe-path", "medium", ["ep_blog_xmlrpc"]),
]
DOC_KEYS = {"schema", "state", "dropped_out_of_scope", "leads"}
LEAD_KEYS = {"target", "vuln_class", "signal", "source", "confidence", "endpoint_ids"}
TARGET_KEYS = {"host", "path", "param"}


# --- helpers -------------------------------------------------------------------------------

@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))  # absent: embedded skills
    monkeypatch.chdir(tmp_path)
    tdir = tmp_path / "workspaces" / TDIR
    shutil.copytree(FIXTURE, tdir)
    return tdir


def run(tdir: Path, *, vuln_root: Path | None = None,
        hunt_root: Path = HUNT_ROOT) -> NotebookResult:
    return write_notebook(tdir, hunt_root=hunt_root, vuln_root=vuln_root)


def cli_run(capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = cli.main(["notebook", "demo.example"])
    out = capsys.readouterr()
    return code, out.out, out.err


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def leads_doc(tdir: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(read(tdir / "leads.json"))
    return doc


def block(text: str, bid: str) -> list[str]:
    lines, inside, out = text.split("\n"), False, []
    for line in lines:
        m = MARKER_RE.fullmatch(line)
        if m and m.group(2) == bid:
            if m.group(1) == "end":
                return out
            inside = True
        elif inside:
            out.append(line)
    raise AssertionError(f"block {bid} not found")


def scope(*assets: str, exclusions: tuple[str, ...] = ()) -> Scope:
    return parse_scope(json.dumps({"assets": list(assets), "exclusions": list(exclusions)}))


DEMO_SCOPE = scope("demo.example", "*.demo.example", exclusions=("legacy.demo.example",))


def ep(url: str, *, eid: str = "ep_x", host: str | None = None, path: str | None = None,
       params: list[dict[str, Any]] | None = None, content_type: str = "") -> Endpoint:
    split = urlsplit(url)
    return Endpoint(id=eid, ts="", method="GET", url=url,
                    host=(split.hostname or "") if host is None else host,
                    path=(split.path or "/") if path is None else path,
                    params=params or [], content_type=content_type)


def table(edit: Callable[[dict[str, Any]], None] | None = None) -> RouteTable:
    doc = json.loads(json.dumps(TABLE_DOC))
    if edit is not None:
        edit(doc)
    parsed = _parse(doc)
    assert isinstance(parsed, RouteTable)
    return parsed


def _parse(doc: object) -> RouteTable | str:
    from bughunter.notebook import leads

    parsed = leads._parse_table(doc)
    return "invalid" if parsed is None else parsed


def vuln_copy(tmp_path: Path, edit: Callable[[dict[str, Any]], None]) -> Path:
    root = tmp_path / "vuln-copy"
    root.mkdir(exist_ok=True)
    doc = json.loads(json.dumps(TABLE_DOC))
    edit(doc)
    (root / "_class_map.json").write_text(json.dumps(doc), encoding="utf-8")
    return root


def route(eps: list[Endpoint], assets: object = None, *, sc: Scope | None = DEMO_SCOPE,
          tbl: RouteTable | str | None = None) -> LeadsReport:
    return route_leads(load_table(VULN) if tbl is None else tbl, sc, assets, eps)


def keys(report: LeadsReport) -> list[tuple[str, str | None, str | None, str, str]]:
    return [(x.host, x.path, x.param, x.vuln_class, x.signal) for x in report.leads]


def assets_v2(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"schema": "bughunter/assets@2", "assets": list(entries)}


def append_record(path: Path, record: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def _set_produced(kind: str, value: bool) -> Callable[[dict[str, Any]], None]:
    def edit(doc: dict[str, Any]) -> None:
        doc["signal_kinds"][kind]["produced"] = value
    return edit


# --- I277 (complement): the refined patterns are the v1.48 literals ------------------------

def test_i277_refined_patterns_are_the_v148_literals() -> None:
    patterns = {r["id"]: r["pattern"] for r in TABLE_DOC["rules"]}
    assert patterns["pt-param"] == (
        "^(?:file|filename|filepath|path|dir|directory|folder|doc|document|download|template|"
        "include|inc)$")
    assert patterns["ssti-param"] == "^(?:template|tpl|tmpl|preview|theme|layout|render)$"
    assert TABLE_DOC["signal_kinds"]["request_content_type"] == {
        "produced": False,
        "from": "none: not observed by the passive recon (no request body is sent, forms are "
                "not captured); rules of this kind are not routed"}
    assert " A router skips every rule whose signal kind has produced=false." in (
        TABLE_DOC["semantics"])
    assert TABLE_DOC["semantics"].endswith(
        " A rule may carry an optional confidence (high, medium or low) that overrides the "
        "signal kind's default for its leads; it never changes which rules fire.")


# --- I279 no hard-coded name ---------------------------------------------------------------

def test_i279_no_class_rule_id_nor_header_literal_in_leads_py() -> None:
    constants = {n.value for n in ast.walk(ast.parse(read(LEADS_PY)))
                 if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    names = set(VULN_MANIFEST["vocab"]["vuln_class"])
    names |= set(VULN_MANIFEST["advisory"])  # S14 (I543): no advisory class literal either
    names |= {r["id"] for r in TABLE_DOC["rules"]}
    names |= {r["header"] for r in TABLE_DOC["rules"] if "header" in r}
    assert len(names) > 20 and constants  # non-vacuous
    assert constants & names == set()


def test_i279_kind_target_covers_exactly_the_embedded_signal_kinds() -> None:
    assert set(KIND_TARGET) == set(TABLE_DOC["signal_kinds"])
    assert {r["kind"] for r in TABLE_DOC["rules"]} <= set(KIND_TARGET)


# --- I280 leads@1 ------------------------------------------------------------------------------

def _assert_schema(doc: dict[str, Any]) -> None:
    assert set(doc) == DOC_KEYS
    assert doc["schema"] == LEADS_SCHEMA == "bughunter/leads@1"
    assert doc["state"] in ("ok", "no_scope", "no_table")
    assert type(doc["dropped_out_of_scope"]) is int and doc["dropped_out_of_scope"] >= 0
    assert isinstance(doc["leads"], list)
    for lead in doc["leads"]:
        assert set(lead) == LEAD_KEYS and set(lead["target"]) == TARGET_KEYS
        target = lead["target"]
        assert isinstance(target["host"], str) and target["host"]
        assert target["path"] is None or isinstance(target["path"], str)
        assert target["param"] is None or (isinstance(target["param"], str) and target["param"])
        for key in ("vuln_class", "signal", "source", "confidence"):
            assert isinstance(lead[key], str), key
        assert lead["source"] in ("endpoints.jsonl", "assets.json")
        assert lead["confidence"] in CONFIDENCE_RANK
        ids = lead["endpoint_ids"]
        assert ids == sorted(set(ids)) and len(ids) <= MAX_ENDPOINT_IDS
        assert all(isinstance(i, str) and i for i in ids)


def test_i280_demo_leads_json_is_frozen_and_exact(ws: Path) -> None:
    res = run(ws)
    assert ("leads.json", "created") in res.statuses and res.refused == ()
    raw = read(ws / "leads.json")
    assert raw == read(EXPECTED / "leads.json")
    doc = json.loads(raw)
    _assert_schema(doc)
    assert raw == json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    assert doc["state"] == "ok" and doc["dropped_out_of_scope"] == 0
    got = [(x["target"]["host"], x["target"]["path"], x["target"]["param"], x["vuln_class"],
            x["signal"], x["confidence"], x["endpoint_ids"]) for x in doc["leads"]]
    assert got == [tuple(x) for x in DEMO_LEADS]
    assert all(x["source"] == "endpoints.jsonl" for x in doc["leads"])


def test_i280_bytes_are_the_sorted_ascii_dump() -> None:
    report = route([ep("https://api.demo.example/api/été", eid="ep_e")])
    text = leads_json(report)
    doc = {"schema": "bughunter/leads@1", "state": "ok", "dropped_out_of_scope": 0, "leads": [
        {"target": {"host": "api.demo.example", "path": "/api/été", "param": None},
         "vuln_class": "cors", "signal": "cors-path", "source": "endpoints.jsonl",
         "confidence": "medium", "endpoint_ids": ["ep_e"]}]}
    assert text == json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    assert text.isascii() and "\\u00e9" in text
    assert text.index('"confidence"') < text.index('"endpoint_ids"') < text.index('"signal"')


def test_i280_total_order_on_a_batch_with_ties() -> None:
    eps = [
        ep("https://b.demo.example/x?url=1&file=2&template=3", eid="ep_1"),
        ep("https://a.demo.example/api/z", eid="ep_2"),
        ep("https://a.demo.example/api/a?next=1", eid="ep_3"),
        ep("https://a.demo.example/api/a?callback=1", eid="ep_4"),
    ]
    assets = assets_v2({"host": "a.demo.example", "tech": ["MongoDB"],
                        "headers": {"access-control-allow-origin": "*",
                                    "access-control-allow-credentials": "true"}})
    report = route(eps, assets)
    # v1.53 (S10-C2b): the sqli/xss catch-all fires on every param; or-param now also covers
    # url/callback; cmdi-param covers url.
    assert keys(report) == [
        ("a.demo.example", None, None, "cors", "cors-acac"),
        ("a.demo.example", None, None, "cors", "cors-acao"),
        ("a.demo.example", None, None, "nosqli", "nosqli-tech"),
        ("a.demo.example", "/api/a", None, "cors", "cors-path"),
        ("a.demo.example", "/api/a", "callback", "open-redirect", "or-param"),
        ("a.demo.example", "/api/a", "callback", "sqli", "sqli-param"),
        ("a.demo.example", "/api/a", "callback", "ssrf", "ssrf-param"),
        ("a.demo.example", "/api/a", "callback", "xss", "xss-param"),
        ("a.demo.example", "/api/a", "callback", "xss", "xss-param-hint"),
        ("a.demo.example", "/api/a", "next", "open-redirect", "or-param"),
        ("a.demo.example", "/api/a", "next", "sqli", "sqli-param"),
        ("a.demo.example", "/api/a", "next", "xss", "xss-param"),
        ("a.demo.example", "/api/z", None, "cors", "cors-path"),
        ("b.demo.example", "/x", "file", "path-traversal", "pt-param"),
        ("b.demo.example", "/x", "file", "sqli", "sqli-param"),
        ("b.demo.example", "/x", "file", "xss", "xss-param"),
        ("b.demo.example", "/x", "template", "path-traversal", "pt-param"),
        ("b.demo.example", "/x", "template", "sqli", "sqli-param"),
        ("b.demo.example", "/x", "template", "ssti", "ssti-param"),
        ("b.demo.example", "/x", "template", "xss", "xss-param"),
        ("b.demo.example", "/x", "url", "cmdi", "cmdi-param"),
        ("b.demo.example", "/x", "url", "open-redirect", "or-param"),
        ("b.demo.example", "/x", "url", "sqli", "sqli-param"),
        ("b.demo.example", "/x", "url", "ssrf", "ssrf-param"),
        ("b.demo.example", "/x", "url", "xss", "xss-param"),
        ("b.demo.example", "/x", "url", "xss", "xss-param-hint"),
    ]
    assert [x.endpoint_ids for x in report.leads[3:5]] == [("ep_3", "ep_4"), ("ep_4",)]


def test_i280_seven_endpoints_of_one_target_give_one_lead_and_five_sorted_ids() -> None:
    ids = ["ep_g", "ep_c", "ep_a", "ep_f", "ep_b", "ep_e", "ep_d"]
    eps = [ep("https://api.demo.example/api/x?q=1", eid=i) for i in ids]
    eps.append(ep("https://api.demo.example/api/x", eid=""))  # an empty id is never listed
    report = route(eps)
    # v1.53 (S10-C2b): `q` now also routes the sqli/xss catch-all (low).
    # v1.58 (S13C): `q` is a hint name, so sqli-param-hint (medium) also fires (additive).
    # v1.59 (S13D): `q` is an xss hint name, so xss-param-hint (medium) also fires (additive).
    assert keys(report) == [("api.demo.example", "/api/x", None, "cors", "cors-path"),
                            ("api.demo.example", "/api/x", "q", "nosqli", "nosqli-param"),
                            ("api.demo.example", "/api/x", "q", "sqli", "sqli-param"),
                            ("api.demo.example", "/api/x", "q", "sqli", "sqli-param-hint"),
                            ("api.demo.example", "/api/x", "q", "xss", "xss-param"),
                            ("api.demo.example", "/api/x", "q", "xss", "xss-param-hint")]
    for lead in report.leads:
        assert lead.endpoint_ids == ("ep_a", "ep_b", "ep_c", "ep_d", "ep_e")


# --- I281 granularity / confidence ----------------------------------------------------------

def test_i281_kind_target_is_the_frozen_table() -> None:
    assert dict(KIND_TARGET) == {
        "param_name": ("param", "high"),
        "path": ("endpoint", "medium"),
        "response_content_type": ("endpoint", "medium"),
        "request_content_type": ("endpoint", "medium"),
        "response_header": ("host", "low"),
        "tech": ("host", "low"),
        "dns_cname": ("host", "low"),
    }
    assert CONFIDENCE_RANK == {"high": 0, "medium": 1, "low": 2}


def test_i281_param_path_and_response_content_type_granularity() -> None:
    report = route([
        ep("https://app.demo.example/go?redirect=x", eid="ep_p"),
        ep("https://app.demo.example/.well-known/jwks.json", eid="ep_w"),
        ep("https://app.demo.example/svc", eid="ep_s",
           content_type="application/soap+xml; charset=utf-8"),
        ep("https://app.demo.example/q", eid="ep_n", params=[{"name": "filter", "in": "body"}]),
    ])
    got = {(x.path, x.param, x.vuln_class, x.signal, x.confidence, x.source, x.endpoint_ids)
           for x in report.leads}
    assert got == {
        # v1.63 (S13H): or-redirpath fires on the `/go` path (advisory endpoint lead, additive).
        ("/go", None, "open-redirect", "or-redirpath", "medium", "endpoints.jsonl", ("ep_p",)),
        ("/go", "redirect", "open-redirect", "or-param", "high", "endpoints.jsonl", ("ep_p",)),
        ("/go", "redirect", "sqli", "sqli-param", "low", "endpoints.jsonl", ("ep_p",)),
        ("/go", "redirect", "xss", "xss-param", "low", "endpoints.jsonl", ("ep_p",)),
        ("/go", "redirect", "xss", "xss-param-hint", "medium", "endpoints.jsonl", ("ep_p",)),
        ("/.well-known/jwks.json", None, "jwt", "jwt-path", "medium", "endpoints.jsonl",
         ("ep_w",)),
        ("/svc", None, "xxe", "xxe-soap-response", "medium", "endpoints.jsonl", ("ep_s",)),
        ("/q", "filter", "nosqli", "nosqli-param", "high", "endpoints.jsonl", ("ep_n",)),
        ("/q", "filter", "sqli", "sqli-param", "low", "endpoints.jsonl", ("ep_n",)),
        ("/q", "filter", "sqli", "sqli-param-hint", "medium", "endpoints.jsonl", ("ep_n",)),
        ("/q", "filter", "xss", "xss-param", "low", "endpoints.jsonl", ("ep_n",)),
    }


def test_i281_host_signals_give_one_low_lead_per_class_and_signal() -> None:
    host = "h.demo.example"
    assets = assets_v2({"host": host, "tech": ["MongoDB"], "cname": ["x.github.io"],
                        "headers": {"Access-Control-Allow-Origin": "*",
                                    "access-control-allow-credentials": "true"}})
    eps = [ep(f"https://{host}/a", eid="ep_1"), ep(f"https://{host}/b", eid="ep_2"),
           ep(f"https://{host}/c?x=1", eid="ep_3")]
    report = route(eps, assets)
    assert [(x.host, x.path, x.param, x.vuln_class, x.signal, x.confidence, x.source,
             x.endpoint_ids) for x in report.leads] == [
        (host, None, None, "cors", "cors-acac", "low", "assets.json", ()),
        (host, None, None, "cors", "cors-acao", "low", "assets.json", ()),
        (host, None, None, "nosqli", "nosqli-tech", "low", "assets.json", ()),
        (host, None, None, "subdomain-takeover", "sto-cname", "low", "assets.json", ()),
        # catch-all sqli/xss on the ?x=1 endpoint's param (low); host leads sort first (path "")
        (host, "/c", "x", "sqli", "sqli-param", "low", "endpoints.jsonl", ("ep_3",)),
        (host, "/c", "x", "xss", "xss-param", "low", "endpoints.jsonl", ("ep_3",)),
    ]
    assert report.dropped_out_of_scope == 0


def test_i281_host_subjects_need_a_usable_assets_doc() -> None:
    entries = [{"host": "h.demo.example", "tech": ["Amazon S3", 7], "cname": "x.github.io",
                "headers": ["access-control-allow-origin", "*"]}]
    v1 = {"schema": "bughunter/assets@1", "assets": entries}
    assert [x.signal for x in route([], v1).leads] == ["sto-tech"]  # ill-typed fields: empty
    for bad in ({"schema": "bughunter/assets@3", "assets": entries},
                {"schema": "bughunter/assets@2", "assets": {"h": entries[0]}}, None, []):
        assert route([], bad).leads == ()


def test_i281_first_asset_entry_of_a_host_wins() -> None:
    assets = assets_v2({"host": "H.demo.example", "tech": ["Nginx"]},
                       {"host": "h.demo.example", "tech": ["MongoDB"]})
    assert route([], assets).leads == ()


# --- I321 per-rule confidence override (fail closed) ---------------------------------------

def _with_confidence(rid: str, value: object) -> dict[str, Any]:
    doc = json.loads(json.dumps(TABLE_DOC))
    for r in doc["rules"]:
        if r["id"] == rid:
            r["confidence"] = value
    return doc


def test_i321_valid_confidence_is_accepted() -> None:
    for value in CONFIDENCE_RANK:
        parsed = _parse(_with_confidence("or-param", value))
        assert isinstance(parsed, RouteTable)
        assert {r.id: r.confidence for r in parsed.rules}["or-param"] == value


def test_i321_rule_without_confidence_stays_valid() -> None:
    parsed = _parse(json.loads(json.dumps(TABLE_DOC)))
    assert isinstance(parsed, RouteTable)
    conf = {r.id: r.confidence for r in parsed.rules}
    assert conf["or-param"] is None            # no override: falls back to the kind default
    assert conf["sqli-param"] == conf["xss-param"] == "low"  # embedded catch-all overrides


@pytest.mark.parametrize("bad", ["bogus", "HIGH", "", 1, True, None, ["low"]])
def test_i321_bad_confidence_refuses_the_whole_table(bad: object) -> None:
    assert _parse(_with_confidence("or-param", bad)) == "invalid"


def test_i321_unknown_extra_key_refuses_the_whole_table() -> None:
    doc = json.loads(json.dumps(TABLE_DOC))
    doc["rules"][0]["weight"] = 1
    assert _parse(doc) == "invalid"
    doc = _with_confidence("or-param", "low")   # a valid confidence does not excuse an extra key
    doc["rules"][0]["weight"] = 1
    assert _parse(doc) == "invalid"


# --- I322 resolved confidence = override else kind default ---------------------------------

def test_i322_resolved_confidence_is_override_else_kind_default() -> None:
    report = route([ep("https://app.demo.example/x?cmd=1&next=2")])
    conf = {x.vuln_class: x.confidence for x in report.leads}
    assert conf["cmdi"] == "medium"                     # cmdi-param override
    assert conf["sqli"] == conf["xss"] == "low"         # sqli/xss catch-all override
    assert conf["open-redirect"] == "high"              # or-param: no override -> kind default
    # the override touches only the label: granularity/target stay derived from the kind.
    for lead in report.leads:
        assert lead.source == "endpoints.jsonl"
        assert lead.param in {"cmd", "next"} and lead.path == "/x"


# --- I282 produced:false is skipped -----------------------------------------------------------

def test_i282_path_kind_off_routes_no_path_lead(ws: Path, tmp_path: Path) -> None:
    signals = {x["signal"] for x in json.loads(read(EXPECTED / "leads.json"))["leads"]}
    assert {"cors-path", "xxe-path"} <= signals  # present when produced=true
    run(ws, vuln_root=vuln_copy(tmp_path, _set_produced("path", False)))
    doc = leads_doc(ws)
    assert doc["state"] == "ok"
    # with path off, cors-path/xxe-path drop; param rules remain: or-param on `next`, plus the
    # sqli/xss catch-all on `id` (users, orders) and `next`, plus sqli-param-hint on `id`.
    assert {x["signal"] for x in doc["leads"]} == {"or-param", "sqli-param", "sqli-param-hint",
                                                   "xss-param"}


def test_i282_tech_kind_off_routes_no_tech_lead() -> None:
    assets = assets_v2({"host": "h.demo.example", "tech": ["MongoDB"]})
    assert [x.signal for x in route([], assets).leads] == ["nosqli-tech"]
    off = table(_set_produced("tech", False))
    assert route([], assets, tbl=off).leads == ()


def test_i282_request_content_type_rules_never_fire() -> None:
    eps = [ep("https://api.demo.example/api/x", content_type="application/xml"),
           ep("https://api.demo.example/api/y", content_type="application/json"),
           ep("https://api.demo.example/api/z", content_type="text/xml; charset=utf-8")]
    for tbl in (table(), table(_set_produced("request_content_type", True))):
        signals = {x.signal for x in route(eps, tbl=tbl).leads}
        assert signals and not signals & {"xxe-xml-request", "nosqli-json-request"}


# --- I283 refined patterns, end to end --------------------------------------------------------

@pytest.mark.parametrize("query", ["page=2", "name=x", "item=3", "view=list", "subject=x",
                                   "body=x", "content=x", "format=json"])
def test_i283_generic_names_route_neither_traversal_nor_ssti(query: str) -> None:
    report = route([ep(f"https://app.demo.example/page?{query}")])
    assert not {x.vuln_class for x in report.leads} & {"path-traversal", "ssti"}


@pytest.mark.parametrize(("query", "classes"), [
    ("file=a", {"path-traversal", "sqli", "xss"}),
    ("download=a", {"path-traversal", "sqli", "xss"}),
    ("template=a", {"path-traversal", "ssti", "sqli", "xss"})])
def test_i283_file_context_names_route_high(query: str, classes: set[str]) -> None:
    # v1.53 (S10-C2b): the targeted class stays `high`, plus the universal sqli/xss `low`.
    report = route([ep(f"https://app.demo.example/x?{query}")])
    assert {x.vuln_class for x in report.leads} == classes
    assert {x.confidence for x in report.leads} == {"high", "low"}
    assert {x.param for x in report.leads} == {query.split("=")[0]}


# --- S13E (I414) ssti rendering surfaces, end to end ------------------------------------------

def _drop_s13e_ssti_rules(doc: dict[str, Any]) -> None:
    doc["rules"] = [r for r in doc["rules"]
                    if r["id"] not in {"ssti-param-hint", "ssti-renderpath"}]


def test_s13e_ssti_render_leads_are_endpoint_granular() -> None:
    """S13E (I414): through the real router, ssti-renderpath gives an ENDPOINT-level lead
    (param None: advisory, autohunt skips it), ssti-param/ssti-param-hint a param lead;
    `name` never routes ssti, so /page?name=x yields no ssti lead; non-ssti leads unchanged."""
    cases: dict[str, set[tuple[str | None, str | None, str, str]]] = {
        "/render?name=x": {("/render", None, "ssti-renderpath", "medium")},
        "/preview?template=x": {("/preview", "template", "ssti-param", "high"),
                                ("/preview", None, "ssti-renderpath", "medium")},
        "/greeting?msg=x": {("/greeting", "msg", "ssti-param-hint", "medium"),
                            ("/greeting", None, "ssti-renderpath", "medium")},
        "/page?name=x": set(),
    }
    for query, expected in cases.items():
        eps = [ep(f"https://app.demo.example{query}")]
        leads = route(eps).leads
        got = {(x.path, x.param, x.signal, x.confidence) for x in leads if x.vuln_class == "ssti"}
        assert got == expected, query
        before = route(eps, tbl=table(_drop_s13e_ssti_rules)).leads
        assert [x for x in leads if x.signal not in {"ssti-param-hint", "ssti-renderpath"}] == (
            list(before)), query


# --- I284 scope, fail closed -------------------------------------------------------------------

@pytest.mark.parametrize("bad", [None, "{not json", '["demo.example"]', '{"assets": "x"}'])
def test_i284_absent_or_invalid_scope_writes_no_scope(ws: Path, bad: str | None) -> None:
    if bad is None:
        (ws / "scope.json").unlink()
    else:
        (ws / "scope.json").write_text(bad, encoding="utf-8")
    res = run(ws)
    assert ("leads.json", "created") in res.statuses and NOTE_NO_SCOPE in res.notes
    doc = leads_doc(ws)
    _assert_schema(doc)
    assert doc == {"schema": "bughunter/leads@1", "state": "no_scope",
                   "dropped_out_of_scope": 0, "leads": []}
    assert block(read(ws / "hunt.md"), "leads") == [
        "## Candidate leads (generated)", "", INTRO, "",
        "scope.json is absent or invalid: no candidate lead (fail closed)."]


def test_i284_stale_leads_are_emptied_when_the_scope_breaks(ws: Path) -> None:
    run(ws)
    assert len(leads_doc(ws)["leads"]) == len(DEMO_LEADS)
    (ws / "scope.json").write_text("{", encoding="utf-8")
    res = run(ws)
    assert dict(res.statuses)["leads.json"] == "updated"
    assert leads_doc(ws)["state"] == "no_scope" and leads_doc(ws)["leads"] == []


def test_i284_out_of_scope_and_excluded_targets_are_dropped(ws: Path) -> None:
    for i, (url, host) in enumerate([("https://other.example/api/x", "other.example"),
                                     ("https://legacy.demo.example/api/x",
                                      "legacy.demo.example"),
                                     ("https://LEGACY.demo.example/x?url=1",
                                      "legacy.demo.example")]):
        append_record(ws / "endpoints.jsonl", {
            "id": f"ep_oos{i}", "ts": "", "method": "GET", "url": url, "host": host,
            "path": url.split(".example", 1)[1].split("?")[0]})
    doc = json.loads(read(ws / "assets.json"))
    doc["assets"].append({"host": "legacy.demo.example", "tech": ["MongoDB"]})
    (ws / "assets.json").write_text(json.dumps(doc), encoding="utf-8")
    res = run(ws)
    # v1.59 (S13D): the dropped `?url=1` endpoint's `url` is an xss hint, so xss-param-hint
    # adds one more dropped lead (8 -> 9) — purely additive, same hosts kept in scope.
    note = "leads: 9 candidate lead(s) dropped: target out of scope"
    assert note in res.notes
    out = leads_doc(ws)
    assert out["dropped_out_of_scope"] == 9
    assert [x["target"]["host"] for x in out["leads"]] == [x[0] for x in DEMO_LEADS]
    assert block(read(ws / "hunt.md"), "leads")[-1] == "Dropped out of scope: 9."


def test_i284_url_scope_with_a_path_prefix() -> None:
    sc = scope("https://app.demo.example/api")
    assets = assets_v2({"host": "app.demo.example", "tech": ["MongoDB"]})
    report = route([ep("https://app.demo.example/api/v1", eid="ep_in"),
                    ep("https://app.demo.example/logout?next=x", eid="ep_out")], assets, sc=sc)
    assert keys(report) == [("app.demo.example", "/api/v1", None, "cors", "cors-path")]
    # off-prefix /logout?next=x → open-redirect + catch-all sqli + xss (3), plus host-root tech (1)
    # v1.63 (S13H): or-redirpath adds the off-prefix `/logout` endpoint lead (4 -> 5).
    assert report.dropped_out_of_scope == 5
    assert report.notes == ("leads: 5 candidate lead(s) dropped: target out of scope",)


@pytest.mark.parametrize("record", [
    {"host": "api.demo.example", "url": "https://app.demo.example/api/x", "path": "/api/x"},
    {"host": "app.demo.example", "url": "https://api.demo.example/api/x", "path": "/api/x"},
    {"host": "api.demo.example", "url": "https://api.demo.example/api/x", "path": "/api/y"},
    {"host": "api.demo.example", "url": "https://api.demo.example/api/x?q=1", "path": ""},
    {"host": "api.demo.example", "url": "https://[::1/api/x", "path": "/api/x"},
    {"host": "api.demo.example", "url": "ftp://api.demo.example/api/x", "path": "/api/x"},
    {"host": "api.demo.example", "url": "https://u:p@api.demo.example/api/x", "path": "/api/x"},
])
def test_i284_broken_target_url_binding_is_dropped(record: dict[str, str]) -> None:
    rec = Endpoint(id="ep_x", ts="", method="GET", url=record["url"], host=record["host"],
                   path=record["path"])
    report = route([rec])
    assert report.leads == () and report.dropped_out_of_scope >= 1


def test_i284_cname_and_location_are_never_a_target() -> None:
    assets = assets_v2({"host": "h.demo.example", "cname": ["x.github.io"],
                        "headers": {"location": "https://evil.example/",
                                    "access-control-allow-origin": "https://evil.example"}})
    report = route([], assets, sc=scope("*.demo.example", "*.github.io", "evil.example"))
    assert {x.host for x in report.leads} == {"h.demo.example"}
    assert {x.signal for x in report.leads} == {"sto-cname", "cors-acao"}
    text = leads_json(report)
    for observed in ("x.github.io", "evil.example", "https://"):
        assert observed not in text


@pytest.mark.parametrize("host", [
    "app.demo.example#evil.example", "app.demo.example/x", "app.demo.example?x",
    "app.demo.example\nx", "evil.example@app.demo.example", "app.demo.example:8443",
])
def test_i284_asset_host_not_bound_to_its_root_url_is_dropped(host: str) -> None:
    """The asset host must BE the hostname of its root URL: a host whose root URL parses to
    another (in-scope) hostname is never a target (§S10-C2.5)."""
    assets = assets_v2({"host": host, "cname": ["x.github.io"],
                        "headers": {"access-control-allow-origin": "*"}})
    report = route([], assets, sc=scope("*.demo.example"))
    assert report.leads == ()
    assert report.dropped_out_of_scope == 2  # cors-acao + sto-cname on the refused host
    assert report.notes == ("leads: 2 candidate lead(s) dropped: target out of scope",)
    control = route([], assets_v2({**assets["assets"][0], "host": "app.demo.example"}),
                    sc=scope("*.demo.example"))
    assert {x.signal for x in control.leads} == {"cors-acao", "sto-cname"}  # would fire


TABLE_DEFECTS: dict[str, Callable[[dict[str, Any]], object]] = {
    "json": lambda d: "{not json",
    "not-object": lambda d: [d],
    "schema-2": lambda d: {**d, "schema": 2},
    "schema-true": lambda d: {**d, "schema": True},
    "kinds-not-object": lambda d: {**d, "signal_kinds": []},
    "produced-not-bool": lambda d: {**d, "signal_kinds": {
        **d["signal_kinds"], "tech": {"produced": "yes", "from": ""}}},
    "rules-not-list": lambda d: {**d, "rules": {}},
    "rule-not-object": lambda d: {**d, "rules": [*d["rules"], "x"]},
    "empty-pattern": lambda d: _rule(d, pattern=""),
    "pattern-fires-on-empty": lambda d: _rule(d, pattern="x*"),
    "pattern-too-long": lambda d: _rule(d, pattern="a" * 201),
    "pattern-not-regex": lambda d: _rule(d, pattern="(unclosed"),
    "pattern-not-str": lambda d: _rule(d, pattern=1),
    "unknown-kind": lambda d: _rule(d, kind="cookie"),
    "kind-outside-kind-target": lambda d: {**_rule(d, kind="cookie"), "signal_kinds": {
        **d["signal_kinds"], "cookie": {"produced": True, "from": ""}}},
    "kind-not-in-signal-kinds": lambda d: {**d, "signal_kinds": {
        k: v for k, v in d["signal_kinds"].items() if k != "path"}},
    "extra-key": lambda d: _rule(d, weight=1),
    "missing-key": lambda d: {**d, "rules": [{k: v for k, v in d["rules"][0].items()
                                              if k != "classes"}]},
    "header-on-non-header-kind": lambda d: _rule(d, header="x-a"),
    "header-kind-without-header": lambda d: _rule(d, kind="response_header"),
    "bad-header": lambda d: _rule(d, kind="response_header", header="X_A"),
    "bad-id": lambda d: _rule(d, id="Or Param"),
    "duplicate-id": lambda d: {**d, "rules": [*d["rules"], d["rules"][0]]},
    "empty-classes": lambda d: _rule(d, classes=[]),
    "bad-class": lambda d: _rule(d, classes=["../x"]),
}


def _rule(doc: dict[str, Any], **changes: object) -> dict[str, Any]:
    first = {**doc["rules"][0], **changes}
    return {**doc, "rules": [first, *doc["rules"][1:]]}


@pytest.mark.parametrize("case", sorted(TABLE_DEFECTS))
def test_i284_each_table_defect_refuses_the_whole_table(tmp_path: Path, case: str) -> None:
    root = tmp_path / "vuln"
    root.mkdir()
    bad = TABLE_DEFECTS[case](json.loads(json.dumps(TABLE_DOC)))
    raw = bad if isinstance(bad, str) else json.dumps(bad)
    (root / "_class_map.json").write_text(raw, encoding="utf-8")
    assert load_table(root) == "invalid"


def test_i284_table_unreadable_absent_and_oversize(tmp_path: Path) -> None:
    assert load_table(tmp_path / "none") == "absent"
    (tmp_path / "dir" / "_class_map.json").mkdir(parents=True)
    assert load_table(tmp_path / "dir") == "unreadable"
    (tmp_path / "utf").mkdir()
    (tmp_path / "utf" / "_class_map.json").write_bytes(b'{"schema": 1, "x": "\xff"}')
    assert load_table(tmp_path / "utf") == "unreadable"
    (tmp_path / "big").mkdir()
    big = json.dumps(TABLE_DOC) + " " * MAX_TABLE_BYTES
    (tmp_path / "big" / "_class_map.json").write_text(big, encoding="utf-8")
    assert load_table(tmp_path / "big") == "invalid"
    assert isinstance(load_table(VULN), RouteTable)


@pytest.mark.parametrize(("make", "reason"), [
    (lambda p: None, "absent"),
    (lambda p: (p / "_class_map.json").mkdir(parents=True), "unreadable"),
    (lambda p: (p.mkdir(), (p / "_class_map.json").write_text("{", encoding="utf-8")), "invalid"),
])
def test_i284_no_table_end_to_end(ws: Path, tmp_path: Path, make: Callable[[Path], object],
                                  reason: str) -> None:
    root = tmp_path / "vuln-x"
    make(root)
    res = run(ws, vuln_root=root)
    assert f"leads: skills/vuln surface table {reason}: no candidate lead" in res.notes
    assert leads_doc(ws) == {"schema": "bughunter/leads@1", "state": "no_table",
                             "dropped_out_of_scope": 0, "leads": []}
    assert block(read(ws / "hunt.md"), "leads")[-1] == (
        f"The skills/vuln surface table is {reason}: no candidate lead.")


def test_i284_user_tree_without_vuln_is_absent_never_merged(ws: Path, tmp_path: Path) -> None:
    hunt = tmp_path / "user-skills" / "hunt"
    shutil.copytree(HUNT_ROOT, hunt)
    res = write_notebook(ws, hunt_root=hunt)
    assert "leads: skills/vuln surface table absent: no candidate lead" in res.notes
    assert leads_doc(ws)["state"] == "no_table"


# --- I285 determinism / idempotence --------------------------------------------------------

def test_i285_same_bytes_under_permutation_clock_tz_and_relative_root(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run(ws)
    ref = {p: (ws / p).read_bytes() for p in ("hunt.md", "leads.json")}
    other = tmp_path / "elsewhere" / TDIR
    shutil.copytree(FIXTURE, other)
    lines = read(other / "endpoints.jsonl").splitlines(keepends=True)
    (other / "endpoints.jsonl").write_text("".join([*reversed(lines), *lines[:3]]),
                                           encoding="utf-8")
    doc = json.loads(read(other / "assets.json"))
    doc["assets"].reverse()
    (other / "assets.json").write_text(json.dumps(doc, indent=1), encoding="utf-8")
    monkeypatch.setattr(time, "time", lambda: 4102444800.0)
    monkeypatch.setattr(time, "time_ns", lambda: 4102444800 * 10**9)
    monkeypatch.setenv("TZ", "Pacific/Kiritimati")
    time.tzset()
    try:
        monkeypatch.chdir(other.parent)
        res = write_notebook(Path(TDIR), hunt_root=Path(os.path.relpath(HUNT_ROOT)))
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()
    assert res.refused == ()
    assert {p: (other / p).read_bytes() for p in ref} == ref


def test_i285_second_run_is_unchanged_and_never_rewrites(ws: Path) -> None:
    run(ws)
    before = (ws / "leads.json").stat()
    time.sleep(0.01)
    res = run(ws)
    assert dict(res.statuses)["leads.json"] == "unchanged"
    after = (ws / "leads.json").stat()
    assert (after.st_mtime_ns, after.st_ino) == (before.st_mtime_ns, before.st_ino)


# --- I286 zero model, zero network -------------------------------------------------------------

ALLOWED_IMPORTS = {"__future__", "json", "re", "collections.abc", "dataclasses", "pathlib",
                   "typing", "urllib.parse", "bughunter.memory", "bughunter.security.scope",
                   "bughunter.notebook.markers", "bughunter.notebook.scoring"}


def test_i286_leads_py_imports_are_the_allow_list() -> None:
    found: set[str] = set()
    for node in ast.walk(ast.parse(read(LEADS_PY))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                base = "bughunter.notebook".rsplit(".", node.level - 1)[0]
                module = f"{base}.{module}" if module else base
            found.add(module)
    assert found and found <= ALLOWED_IMPORTS, sorted(found - ALLOWED_IMPORTS)


def test_i286_routing_is_pure() -> None:
    first = route([ep("https://api.demo.example/api/x?file=1")])
    assert first == route([ep("https://api.demo.example/api/x?file=1")])
    assert render_leads_block(first) == render_leads_block(first)


# --- I287 the hunt.md view ---------------------------------------------------------------------

def test_i287_hunt_blocks_order() -> None:
    assert HUNT_BLOCKS == ("scope", "assets", "leads", "checklists", "optin", "findings")


def test_i287_demo_block_lines(ws: Path) -> None:
    run(ws)
    assert block(read(ws / "hunt.md"), "leads") == [
        "## Candidate leads (generated)", "", INTRO, "", *DEMO_ROWS, "",
        "Dropped out of scope: 0."]


def test_i287_ok_without_lead_is_none() -> None:
    report = route([ep("https://app.demo.example/")])
    assert report.state == "ok" and report.leads == ()
    assert render_leads_block(report).split("\n")[4:] == ["- none", "",
                                                         "Dropped out of scope: 0.", ""]


def test_i287_fifty_rows_then_more() -> None:
    eps = [ep(f"https://app.demo.example/f{i:02d}?file=1", eid=f"ep_{i:02d}") for i in range(51)]
    lines = render_leads_block(route(eps)).split("\n")
    rows = [x for x in lines if x.startswith("| ") and not x.startswith("| #")]
    assert len(rows) == MAX_LEAD_ROWS == 50
    assert rows[0].startswith("| 1 | high | app.demo.example | /f00 | file |")
    assert rows[-1].startswith("| 50 | high | app.demo.example | /f49 | file |")
    assert lines[-5:] == ["", "… 1 more", "", "Dropped out of scope: 0.", ""]


def test_i287_one_row_per_target_with_sorted_classes_and_signals() -> None:
    assets = assets_v2({"host": "h.demo.example", "tech": ["MongoDB"],
                        "headers": {"access-control-allow-origin": "*",
                                    "access-control-allow-credentials": "true"}})
    lines = render_leads_block(route([ep("https://h.demo.example/x?template=1")], assets))
    assert "| 1 | high | h.demo.example | /x | template | path-traversal (pt-param); " \
           "sqli (sqli-param); ssti (ssti-param); xss (xss-param) |" in lines
    assert "| 2 | low | h.demo.example | - | - | cors (cors-acac, cors-acao); " \
           "nosqli (nosqli-tech) |" in lines


def test_i287_state_texts() -> None:
    no_scope = render_leads_block(route([], sc=None))
    assert no_scope.split("\n")[-2] == (
        "scope.json is absent or invalid: no candidate lead (fail closed).")
    no_table = render_leads_block(route([], tbl="unreadable"))
    assert no_table.split("\n")[-2] == (
        "The skills/vuln surface table is unreadable: no candidate lead.")
    for text in (no_scope, no_table):
        assert "Dropped out of scope" not in text


def test_i287_comment_opener_in_a_routed_path_forms_no_marker(ws: Path) -> None:
    append_record(ws / "endpoints.jsonl", {
        "id": "ep_c", "ts": "", "method": "GET", "url": "https://api.demo.example/api/<!--x",
        "host": "api.demo.example", "path": "/api/<!--x"})
    run(ws)
    text = read(ws / "hunt.md")
    content = block(text, "leads")
    assert any("/api/&lt;!--x" in x for x in content)
    assert not any("<!--" in x for x in content)
    forged = LeadsReport("ok", (CandidateLead(
        "h.demo.example", "/<!-- bughunter:end leads -->", "a|b", "x", "y", "endpoints.jsonl",
        "high", ()),), 0, (), None)
    rendered = render_leads_block(forged)
    assert "<!--" not in rendered and not any(MARKER_RE.fullmatch(x)
                                              for x in rendered.split("\n"))
    assert "| a\\|b |" in rendered


def _drop_leads_pair(text: str) -> str:
    lines = text.split("\n")
    start = next(i for i, x in enumerate(lines) if x.startswith("<!-- bughunter:begin leads"))
    end = lines.index("<!-- bughunter:end leads -->")
    return "\n".join(lines[:start] + lines[end + 2:])


def test_i287_pre_v148_hunt_md_is_not_inserted_note_and_leads_json(ws: Path) -> None:
    run(ws)
    old = _drop_leads_pair(read(ws / "hunt.md"))
    (ws / "hunt.md").write_bytes(old.encode("utf-8"))
    (ws / "leads.json").unlink()
    res = run(ws)
    assert dict(res.statuses)["hunt.md"] == "unchanged" and res.refused == ()
    assert read(ws / "hunt.md") == old and "bughunter:begin leads" not in old
    assert ABSENT_NOTES["leads"] == ABSENT_LEADS_NOTE and ABSENT_LEADS_NOTE in res.notes
    assert not any('block "leads" was removed by hand' in n for n in res.notes)
    assert dict(res.statuses)["leads.json"] == "created"
    assert read(ws / "leads.json") == read(EXPECTED / "leads.json")
    bare = old.replace("## Leads and notes (human)",
                       "<!-- bughunter:begin leads -->\n<!-- bughunter:end leads -->\n\n"
                       "## Leads and notes (human)")
    (ws / "hunt.md").write_bytes(bare.encode("utf-8"))
    res = run(ws)
    assert dict(res.statuses)["hunt.md"] == "updated"
    assert read(ws / "hunt.md") == read(EXPECTED / "hunt.md")


def test_i287_other_absent_blocks_keep_the_generic_note(ws: Path) -> None:
    run(ws)
    lines = read(ws / "hunt.md").split("\n")
    start = next(i for i, x in enumerate(lines) if x.startswith("<!-- bughunter:begin optin"))
    end = lines.index("<!-- bughunter:end optin -->")
    (ws / "hunt.md").write_bytes("\n".join(lines[:start] + lines[end + 1:]).encode("utf-8"))
    res = run(ws)
    assert 'hunt.md: block "optin" was removed by hand; not reinserted' in res.notes


# --- I288 writing ------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["symlink", "directory"])
def test_i288_non_regular_leads_json_is_refused(
        ws: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str) -> None:
    outside = tmp_path / "outside.json"
    outside.write_bytes(b"keep me\n")
    if kind == "symlink":
        (ws / "leads.json").symlink_to(outside)
    else:
        (ws / "leads.json").mkdir()
    code, out, err = cli_run(capsys)
    assert code == 2
    assert out == f"hunt.md: created\n{DRAFT}: created\n"
    assert "note: leads.json: REFUSED (not a regular file); file left unchanged" in err
    assert outside.read_bytes() == b"keep me\n"
    if kind == "symlink":
        assert (ws / "leads.json").is_symlink()
    else:
        assert (ws / "leads.json").is_dir() and not any((ws / "leads.json").iterdir())
    assert read(ws / "hunt.md") == read(EXPECTED / "hunt.md")
    assert not (ws / ".leads.json.tmp").exists()


def test_i288_unwritable_leads_json_is_refused(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from bughunter.notebook import writer

    real = writer.atomic_write_text

    def fail(path: Path, text: str) -> None:
        if path.name == "leads.json":
            raise PermissionError("read-only")
        real(path, text)

    monkeypatch.setattr(writer, "atomic_write_text", fail)
    res = run(ws)
    assert res.refused == ("leads.json",)
    assert "leads.json: REFUSED (cannot be written); file left unchanged" in res.notes
    assert dict(res.statuses) == {"hunt.md": "created", DRAFT: "created"}
    assert not (ws / "leads.json").exists()


# === BH26 — the host scope check is aware of the observed port (PLAN §BH26.7, I920-I930) =======

BH26_BASE = "2152df2"
BH26_HEAD = "1fb6a16"  # BH68 (PLAN §BH68.7): I929 bounded to the committed BH26 range
H = "h.demo.example"
PORT = 44514  # any non-standard port: nothing in src/ knows it
ROOT = f"http://{H}:{PORT}/"
HOST_SIGNALS = {"cors-acao", "nosqli-tech", "sto-cname"}


def host_entry(urls: object, *, host: str = H) -> dict[str, Any]:
    """An ``assets.json`` entry whose three signals all route a HOST lead."""
    return {"host": host, "tech": ["MongoDB"], "cname": ["x.github.io"],
            "headers": {"access-control-allow-origin": "*"}, "urls": urls}


def host_route(sc: Scope, *entries: dict[str, Any]) -> LeadsReport:
    return route([], assets_v2(*entries), sc=sc)


def assert_kept(report: LeadsReport, host: str = H) -> None:
    assert {(x.host, x.path, x.param) for x in report.leads} == {(host, None, None)}
    assert {x.signal for x in report.leads} == HOST_SIGNALS
    assert (report.dropped_out_of_scope, report.ambiguous_hosts) == (0, ())


def assert_refused(report: LeadsReport, *, ambiguous: tuple[str, ...] = (H,)) -> None:
    assert report.leads == ()
    assert report.dropped_out_of_scope == len(HOST_SIGNALS)
    assert report.ambiguous_hosts == ambiguous


def write_recon(tdir: Path, assets: list[str], *entries: dict[str, Any]) -> None:
    (tdir / "scope.json").write_text(json.dumps({"assets": assets, "exclusions": []}),
                                     encoding="utf-8")
    (tdir / "assets.json").write_text(json.dumps(assets_v2(*entries)), encoding="utf-8")
    (tdir / "endpoints.jsonl").write_text("", encoding="utf-8")


def ambiguous_escalations(tdir: Path) -> list[str]:
    path = tdir / "escalations.jsonl"
    rows = [json.loads(x) for x in read(path).splitlines()] if path.exists() else []
    return [r["subject"]["host"] for r in rows if r["reason_code"] == "SCOPE_AMBIGUOUS_ASSET"]


# --- I920 / I930: in scope on a non-standard port ----------------------------------------------

@pytest.mark.parametrize("origin", [f"http://{H}:{PORT}", f"https://{H}:{PORT}",
                                    f"http://{H}:8081", f"https://{H}:9443"])
@pytest.mark.parametrize("path", ["", "/", "/login?next=/x#f"])
def test_i920_in_scope_non_standard_port_end_to_end(
        ws: Path, capsys: pytest.CaptureFixture[str], origin: str, path: str) -> None:
    entry = host_entry([origin + path])
    write_recon(ws, [f"{origin}/"], entry)
    code, _, _ = cli_run(capsys)
    assert code == 0
    doc = leads_doc(ws)
    _assert_schema(doc)
    assert {x["signal"] for x in doc["leads"]} == HOST_SIGNALS
    assert {x["target"]["host"] for x in doc["leads"]} == {H}
    assert doc["dropped_out_of_scope"] == 0
    assert ambiguous_escalations(ws) == []
    assert_kept(host_route(scope(f"{origin}/"), entry))
    # I930: the restored host leads (path and param null) are never probed
    assert eligible_leads(doc["leads"], configured_families=frozenset()) == []


# --- I921-I925: nothing out of scope gets in ---------------------------------------------------

def test_i921_out_of_scope_host_on_the_same_port_stays_ambiguous(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    other = "other.example"
    foreign = host_entry([f"http://{other}:{PORT}/"], host=other)
    assert_refused(host_route(scope(ROOT), foreign), ambiguous=(other,))
    # an in-scope URL listed on a foreign host proves nothing about that host
    assert_refused(host_route(scope(ROOT), host_entry([ROOT], host=other)), ambiguous=(other,))
    write_recon(ws, [ROOT], host_entry([ROOT]), foreign)
    code, _, _ = cli_run(capsys)
    assert code == 0
    assert {x["target"]["host"] for x in leads_doc(ws)["leads"]} == {H}
    assert ambiguous_escalations(ws) == [other]


@pytest.mark.parametrize("urls", [
    [f"http://{H}:{PORT + 1}/"], [f"http://{H}/"], [f"https://{H}/"], [f"http://{H}:80/"],
    [f"https://{H}:443/"], [f"http://{H}:80/", f"https://{H}:443/", f"http://{H}:8081/"], [],
])
def test_i922_out_of_scope_port_is_refused(urls: list[str]) -> None:
    assert_refused(host_route(scope(ROOT), host_entry(urls)))


@pytest.mark.parametrize(("asset", "seen"), [("http", "https"), ("https", "http")])
def test_i923_same_host_and_port_other_scheme_is_refused(asset: str, seen: str) -> None:
    sc = scope(f"{asset}://{H}:{PORT}/")
    assert_refused(host_route(sc, host_entry([f"{seen}://{H}:{PORT}/"])))
    assert_kept(host_route(sc, host_entry([f"{asset}://{H}:{PORT}/"])))


@pytest.mark.parametrize("rule", [H, "*.demo.example"])
def test_i924_an_exclusion_wins_over_the_asset_carrying_the_port(rule: str) -> None:
    entry = host_entry([ROOT])
    assert_refused(host_route(scope(ROOT, exclusions=(rule,)), entry), ambiguous=())
    assert_kept(host_route(scope(ROOT, exclusions=("legacy.demo.example",)), entry))


@pytest.mark.parametrize("seen", ["app", "app/", "app/x?y=1", ""])
def test_i925_a_path_prefix_asset_does_not_authorise_the_host(seen: str) -> None:
    assert_refused(host_route(scope(f"{ROOT}app"), host_entry([ROOT + seen])))


# --- I926: 80/443 unchanged, never narrower than the base --------------------------------------

def _base_host_in_scope(scope: Scope, host: str) -> bool:
    """Copy of ``_host_in_scope`` as of BH26_BASE: the reference verdict."""
    from bughunter.notebook.leads import _url_in_scope

    shown = f"[{host}]" if ":" in host else host
    for scheme in ("https", "http"):
        url = f"{scheme}://{shown}/"
        try:
            bound = urlsplit(url).hostname == host
        except ValueError:
            bound = False
        if bound and _url_in_scope(scope, url):
            return True
    return False


I926_SCOPES = {
    "http": scope(f"http://{H}/"), "https": scope(f"https://{H}/"),
    "http-80": scope(f"http://{H}:80/"), "https-443": scope(f"https://{H}:443/"),
    "http-443": scope(f"http://{H}:443/"), "https-80": scope(f"https://{H}:80/"),
    "http-port": scope(ROOT), "https-port": scope(f"https://{H}:{PORT}/"),
    "prefix": scope(f"https://{H}/app"), "domain": scope(H), "apex": scope("demo.example"),
    "wildcard": scope("*.demo.example"), "ip": scope("192.0.2.7"), "cidr": scope("192.0.2.0/24"),
    "ip-url": scope(f"http://192.0.2.7:{PORT}/"), "ipv6": scope("2001:db8::7"),
    "excluded": scope("*.demo.example", exclusions=(H,)),
    "excluded-url": scope(f"https://{H}/", ROOT, exclusions=(H,)),
    "empty": scope("other.example"),
}


@pytest.mark.parametrize("name", sorted(I926_SCOPES))
@pytest.mark.parametrize("host", [H, "demo.example", "192.0.2.7", "2001:db8::7"])
def test_i926_standard_ports_are_identical_to_the_base(name: str, host: str) -> None:
    from bughunter.notebook.leads import _host_in_scope

    sc = I926_SCOPES[name]
    shown = f"[{host}]" if ":" in host else host
    before = _base_host_in_scope(sc, host)
    standard = [f"http://{shown}/", f"http://{shown}:80/x", f"https://{shown}/",
                f"https://{shown}:443/x?y=1"]
    for urls in ([], *([u] for u in standard), standard):
        assert _host_in_scope(sc, host, urls) is before, urls
    odd = [f"http://{shown}:{PORT}/", f"https://{shown}:{PORT}/", f"http://{shown}:443/",
           f"https://{shown}:80/", "http://[::1", ""]
    for urls in (*([u] for u in odd), odd):  # never narrower than the base
        assert _host_in_scope(sc, host, urls) or not before, urls


def test_i926_the_matrix_is_not_vacuous() -> None:
    verdicts = {name: _base_host_in_scope(sc, H) for name, sc in I926_SCOPES.items()}
    assert {name for name, ok in verdicts.items() if ok} == {
        "http", "https", "http-80", "https-443", "domain", "wildcard"}


# --- I927: malformed input ---------------------------------------------------------------------

_ABSENT = object()


@pytest.mark.parametrize("urls", [_ABSENT, None, ROOT, {"url": ROOT}, {ROOT: ROOT}, 7, True])
def test_i927_urls_that_is_not_a_list_keeps_the_former_verdict(urls: object) -> None:
    entry = host_entry(urls)
    if urls is _ABSENT:
        del entry["urls"]
    assert_refused(host_route(scope(ROOT), entry))
    assert_kept(host_route(scope(H), entry))


MALFORMED: dict[str, object] = {
    "none": None, "int": 7, "list": [ROOT], "object": {"url": ROOT},
    "open-bracket": f"http://[{H}:{PORT}/", "open-bracket-v6": "http://[::1", "empty": "",
    "no-scheme": f"//{H}:{PORT}/", "bare": f"{H}:{PORT}",
    "other-host": f"http://other.example:{PORT}/",
    "suffix-host": f"http://{H}.evil.example:{PORT}/",
    "port-not-numeric": f"http://{H}:{PORT}x/", "port-too-big": f"http://{H}:65536/",
    "credentials": f"http://u:p@{H}:{PORT}/", "user-only": f"http://u@{H}:{PORT}/",
    "backslash": f"http://{H}:{PORT}\\/", "space": f"http://{H}:{PORT} /",
    "ftp": f"ftp://{H}:{PORT}/", "ws": f"ws://{H}:{PORT}/",
    "trailing-dot": f"http://{H}.:{PORT}/",
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_i927_malformed_element_is_refused_and_does_not_hide_the_next(case: str) -> None:
    sc = scope(ROOT)
    assert_refused(host_route(sc, host_entry([MALFORMED[case]])))
    assert_kept(host_route(sc, host_entry([MALFORMED[case], ROOT])))


def test_i927_all_malformed_elements_then_a_valid_one() -> None:
    sc = scope(ROOT)
    assert_refused(host_route(sc, host_entry(list(MALFORMED.values()))))
    assert_kept(host_route(sc, host_entry([*MALFORMED.values(), ROOT])))


def test_i927_case_trailing_dot_and_ipv6() -> None:
    sc = scope(ROOT)
    assert_kept(host_route(sc, host_entry([ROOT.upper()])))
    assert_kept(host_route(sc, host_entry([ROOT], host=H.upper())))
    assert_refused(host_route(sc, host_entry([ROOT], host=f"{H}.")), ambiguous=(f"{H}.",))
    v6 = "2001:db8::7"
    entry = host_entry([f"http://[{v6}]:{PORT}/"], host=v6)
    assert_kept(host_route(scope(v6), entry), v6)
    # BH67 (PLAN §BH67.6): an IPv6 literal URL asset authorises its exact origin, and only it
    assert_kept(host_route(scope(f"http://[{v6}]:{PORT}/"), entry), v6)
    for seen in (f"http://[{v6}]:9000/", f"https://[{v6}]:{PORT}/", f"http://[{v6}]/"):
        assert_refused(host_route(scope(f"http://[{v6}]:{PORT}/"), host_entry([seen], host=v6)),
                       ambiguous=(v6,))


# --- I928: merged entries ----------------------------------------------------------------------

def test_i928_one_in_scope_origin_of_a_merged_entry_is_enough() -> None:
    others = [f"http://{H}/", f"https://{H}:9443/", f"http://{H}:8081/"]
    for urls in ([ROOT, *others], [*others, ROOT], [*others[:1], ROOT, *others[1:]]):
        assert_kept(host_route(scope(ROOT), host_entry(urls)))
    assert_refused(host_route(scope(ROOT), host_entry(others)))


def test_i928_only_the_urls_of_the_first_entry_of_a_host_count() -> None:
    first, second = host_entry([f"http://{H}:8081/"]), host_entry([ROOT], host=H.upper())
    assert_refused(host_route(scope(ROOT), first, second))
    assert_kept(host_route(scope(ROOT), second, first))


# --- I929: perimeter of leads.py ---------------------------------------------------------------

def _module_parts(source: str) -> tuple[dict[str, str], list[str]]:
    """(name -> AST dump of each module-level definition, AST dumps of the imports)."""
    defs: dict[str, str] = {}
    imports: list[str] = []
    for node in ast.parse(source).body:
        if isinstance(node, ast.Import | ast.ImportFrom):
            imports.append(ast.dump(node))
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            defs[node.name] = ast.dump(node)
        elif isinstance(node, ast.AnnAssign):
            defs[ast.unparse(node.target)] = ast.dump(node)
        elif isinstance(node, ast.Assign):
            defs[", ".join(map(ast.unparse, node.targets))] = ast.dump(node)
        else:
            defs[f"<{type(node).__name__}@{len(defs)}>"] = ast.dump(node)
    return defs, imports


def test_i929_leads_py_changes_exactly_three_definitions() -> None:
    # BH68 (PLAN §BH68.7): bounded to BH26_BASE..BH26_HEAD, compensated by I943
    sources: list[str] = []
    for rev in (BH26_BASE, BH26_HEAD):
        try:
            shown = subprocess.run(["git", "show", f"{rev}:src/bughunter/notebook/leads.py"],
                                   cwd=_REPO, capture_output=True, timeout=60, check=False)
        except (OSError, subprocess.SubprocessError):
            pytest.skip("git unavailable")
        if shown.returncode != 0:
            pytest.skip(f"git history unavailable: {rev} is absent")
        sources.append(shown.stdout.decode("utf-8"))
    old, old_imports = _module_parts(sources[0])
    new, new_imports = _module_parts(sources[1])
    assert list(new) == list(old)
    assert {name for name in old if new[name] != old[name]} == {
        "_host_in_scope", "_host_subjects", "route_leads"}
    assert new_imports == old_imports


# --- I930: no extra probe ----------------------------------------------------------------------

def test_i930_restored_host_leads_are_never_eligible() -> None:
    report = host_route(scope(ROOT), host_entry([ROOT]))
    assert_kept(report)
    raw = json.loads(leads_json(report))["leads"]
    assert eligible_leads(raw, configured_families=frozenset()) == []
    # control: the same classes WITH a path and a parameter are eligible
    pointed = [{**x, "target": {"host": H, "path": "/x", "param": "q"}} for x in raw]
    assert {x.vuln_class for x in eligible_leads(
        pointed, configured_families=frozenset())} == {"cors", "nosqli"}
