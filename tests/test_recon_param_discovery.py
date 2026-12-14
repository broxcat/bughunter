"""S10-PD core gate: parameter discovery wired into the deterministic recon (PLAN §S10-PD.5–.8).

A SCRIPTED fake runner (httpx + katana; katana prints the SPA jsonl fixture) drives the REAL
wrappers under a REAL ``ScopeGuard``; the spec step goes through a REAL ``HttpClient`` on an
``httpx.MockTransport`` (no network, ``sleep`` injected as a no-op so nothing is paced for
real). Nothing here calls a model. Invariants: I329 (determinism), I330 (names only), I335
(one host, scope everywhere), I336 (guarded fetch), I339 (configured verticals stable), I341
(jsluice opt-in), I344 (SPA end to end, zero model). Reads ``tests/fixtures/recon_pd/`` only.
"""

from __future__ import annotations

import itertools
import json
import socket
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

import bughunter.orchestrator.recon_pipeline as rp
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator import pipeline, verticals
from bughunter.orchestrator.pipeline import (
    CmdiPoint,
    NosqliPoint,
    OpenRedirectPoint,
    PathTraversalPoint,
    SqliPoint,
    SstiPoint,
    XssPoint,
    _endpoint_param,
)
from bughunter.orchestrator.recon_pipeline import OOS_KEYS, ReconReport, run_recon_pipeline
from bughunter.security import Halt, Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import KATANA_JSLUICE_FLAG, KATANA_PARAM_FLAGS
from bughunter.tools.recon.openapi import SPEC_CANDIDATE_PATHS, parse_openapi
from bughunter.tools.recon.params import (
    DISCOVERY_SOURCES,
    PARAM_SOURCES,
    make_param,
    merge_params,
    path_id_param,
)
from test_recon_orchestration import Scripted, _ctx, _hx

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "recon_pd"
SRC = Path(__file__).resolve().parent.parent / "src" / "bughunter"
HOST = "shop.example.com"
ORIGIN = f"https://{HOST}"
CRAWL = f"{ORIGIN}/"
EVIL = "evil.example.net"
JS_SENTINEL = "pdsentinel-js"
SPEC_SENTINEL = "pdsentinel-spec"
FORM_SENTINEL = "pdsentinel-form"
CLOCK = 1_700_000_000.0

SPA_JSONL = (FIXTURES / "katana_spa.jsonl").read_text(encoding="utf-8")
SPEC_V3_JSON = (FIXTURES / "openapi_v3.json").read_bytes()
SPEC_V3_YAML = (FIXTURES / "openapi_v3.yaml").read_bytes()
SWAGGER_V2 = (FIXTURES / "swagger_v2.json").read_bytes()
SPA_INDEX = (FIXTURES / "spa_index.html").read_bytes()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("real network access in a param-discovery test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    yield


# --- the fake site behind the guarded HttpClient ---------------------------------------------

Answer = Callable[[], httpx.Response]


def _ok(body: bytes) -> Answer:
    return lambda: httpx.Response(200, content=body)


class Site:
    """The MockTransport: canned answers by exact URL (else ``default``), every request seen."""

    def __init__(self, pages: Mapping[str, Answer] | None = None,
                 default: Answer | None = None) -> None:
        self.pages = dict(pages or {})
        self.default = default or (lambda: httpx.Response(404))
        self.seen: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.seen.append((request.method, url))
        return self.pages.get(url, self.default)()

    def client(self, guard: ScopeGuard) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(self)),
                          sleep=lambda _s: None)

    def spec_requests(self) -> list[str]:
        return [u for _m, u in self.seen if urlsplit(u).path in SPEC_CANDIDATE_PATHS]


def _spec_site(path: str = "/api-docs", body: bytes = SPEC_V3_JSON,
               origin: str = ORIGIN) -> Site:
    return Site({f"{origin}{path}": _ok(body)})


# --- one pipeline run ------------------------------------------------------------------------

def _scope(*assets: str) -> Scope:
    return Scope(assets=[detect_scope_asset(a) for a in assets], exclusions=[])


def _guard(scope: Scope, url_exclusions: list[str] | None = None) -> ScopeGuard:
    return ScopeGuard(scope.assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=1000,
        url_exclusions=url_exclusions or []))


def _runner(katana: str = SPA_JSONL, hosts: tuple[str, ...] = (HOST,)) -> Scripted:
    return Scripted(
        httpx=["".join(_hx(f"https://{h}/", status_code=200) + "\n" for h in hosts)],
        katana={f"https://{hosts[0]}/": katana}, present={"httpx", "katana"})


@dataclass
class Run:
    root: Path
    runner: Scripted
    site: Site
    report: ReconReport
    memory: Memory

    @property
    def views(self) -> Path:
        return self.root / "ws"

    def step(self, tool: str) -> list[rp.ReconStep]:
        return [s for s in self.report.steps if s.tool == tool]

    def records(self) -> list[dict[str, Any]]:
        text = self.memory.endpoints_path.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()]

    def params(self) -> dict[tuple[str, str], list[dict[str, Any]]]:
        return {(r["method"], r["url"]): r["params"] for r in self.records()}

    def recon_md(self) -> str:
        return (self.views / "recon.md").read_text(encoding="utf-8")

    def section(self) -> list[str]:
        lines = self.recon_md().split("\n")
        return lines[lines.index("## Parameters") + 1:lines.index("## Out-of-Scope") - 1]

    def inventory(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((self.views / "assets.json").read_text("ascii"))
        return data

    def files_outside_raw(self) -> dict[str, bytes]:
        return {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob("*")
                if p.is_file() and "raw" not in p.relative_to(self.root).parts}


def _run(root: Path, monkeypatch: pytest.MonkeyPatch, *, site: Site | None = None,
         runner: Scripted | None = None, scope: Scope | None = None,
         url_exclusions: list[str] | None = None, with_http: bool = True,
         crawl: bool = True, jsluice: bool = False) -> Run:
    """One pipeline run with a fixed clock and fixed uuids: the ledger bytes are stable."""
    root.mkdir(parents=True, exist_ok=True)
    counter = itertools.count(1)
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=next(counter) << 96))
    scope = scope or _scope(HOST)
    guard = _guard(scope, url_exclusions)
    site = site or _spec_site()
    runner = runner or _runner()
    memory = Memory(root / "state", clock=lambda: CLOCK)
    report = run_recon_pipeline(
        scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner,
        crawl=crawl, http=site.client(guard) if with_http else None,
        views_dir=root / "ws", jsluice=jsluice)
    return Run(root, runner, site, report, memory)


def _item(name: str, where: str, source: str) -> dict[str, str]:
    return {"name": name, "in": where, "source": source}


# --- I344 / I330: the SPA end to end ---------------------------------------------------------

def test_spa_records_carry_params_from_every_source(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    run = _run(tmp_path, monkeypatch)
    params = run.params()
    S = ORIGIN
    # katana -jc: a JS endpoint's query name (the url-query duplicate yields to katana-js)
    assert params[("GET", f"{S}/rest/products/search?q={JS_SENTINEL}")] == [
        _item("q", "query", "katana-js")]
    # katana -fx: a POST form => in "form"; a GET form => in "query"; both source "form"
    assert params[("POST", f"{S}/rest/user/login")] == [
        _item("email", "form", "form"), _item("password", "form", "form")]
    assert params[("GET", f"{S}/search")] == [
        _item("lang", "query", "form"), _item("q", "query", "form")]
    # the URL's own query string (values dropped)
    assert params[("GET", f"{S}/redirect?to=https%3A%2F%2Fgithub.com&ref=home")] == [
        _item("ref", "query", "url-query"), _item("to", "query", "url-query")]
    # the legacy id (the templated spec op's `id` attaches here and yields to path-id)
    assert params[("GET", f"{S}/api/Products/1")] == [_item("id", "path", "path-id")]
    # the spec: untemplated ops become records on the FETCHED origin (base "/api"); the
    # templated GET /api/Products/{id} never reaches the concrete /api/Products/search
    assert params[("GET", f"{S}/api/Products/search")] == [_item("q", "query", "openapi")]
    assert params[("POST", f"{S}/api/Feedbacks")] == [
        _item("comment", "form", "openapi"), _item("rating", "form", "openapi")]
    assert params[("POST", f"{S}/api/user/login")] == [
        _item("email", "body", "openapi"), _item("password", "body", "openapi")]
    spec = parse_openapi(SPEC_V3_JSON, origin=ORIGIN)
    plain = [op for op in spec.operations if not op.templated]
    assert len(plain) == 7 and len(spec.operations) == 9
    for op in plain:
        assert params[(op.method, ORIGIN + op.path)] == [dict(p) for p in op.params], op.path
    sources = {p["source"] for items in params.values() for p in items}
    assert sources == set(PARAM_SOURCES) - {"burp", "js-extract"}  # five recon provenances
    # never a template (braces, ${…}) as a record; the legacy item shape everywhere
    for rec in run.records():
        assert "{" not in rec["url"] and "$" not in rec["url"], rec["url"]
        assert all(set(p) == {"name", "in", "source"} for p in rec["params"])
        assert rec["params"] == merge_params(rec["params"])  # merged, sorted (in, name)
    # persisted sorted by (url, method)
    keys = [(r["url"], r["method"]) for r in run.records()]
    assert keys == sorted(keys) and len(keys) == len(set(keys))
    assert ("GET", f"{S}/api/Feedbacks") in params and ("POST", f"{S}/api/Feedbacks") in params
    # the step lines
    (katana,) = run.step("katana")
    assert katana.note == ("8 in-scope URL(s), 2 dropped out of scope (1 from JS, 2 form(s), "
                           "1 templated skipped) [oos: 2 dropped]")
    (step,) = run.step("openapi")
    assert step.ran and step.note == (
        "1 spec(s) from 1 origin(s), 9 operation(s), 1 templated unmatched [oos: 0 dropped]")
    assert [s.tool for s in run.report.steps] == ["phase0", "httpx", "nmap", "katana", "ffuf",
                                                  "openapi", "js-extract"]  # nmap/ffuf: absent


def test_spa_recon_md_parameters_section(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _run(tmp_path, monkeypatch)
    section = run.section()
    assert section[0] == "- by source: katana-js 1, form 4, url-query 2, path-id 1, openapi 10"
    assert section[1:] == [
        f"- GET {HOST}/api/Feedbacks: limit (query, openapi)",
        f"- POST {HOST}/api/Feedbacks: comment (form, openapi); rating (form, openapi)",
        f"- GET {HOST}/api/Products/1: id (path, path-id)",
        f"- GET {HOST}/api/Products/search: q (query, openapi)",
        f"- POST {HOST}/api/files: description (form, openapi); file (form, openapi)",
        f"- POST {HOST}/api/tree: child (body, openapi); label (body, openapi)",
        f"- POST {HOST}/api/user/login: email (body, openapi); password (body, openapi)",
        f"- GET {HOST}/redirect: ref (query, url-query); to (query, url-query)",
        f"- GET {HOST}/rest/products/search: q (query, katana-js)",
        f"- POST {HOST}/rest/user/login: email (form, form); password (form, form)",
        f"- GET {HOST}/search: lang (query, form); q (query, form)",
    ]
    assert not any("?" in line for line in section)
    lines = run.recon_md().split("\n")
    oos = lines[lines.index("## Out-of-Scope") + 1:]
    assert oos[1:1 + len(OOS_KEYS)] == [f"- {k}: {run.report.oos_drops[k]}" for k in OOS_KEYS]
    assert "- openapi: 0" in oos


def test_i330_no_value_reaches_params_recon_md_or_assets(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    form_line = json.dumps({
        "request": {"method": "GET", "endpoint": CRAWL, "tag": "", "source": ""},
        "response": {"forms": [{
            "method": "POST", "action": "/subscribe",
            "parameters": ["email", {"name": "token", "value": FORM_SENTINEL},
                           f"token={FORM_SENTINEL}"],
            "values": {"email": FORM_SENTINEL}, "inputs": [{"name": "x", "value": FORM_SENTINEL}],
        }]}})
    katana = SPA_JSONL + form_line + "\n"
    assert JS_SENTINEL in katana and FORM_SENTINEL in katana       # anti-vacuity
    assert SPEC_SENTINEL.encode() in SPEC_V3_JSON
    run = _run(tmp_path, monkeypatch, runner=_runner(katana))
    assert run.params()[("POST", f"{ORIGIN}/subscribe")] == [_item("email", "form", "form")]
    values = (JS_SENTINEL, FORM_SENTINEL, SPEC_SENTINEL)
    for rec in run.records():
        blob = json.dumps(rec["params"])
        assert not any(v in blob for v in values), rec["url"]
    for name in ("recon.md", "assets.json"):
        data = (run.views / name).read_text(encoding="utf-8")
        assert not any(v in data for v in values), name
    files = run.files_outside_raw()
    assert {"ws/recon.md", "ws/assets.json", "state/endpoints.jsonl"} <= set(files)
    for name, data in files.items():
        assert SPEC_SENTINEL.encode() not in data, name   # the spec's values: nowhere at all
        assert FORM_SENTINEL.encode() not in data, name   # a form value: nowhere either
    # the JS query VALUE survives only in the verbatim `url` of its record (S6, unchanged)
    ledger = files["state/endpoints.jsonl"].decode("utf-8")
    assert ledger.count(JS_SENTINEL) == 1 and f'?q={JS_SENTINEL}"' in ledger


def test_i344_cli_recon_spa_end_to_end_zero_model(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    from bughunter import cli, config
    from bughunter.notebook.leads import TABLE_FILE, load_table, route_leads

    def boom(*_a: object, **_k: object) -> object:
        raise AssertionError("recon must never build a provider nor load a model card")

    monkeypatch.setattr(cli, "make_provider", boom)
    monkeypatch.setattr(cli, "load_model_card", boom)
    site = _spec_site()
    runner = _wired(tmp_path, monkeypatch, site)
    assert cli.main(["recon", HOST]) == 0
    katana = runner.of("katana")[0].argv
    assert list(KATANA_PARAM_FLAGS) == katana[6:11] and KATANA_JSLUICE_FLAG not in katana
    memory = Memory(config.target_dir(HOST))
    eps = memory.endpoints()
    sources = {p["source"] for e in eps for p in e.params}
    assert {"katana-js", "form", "url-query", "path-id", "openapi"} <= sources
    assert site.spec_requests() == [f"{ORIGIN}{p}" for p in SPEC_CANDIDATE_PATHS[:5]]
    # S10-C2 routing on this ledger: the JS name becomes a param lead
    vuln = SRC / "skills" / "vuln"
    assert (vuln / TABLE_FILE).is_file()
    assets = json.loads((config.target_dir(HOST) / "assets.json").read_text("ascii"))
    report = route_leads(load_table(vuln), _scope(HOST), assets, eps)
    assert report.state == "ok"
    assert any((lead.host, lead.path, lead.param) == (HOST, "/rest/products/search", "q")
               for lead in report.leads)


# --- I329 determinism ------------------------------------------------------------------------

def test_i329_reversed_katana_output_gives_identical_bytes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lines = SPA_JSONL.splitlines()
    one = _run(tmp_path / "a", monkeypatch, runner=_runner("\n".join(lines) + "\n"))
    two = _run(tmp_path / "b", monkeypatch, runner=_runner("\n".join(lines[::-1]) + "\n"))
    assert one.memory.endpoints_path.read_bytes() == two.memory.endpoints_path.read_bytes()
    assert (one.views / "recon.md").read_bytes() == (two.views / "recon.md").read_bytes()
    assert (one.views / "assets.json").read_bytes() == (two.views / "assets.json").read_bytes()
    assert len(one.records()) == 15  # 1 seed + 7 more katana + 7 untemplated spec ops


def test_spec_json_and_yaml_give_the_same_params(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    as_json = _run(tmp_path / "j", monkeypatch, site=_spec_site("/openapi.json", SPEC_V3_JSON))
    as_yaml = _run(tmp_path / "y", monkeypatch, site=_spec_site("/openapi.yaml", SPEC_V3_YAML))
    assert as_json.params() == as_yaml.params()
    assert as_json.section() == as_yaml.section()
    assert as_json.step("openapi")[0].note == as_yaml.step("openapi")[0].note


# --- I335 one host, scope everywhere ---------------------------------------------------------

def test_i335_a_foreign_server_or_host_never_moves_the_operations(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    v3 = json.dumps({"openapi": "3.0.0", "servers": [{"url": f"https://{EVIL}/api"}],
                     "paths": {"/items": {"get": {"parameters": [
                         {"name": "page", "in": "query"}]}}}}).encode()
    v2 = json.loads(SWAGGER_V2)
    v2["host"] = EVIL
    for name, body, path in (("v3", v3, "/items"), ("v2", json.dumps(v2).encode(), "/pet")):
        run = _run(tmp_path / name, monkeypatch, site=_spec_site("/openapi.json", body),
                   runner=_runner(""))
        urls = {url for (_m, url) in run.params()}
        assert f"{ORIGIN}{path}" in urls, name                  # base "" on the fetched origin
        assert not any(EVIL in u or "/api/" in u or "/v2/" in u for u in urls), name
        assert all(urlsplit(u).hostname == HOST for _m, u in run.site.seen), name
        assert run.report.oos_drops["openapi"] == 0


def test_i335_excluded_candidate_and_operation_are_dropped_and_counted(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _spec_site("/openapi.yaml", SPEC_V3_YAML)
    run = _run(tmp_path, monkeypatch, site=site, url_exclusions=["/swagger.json", "/api/files"])
    # the excluded candidate is never requested; the excluded op never persisted; +1 each
    assert site.spec_requests() == [f"{ORIGIN}/openapi.json", f"{ORIGIN}/openapi.yaml"]
    assert not any("/api/files" in url for (_m, url) in run.params())
    assert run.report.oos_drops["openapi"] == 2
    assert run.inventory()["oos_drops"]["openapi"] == 2
    assert run.step("openapi")[0].note.endswith(" [oos: 2 dropped]")
    assert "- openapi: 2" in run.recon_md().split("\n")


def test_i335_a_path_scope_refuses_every_candidate_without_a_request(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = f"{ORIGIN}/app/"
    runner = Scripted(httpx=[_hx(app, status_code=200) + "\n"], present={"httpx"})
    site = Site(default=_ok(SPEC_V3_JSON))   # would answer a spec anywhere
    run = _run(tmp_path, monkeypatch, site=site, runner=runner, scope=_scope(app))
    assert site.spec_requests() == []
    (step,) = run.step("openapi")
    assert step.note == ("0 spec(s) from 1 origin(s), 0 operation(s), 0 templated unmatched "
                         "[oos: 7 dropped]")
    assert run.report.oos_drops["openapi"] == len(SPEC_CANDIDATE_PATHS)


def test_i335_templated_op_attaches_to_the_matching_record_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    other = "api.example.com"
    spec = json.dumps({"openapi": "3.0.1", "servers": [{"url": "/api"}], "paths": {
        "/Products/{id}": {
            "get": {"parameters": [{"name": "id", "in": "path"},
                                   {"name": "fields", "in": "query"}]},
            "post": {"parameters": [{"name": "dry", "in": "query"}]}},
    }}).encode()
    found = "".join(f"https://{h}{p}\n" for h in (HOST, other)
                    for p in ("/api/Products/1", "/api/Products/1/reviews"))
    runner = Scripted(
        httpx=["".join(_hx(f"https://{h}/", status_code=200) + "\n" for h in (HOST, other))],
        katana={CRAWL: found}, present={"httpx", "katana"})
    run = _run(tmp_path, monkeypatch, site=_spec_site("/v3/api-docs", spec), runner=runner,
               scope=_scope(HOST, other))
    params = run.params()
    assert params[("GET", f"{ORIGIN}/api/Products/1")] == [
        _item("id", "path", "path-id"), _item("fields", "query", "openapi")]
    # another origin (no spec there) and another segment count: untouched
    assert params[("GET", f"https://{other}/api/Products/1")] == [_item("id", "path", "path-id")]
    assert params[("GET", f"{ORIGIN}/api/Products/1/reviews")] == [
        _item("id", "path", "path-id")]
    assert not any("{" in url for (_m, url) in params)          # a template is never a record
    assert not any(m == "POST" for (m, _u) in params)
    assert run.step("openapi")[0].note.startswith(
        "1 spec(s) from 2 origin(s), 2 operation(s), 1 templated unmatched")


def _templated_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spec: dict[str, Any],
                   observed: tuple[str, ...], path: str = "/openapi.json") -> Run:
    katana = "".join(f"{ORIGIN}{p}\n" for p in observed)
    return _run(tmp_path, monkeypatch, site=_spec_site(path, json.dumps(spec).encode()),
                runner=_runner(katana))


UUID_SEG = "123e4567-e89b-12d3-a456-426614174000"


def test_a_path_param_belongs_to_an_id_segment_of_its_declaring_path_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """USER RULE: /api/Products/{id} binds an observed numeric/UUID segment, never a word
    segment — even when /api/Products/search is merely katana-observed (not in the spec)."""
    spec = {"openapi": "3.0.0", "servers": [{"url": "/api"}], "paths": {
        "/Products/{id}": {"get": {"parameters": [{"name": "id", "in": "path"},
                                                  {"name": "fields", "in": "query"}]}}}}
    run = _templated_run(tmp_path, monkeypatch, spec, (
        "/api/Products/1", f"/api/Products/{UUID_SEG}", "/api/Products/search"))
    params = run.params()
    bound = [_item("id", "path", "path-id"), _item("fields", "query", "openapi")]
    assert params[("GET", f"{ORIGIN}/api/Products/1")] == bound
    assert params[("GET", f"{ORIGIN}/api/Products/{UUID_SEG}")] == bound
    assert params[("GET", f"{ORIGIN}/api/Products/search")] == []
    assert run.step("openapi")[0].note.startswith(
        "1 spec(s) from 1 origin(s), 1 operation(s), 0 templated unmatched")


def test_a_templated_op_binding_no_id_segment_is_unmatched(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    spec = {"openapi": "3.0.0", "paths": {"/Products/{id}": {"get": {"parameters": [
        {"name": "fields", "in": "query"}]}}}}
    run = _templated_run(tmp_path, monkeypatch, spec, ("/Products/search", "/Products/new"))
    assert all(p == [] for (_m, u), p in run.params().items() if "/Products/" in u)
    assert "1 templated unmatched" in run.step("openapi")[0].note


def test_v2_pet_id_never_on_find_by_status(tmp_path: Path,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    run = _templated_run(tmp_path, monkeypatch, json.loads(SWAGGER_V2),
                         ("/v2/pet/7", "/v2/pet/findByStatus"), path="/swagger.json")
    params = run.params()
    assert params[("GET", f"{ORIGIN}/v2/pet/findByStatus")] == [
        _item("status", "query", "openapi")]
    assert params[("GET", f"{ORIGIN}/v2/pet/7")] == [
        _item("id", "path", "path-id"), _item("petId", "path", "openapi")]


def test_a_concrete_spec_declared_numeric_path_is_not_double_attached(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """OpenAPI precedence: a concrete path the spec declares (/Products/0) keeps ITS params;
    the template /Products/{id} only reaches the other observed ids."""
    spec = {"openapi": "3.0.0", "servers": [{"url": "/api"}], "paths": {
        "/Products/0": {"get": {"parameters": [{"name": "zero", "in": "query"}]}},
        "/Products/{id}": {"get": {"parameters": [{"name": "fields", "in": "query"}]}}}}
    run = _templated_run(tmp_path, monkeypatch, spec, ("/api/Products/0", "/api/Products/5"))
    params = run.params()
    assert params[("GET", f"{ORIGIN}/api/Products/0")] == [
        _item("id", "path", "path-id"), _item("zero", "query", "openapi")]
    assert params[("GET", f"{ORIGIN}/api/Products/5")] == [
        _item("id", "path", "path-id"), _item("fields", "query", "openapi")]


def test_i335_out_of_scope_js_and_form_urls_are_katana_drops(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert EVIL in SPA_JSONL                                       # anti-vacuity
    run = _run(tmp_path, monkeypatch)
    assert run.report.oos_drops["katana"] == 2                     # JS /track + form /collect
    for name, data in run.files_outside_raw().items():
        assert EVIL.encode() not in data, name
    assert all(urlsplit(u).hostname == HOST for (_m, u) in run.params())


# --- I336 the guarded fetch ------------------------------------------------------------------

def test_i336_stops_at_the_first_accepted_spec(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    run = _run(tmp_path, monkeypatch)
    assert run.site.seen == [("GET", f"{ORIGIN}/favicon.ico"),
                             *(("GET", f"{ORIGIN}{p}") for p in SPEC_CANDIDATE_PATHS[:5]),
                             ("GET", f"{ORIGIN}/main.js")]


def test_i336_at_most_five_live_origins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = tuple(f"h{i}.example.com" for i in range(7))
    site = Site()
    run = _run(tmp_path, monkeypatch, site=site, runner=_runner("", hosts), scope=_scope(*hosts))
    expected = [f"https://{h}{p}" for h in sorted(hosts)[:5] for p in SPEC_CANDIDATE_PATHS]
    assert site.spec_requests() == expected
    assert all(m == "GET" for m, _u in site.seen)
    assert run.step("openapi")[0].note.startswith("0 spec(s) from 5 origin(s), 0 operation(s)")


@pytest.mark.parametrize("case", ["no-http", "no-crawl", "no-live-origin"])
def test_i336_no_client_no_crawl_or_no_live_origin_means_no_step_no_request(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    site = Site(default=_ok(SPEC_V3_JSON))
    runner = _runner()
    if case == "no-live-origin":
        runner = Scripted(katana={CRAWL: SPA_JSONL}, present={"katana"})  # httpx absent
    run = _run(tmp_path, monkeypatch, site=site, runner=runner,
               with_http=case != "no-http", crawl=case != "no-crawl")
    assert site.spec_requests() == []
    assert run.step("openapi") == []
    assert run.report.oos_drops["openapi"] == 0
    assert not any(p["source"] == "openapi" for items in run.params().values() for p in items)
    if case == "no-live-origin":
        assert site.seen == [] and run.step("katana")[0].ran   # the crawl still ran


def test_i336_catch_all_html_is_markup_seven_times(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    site = Site(default=_ok(SPA_INDEX))
    run = _run(tmp_path, monkeypatch, site=site)
    assert len(site.spec_requests()) == 7
    assert run.step("openapi")[0].note == (
        "0 spec(s) from 1 origin(s), 0 operation(s), 0 templated unmatched; "
        "rejected: markup 7 [oos: 0 dropped]")


def test_i336_yaml_alias_is_rejected_and_the_run_goes_on(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bomb = b"openapi: 3.0.0\npaths:\n  /a: &x {get: {}}\n  /b: *x\n"
    site = _spec_site("/openapi.yaml", bomb)
    run = _run(tmp_path, monkeypatch, site=site)
    assert len(site.spec_requests()) == 7
    assert run.step("openapi")[0].note == (
        "0 spec(s) from 1 origin(s), 0 operation(s), 0 templated unmatched; "
        "rejected: unsafe-yaml 1 [oos: 0 dropped]")
    assert not any(url.endswith(("/a", "/b")) for (_m, url) in run.params())


def test_i336_a_raising_transport_skips_the_candidate(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    def refused() -> httpx.Response:
        raise httpx.ConnectError("refused")

    site = Site({f"{ORIGIN}/openapi.json": refused, f"{ORIGIN}/swagger.json": _ok(SWAGGER_V2)})
    run = _run(tmp_path, monkeypatch, site=site)
    assert site.spec_requests() == [f"{ORIGIN}/openapi.json", f"{ORIGIN}/swagger.json"]
    assert run.step("openapi")[0].note.startswith("1 spec(s) from 1 origin(s)")
    # v2 basePath "/v2/" (same host)
    assert run.params()[("GET", f"{ORIGIN}/v2/pet/findByStatus")] == [
        _item("status", "query", "openapi")]


def test_i336_halt_propagates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def halt() -> httpx.Response:
        raise Halt("RATE_CAP", "test")

    site = Site({f"{ORIGIN}/swagger.json": halt})
    with pytest.raises(Halt):
        _run(tmp_path, monkeypatch, site=site)
    assert site.spec_requests() == [f"{ORIGIN}/openapi.json", f"{ORIGIN}/swagger.json"]


def test_i336_the_candidates_are_never_pre_checked_with_check_url(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """hyp. 567: the step's only scope test is the NON-consuming covers_url; each send is
    gated once, by the client itself."""
    checked: list[str] = []
    real = ScopeGuard.check_url

    def spy(self: ScopeGuard, url: str, *a: Any, **k: Any) -> Any:
        checked.append(url)
        return real(self, url, *a, **k)

    monkeypatch.setattr(ScopeGuard, "check_url", spy)
    run = _run(tmp_path, monkeypatch)
    assert checked == [u for _m, u in run.site.seen]            # one check per real send


# --- I339 configured verticals are stable -----------------------------------------------------

SEEDERS: list[tuple[str, Callable[..., int], object]] = [
    ("cmdi", verticals._seed_cmdi_endpoints, CmdiPoint("/run", "cmd")),
    ("xss", verticals._seed_xss_endpoints, XssPoint("/run", "cmd")),
    ("ssti", verticals._seed_ssti_endpoints, SstiPoint("/run", "cmd")),
    ("open_redirect", verticals._seed_open_redirect_endpoints, OpenRedirectPoint("/run", "cmd")),
    ("sqli", verticals._seed_sqli_endpoints, SqliPoint("/run", "cmd")),
    ("path_traversal", verticals._seed_path_traversal_endpoints,
     PathTraversalPoint("/run", "cmd", known_file="/robots.txt")),
    ("nosqli", verticals._seed_nosqli_endpoints, NosqliPoint("/run", "cmd")),
]


def _recon_run_record(memory: Memory, discovered: bool) -> Endpoint:
    params = ([_item("a", "query", "url-query"), _item("cmd", "query", "url-query")]
              if discovered else [])
    return memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url=f"{ORIGIN}/run?a=1&cmd=2", host=HOST,
        path="/run", params=list(params), source="recon"))


@pytest.mark.parametrize("discovered", [False, True])
@pytest.mark.parametrize(("family", "seed", "point"), SEEDERS, ids=[s[0] for s in SEEDERS])
def test_i339_discovery_params_never_skip_the_config_seed(
        tmp_path: Path, family: str, seed: Callable[..., int], point: object,
        discovered: bool) -> None:
    memory = Memory(tmp_path / "state")
    recon = _recon_run_record(memory, discovered)
    assert seed(memory, _scope(HOST), [point]) == 1               # seeded either way
    configured = [e for e in memory.endpoints() if e.id != recon.id]
    assert len(configured) == 1 and configured[0].path == "/run"
    assert configured[0].source == f"{family}_config"
    assert _endpoint_param(configured[0]) == "cmd"
    assert _endpoint_param(recon) == ""                           # discovery never keys a point
    assert seed(memory, _scope(HOST), [point]) == 0               # still idempotent


@pytest.mark.parametrize("discovered", [False, True])
def test_i339_the_seeded_config_point_is_the_one_tested(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, discovered: bool) -> None:
    memory = Memory(tmp_path / "state")
    _recon_run_record(memory, discovered)
    point = CmdiPoint("/run", "cmd")
    assert verticals._seed_cmdi_endpoints(memory, _scope(HOST), [point]) == 1
    tested: list[tuple[str, str]] = []

    def one(_deps: object, ep: Endpoint, pt: CmdiPoint, **_k: object) -> object:
        tested.append((ep.source, pt.param))
        return SimpleNamespace(finding=None)

    monkeypatch.setattr(pipeline, "hunt_cmdi_one", one)
    deps: Any = SimpleNamespace(memory=memory)
    assert pipeline.run_hunt_cmdi(deps, identity=None, points=[point]) == []
    assert tested == [("cmdi_config", "cmd")]                     # exactly as without discovery


def test_i339_endpoint_param_reads_the_configuration_items_only() -> None:
    def ep(params: list[dict[str, Any]]) -> Endpoint:
        return Endpoint(id="ep_1", ts="", method="GET", url=f"{ORIGIN}/o/1", host=HOST,
                        path="/o/1", params=params)

    discovered = merge_params([path_id_param(), make_param("x", "body", "openapi"),
                               make_param("q", "query", "katana-js"),
                               make_param("id", "path", "openapi")])
    assert [p["name"] for p in discovered] == ["x", "id", "q"]    # body sorts before path
    assert _endpoint_param(ep([dict(p) for p in discovered])) == "id"
    assert _endpoint_param(ep([{"name": "id", "in": "path"}])) == "id"       # pre-S10-PD
    assert _endpoint_param(ep([{"name": "cmd", "in": "query"}])) == "cmd"    # *_config
    assert _endpoint_param(ep([_item("q", "query", s) for s in sorted(DISCOVERY_SOURCES)])) == ""
    assert _endpoint_param(ep([])) == ""


# --- I341 the jsluice opt-in -----------------------------------------------------------------

def _wired(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, site: Site) -> Scripted:
    """CLI / MCP wiring: state under tmp, the fake runner, the fake site's client."""
    from bughunter import cli

    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")
    monkeypatch.chdir(tmp_path)
    counter = itertools.count(1)
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=next(counter) << 96))
    runner = _runner()
    monkeypatch.setattr(rp, "SubprocessRunner", lambda: runner)
    monkeypatch.setattr(cli, "HttpClient", site.client)
    return runner


@pytest.mark.parametrize("flag", [False, True])
def test_i341_cli_flag_plumbs_jsluice_to_the_katana_argv_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: bool) -> None:
    from bughunter import cli

    runner = _wired(tmp_path, monkeypatch, _spec_site())
    argv = ["recon", HOST, *(["--katana-jsluice"] if flag else [])]
    assert cli.main(argv) == 0
    (katana,) = runner.of("katana")
    flags = katana.argv[katana.argv.index("-silent") + 1:katana.argv.index("-u")]
    assert flags == [*KATANA_PARAM_FLAGS, *([KATANA_JSLUICE_FLAG] if flag else [])]
    assert katana.argv.count(KATANA_JSLUICE_FLAG) == (1 if flag else 0)
    for call in runner.calls:                                      # nowhere else
        if call.argv[0] != "katana":
            assert KATANA_JSLUICE_FLAG not in call.argv


def test_i341_parser_default_is_off() -> None:
    from bughunter import cli

    parser = cli.build_parser()
    assert parser.parse_args(["recon", HOST]).katana_jsluice is False
    assert parser.parse_args(["recon", HOST, "--katana-jsluice"]).katana_jsluice is True


def test_i341_mcp_recon_schema_unchanged_and_never_jsluice(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from bughunter.mcp import McpRuntime
    from bughunter.mcp.tools import build_registry

    (tool,) = [t for t in build_registry() if t.name == "recon"]
    assert set(tool.input_schema["properties"]) == {"nuclei", "crawl"}
    site = _spec_site()
    runner = _wired(tmp_path, monkeypatch, site)
    scope = _scope(HOST)
    runtime = McpRuntime(target=HOST, scope=scope, guard=_guard(scope), card=None,
                         http_factory=site.client)
    with runtime:
        out = runtime.run_recon({})
    (katana,) = runner.of("katana")
    assert KATANA_JSLUICE_FLAG not in katana.argv
    assert list(KATANA_PARAM_FLAGS) == katana.argv[6:11]
    assert "openapi: 1 spec(s) from 1 origin(s)" in out.text      # the spec step by default
