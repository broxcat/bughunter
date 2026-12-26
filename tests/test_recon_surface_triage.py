"""BH65 gate: the surface triage of ``recon.md`` (PLAN « Incrément BH65 », I876–I893).

``skip`` is a POSITIVE claim, granted only when EVERY observation received about the host fits a
CLOSED description of a bare wall or redirector; anything unknown gives ``unknown``. A host that
could really be probed must never be labelled ``skip``. And the scan itself must not change: same
launches, same requests, same ledger as d0eb847.

The truth table of §BH65.4 runs END TO END through ``run_recon_pipeline`` with the SCRIPTED
runner and the MockTransport client of ``test_recon_orchestration``; the Burp cases through the
real ``burp import`` command and a fake server: fake hosts only, no network, no real tool, no
model.

Mutants each test must turn red:
- ``p in covered`` without ``_int`` => raises on ``ports=[[1]]`` (``test_i876_*``);
- any conjunction of ``_uniform`` or of rows 5 and 6 removed, or ``only-files-seen`` returned as a
  ``skip`` (``test_i877_*``);
- ``plain`` judged without the status, or two probes enough (``test_i877_*``, ``test_i878_*``);
- the Location's query ignored, or an ``upgrade`` believed without the target origin having
  answered (``test_i879_*``, the table);
- ``crawled`` = « launched » (``test_i880_*``);
- ``ep.auth`` read => a wall becomes ``surface: auth`` (``test_i881_*``);
- one more request (``test_i882_*``);
- only ``## Parameters`` spliced at import (``test_i884_*``);
- any comparison of ``_known`` removed, or an unreadable endpoint filtered before the judgement
  (``test_i888_*``);
- any source of ``partial`` unplugged, ``partial`` absent read as False, escapes not undone (or
  one round only), names not reduced, a probe without answer forgotten (``test_i889_*``, the
  tables);
- the refresh fed with the merged sources only, or an unreadable ledger read as empty
  (``test_i890_*``);
- an unknown header, technology, tag, text, httpx / katana key, ``PageType`` or Location admitted
  (``test_i891_*``);
- ``mark_seen`` not called, a non-bare record marked, or the view refreshed only when the ledger
  grew (``test_i892_*``);
- the boundary removed at any call, answering the MOST instead of the least, or swallowing a
  ``Halt``; a token of a pattern ambiguous again, a text matched whatever its size, a control
  character spelled with a letter kept (``test_i893_*``);
- every stage of a text kept at once, a text of any length searched, a tool output judged whole
  or a Burp page kept (``test_i893_*``); the probes of one host, or of one port, counted for all
  (``test_i878_*``);
- a final dot read as another host (``test_i888_*``), an internal address as another site
  (``test_i879_*``).
"""

from __future__ import annotations

import ast
import dataclasses
import gzip
import itertools
import json
import random
import re
import signal
import subprocess
import sys
import time
import tracemalloc
import types
import uuid
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

import bughunter.orchestrator.recon_pipeline as rp
from _fake_burp_mcp import INGEST_SCOPE
from bughunter.integrations.burp_mcp.client import ToolPage
from bughunter.integrations.burp_mcp.errors import BurpError
from bughunter.integrations.burp_mcp.importer import (
    BURP_SEEN,
    MERGE_SOURCES,
    _HistoryTap,
    mark_seen,
    run_import,
)
from bughunter.memory import Endpoint, Memory
from bughunter.notebook.scoring import (
    AUTH_WORDS,
    KINDS,
    MIN_DENIED_PROBES,
    REDIRECT_CLASSES,
    TIERS,
    UNKNOWN_ORDER,
    HostTriage,
    score_assets,
    surface_kinds,
    triage_hosts,
)
from bughunter.orchestrator.recon_pipeline import (
    redirect_class,
    refresh_parameters_view,
    render_recon_md,
    run_recon_pipeline,
    splice_parameters_section,
    splice_triage_section,
)
from bughunter.security import Halt
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import NUCLEI_TEMPLATES_ENV, CommandResult
from bughunter.tools.recon.openapi import SPEC_CANDIDATE_PATHS
from test_cli_burp_import import World as BurpWorld
from test_cli_burp_import import _import as _burp_import
from test_recon_nuclei_offline import _tdir
from test_recon_orchestration import (
    INPUT_IP,
    SCAN_IP,
    Icons,
    Scripted,
    World,
    _ctx,
    _ffuf_report,
    _guard,
    _hx,
    _nmap_xml,
    _run_world,
    _scope,
)

REPO = Path(__file__).resolve().parent.parent
BH65_BASE = "d0eb847"
BH65_HEAD = "2152df2"  # BH58 (PLAN §BH65.5 I887): committed head, so the src diff is a fixed range
SCORING = "src/bughunter/notebook/scoring.py"
PIPELINE = "src/bughunter/orchestrator/recon_pipeline.py"
CLI = "src/bughunter/cli.py"
IMPORTER = "src/bughunter/integrations/burp_mcp/importer.py"
GOLDENS = ("tests/golden/burp_off.json", "tests/golden/routing_single_card.json")
SCHEMA = "bughunter/assets@2"
H = "a.example"
A = f"https://{H}"
AWAY = "https://www.other.test/"
CLOCK = 1_700_000_000.0
LEGEND = ("- skip = looked at, nothing to hunt seen; dup-of X = same root page as X, not examined "
          "itself: hunt X first; unknown = not enough evidence to skip")
STALE = "- unavailable: assets.json or the ledger is unreadable; run recon again"

DENIED_PAGE = "Access Denied"  # a default page: nothing but the refusal
FILES = "unknown: only-files-seen"

Site = Callable[[httpx.Request], httpx.Response]


# === shared world ============================================================================

def _missing(_: httpx.Request) -> httpx.Response:
    return httpx.Response(404)


def _missing_html(_: httpx.Request) -> httpx.Response:
    return httpx.Response(404, html="nothing here")


def _wall(_: httpx.Request) -> httpx.Response:
    return httpx.Response(403, html=DENIED_PAGE)


def _to(location: str) -> Site:
    return lambda _: httpx.Response(301, headers={"location": location})


def _status(code: int) -> Site:
    return lambda _: httpx.Response(code)


def _openapi(request: httpx.Request) -> httpx.Response:
    if request.url.path != "/openapi.json":
        return httpx.Response(404)
    return httpx.Response(200, json={
        "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "paths": {"/status": {"get": {"responses": {}}}}})


def _rec(url: str = A, status: int = 200, **kw: Any) -> str:
    kw.setdefault("content_type", "text/html")
    return _hx(url, status_code=status, **kw)


def _redir(url: str, status: int, location: str, **kw: Any) -> str:
    return _rec(url, status, header={"location": location}, **kw)


def _ep(url: str, *names: str, **kw: Any) -> Endpoint:
    split = urlsplit(url)
    where = kw.pop("where", "query")
    base: dict[str, Any] = {
        "id": "ep_" + uuid.uuid5(uuid.NAMESPACE_URL, url).hex[:8], "ts": "", "method": "GET",
        "url": url, "host": split.hostname or "", "path": split.path or "/", "source": "burp",
        "params": [{"name": n, "in": where, "source": "burp"} for n in names]}
    return Endpoint(**{**base, **kw})


@dataclass
class Run:
    root: Path
    runner: Scripted
    memory: Memory
    seen: list[str]
    inv: dict[str, Any]
    text: str
    notes: str  # every step note, joined

    @property
    def views(self) -> Path:
        return self.root / "ws"

    def rows(self) -> list[HostTriage]:
        rows = triage_hosts(self.inv, self.memory.endpoints())
        assert rows is not None
        return rows

    def verdicts(self) -> dict[str, str]:
        return {r.host: r.verdict for r in self.rows()}

    def evidence(self, host: str = H) -> dict[str, Any]:
        found: dict[str, Any] = next(a for a in self.inv["assets"] if a["host"] == host)["evidence"]
        return found


def _section(text: str) -> list[str]:
    """The lines of ``## Surface triage``, title excluded."""
    lines = text.split("\n")
    start = lines.index("## Surface triage")
    return lines[start + 1:lines.index("", start)]


def _md_verdicts(text: str) -> dict[str, str]:
    """host -> verdict as a HUMAN reads it in the view."""
    out: dict[str, str] = {}
    for line in _section(text)[2:]:
        if (one := re.fullmatch(r"- (\S+): (surface: \S+) \(\w+, score \d+\)", line)):
            assert one[1] not in out
            out[one[1]] = one[2]
            continue
        many = re.fullmatch(r"- (.+) \((\d+)\): (.+)", line)
        assert many is not None, line
        hosts = many[3].split(", ")
        assert len(hosts) == int(many[2])
        for host in hosts:
            assert host not in out
            out[host] = many[1]
    return out


def _run(root: Path, httpx1: Sequence[str], *, site: Site = _missing, assets: Sequence[str] = (H,),
         httpx2: Sequence[str] = (), katana: Mapping[str, str] | None = None,
         ffuf: Mapping[str, str] | None = None, nmap: str = "", gau: str = "",
         nuclei: str = "", subs: Sequence[str] = (), present: frozenset[str] | None = None,
         crawl: bool = True,
         client: bool = True, seed: Sequence[Endpoint] = (), runner: Scripted | None = None,
         ws: Path | None = None) -> Run:
    root.mkdir(parents=True, exist_ok=True)
    scope = _scope(list(assets))
    guard = _guard(scope)
    runner = runner or Scripted()
    runner.httpx = ["\n".join(httpx1) + "\n", "\n".join(httpx2) + "\n"]
    runner.katana, runner.ffuf = dict(katana or {}), dict(ffuf or {})
    runner.nmap, runner.gau, runner.nuclei = nmap, gau, nuclei
    runner.subfinder = "".join(json.dumps({"host": h, "input": "example"}) + "\n" for h in subs)
    if present is not None:
        runner.present = set(present)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return site(request)

    http = HttpClient(guard, client=httpx.Client(
        transport=httpx.MockTransport(handler))) if client else None
    views = ws or root / "ws"
    memory = Memory(ws or root / "state")
    for ep in seed:
        memory.add_endpoint(ep)
    report = run_recon_pipeline(
        scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner, http=http,
        views_dir=views, crawl=crawl, light_nuclei=bool(nuclei))
    return Run(root, runner, memory, seen,
               json.loads((views / "assets.json").read_text("ascii")),
               (views / "recon.md").read_text("utf-8"),
               "\n".join(s.note for s in report.steps))


# --- default pages, verbatim shape ------------------------------------------------------------

NGINX_403 = ("<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 "
             "Forbidden</h1></center>\r\n<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n"
             "</html>\r\n" + "<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n"
             * 6)
APACHE_403 = ('<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>403 '
              "Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n<p>You don't have permission "
              "to access this resource.</p>\n<hr>\n<address>Apache/2.4.41 (Ubuntu) Server at HOST "
              "Port 443</address>\n</body></html>\n")
AKAMAI_403 = ("<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n</HEAD><BODY>\n<H1>Access Denied</H1>\n"
              ' \nYou don\'t have permission to access "http&#58;&#47;&#47;HOST&#47;favicon&#46;ico'
              '" on this server.<P>\nReference&#32;&#35;18&#46;4d8c1702&#46;1700000000&#46;1a2b\n'
              "</BODY>\n</HTML>\n")
NGINX_301 = ("<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>"
             "301 Moved Permanently</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n"
             "</html>\r\n")


# === the truth table (§BH65.4), end to end ====================================================

IP_URL = f"https://{SCAN_IP}/"
UPGRADE = _redir(f"http://{H}", 301, f"{A}/")
STATIC = {A: f"{A}\n{A}/about.html\n{A}/logo.png\n"}
WALL = [_rec(A, 403)]
GONE = [_redir(A, 301, AWAY)]
DOCS = [_redir(A, 301, "https://docs.other.test/")]
OK = [_rec(A, 200, tech=["Nginx"])]
SAME = {"title": "Same", "content_length": 9}

TABLE: list[tuple[str, str, dict[str, Any]]] = [
    ("redirect-host-wide", "skip: redirect-only", dict(httpx1=GONE, site=_to(AWAY))),
    ("redirect-rest-403", "skip: redirect-only", dict(httpx1=GONE, site=_wall)),
    ("redirect-rest-404", "unknown: redirect", dict(httpx1=DOCS)),
    ("redirect-rest-404-html", "unknown: redirect", dict(httpx1=DOCS, site=_missing_html)),
    ("redirect-no-client", "unknown: redirect", dict(httpx1=GONE, client=False)),
    ("sso-oauth-query", "unknown: login-redirect", dict(
        httpx1=[_redir(A, 302, "https://idp.other.test/x?client_id=1&state=2")],
        site=_to("https://idp.other.test/x?client_id=1"))),
    ("sso-saml-query", "unknown: login-redirect", dict(
        httpx1=[_redir(A, 302, "https://idp.other.test/x?SAMLRequest=abc")],
        site=_to("https://idp.other.test/x?SAMLRequest=abc"))),
    ("sso-by-name", "unknown: login-redirect", dict(
        httpx1=[_redir(A, 302, "https://login.other.test/")],
        site=_to("https://login.other.test/"))),
    ("redirect-known-param", "surface: params", dict(
        httpx1=GONE, site=_to(AWAY), seed=[_ep(f"{A}/i.php?id=1", "id")])),
    ("upgrade-then-app", "unknown: no-surface-seen", dict(
        httpx1=[UPGRADE, _rec(A)], katana={A: f"{A}/app\n"})),
    ("upgrade-silent-https", "unknown: redirect", dict(httpx1=[UPGRADE], site=_to(f"{A}/"))),
    ("upgrade-silent-https-wall-8080", "unknown: http-403", dict(
        assets=(H, IP_URL), site=_wall,
        httpx1=[_redir(f"http://{H}", 301, f"{A}/", a=[SCAN_IP])],
        nmap=_nmap_xml({SCAN_IP: [(8080, "http")]}),
        httpx2=[_rec(f"http://{H}:8080", 403, port=8080, a=[SCAN_IP])])),
    ("wall", "skip: waf-wall", dict(httpx1=WALL, site=_wall)),
    ("wall-custom-page", "unknown: forbidden", dict(
        httpx1=WALL, site=lambda _: httpx.Response(403, html="Please contact the helpdesk"))),
    ("wall-no-client", "unknown: forbidden", dict(httpx1=WALL, client=False)),
    ("wall-404-elsewhere", "unknown: forbidden", dict(httpx1=WALL)),
    ("wall-404-html-elsewhere", "unknown: forbidden", dict(httpx1=WALL, site=_missing_html)),
    ("403-json-gateway", "surface: api", dict(
        httpx1=[_rec(A, 403, content_type="application/json")],
        site=lambda _: httpx.Response(403, json={}))),
    ("403-xml-bucket", "unknown: forbidden", dict(
        httpx1=[_rec(A, 403, content_type="application/xml")], site=_wall)),
    ("wall-ffuf-200", "unknown: forbidden", dict(
        httpx1=WALL, site=_wall,
        ffuf={f"{A}/FUZZ": _ffuf_report({"url": f"{A}/app", "status": 200})})),
    ("wall-ffuf-403", "unknown: forbidden", dict(
        httpx1=WALL, site=_wall,
        ffuf={f"{A}/FUZZ": _ffuf_report({"url": f"{A}/admin", "status": 403})})),
    ("wall-silent-port-8443", "unknown: forbidden", dict(
        assets=(H, IP_URL), httpx1=[_rec(A, 403, a=[SCAN_IP])], site=_wall,
        nmap=_nmap_xml({SCAN_IP: [(443, "https"), (8443, "unknown")]}))),
    ("wall-app-on-8080", "unknown: not-crawled", dict(
        assets=(H, IP_URL), httpx1=[_rec(A, 403, a=[SCAN_IP])], site=_wall,
        nmap=_nmap_xml({SCAN_IP: [(8080, "http")]}),
        httpx2=[_rec(f"http://{H}:8080", 200, port=8080, a=[SCAN_IP])])),
    ("401", "surface: auth", dict(httpx1=[_rec(A, 401)], site=_status(401))),
    ("429", "unknown: http-429", dict(httpx1=[_rec(A, 429)], site=_status(429))),
    ("503", "unknown: http-503", dict(httpx1=[_rec(A, 503)], site=_status(503))),
    ("httpx-silent", "unknown: no-response", dict(httpx1=[])),
    ("static", FILES, dict(httpx1=OK, katana=STATIC)),
    ("static-crawl-off", "unknown: not-crawled", dict(httpx1=OK, katana=STATIC, crawl=False)),
    ("static-katana-absent", "unknown: not-crawled", dict(
        httpx1=OK, katana=STATIC, present=frozenset({"httpx"}))),
    ("static-katana-mute", "unknown: not-crawled", dict(httpx1=OK)),
    ("static-katana-echo", "unknown: not-crawled", dict(httpx1=OK, katana={A: f"{A}/\n"})),
    ("static-plus-js", "unknown: no-surface-seen", dict(
        httpx1=OK, katana={A: STATIC[A] + f"{A}/app.js\n"})),
    ("static-php", FILES, dict(
        httpx1=[_rec(A, 200, tech=["Nginx", "PHP"])], katana=STATIC)),
    ("static-css-query", "unknown: no-surface-seen", dict(
        httpx1=OK, katana={A: STATIC[A] + f"{A}/style.css?v=1\n"})),
    ("static-catch-all-200", FILES, dict(
        httpx1=OK, katana=STATIC, site=lambda _: httpx.Response(200, html="same"))),
    ("openapi-no-param", "surface: api", dict(httpx1=OK, site=_openapi)),
]


@pytest.mark.parametrize(("want", "kw"), [pytest.param(w, k, id=n) for n, w, k in TABLE])
def test_bh65_truth_table_end_to_end(tmp_path: Path, want: str, kw: dict[str, Any]) -> None:
    run = _run(tmp_path, **kw)
    assert run.verdicts()[H] == want
    assert _md_verdicts(run.text)[H] == want  # what the operator reads


# --- second pass: what used to be a WRONG skip, on hosts of a wildcard (gau runs) --------------

XA, XB = "a.x.example", "b.x.example"
UA, UB = f"https://{XA}", f"https://{XB}"
WILD: dict[str, Any] = {"assets": ("*.x.example",), "subs": (XA,)}
PAIR: dict[str, Any] = {"assets": ("*.x.example",), "subs": (XA, XB)}
PAGE_LINK = f"{UA}/about.html\n"
X_WALL, X_GONE, X_OK = [_rec(UA, 403)], [_redir(UA, 301, AWAY)], [_rec(UA, 200, tech=["Nginx"])]
B_WALL = [_rec(UB, 403)]
UP_A = _redir(f"http://{XA}", 301, f"{UA}/")
TORN = f'{{"url":"http://{XA}","status_co'  # a truncated httpx JSON line that names the host


def _jsonl(url: str | None, **record: Any) -> str:
    """One katana record; ``url`` None = a request without endpoint."""
    request = {} if url is None else {"method": "GET", "endpoint": url}
    return json.dumps({"request": request, **record}) + "\n"


def _form(**form: Any) -> str:
    action = f"{UA}/about.html"
    return _jsonl(action, response={"forms": [{"method": "GET", "action": action, **form}]})


def _script(body: str) -> Site:
    """``/a.js`` answers ``body``; anything else is a wall."""
    return lambda q: (httpx.Response(200, text=body) if q.url.path == "/a.js"
                      else httpx.Response(403, html=DENIED_PAGE))


def _spec_naming_b(request: httpx.Request) -> httpx.Response:
    if (request.url.host, request.url.path) != (XA, "/openapi.json"):
        return httpx.Response(403, html=DENIED_PAGE)
    return httpx.Response(200, json={
        "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "servers": [{"url": f"{UB}/v1"}], "paths": {"/s": {"get": {"responses": {}}}}})


def _second_hop_to_b(request: httpx.Request) -> httpx.Response:
    hop = {"/s": "/t", "/t": f"{UB}/app"}.get(request.url.path)
    return httpx.Response(403, html=DENIED_PAGE) if hop is None else httpx.Response(
        302, headers={"location": hop})


def _one_probe_dies(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/openapi.json":
        raise httpx.ReadTimeout("slow")
    return httpx.Response(403, html=DENIED_PAGE)


OTHER_PORTS = (f"{UA}:8443/", f"http://{XA}:8080/", f"http://{XA}/", f"{UA}:8443/favicon.ico")
TABLE2: list[tuple[str, str, str, dict[str, Any]]] = [
    # witnesses: the same worlds without the disturbing fact ARE skips
    ("ctl-wall", XA, "skip: waf-wall", dict(**WILD, httpx1=X_WALL, site=_wall)),
    ("ctl-away", XA, "skip: redirect-only", dict(**WILD, httpx1=X_GONE, site=_to(AWAY))),
    ("static", XA, FILES, dict(**WILD, httpx1=X_OK, katana={UA: PAGE_LINK})),
    ("static-jsonl", XA, FILES, dict(**WILD, httpx1=X_OK, katana={
        UA: _jsonl(f"{UA}/about.html", response={"status_code": 200, "forms": []})
        + _jsonl(f"{UA}/old.html", response={"status_code": 404})})),
    ("ctl-b-wall", XB, "skip: waf-wall", dict(
        **PAIR, httpx1=X_OK + B_WALL, site=_script("x=1"), katana={UA: f"{UA}/a.js\n"})),
    ("ctl-upgrade-wall", XA, "skip: waf-wall", dict(**WILD, httpx1=[UP_A, *X_WALL], site=_wall)),
    ("ctl-upgrade-away", XA, "skip: redirect-only", dict(
        **WILD, httpx1=[UP_A, *X_GONE], site=_to(AWAY))),
    ("upgrade-static", XA, FILES, dict(
        **WILD, httpx1=[UP_A, *X_OK], katana={UA: PAGE_LINK})),
    ("https-was-301-before", XA, "unknown: forbidden", dict(
        **WILD, httpx1=[UP_A, *X_WALL], site=_wall,
        seed=[_ep(f"{UA}/", status=301, source="recon")])),
    # a port that never answered
    *[(f"{kind}-gau-{url}", XA, want, dict(**WILD, **kw, gau=f"{url}\n"))
      for url in OTHER_PORTS for kind, want, kw in (
          ("wall", "unknown: forbidden", dict(httpx1=X_WALL, site=_wall)),
          ("away", "unknown: redirect", dict(httpx1=X_GONE, site=_to(AWAY))),
          ("static", FILES, dict(httpx1=X_OK, katana={UA: PAGE_LINK})))],
    *[(f"static-katana-{url}", XA, FILES, dict(
        **WILD, httpx1=X_OK, katana={UA: f"{PAGE_LINK}{url}\n"})) for url in OTHER_PORTS],
    ("only-http-answers", XA, "unknown: forbidden", dict(
        **WILD, httpx1=[_rec(f"http://{XA}", 403)], site=_wall)),
    ("nmap-443-open-only-80-answers", H, "unknown: forbidden", dict(
        assets=(H, IP_URL), httpx1=[_rec(f"http://{H}", 403, a=[SCAN_IP])], site=_wall,
        nmap=_nmap_xml({SCAN_IP: [(80, "http"), (443, "https")]}))),
    # katana output nobody carried
    ("katana-garbage-only", XA, "unknown: not-crawled", dict(
        **WILD, httpx1=X_OK, katana={UA: "panic: could not start\n"})),
    *[(f"static-then-{name}", XA, FILES, dict(
        **WILD, httpx1=X_OK, katana={UA: PAGE_LINK + line})) for name, line in (
            ("garbage", "panic: x\n"), ("template", _jsonl(f"{UA}/users/{{id}}")),
            ("no-endpoint", _jsonl(None)),
            ("page-error", _jsonl(f"{UA}/app.html", error="timeout")),
            ("page-401", _jsonl(f"{UA}/app.html", response={"status_code": 401})),
            ("form-without-field", _form(parameters=[])),
            ("form-unusable-names", _form(parameters=["bad name!", "<x>"])))],
    ("shell-assets-only", XA, FILES, dict(
        **WILD, httpx1=X_OK, katana={UA: f"{UA}/style.css\n"})),
    # host b, a wall, named by host a
    ("b-in-katana-template", XB, "unknown: forbidden", dict(
        **PAIR, httpx1=X_OK + B_WALL, site=_wall, katana={UA: _jsonl(f"{UB}/users/{{id}}")})),
    *[(f"b-in-js-{name}", XB, "unknown: forbidden", dict(
        **PAIR, httpx1=X_OK + B_WALL, site=_script(body), katana={UA: f"{UA}/a.js\n"}))
      for name, body in (("dynamic", f"fetch(`{UB}/v1/u/${{id}}`)"),
                         ("baseurl", f'axios.create({{baseURL:"{UB}"}})'),
                         ("escaped", f'x="https:\\u002F\\u002F{XB}\\u002Fv1"'),
                         ("scheme-relative", f'x="//{XB}/v1/"+id'))],
    ("b-in-csp", XB, "unknown: forbidden", dict(
        **PAIR, site=_wall, httpx1=[
            _rec(UA, 200, header={"content_security_policy": f"connect-src {XB}"}), *B_WALL])),
    ("b-in-location", XB, "unknown: forbidden", dict(
        **PAIR, site=_wall, httpx1=[_redir(UA, 302, f"{UB}/app/start"), *B_WALL])),
    ("b-in-second-hop", XB, "unknown: forbidden", dict(
        **PAIR, site=_second_hop_to_b, httpx1=[_redir(UA, 302, "/s"), *B_WALL])),
    ("b-in-spec-servers", XB, "unknown: forbidden", dict(
        **PAIR, httpx1=X_OK + B_WALL, site=_spec_naming_b)),
    # a wall something contradicts
    ("probe-without-answer", XA, "unknown: forbidden", dict(
        **WILD, httpx1=X_WALL, site=_one_probe_dies)),
    ("wall-by-php", XA, "unknown: forbidden", dict(
        **WILD, httpx1=[_rec(UA, 403, tech=["Nginx", "PHP"])], site=_wall)),
    ("second-answer-powered-by", XA, "unknown: forbidden", dict(
        **WILD, site=_wall,
        httpx1=[*X_WALL, _rec(f"http://{XA}", 403, header={"x_powered_by": "Zed"})])),
    ("same-url-twice-one-odd", XA, "unknown: forbidden", dict(
        **WILD, site=_wall, httpx1=[_rec(UA, 403, header={"zz_unknown": "1"}), *X_WALL])),
    ("httpx-line-torn", XA, "unknown: forbidden", dict(
        **WILD, httpx1=[*X_WALL, TORN], site=_wall)),
    *[(f"wall-ffuf-{name}", XA, "unknown: forbidden", dict(
        **WILD, httpx1=X_WALL, site=_wall, ffuf={f"{UA}/FUZZ": out})) for name, out in (
            ("torn", '{"results":[{"st'), ("text", "zz_unknown\n"), ("no-results", "{}\n"))],
    ("ctl-b-is-a-cname", XB, "skip: waf-wall", dict(  # a DNS fact, not something a host said
        **PAIR, httpx1=[_rec(UA, 200, cname=[XB], host=XB), *B_WALL], site=_wall)),
    ("gau-without-scheme", XA, "unknown: forbidden", dict(
        **WILD, httpx1=X_WALL, site=_wall, gau=f"{XA}:8443/app\n")),
    ("emit-finding-on-root", XA, "unknown: forbidden", dict(
        **WILD, httpx1=X_WALL, site=_wall, seed=[_ep(f"{UA}/", source="emit_finding")])),
    ("header-param-on-root", XA, "unknown: forbidden", dict(
        **WILD, httpx1=X_WALL, site=_wall,
        seed=[_ep(f"{UA}/", "X-K", where="header", source="recon")])),
    ("unreadable-record", XA, "unknown: forbidden", dict(
        **WILD, httpx1=X_WALL, site=_wall, seed=[
            dataclasses.replace(_ep(f"{UA}/", source="recon"), method=7)])),
    ("away-authenticated-root", XA, "unknown: redirect", dict(
        **WILD, httpx1=X_GONE, site=_to(AWAY),
        seed=[_ep(f"{UA}/", auth=True, status=301, source="recon")])),
]


@pytest.mark.parametrize(("host", "want", "kw"),
                         [pytest.param(h, w, k, id=n) for n, h, w, k in TABLE2])
def test_bh65_truth_table_second_pass(
        tmp_path: Path, host: str, want: str, kw: dict[str, Any]) -> None:
    run = _run(tmp_path, **kw)
    assert run.verdicts()[host] == want
    assert _md_verdicts(run.text)[host] == want


def test_bh65_truth_table_nuclei_signal_without_url(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(tmp_path))
    hit = json.dumps({"template-id": "t", "info": {}, "matched-at": f"{XA}:443"}) + "\n"
    run = _run(tmp_path / "r", X_WALL, **WILD, site=_wall, nuclei=hit)
    assert run.runner.of("nuclei")
    assert run.evidence(XA)["partial"] is True
    assert _md_verdicts(run.text)[XA] == "unknown: forbidden"


def _three(tmp_path: Path, status: int, **kw: Any) -> Run:
    hosts = [f"{c}.x.example" for c in "abc"]
    return _run(tmp_path, [_rec(f"https://{h}", status, **SAME) for h in hosts],
                assets=("*.x.example",), subs=hosts, **kw)


def test_bh65_truth_table_clones(tmp_path: Path) -> None:
    run = _three(tmp_path / "c", 200, seed=[_ep("https://b.x.example/x?q=1", "q")])
    got = run.verdicts()
    assert got["b.x.example"] == "surface: params"       # a clone with its own param
    assert got["c.x.example"] == "dup-of a.x.example"
    assert got["a.x.example"] == "unknown: not-crawled"  # the representative is judged itself
    errors = _three(tmp_path / "e", 403)
    assert any(len(c["members"]) == 3 for c in errors.inv["clusters"])  # really clustered
    assert set(errors.verdicts().values()) == {"unknown: forbidden"}


# --- third pass: the rule reversed, ONE unexpected element per channel --------------------------

ON_8080: dict[str, Any] = {"nmap": _nmap_xml({SCAN_IP: [(8080, "http")]})}
PLAIN_HEADS = {"server": "nginx", "content-type": "text/html"}
KINDS_OF_SKIP = {"wall": "skip: waf-wall", "away": "skip: redirect-only"}
CHANNELS = ("httpx", "probe", "katana")
ODD_HEADERS = [  # invented as well as known: the UNKNOWN closes, not a list of suspects
    ("zz-unknown", "1"), ("x-powered-by", "Zed"), ("set-cookie", "sid=1"), ("link", "</a>; rel=x"),
    ("content-security-policy", "default-src 'self'"), ("access-control-allow-origin", "*"),
    ("www-authenticate", "Basic"), ("alt-svc", "h3"), ("allow", "GET"), ("x-zz", ""),
    ("server", "gunicorn/20.0"), ("server", "Werkzeug/2"), ("server", "nginx PHP/8"),
    ("server", "zz_unknown"), ("vary", "Cookie"), ("cache-control", "zz_unknown"),
    ("content-type", "application/json"), ("content-type", "application/xml"),
    ("content-type", "text/html; zz=1"), ("x-frame-options", "zz_unknown")]
ODD_BODIES = [
    '<form action="/x"></form>', "<input name=q>", '<a href="/app">here</a>',
    f'<a href="{UA}:8443/app">here</a>', "<script>x=1</script>", '<script src="/a.js"></script>',
    '<meta http-equiv="refresh" content="0;url=/app">', "<!-- zz_unknown -->", "zz_unknown",
    "Please log in", '{"error":"denied"}', "<zz_unknown>", "<title>zz_unknown</title>",
    '<body onload="x()">', '<iframe src="/app"></iframe>', "403 Forbidden zz_unknown"]
ODD_STATUSES = [200, 204, 206, 400, 401, 404, 405, 410, 418, 429, 500, 502, 503]


def _world(kind: str, channel: str = "", *, status: int | None = None, body: str | None = None,
           heads: Mapping[str, str] | None = None, tech: Sequence[Any] = ("Nginx",),
           location: str = AWAY, raw: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """A bare wall / redirector answering the SAME plain thing on every channel, except what is
    given, which reaches recon through ``channel`` alone."""
    code = {"wall": 403, "away": 301}[kind]
    plain = PLAIN_HEADS if kind == "wall" else {**PLAIN_HEADS, "location": AWAY}
    odd = {**PLAIN_HEADS, **({} if kind == "wall" else {"location": location}), **(heads or {})}

    def of(name: str) -> tuple[int, dict[str, str], list[Any]]:
        return (status or code, odd, list(tech)) if name == channel else (code, plain, ["Nginx"])

    def site(request: httpx.Request) -> httpx.Response:
        if request.url.path != SPEC_CANDIDATE_PATHS[0]:  # ONE odd answer among the probes
            return httpx.Response(code, headers=plain)
        got, headers, _ = of("probe")
        text = (body or "") if channel == "probe" else ""
        return httpx.Response(got, headers=headers, text=text)

    got, headers, techs = of("httpx")
    flat = {k.replace("-", "_"): v for k, v in headers.items()}
    extra = (raw or {}) if channel == "httpx" else {}
    fields: dict[str, Any] = {
        "status_code": got, "header": flat, "tech": techs, "webserver": headers["server"],
        "content_type": headers["content-type"].split(";")[0]}
    record = _hx(UA, **{**fields, **extra})
    got, headers, techs = of("katana")
    line = {"request": {"method": "GET", "endpoint": UA}, "response": {
        "status_code": got, "headers": {k.replace("-", "_").title(): v for k, v in headers.items()},
        "technologies": techs}}
    if channel == "katana":
        line = {**line, **(raw or {})}
    return {**WILD, "httpx1": [record], "site": site, "katana": {UA: json.dumps(line) + "\n"}}


def _odd_rows() -> list[Any]:
    rows: list[Any] = []

    def add(name: str, kind: str, channel: str, **odd: Any) -> None:
        rows.append(pytest.param(kind, _world(kind, channel, **odd), id=f"{kind}-{channel}-{name}"))

    for kind, channel in itertools.product(KINDS_OF_SKIP, CHANNELS):
        for name, value in ODD_HEADERS:
            add(f"{name}={value}", kind, channel, heads={name: value})
        for status in ODD_STATUSES:
            add(str(status), kind, channel, status=status)
        for location in ("/app", f"{UA}/app"):
            add(f"302-{location}", kind, channel, status=302, heads={"location": location})
        if kind == "away":
            for location in (f"{AWAY}?next=1", f"{AWAY}#zz", f"{AWAY}{XA}",
                             f"{AWAY}a%2Ex%2Eexample", f"{AWAY}login", ""):
                add(f"to-{location}", kind, channel, location=location)
        if channel != "probe":
            for tech in ("PHP", "zz_unknown", "Nginx Proxy Manager", 7):
                add(f"tech-{tech}", kind, channel, tech=["Nginx", tech])
    for kind in KINDS_OF_SKIP:
        for body in ODD_BODIES:
            add(body, kind, "probe", body=body)
        for raw in ({"zz_unknown": 1}, {"failed": True}, {"method": "POST"}, {"title": "Zed"},
                    {"title": "Login"}, {"title": 7}, {"tech": "nginx"}, {"webserver": "zz"},
                    {"knowledgebase": {"PageType": "login"}}, {"knowledgebase": {"zz": 1}},
                    {"knowledgebase": 7}, {"location": "/app"}, {"header": 7},
                    {"content_length": 10**6}, {"content_length": "zz"}, {"websocket": True},
                    {"jarm_hash": "x"}, {"words": 5000}, {"lines": 900}, {"words": "9"},
                    {"content_length": 2000}, {"path": "/app"}, {"port": "8443"}, {"port": 80},
                    {"scheme": "http"}, {"knowledgebase": {"PageType": "", "pHash": 7}},
                    {"tech": ["Nginx:zz_unknown"]}):
            add(json.dumps(raw), kind, "httpx", raw=raw)
        for raw in ({"error": "zz"}, {"zz_unknown": 1}, {"response": None}, {"request": None},
                    {"request": {"method": "POST", "endpoint": UA}},
                    {"request": {"method": "GET", "endpoint": UA, "zz_unknown": 1}},
                    {"request": {"method": "GET", "endpoint": f"{UA}/app"}},
                    {"request": {"method": "GET"}},
                    *({"request": {"method": "GET", "endpoint": UA, **page}} for page in (
                        {"tag": "form"}, {"attribute": "action"}, {"source": f"{UA}/login"}))):
            add(json.dumps(raw), kind, "katana", raw=raw)
    return rows


@pytest.mark.parametrize("kind", KINDS_OF_SKIP)
def test_i891_the_plain_world_is_a_skip_on_every_channel(tmp_path: Path, kind: str) -> None:
    run = _run(tmp_path, **_world(kind))
    assert run.runner.of("katana") and run.seen  # the three channels really spoke
    assert run.verdicts()[XA] == _md_verdicts(run.text)[XA] == KINDS_OF_SKIP[kind]


@pytest.mark.parametrize(("kind", "kw"), _odd_rows())
def test_i891_one_unexpected_element_is_never_skip(
        tmp_path: Path, kind: str, kw: dict[str, Any]) -> None:
    run = _run(tmp_path, **kw)
    row = next(r for r in run.rows() if r.host == XA)
    assert row.tier in ("unknown", "surface"), row
    assert _md_verdicts(run.text)[XA] == row.verdict


def _probe_of_a(**answer: Any) -> Site:
    """``/favicon.ico`` of host a answers ``answer``; anything else is a wall."""
    odd = {"status_code": 403, **answer}
    return lambda q: (httpx.Response(**odd)
                      if (q.url.host, q.url.path) == (XA, "/favicon.ico") else _wall(q))


B_LABEL = XB.replace(".", "\\u002e")
SPELLINGS = [
    UB, f"//{XB}/v1", XB.upper(), UB.replace("/", "\\/"), UB.replace("/", "\\x2F"),
    UB.replace("/", "\\u002F"), XB.replace(".", "\\u{2e}"), UB.replace("/", "\\057"),
    UB.replace("/", "%2F"), UB.replace("/", "%252F"), UB.replace("/", "%25252F"),
    f"x{B_LABEL}", XB.replace(".", "%2E"), XB.replace(".", "%252e"), XB.replace(".", "\\x2e"),
    XB.replace(".", "&#46;"), XB.replace(".", "&#x2e;"),
    XB.replace(".", "&amp;#46;"), XB.replace(".", "\\56"), '"b." + "x.example"',
    "'b' + '.x.' + 'example'",
    XB.replace(".", "%u002e"), XB.replace(".", "&#46"), "%42.x.example", "%2542.x.example",
    "%u0042.x.example", "\\x42.x.example", "\\u0042.\\u0058.example", "\\u{42}.x.example",
    "\\102.x.example", "&#66;.x.example"]
# A name in CLEAR that undoing escapes would damage, alone then with its dots escaped: (host, text).
DAMAGED = [(host, text.replace(".", dot)) for host, text in (
    ("ad.x.example", "s=100%ad.x.example"), ("ad.x.example", "u=1%25ad.x.example"),
    ("notify.x.example", "a&notify.x.example"), ("region.x.example", "/r?to&region.x.example"),
    ("order.x.example", "?a=1&order.x.example"), ("cafe.x.example", "\\xcafe.x.example"),
    ("075.x.example", "\\075.x.example")) for dot in (".", "%2E", "%252e", "\\x2e", "&#46;")]
NAMING: list[tuple[str, dict[str, Any]]] = [
    *[(f"js-{text}", dict(httpx1=X_OK + B_WALL, site=_script(f"x={text}"),
                          katana={UA: f"{UA}/a.js\n"})) for text in SPELLINGS],
    ("probe-link", dict(httpx1=X_WALL + B_WALL, site=_probe_of_a(headers={"link": f"<{UB}/x>"}))),
    ("probe-csp", dict(httpx1=X_WALL + B_WALL, site=_probe_of_a(
        headers={"content-security-policy": f"connect-src {XB}"}))),
    ("probe-body", dict(httpx1=X_WALL + B_WALL, site=_probe_of_a(text=f"see {XB}"))),
    ("probe-404-body", dict(httpx1=X_WALL + B_WALL, site=_probe_of_a(
        status_code=404, text=f"see {XB}"))),
    ("httpx-title", dict(httpx1=[_rec(UA, 200, title=f"to {XB}"), *B_WALL], site=_wall)),
    ("ffuf-torn", dict(httpx1=X_OK + B_WALL, site=_wall, ffuf={
        f"{UA}/FUZZ": f'{{"results":[{{"url":"{UB}/app","st'})),
    ("ffuf-redirectlocation", dict(httpx1=X_OK + B_WALL, site=_wall, ffuf={
        f"{UA}/FUZZ": _ffuf_report({"url": f"{UA}/go", "status": 302,
                                    "redirectlocation": f"{UB}/app"})})),
    ("httpx-second-pass-torn", dict(
        httpx1=[_rec(UA, 403, a=[SCAN_IP]), *B_WALL], site=_wall, **ON_8080,
        assets=("*.x.example", IP_URL),
        httpx2=[f'{{"url":"http://{XA}:8080","status_code":302,'
                f'"header":{{"location":"{UB}/app/st'])),
    ("httpx-second-pass-whole", dict(
        httpx1=[_rec(UA, 403, a=[SCAN_IP]), *B_WALL], site=_wall, **ON_8080,
        assets=("*.x.example", IP_URL),
        httpx2=[_redir(f"http://{XA}:8080", 302, f"{UB}/app/start", port=8080)])),
]


@pytest.mark.parametrize("kw", [pytest.param(k, id=n) for n, k in NAMING])
def test_i889_a_wall_named_by_another_host_is_never_skip(
        tmp_path: Path, kw: dict[str, Any]) -> None:
    run = _run(tmp_path, **{**PAIR, **kw})
    assert run.evidence(XB)["partial"] is True
    assert _md_verdicts(run.text)[XB] == run.verdicts()[XB] == "unknown: forbidden"


def test_i889_the_same_worlds_without_the_name_are_skips(tmp_path: Path) -> None:
    for name, kw in NAMING:
        if name.startswith(("probe-", "httpx-title")):
            kw = {**kw, "httpx1": X_WALL + B_WALL, "site": _wall}
        elif name.startswith("js-"):
            kw = {**kw, "site": _script("x=1")}
        elif name.startswith("httpx-second"):
            kw = {**kw, "httpx2": []}
        else:
            kw = {**kw, "ffuf": {}}
        run = _run(tmp_path / uuid.uuid4().hex, **{**PAIR, **kw})
        assert run.verdicts()[XB] == "skip: waf-wall", name


@pytest.mark.parametrize("response", [
    {"status_code": 302, "headers": {"location": "https://sso.other.test/x?a=1"}},
    {"status_code": 302, "headers": {"location": "/app"}},
    {"status_code": 200, "headers": {"x_powered_by": "Zed"}},
    {"status_code": 200, "technologies": ["PHP"]},
    {"status_code": 200, "headers": {"content-type": "application/json"}},
    {"status_code": "401"}], ids=json.dumps)
def test_i891_a_page_katana_saw_answering_like_an_application(
        tmp_path: Path, response: dict[str, Any]) -> None:
    for name, first, site in (("s", X_OK, _missing), ("w", X_WALL, _wall),
                              ("r", X_GONE, _to(AWAY))):
        run = _run(tmp_path / name, first, **WILD, site=site,
                   katana={UA: _jsonl(f"{UA}/about.html", response=response)})
        assert run.rows()[0].tier in ("unknown", "surface"), name
        assert run.evidence(XA)["partial"] is True


# === unit documents: one complete proof per skip ==============================================

def _fact(path: str = "/", status: int | None = 200, redirect: str | None = None,
          plain: bool = True, port: int = 443) -> dict[str, Any]:
    return {"path": path, "port": port, "status": status, "redirect": redirect, "plain": plain}


def _entry(host: str = H, **kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "host": host, "fmt": "DOMAIN", "status": 200, "title": "t", "tech": ["Nginx"],
        "ports": [], "headers": {}, "content_length": 5, "clone_of": None, "favicon_hash": None,
        "content_type": "text/html",
        "evidence": {"answers": [_fact()], "probes": [], "crawled": False, "openapi": False,
                     "partial": False}}
    return {**base, **kw}


def _with(entry: Mapping[str, Any], **evidence: Any) -> dict[str, Any]:
    return {**entry, "evidence": {**entry["evidence"], **evidence}}


def _triage(*entries: Any, eps: Sequence[Endpoint] = ()) -> list[HostTriage]:
    rows = triage_hosts({"schema": SCHEMA, "assets": list(entries)}, list(eps))
    assert rows is not None
    return rows


def _verdict(entry: Mapping[str, Any], *eps: Endpoint) -> str:
    return next(r.verdict for r in _triage(entry, eps=eps) if r.host == H)


PATHS = SPEC_CANDIDATE_PATHS[:MIN_DENIED_PROBES]
DENIED = [_fact(p, 403) for p in PATHS]
E_WALL = _with(_entry(status=403), answers=[_fact("/", 403)], probes=DENIED)
E_AWAY = _with(_entry(status=301), answers=[_fact("/", 301, "cross-host")],
               probes=[_fact("/favicon.ico", 301, "cross-host")])
E_AWAY_403 = _with(E_AWAY, probes=DENIED)
E_STATIC = _with(_entry(), probes=[_fact("/favicon.ico", 200), *(_fact(p, 404) for p in PATHS)],
                 crawled=True)
PAGE = _ep(f"{A}/about.html", status=200)
JUNK: list[Any] = [None, 1, True, "x", "", [], {}, [1], [[1]], [{}], {"a": 1}, "http://[bad",
                   "\n## Parameters\n|", 403, 200]


# === I876 total, pure, deterministic ===========================================================

@pytest.mark.parametrize("base", [E_WALL, E_AWAY, E_STATIC], ids=["wall", "away", "static"])
def test_i876_total_on_every_malformed_document_and_endpoint(base: dict[str, Any]) -> None:
    for key, junk in itertools.product(base, JUNK):
        assert isinstance(_triage({**base, key: junk}), list), (key, junk)
    for key, junk in itertools.product(base["evidence"], JUNK):
        _triage(_with(base, **{key: junk}))
    for group, key, junk in itertools.product(("answers", "probes"), _fact(), JUNK):
        _triage(_with(base, **{group: [{**_fact(), key: junk}]}))
    ep = _ep(f"{A}/")
    for spec, junk in itertools.product(dataclasses.fields(Endpoint), JUNK):
        _triage(base, eps=[dataclasses.replace(ep, **{spec.name: junk})])
    _triage(*JUNK, base, base)


def test_i876_none_iff_the_inventory_is_unusable() -> None:
    for doc in (*JUNK, {"schema": SCHEMA}, {"schema": SCHEMA, "assets": {}},
                {"schema": "bughunter/assets@9", "assets": []}, {"assets": []}):
        assert triage_hosts(doc, [_ep(f"{A}/")]) is None, doc
    assert triage_hosts({"schema": SCHEMA, "assets": []}, []) == []
    old = triage_hosts({"schema": "bughunter/assets@1", "assets": [{"host": H, "status": 403}]}, [])
    assert old is not None and [r.verdict for r in old] == ["unknown: forbidden"]


def test_i876_pure_and_independent_of_the_asset_order() -> None:
    entries = [{**e, "host": f"h{i}.example"} for i, e in enumerate(
        [E_WALL, E_AWAY, E_STATIC, _entry(), _entry(status=None, evidence={}), E_WALL, E_AWAY])]
    eps = [_ep(f"https://h{i}.example/x?q=1", "q") for i in (1, 5)]
    before = json.dumps(entries, sort_keys=True)
    want = _triage(*entries, eps=eps)
    rng = random.Random(65)
    for _ in range(20):
        rng.shuffle(entries)
        assert _triage(*entries, eps=rng.sample(eps, len(eps))) == want
    assert json.dumps(sorted(entries, key=lambda e: e["host"]), sort_keys=True) == before


# === I877 never skip without proof ============================================================

def test_i877_the_complete_proofs_are_skips() -> None:
    assert _verdict(E_WALL) == "skip: waf-wall"
    assert _verdict(E_AWAY) == _verdict(E_AWAY_403) == "skip: redirect-only"
    assert _verdict(E_STATIC, PAGE) == FILES  # NEVER a skip


LOSSES: list[tuple[str, dict[str, Any], tuple[Endpoint, ...]]] = [
    # row 5
    ("wall-open-port", {**E_WALL, "ports": [8443]}, ()),
    ("wall-root-not-plain", _with(E_WALL, answers=[_fact("/", 403, plain=False)]), ()),
    ("wall-second-answer-not-plain", _with(
        E_WALL, answers=[_fact("/", 403), _fact("/", 403, plain=False, port=80)]), ()),
    ("wall-one-probe-200", _with(E_WALL, probes=[*DENIED, _fact("/x", 200)]), ()),
    ("wall-one-probe-404", _with(E_WALL, probes=[*DENIED, _fact("/x", 404)]), ()),
    ("wall-one-probe-not-plain", _with(
        E_WALL, probes=[*DENIED, _fact("/x", 403, plain=False)]), ()),
    ("wall-cross-host-probe", _with(E_WALL, probes=[*DENIED, _fact("/x", 301, "cross-host")]), ()),
    ("wall-same-host-probe", _with(E_WALL, probes=[*DENIED, _fact("/x", 301, "same-host")]), ()),
    ("away-same-host-probe", _with(
        E_AWAY_403, probes=[*DENIED, _fact("/x", 301, "same-host")]), ()),
    ("away-upgrade-only", _with(E_AWAY_403, answers=[_fact("/", 301, "upgrade")]), ()),
    ("wall-partial", _with(E_WALL, partial=True), ()),
    ("away-partial", _with(E_AWAY, partial=True), ()),
    ("wall-two-probes", _with(E_WALL, probes=DENIED[:2]), ()),
    ("wall-one-path-thrice", _with(E_WALL, probes=[DENIED[0]] * 3), ()),
    ("wall-other-path", E_WALL, (_ep(f"{A}/other", source="recon"),)),
    ("wall-other-status", E_WALL, (_ep(f"{A}/", status=200, source="recon"),)),
    ("wall-other-method", E_WALL, (_ep(f"{A}/", method="HEAD", source="recon"),)),
    ("wall-nuclei", E_WALL, (_ep(f"{A}/", notes="nuclei:tech-detect(info)", source="recon"),)),
    # row 6
    ("away-open-port", {**E_AWAY, "ports": [8443]}, ()),
    ("away-same-host", _with(E_AWAY, answers=[_fact("/", 301, "same-host")]), ()),
    ("away-one-live-unusable", _with(
        E_AWAY, answers=[_fact("/", 301, "cross-host"), _fact("/", 301, "unusable", port=80)]), ()),
    ("away-no-probe", _with(E_AWAY, probes=[]), ()),
    ("away-probe-404", _with(E_AWAY, probes=[*E_AWAY["evidence"]["probes"], _fact("/x", 404)]), ()),
    ("away-probe-200", _with(E_AWAY, probes=[*E_AWAY["evidence"]["probes"], _fact("/x", 200)]), ()),
    ("away-two-403", _with(E_AWAY, probes=DENIED[:2]), ()),
    ("away-403-not-plain", _with(E_AWAY, probes=[_fact(p, 403, plain=False) for p in PATHS]), ()),
    ("away-other-path", E_AWAY, (_ep(f"{A}/other", source="recon"),)),
    ("away-other-status", E_AWAY, (_ep(f"{A}/", status=200, source="recon"),)),
    ("away-other-method", E_AWAY, (_ep(f"{A}/", method="HEAD", source="recon"),)),
    ("away-nuclei", E_AWAY, (_ep(f"{A}/", notes="nuclei:tech-detect(info)", source="recon"),)),
]


@pytest.mark.parametrize(("entry", "eps"), [pytest.param(e, p, id=n) for n, e, p in LOSSES])
def test_i877_one_proof_less_is_unknown(entry: dict[str, Any], eps: tuple[Endpoint, ...]) -> None:
    assert _verdict(entry, *eps).startswith("unknown: ")


SKIPS = [pytest.param(E_WALL, id="wall"), pytest.param(E_AWAY, id="away"),
         pytest.param(E_AWAY_403, id="away-403")]


@pytest.mark.parametrize("entry", SKIPS)
def test_i877_absent_or_malformed_evidence_or_ports_is_never_skip(entry: dict[str, Any]) -> None:
    assert _verdict(entry).startswith("skip: ")
    for key in ("evidence", "ports"):
        lost = {k: v for k, v in entry.items() if k != key}
        assert _verdict(lost).startswith("unknown: "), key
    for junk in (None, 1, "x", [], [1], {}, {"answers": 1}, {"answers": [1]}):
        assert _verdict({**entry, "evidence": junk}).startswith("unknown: "), junk
    for junk in (None, 1, "443", {}, [[1]], ["443"], [True], [None]):
        assert _verdict({**entry, "ports": junk}).startswith("unknown: "), junk
    for group in ("answers", "probes"):
        for fact in entry["evidence"][group]:
            for junk in (None, 0, 1, "true", [True]):  # a truthy non-bool proves nothing
                others = [f for f in entry["evidence"][group] if f is not fact]
                odd = _with(entry, **{group: [*others, {**fact, "plain": junk}]})
                assert _verdict(odd).startswith("unknown: "), (group, junk)


STATIC_ROWS: list[tuple[str, str, dict[str, Any], tuple[Endpoint, ...]]] = [
    ("page", FILES, E_STATIC, (PAGE,)),
    ("page-htm", FILES, E_STATIC, (_ep(f"{A}/a.htm"),)),
    ("assets-only", FILES, E_STATIC, (_ep(f"{A}/"), _ep(f"{A}/style.css"))),
    ("page-error", FILES, E_STATIC, (_ep(f"{A}/about.html", status=500),)),
    ("app-tech", FILES, {**E_STATIC, "tech": ["Express"]}, (PAGE,)),
    ("not-plain-and-partial", FILES,
     _with(E_STATIC, answers=[_fact(plain=False)], partial=True), (PAGE,)),
    ("not-crawled", "unknown: not-crawled", _with(E_STATIC, crawled=False), (PAGE,)),
    ("crawled-not-a-boolean", "unknown: not-crawled", _with(E_STATIC, crawled=1), (PAGE,)),
    *[(name, "unknown: no-surface-seen", entry, eps) for name, entry, eps in (
        ("206", _with(E_STATIC, answers=[_fact("/", 206)]), (PAGE,)),
        ("second-answer-500", _with(E_STATIC, answers=[_fact(), _fact("/", 500, port=80)]),
         (PAGE,)),
        ("head", E_STATIC, (dataclasses.replace(PAGE, method="HEAD"),)),
        ("asset-query", E_STATIC, (PAGE, _ep(f"{A}/style.css?v=1"))),
        ("js", E_STATIC, (PAGE, _ep(f"{A}/app.js"))),
        ("mjs", E_STATIC, (PAGE, _ep(f"{A}/app.mjs"))),
        ("map", E_STATIC, (PAGE, _ep(f"{A}/app.js.map"))),
        ("extensionless", E_STATIC, (PAGE, _ep(f"{A}/dashboard"))),
        ("unreadable", E_STATIC, (PAGE, dataclasses.replace(PAGE, method=7))))],
]


@pytest.mark.parametrize(("want", "entry", "eps"),
                         [pytest.param(w, e, p, id=n) for n, w, e, p in STATIC_ROWS])
def test_i877_a_static_host_is_never_skip(
        want: str, entry: dict[str, Any], eps: tuple[Endpoint, ...]) -> None:
    assert _verdict(entry, *eps) == want


# === I878 waf-wall ============================================================================

def test_i878_only_a_plain_403_is_a_wall() -> None:
    for status in (401, 404, 410, 429, 500, 503, None):
        probes = [*DENIED, _fact("/y", status)]
        assert _verdict(_with(E_WALL, probes=probes)) == "unknown: forbidden", status
        if status is not None:
            whole = _with(E_WALL, answers=[_fact("/", status)],
                          probes=[_fact(p, status) for p in PATHS])
            assert _verdict(whole) == f"unknown: http-{status}"
    rogue = _with(E_WALL, probes=[*DENIED, _fact("/y", 403, plain=False)])
    assert _verdict(rogue) == "unknown: forbidden"
    mixed = _with(E_WALL, answers=[_fact("/", 403), _fact("/", 404, port=80)])
    assert _verdict(mixed) == "unknown: http-403"


def test_i878_wall_evidence_is_the_answers_recon_already_got(tmp_path: Path) -> None:
    run = _run(tmp_path, WALL, site=_wall)
    probes = run.evidence()["probes"]
    assert [p["path"] for p in probes] == sorted(["/favicon.ico", *SPEC_CANDIDATE_PATHS])
    assert probes[0] == {"path": "/api-docs", "port": 443, "status": 403, "redirect": None,
                         "plain": True}
    assert len(run.seen) == len(probes)  # every recorded probe is a request already sent


# === I879 redirect-only =======================================================================

@pytest.mark.parametrize(("location", "want"), [
    (AWAY, "cross-host"), ("https://www.other.test/docs/", "cross-host"),
    ("https://a.example:8443/", "upgrade"), ("http://A.EXAMPLE/", "upgrade"),
    ("https://a.example/", "same-host"), ("/home", "same-host"),
    ("http://a.example/home", "same-host"),
    ("https://idp.other.test/x?client_id=1", "login"), ("https://login.other.test/", "login"),
    ("https://www.other.test/signin", "login"),
    (None, "unusable"), ("", "unusable"), (7, "unusable"), (["x"], "unusable"),
    ("javascript:x", "unusable"), ("https://www.other.test/" + "p" * 600, "unusable"),
])
def test_i879_redirect_class(location: object, want: str) -> None:
    assert want in REDIRECT_CLASSES
    for status in (301, 302, 303, 307, 308):
        assert redirect_class(status, location, f"{A}/") == want
    for other in (None, 200, 300, 304, 403):
        assert redirect_class(other, location, f"{A}/") is None


def test_i879_an_unknown_redirect_class_is_unusable() -> None:
    for junk in ("zz_unknown", 7, [], {}):
        odd = _with(E_AWAY, answers=[_fact("/", 301, junk)])  # type: ignore[arg-type]
        assert _verdict(odd) == "unknown: redirect", junk


def test_i879_no_location_nor_query_value_is_persisted(tmp_path: Path) -> None:
    run = _run(tmp_path, [_redir(A, 302, "https://idp.other.test/x?state=S3CRET")],
               site=_to("https://idp.other.test/x?state=S3CRET"))
    assert "S3CRET" not in json.dumps(run.evidence()) and "idp" not in json.dumps(run.evidence())
    assert "S3CRET" not in run.text


def test_i879_an_upgrade_needs_its_target_origin_to_have_answered(tmp_path: Path) -> None:
    both = _run(tmp_path / "b", [UPGRADE, _rec(A)])
    assert [a["redirect"] for a in both.evidence()["answers"]] == ["upgrade", None]
    alone = _run(tmp_path / "a", [UPGRADE])
    assert [a["redirect"] for a in alone.evidence()["answers"]] == ["same-host"]


# === I880 static / crawled ====================================================================

class _Refusing(Scripted):
    """katana answers like a refused launch (126) or an expired one, whatever it would print."""

    result = CommandResult(present=True, returncode=126, stdout="", stderr="refused [x]")

    def run(self, argv: list[str], **kw: Any) -> CommandResult:
        out = super().run(argv, **kw)
        return self.result if argv[0] == "katana" else out


class _Expired(_Refusing):
    result = CommandResult(present=True, returncode=1, stdout="", stderr="", timed_out=True)


@pytest.mark.parametrize(("name", "want", "kw"), [
    ("links", True, dict(katana=STATIC)),
    ("only-an-out-of-scope-link", False, dict(katana={A: f"{A}/\nhttps://elsewhere.test/\n"})),
    ("absent", False, dict(katana=STATIC, present=frozenset({"httpx"}))),
    ("mute", False, {}),
    ("echo", False, dict(katana={A: f"{A}\n"})),
    ("echo-with-slash", False, dict(katana={A: f"{A}/\n{A}\n{A}:443/\n"})),
    ("crawl-off", False, dict(katana=STATIC, crawl=False)),
    ("refused", False, dict(katana=STATIC, runner="refused")),
    ("expired", False, dict(katana=STATIC, runner="expired")),
], ids=lambda v: v if isinstance(v, str) else "")
def test_i880_crawled_needs_more_than_a_launch(
        tmp_path: Path, name: str, want: bool, kw: dict[str, Any]) -> None:
    runners: dict[str, Callable[[], Scripted]] = {"refused": _Refusing, "expired": _Expired}
    made = runners[kw["runner"]]() if "runner" in kw else None
    run = _run(tmp_path, OK, **{**kw, "runner": made})
    assert run.evidence()["crawled"] is want
    assert run.verdicts()[H] == (FILES if want else "unknown: not-crawled")


def test_i880_a_host_beyond_the_crawl_cap_is_not_crawled(tmp_path: Path) -> None:
    hosts = [f"h{i:02d}.x.example" for i in range(30)]
    run = _run(tmp_path, [_rec(f"https://{h}", 200, title=h, content_length=9) for h in hosts],
               assets=("*.x.example",), subs=hosts,
               katana={f"https://{h}": f"https://{h}/about.html\n" for h in hosts})
    got = run.verdicts()
    assert [got[h] for h in hosts] == [FILES] * 25 + ["unknown: not-crawled"] * 5


def test_i880_a_silent_host_is_not_crawled(tmp_path: Path) -> None:
    run = _run(tmp_path, [], katana={f"{A}/": STATIC[A]})
    assert run.evidence()["answers"] == [] and run.evidence()["crawled"] is False


def test_i880_every_answering_url_must_have_been_crawled(tmp_path: Path) -> None:
    both = [_rec(A), _rec(f"http://{H}")]
    half = _run(tmp_path / "h", both, katana=STATIC)
    assert half.evidence()["crawled"] is False
    assert half.verdicts()[H] == "unknown: not-crawled"
    full = _run(tmp_path / "f", both,
                katana={**STATIC, f"http://{H}": f"http://{H}/about.html\n"})
    assert full.verdicts()[H] == FILES


# === I881 surface first, the score reused =====================================================

@pytest.mark.parametrize(("ep", "want"), [
    (_ep(f"{A}/x", "q"), {"params"}), (_ep(f"{A}/x/7", "id", where="path"), {"params"}),
    (_ep(f"{A}/x?q=1"), {"params"}), (_ep(f"{A}/x", "q", where="form"), {"forms"}),
    (_ep(f"{A}/x", params=[{"name": "q", "in": "query", "source": "form"}]), {"params", "forms"}),
    (_ep(f"{A}/x", "q", where="body", method="POST"), {"api"}),
    (_ep(f"{A}/x", params=[{"name": "q", "in": "query", "source": "openapi"}]),
     {"params", "api"}),
    (_ep(f"{A}/api/x"), {"api"}), (_ep(f"{A}/v2/x"), {"api"}),
    (_ep(f"{A}/api/x", status=403), set()), (_ep(f"{A}/api/x", status=404), set()),
    (_ep(f"{A}/x", status=403, content_type="application/json"), {"api"}),
    (_ep(f"{A}/x", status=401), {"auth"}), (_ep(f"{A}/login"), {"auth"}),
    (_ep(f"{A}/login", status=403), set()), (_ep(f"{A}/x", method="PUT"), {"write"}),
    (_ep(f"{A}/x", "q", where="form", method="POST"), {"forms"}),
    (_ep(f"{A}/app.css?v=3"), set()), (_ep(f"{A}/token.js"), set()),
    (_ep(f"{A}/up.txt", method="PUT"), {"write"}),
    (_ep(f"{A}/x", auth=True, status=403), set()), (_ep(f"{A}/x", auth=True), set()),
])
def test_i881_surface_kinds(ep: Endpoint, want: set[str]) -> None:
    assert surface_kinds(ep) == want
    assert want <= set(KINDS)


def test_i881_any_ledger_surface_beats_skip_and_dup() -> None:
    param = _ep(f"{A}/i.php?id=1", "id")
    for entry in (E_WALL, E_AWAY, E_STATIC, _entry(clone_of="r.example")):
        assert _triage(entry, _entry("r.example"), eps=[param])[0].verdict == "surface: params"
    everything = [param, _ep(f"{A}/f", "q", where="form"), _ep(f"{A}/api/x"), _ep(f"{A}/login"),
                  _ep(f"{A}/w", method="DELETE")]
    assert _verdict(E_WALL, *everything) == "surface: params,forms,api,auth,write"
    assert _verdict(_with(E_STATIC, openapi=True), PAGE) == "surface: api"


def test_i881_a_wall_recorded_as_auth_is_still_a_wall() -> None:
    root = _ep(f"{A}/", status=403, auth=True, source="recon")  # what recon persists for a 403
    assert _verdict(E_WALL, root) == "skip: waf-wall"


def test_i881_dup_of_needs_the_same_real_page() -> None:
    rep, dup = _entry("r.example"), _entry(clone_of="R.example")
    assert _triage(dup, rep)[1].verdict == "dup-of r.example"
    for key, value in (("status", 403), ("title", ""), ("title", " "), ("content_length", 0),
                       ("content_length", None)):  # the same on BOTH: not a real page
        assert not _triage({**dup, key: value}, {**rep, key: value})[0].verdict.startswith("dup")
    for key, value in (("status", 201), ("title", "u"), ("content_length", 6), ("tech", []),
                       ("favicon_hash", "1"), ("content_type", "text/plain")):
        assert {r.tier for r in _triage({**dup, key: value}, rep)} == {"unknown"}, key
    assert _verdict(_entry(clone_of=H)) == "unknown: not-crawled"          # itself
    assert _verdict(_entry(clone_of="gone.example")) == "unknown: not-crawled"  # not listed


def test_i881_the_score_is_the_only_order_inside_a_group() -> None:
    names = ("low.example", "b.example", "a.example", "top.example")
    eps = [_ep(f"https://{h}/x?q=1", "q") for h in names]
    eps += [_ep("https://top.example/login"), _ep("https://top.example/x/7", "id", where="path")]
    entries = [_entry(h, status=None if h == "low.example" else 200) for h in names]
    doc = {"schema": SCHEMA, "assets": entries}
    rows = _triage(*entries, eps=eps)
    assert [r.host for r in rows] == ["top.example", "a.example", "b.example", "low.example"]
    assert [(r.host, r.score, r.priority) for r in rows] == [
        (s.host, s.score, s.priority) for s in score_assets(doc, eps)]
    clones = _triage(_entry(clone_of="r.example"), _entry("r.example"),
                     eps=[_ep(f"{A}/x?q=1", "q")])
    assert clones[0].host == H and clones[0].score > 0 and clones[0].priority != "clone"


def test_i881_tiers_then_unknown_order() -> None:
    names = ["login-redirect", "not-crawled", "no-surface-seen", "redirect", "only-files-seen",
             "forbidden", "http-", "no-status", "no-response"]
    assert list(UNKNOWN_ORDER) == names
    away, login = _fact("/", 301, "same-host"), _fact("/", 302, "login")
    facts: list[tuple[list[dict[str, Any]], bool]] = [
        ([], False), ([_fact("/", None)], False), ([_fact("/", 503)], False),
        ([_fact("/", 403)], False), ([_fact()], True), ([away], False), ([_fact()], True),
        ([_fact()], False), ([login], False)]
    entries = [_with(_entry(f"h{i}.example", tech=["PHP"]), answers=answers, crawled=crawled)
               for i, (answers, crawled) in enumerate(facts)]
    rows = _triage({**E_WALL, "host": "0.example"}, *entries,
                   _entry("1.example", clone_of="r.example", title="real"),
                   _entry("r.example", title="real"),
                   eps=[_ep("https://r.example/x?q=1", "q"), _ep("https://h6.example/dashboard")])
    assert [r.tier for r in rows] == ["surface", *["unknown"] * 9, "dup-of", "skip"]
    assert [r.verdict for r in rows[1:10]] == [f"unknown: {n}" for n in (
        "login-redirect", "not-crawled", "no-surface-seen", "redirect", "only-files-seen",
        "forbidden", "http-503", "no-status", "no-response")]


# === git helpers ==============================================================================

def _git(*argv: str) -> bytes:
    done = subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60, check=False)
    assert done.returncode == 0, (argv, done.stderr)
    return done.stdout


def _need_base() -> None:
    try:
        probe = subprocess.run(["git", "cat-file", "-e", f"{BH65_BASE}^{{commit}}"], cwd=REPO,
                               capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        pytest.skip("git unavailable")
    if probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BH65_BASE} is absent")


def _show(rel: str) -> str:
    return _git("show", f"{BH65_BASE}:{rel}").decode("utf-8")


def _base_pipeline(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    """``recon_pipeline.py`` of d0eb847 executed in a THROWAWAY module (I705 pattern)."""
    _need_base()
    name = "bughunter.orchestrator._bh65_base_recon_pipeline"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.orchestrator"
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(PIPELINE), name, "exec"), module.__dict__)
    assert not hasattr(module, "splice_triage_section")  # really the old one
    return module


# === I882 the scan is the one of d0eb847 ======================================================

@dataclass
class Scan:
    """Everything the scan did (compared), and the two views it wrote (I885)."""

    facts: dict[str, Any]
    views: dict[str, bytes] = field(default_factory=dict)


def _fixed_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    counter = itertools.count(1)
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=next(counter) << 96))


def _scan(root: Path, runner: Scripted, icons: Icons, report: Any, memory: Memory) -> Scan:
    r = str(root)
    return Scan({
        "launches": [([a.replace(r, "<ROOT>") for a in c.argv], c.stdin, c.words)
                     for c in runner.calls],
        "requests": list(icons.seen),
        "steps": [(s.tool, s.ran, s.note.replace(r, "<ROOT>")) for s in report.steps],
        "oos_drops": report.oos_drops,
        "endpoints.jsonl": memory.endpoints_path.read_bytes(),
    }, {n: (root / "ws" / n).read_bytes() for n in ("assets.json", "recon.md")})


def _gate_world(root: Path, monkeypatch: pytest.MonkeyPatch, pipeline: Callable[..., Any]) -> Scan:
    """The world of ``test_recon_orchestration`` through ``pipeline``."""
    root.mkdir()
    _fixed_ids(monkeypatch)
    monkeypatch.setattr("test_recon_orchestration.run_recon_pipeline", pipeline)
    monkeypatch.setattr("test_recon_orchestration.Memory",
                        lambda path: Memory(path, clock=lambda: CLOCK))
    world: World = _run_world(root, monkeypatch)
    return _scan(root, world.runner, world.icons, world.report, world.memory)


def _sixty(root: Path, monkeypatch: pytest.MonkeyPatch, pipeline: Callable[..., Any],
           crawl: bool) -> Scan:
    root.mkdir()
    _fixed_ids(monkeypatch)
    hosts = [f"h{i:02d}.x.example" for i in range(60)]
    records = []
    for i, host in enumerate(hosts):
        kw: dict[str, Any] = {"title": f"T{i % 7}", "content_length": i % 5 + 1}
        url, kind = f"https://{host}", i % 5
        records.append(_redir(url, 301, AWAY, **kw) if kind == 2 else
                       _redir(url, 302, f"/n{i}", **kw) if kind == 4 else
                       _rec(url, {0: 200, 1: 403, 3: 500}[kind], **kw))
    runner = Scripted(
        subfinder="".join(json.dumps({"host": h, "input": "x.example"}) + "\n" for h in hosts),
        httpx=["\n".join(records) + "\n"], gau="https://h01.x.example/old?z=1\n",
        katana={f"https://{h}": f"https://{h}/p?id=1\nhttps://{h}/a.js\n" for h in hosts},
        ffuf={f"https://{h}/FUZZ": _ffuf_report({"url": f"https://{h}/adm", "status": 403})
              for h in hosts})
    runner.present -= {"nuclei"}
    scope = _scope(["*.x.example"])
    guard = _guard(scope)
    answers: dict[str, Callable[[], httpx.Response]] = {}
    for host in hosts:
        answers[f"https://{host}/a.js"] = lambda: httpx.Response(200, text='fetch("/api/q?x=1")')
        answers[f"https://{host}/swagger.json"] = lambda: httpx.Response(403, html="no")
    icons = Icons(answers)
    memory = Memory(root / "state", clock=lambda: CLOCK)
    report = pipeline(scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner,
                      http=icons.client(guard), views_dir=root / "ws", crawl=crawl)
    return _scan(root, runner, icons, report, memory)


def _strip_bh65(views: Mapping[str, bytes]) -> dict[str, bytes]:
    """The two views minus EXACTLY the ``evidence`` keys and the ``## Surface triage`` section."""
    inv = json.loads(views["assets.json"])
    for asset in inv["assets"]:
        del asset["evidence"]
    head, title, rest = views["recon.md"].partition(b"## Surface triage\n")
    assert title
    return {"assets.json": (json.dumps(inv, sort_keys=True, indent=2, ensure_ascii=True)
                            + "\n").encode("ascii"),
            "recon.md": head + rest[rest.index(b"## Phase 0\n"):]}


def test_i882_i885_gate_world_equals_d0eb847(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_pipeline(monkeypatch)
    now = _gate_world(tmp_path / "n", monkeypatch, run_recon_pipeline)
    old = _gate_world(tmp_path / "o", monkeypatch, base.run_recon_pipeline)
    assert now.facts == old.facts
    assert len(now.facts["launches"]) > 10 and now.facts["requests"]  # never an empty comparison
    assert _strip_bh65(now.views) == old.views and now.views != old.views


@pytest.mark.parametrize("crawl", [True, False])
def test_i882_i885_sixty_hosts_equal_d0eb847(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, crawl: bool) -> None:
    base = _base_pipeline(monkeypatch)
    now = _sixty(tmp_path / "n", monkeypatch, run_recon_pipeline, crawl)
    old = _sixty(tmp_path / "o", monkeypatch, base.run_recon_pipeline, crawl)
    assert now.facts == old.facts
    assert len(now.facts["requests"]) >= 25
    assert _strip_bh65(now.views) == old.views and now.views != old.views


class _FakeHttp:
    def __init__(self, act: Callable[[str], Any]) -> None:
        self.act = act
        self.calls: list[tuple[Any, ...]] = []

    def get(self, *args: Any, **kw: Any) -> Any:
        self.calls.append((args, kw))
        return self.act(args[0])


def test_i882_probe_log_relays_everything_and_cannot_raise() -> None:
    def _raise(exc: BaseException) -> Callable[[str], Any]:
        def act(_: str) -> Any:
            raise exc
        return act

    for exc in (Halt("KILL_SWITCH"), RuntimeError("x"), httpx.ConnectError("refused")):
        fake = _FakeHttp(_raise(exc))
        log = rp._ProbeLog(fake)  # type: ignore[arg-type]
        with pytest.raises(type(exc)) as caught:
            log.get(f"{A}/x", "ACTIVE_SCANNING")
        assert caught.value is exc  # asked, never answered: kept, and no proof of anything
        assert log.seen == [(f"{A}/x", _fact("/x", None, plain=False))]
    for answer in (object(), None, types.SimpleNamespace(status=200),
                   types.SimpleNamespace(status=200, headers=None, location=None),
                   types.SimpleNamespace(status="x", headers={1: 2}, location=3)):
        fake = _FakeHttp(lambda _, a=answer: a)  # type: ignore[misc]
        log = rp._ProbeLog(fake)  # type: ignore[arg-type]
        assert log.get(f"{A}/x", "ACTIVE_SCANNING") is answer
        assert fake.calls == [((f"{A}/x", "ACTIVE_SCANNING"), {})]
    real = types.SimpleNamespace(status=403, headers={"Content-Type": "Text/HTML; charset=UTF-8"},
                                 location=None, body=b"", reason="Forbidden")
    log = rp._ProbeLog(_FakeHttp(lambda _: real))  # type: ignore[arg-type]
    for _ in range(2):  # one fact per request, none overwrites another
        log.get(f"{A}/favicon.ico", "ACTIVE_SCANNING")
    assert log.seen == [(f"{A}/favicon.ico", _fact("/favicon.ico", 403))] * 2


def test_i882_a_halt_still_stops_the_pipeline(tmp_path: Path) -> None:
    scope = _scope([H])

    def halt(_: str) -> Any:
        raise Halt("KILL_SWITCH")

    with pytest.raises(Halt):
        run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                           memory=Memory(tmp_path / "state"),
                           runner=Scripted(httpx=[_rec(A) + "\n"]),
                           http=_FakeHttp(halt), views_dir=tmp_path / "ws")  # type: ignore[arg-type]


# === I883 rendering ===========================================================================

def test_i883_three_hundred_hosts_each_once_with_exact_counts(tmp_path: Path) -> None:
    hosts = [f"h{i:03d}.x.example" for i in range(300)]
    records = []
    for i, host in enumerate(hosts):
        url = f"https://{host}"
        if i % 4 == 0:
            records.append(_rec(url, 200, **SAME))
        elif i % 4 == 1:
            records.append(_rec(url, 403, title="Denied", content_length=9))
        elif i % 4 == 2:
            records.append(_redir(url, 301, AWAY))
    run = _run(tmp_path, records, assets=("*.x.example",), subs=hosts, site=_to(AWAY),
               seed=[_ep("https://h007.x.example/x?q=1", "q")])
    shown = _md_verdicts(run.text)
    assert sorted(shown) == hosts and shown == run.verdicts()
    tiers = Counter(r.tier for r in run.rows())
    lines = _section(run.text)
    assert lines[0] == "- hosts: 300 (" + ", ".join(f"{t} {tiers[t]}" for t in TIERS) + ")"
    assert lines[1] == LEGEND
    assert min(tiers[t] for t in TIERS) >= 1  # the four tiers are exercised
    assert "more)" not in "\n".join(lines)    # nothing truncated


def test_i883_position_tiers_and_escaping() -> None:
    assert rp._MD_TRIAGE_TIERS == TIERS == ("surface", "unknown", "dup-of", "skip")
    hostile = "a|b\r\n## Parameters\n.example"
    entries = [_entry(hostile), _entry(H, clone_of=hostile), _entry("s.example")]
    rows = _triage(*entries, eps=[_ep("https://s.example/x?q=1", "q")])
    text = render_recon_md({"schema": SCHEMA, "assets": entries}, [], [], rows)
    lines = text.split("\n")
    assert lines[2:5] == ["# Recon", "", "## Surface triage"]
    assert lines.count("## Parameters") == lines.count("## Surface triage") == 1
    section = _section(text)
    assert len(section) == 5 and all(ln.startswith("- ") for ln in section)
    shown = _section(render_recon_md({}, [], [], [HostTriage("a|b\nc", "surface", "surface: x|y",
                                                             1, "P2")]))
    assert shown[2:] == ["- a\\|bc: surface: x\\|y (P2, score 1)"]
    clean = "a\\|b## parameters.example"  # on one line, lowercased like every host
    assert "\r" not in text and section[3] == f"- unknown: not-crawled (1): {clean}"
    assert section[4] == f"- dup-of {clean} (1): {H}"
    assert _section(render_recon_md({}, [], [], [])) == [
        "- hosts: 0 (surface 0, unknown 0, dup-of 0, skip 0)", LEGEND]


def test_i883_an_unscoped_ip_is_not_triaged_and_a_ledger_only_host_is(tmp_path: Path) -> None:
    stray = _entry("203.0.113.77", fmt="")
    rows = _triage(stray, _entry(), eps=[_ep("https://only.example/x")])
    assert [r.host for r in rows] == [H, "only.example"]
    assert rows[1].verdict == "unknown: no-response"
    seen = _triage(stray, eps=[_ep("https://203.0.113.77/x?q=1", "q")])
    assert [r.verdict for r in seen] == ["surface: params"]
    run = _run(tmp_path, [_rec(A, 200)], assets=(H, "*.x.example"),
               gau="https://old.x.example/i.php?id=1\n")
    assert _md_verdicts(run.text) == {H: "unknown: not-crawled", "old.x.example": "surface: params"}


# === I884 freshness after an import ===========================================================

def test_i884_a_skip_then_an_import_becomes_surface(tmp_path: Path) -> None:
    run = _run(tmp_path, WALL, site=_wall)
    assert _md_verdicts(run.text) == {H: "skip: waf-wall"}
    run.memory.add_endpoint(_ep(f"{A}/x?q=1", "q"))
    eps = run.memory.endpoints()
    assert refresh_parameters_view(run.views, eps, run.memory, _guard(_scope([H]))) is True
    now = (run.views / "recon.md").read_text("utf-8")
    assert now == render_recon_md(run.inv, [], eps, triage_hosts(run.inv, eps))
    assert _md_verdicts(now) == {H: "surface: params"} and "skip: waf-wall" not in now
    assert (run.views / "assets.json").read_text("ascii") == json.dumps(
        run.inv, sort_keys=True, indent=2, ensure_ascii=True) + "\n"  # read, never rewritten


def test_i884_the_parameters_come_from_q_and_the_triage_from_the_ledger(tmp_path: Path) -> None:
    run = _run(tmp_path, WALL, site=_wall,
               seed=[_ep(f"{A}/ping", "ip", where="form", method="POST", source="cmdi_config")])
    assert _md_verdicts(run.text) == {H: "surface: forms"}
    run.memory.add_endpoint(_ep(f"{A}/", source="recon", status=403))
    whole = run.memory.endpoints()
    merged = [ep for ep in whole if ep.source in MERGE_SOURCES]
    assert len(merged) < len(whole)
    assert refresh_parameters_view(run.views, merged, run.memory, _guard(_scope([H]))) is True
    now = (run.views / "recon.md").read_text("utf-8")
    assert now == render_recon_md(run.inv, [], merged, triage_hosts(run.inv, whole))
    assert _md_verdicts(now) == {H: "surface: forms"}  # not the skip the merged list would give


def test_i884_a_call_without_memory_or_guard_is_stale(tmp_path: Path) -> None:
    guard = _guard(_scope([H]))
    for i in range(3):
        run = _run(tmp_path / str(i), WALL, site=_wall)
        args: list[Any] = [[], [None, guard], [run.memory, None]][i]
        assert refresh_parameters_view(run.views, run.memory.endpoints(), *args) is True
        assert _section((run.views / "recon.md").read_text("utf-8")) == [STALE]


@pytest.mark.parametrize("damage", [
    None, b"", b"{", b"\xff\xfe", b"[]", b'{"schema": "x", "assets": []}', b"[" * 200_000])
def test_i884_an_unusable_inventory_leaves_the_stale_line(
        tmp_path: Path, damage: bytes | None) -> None:
    run = _run(tmp_path, WALL, site=_wall)
    path = run.views / "assets.json"
    path.unlink()
    if damage is not None:
        path.write_bytes(damage)
    assert refresh_parameters_view(
        run.views, run.memory.endpoints(), run.memory, _guard(_scope([H]))) is True
    now = (run.views / "recon.md").read_text("utf-8")
    assert _section(now) == [STALE]
    assert "skip: " not in now
    head, _, rest = now.partition("## Surface triage\n")
    old_head, _, old_rest = run.text.partition("## Surface triage\n")
    assert head == old_head and rest[rest.index("## Phase 0"):] == old_rest[
        old_rest.index("## Phase 0"):]


def test_i884_a_view_without_the_section_does_not_get_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _run(tmp_path, WALL, site=_wall)
    eps = [*run.memory.endpoints(), _ep(f"{A}/x?q=1", "q")]
    old_view = render_recon_md(run.inv, [], run.memory.endpoints())
    path = run.views / "recon.md"
    path.write_text(old_view, "utf-8")
    assert splice_triage_section(old_view, []) is None
    assert refresh_parameters_view(run.views, eps, run.memory, _guard(_scope([H]))) is True
    now = path.read_bytes()
    assert b"## Surface triage" not in now and now != old_view.encode("utf-8")
    path.write_text(old_view, "utf-8")
    assert _base_pipeline(monkeypatch).refresh_parameters_view(run.views, eps) is True
    assert path.read_bytes() == now


# === I885 backwards compatible ================================================================

def test_i885_render_without_triage_is_d0eb847_and_the_splice_contract_holds(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_pipeline(monkeypatch)
    root = tmp_path / "w"
    root.mkdir()
    world = _run_world(root, monkeypatch)
    inv, eps = world.inventory(), world.memory.endpoints()
    more = [*eps, _ep("https://a.ex.com/x?q=1", "q")]
    cands = ["a.ex.com/orders/{id}"]
    assert render_recon_md(inv, cands, eps) == base.render_recon_md(inv, cands, eps)
    old_inv = {**inv, "assets": [{k: v for k, v in a.items() if k != "evidence"}
                                 for a in inv["assets"]]}
    assert render_recon_md(old_inv, cands, eps) == render_recon_md(inv, cands, eps)
    first, second = triage_hosts(inv, eps), triage_hosts(inv, more)
    assert first is not None and second is not None and first != second
    for tri in (None, first):
        assert splice_parameters_section(render_recon_md(inv, cands, eps, tri), more) == (
            render_recon_md(inv, cands, more, tri))
    assert splice_triage_section(render_recon_md(inv, cands, eps, first), second) == (
        render_recon_md(inv, cands, eps, second))


def _changed(old: Any, new: Any, path: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    """The paths at which two JSON documents differ (an added / removed key included)."""
    if isinstance(old, dict) and isinstance(new, dict):
        return [p for k in sorted({*old, *new}) for p in (
            _changed(old[k], new[k], (*path, k)) if k in old and k in new else [(*path, k)])]
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        return [p for i, (a, b) in enumerate(zip(old, new, strict=True))
                for p in _changed(a, b, (*path, str(i)))]
    return [] if old == new else [path]


@pytest.mark.parametrize("rel", GOLDENS)
def test_i885_the_goldens_moved_only_by_the_two_views(rel: str) -> None:
    _need_base()  # BH33 (PLAN §BH33.6): the committed BH65 range, never the working tree
    after = _git("show", f"{BH65_HEAD}:{rel}").decode("utf-8")
    moved = _changed(json.loads(_show(rel)), json.loads(after))
    files = [next((p for p in path if p.endswith(("/assets.json", "/recon.md"))), None)
             for path in moved]
    assert len(moved) >= 2 and None not in files, moved


# === I886 general =============================================================================

def _bh65_block() -> str:
    text = (REPO / SCORING).read_text("utf-8")
    return text[text.index("# --- BH65 (PLAN §BH65.3)"):]


def test_i886_no_host_domain_or_target_in_the_block() -> None:
    block = _bh65_block()
    literals = [n.value for n in ast.walk(ast.parse(block))
                if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    assert len(literals) > 50
    domain = re.compile(r"\b[a-z0-9-]+\.(?:com|org|net|io|ca|fr|gov|gouv|edu|dev|app|test|example)"
                        r"\b", re.IGNORECASE)
    for text in literals:
        assert not domain.search(text), text
        assert "://" not in text, text
    for word in ("okta", "auth0", "keycloak", "azure", "microsoftonline", "google", "gouv", "ywh",
                 "quebec", "qc."):
        assert word not in block.lower(), word


def test_i886_renaming_every_host_changes_no_verdict(tmp_path: Path) -> None:
    hosts = [f"h{i}.x.example" for i in range(8)]
    records = [_rec(f"https://{hosts[0]}", 200, **SAME), _rec(f"https://{hosts[1]}", 200, **SAME),
               _rec(f"https://{hosts[2]}", 403), _redir(f"https://{hosts[3]}", 301, AWAY),
               _rec(f"https://{hosts[4]}", 401), _rec(f"https://{hosts[5]}", 200, title="S"),
               _rec(f"https://{hosts[6]}", 503)]
    run = _run(tmp_path, records, assets=("*.x.example",), subs=hosts, site=_wall,
               katana={f"https://{hosts[5]}": f"https://{hosts[5]}/about.html\n"},
               seed=[_ep(f"https://{hosts[6]}/x?q=1", "q")])
    new = {h: f"z{9 - i}-renamed.corp.test" for i, h in enumerate(hosts)}
    assert not any(w in n for w in AUTH_WORDS for n in new.values())

    def rename(text: str) -> str:
        for old, name in new.items():
            text = text.replace(old, name)
        return text

    inv = json.loads(rename(json.dumps(run.inv)))
    eps = [Endpoint.from_record(json.loads(rename(json.dumps(e.to_record()))))
           for e in run.memory.endpoints()]
    before, after = run.rows(), triage_hosts(inv, eps)
    assert after is not None
    assert {(new[r.host], r.tier, rename(r.verdict), r.score) for r in before} == {
        (r.host, r.tier, r.verdict, r.score) for r in after}
    assert {r.tier for r in before} == set(TIERS)


# === I887 perimeter ===========================================================================

def _definitions(source: str) -> dict[str, str]:
    """name -> AST dump of every module-level statement of ``source`` that binds a name."""
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            out[node.name] = ast.dump(node)
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            target = node.target if isinstance(node, ast.AnnAssign) else node.targets[0]
            out[ast.unparse(target)] = ast.dump(node)
    return out


def test_i887_src_diff_is_the_four_declared_files() -> None:
    # BH58 (PLAN §BH65.5 I887): bounded to the committed range BH65_BASE..BH65_HEAD, not the
    # working tree, so a later stacked tranche's own src change is out of range.
    _need_base()
    changed = _git("diff", "--name-only", BH65_BASE, BH65_HEAD, "--", "src").decode("utf-8").split()
    assert changed == [CLI, IMPORTER, SCORING, PIPELINE]
    assert _git("diff", "--numstat", BH65_BASE, BH65_HEAD, "--", CLI).split()[:2] == [b"6", b"8"]
    assert not _git("ls-files", "--others", "--exclude-standard", "--", "src").strip()


def test_i887_scoring_only_gained_definitions() -> None:
    _need_base()
    base = _definitions(_show(SCORING))
    now = _definitions((REPO / SCORING).read_text("utf-8"))
    assert {k: now.get(k) for k in base} == base
    assert "score_assets" in base and "triage_hosts" in set(now) - set(base)


def test_i887_no_module_level_notebook_import() -> None:
    tree = ast.parse((REPO / PIPELINE).read_text("utf-8"))
    for node in tree.body:  # an `if TYPE_CHECKING:` block is not executed: not a module import
        if isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("bughunter.notebook")
        elif isinstance(node, ast.Import):
            assert not any(a.name.startswith("bughunter.notebook") for a in node.names)
    done = subprocess.run(
        [sys.executable, "-c", "import sys, bughunter.orchestrator.recon_pipeline as r; "
         "print('bughunter.notebook' in sys.modules, r.__file__)"],
        capture_output=True, text=True, timeout=60, check=False, cwd=REPO,
        env={"PYTHONPATH": str(REPO / "src")})
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("False ") and str(REPO) in done.stdout


# === I888 everything the ledger knows is explained ============================================

@pytest.mark.parametrize("entry", SKIPS)
def test_i888_one_unexplained_endpoint_forbids_skip(entry: dict[str, Any]) -> None:
    status = entry["status"]
    root = _ep(f"{A}/", source="recon")
    for known in (root, dataclasses.replace(root, status=status, content_type="text/html"),
                  dataclasses.replace(root, status=status, auth=status == 403),
                  dataclasses.replace(root, url=A), dataclasses.replace(root, url=f"{A}:443/")):
        assert _verdict(entry, known).startswith("skip: "), known
    odd: list[dict[str, Any]] = [
        *[{"url": u, "path": urlsplit(u).path or "/"} for u in (
            f"{A}:8443/", f"http://{H}:8080/", f"http://{H}/", f"{A}:8443/favicon.ico",
            f"{A}/other", f"ftp://{H}/", "")],
        *[{"url": u} for u in (f"{A}/?", f"{A}/#x", f"https://u@{H}/",
                               f"{A}:abc/", f"{A}/other", "https://b.example/")],
        {"path": "/other"},
        *[{"source": x} for x in ("burp", "emit_finding", "id_map", "cmdi_config", "zz_unknown",
                                  "", None)],
        *[{"params": [{"name": "n", "in": x}]} for x in ("header", "cookie", "zz_unknown", None)],
        *[{"params": x} for x in (None, "x", {"a": 1})],
        *[{"auth": True, "status": x} for x in (None, 200, 301, 302, 304)],
        {"auth": 1, "status": status if status != 403 else None},
        {"tested_for": ["sqli"]}, {"notes": BURP_SEEN}, {"notes": "zz_unknown"},
        *[{"method": x} for x in ("HEAD", "OPTIONS", "ZZ", "get", 7, None)],
        *[{"content_type": x} for x in ("application/xml", "text/plain", "zz_unknown", None)],
        *[{"status": x} for x in (200, 302, 404, 500, True, "403")],
        {"url": None}, {"path": None}, {"path": 7}]
    for change in odd:
        got = _verdict(entry, root, dataclasses.replace(root, **{"id": "ep_odd", **change}))
        assert got.startswith("unknown: "), change
    asked = dataclasses.replace(root, url=f"{A}/?q")
    assert _verdict(entry, asked) == "surface: params"


@pytest.mark.parametrize("entry", SKIPS)
def test_i888_an_open_port_counts_only_when_it_answered(entry: dict[str, Any]) -> None:
    assert _verdict({**entry, "ports": [443]}).startswith("skip: ")
    for ports in ([80], [80, 443], [443, 8443]):
        assert _verdict({**entry, "ports": ports}).startswith("unknown: "), ports


@pytest.mark.parametrize("entry", SKIPS)
def test_i888_the_upgrade_is_recognised_on_its_own_port_only(entry: dict[str, Any]) -> None:
    both = _with(entry, answers=[_fact("/", 301, "upgrade", port=80),
                                 *entry["evidence"]["answers"]])
    first = _ep(f"http://{H}/", status=301, source="recon")
    assert _verdict({**both, "ports": [80, 443]}, first).startswith("skip: ")
    if entry is E_WALL:  # a 301 on 443, which answers 403 today: not today's answer
        old = _ep(f"{A}/", status=301, source="recon")
        assert _verdict(both, first, old) == "unknown: forbidden"


# === I889 nothing received is lost ============================================================

def test_i889_partial_absent_or_not_a_boolean_is_true() -> None:
    for entry in (E_WALL, E_AWAY, E_AWAY_403):
        lost = {**entry, "evidence": {k: v for k, v in entry["evidence"].items()
                                      if k != "partial"}}
        assert _verdict(lost).startswith("unknown: ")
        for junk in (None, 0, "", "x", [], {}, 1, True):
            assert _verdict(_with(entry, partial=junk)).startswith("unknown: "), junk


PARTIAL = [n for n, h, _, _ in TABLE2 if (h == XB and not n.startswith("ctl-")) or n.startswith(
    "static-then-") or n.startswith(
    "wall-ffuf-") or n in ("katana-garbage-only", "httpx-line-torn",
                             "gau-without-scheme")]


@pytest.mark.parametrize("name", PARTIAL)
def test_i889_each_source_sets_partial(tmp_path: Path, name: str) -> None:
    host, kw = next((h, k) for n, h, _, k in TABLE2 if n == name)
    assert _run(tmp_path, **kw).evidence(host)["partial"] is True


@pytest.mark.parametrize("name", [n for n, *_ in TABLE2 if n.startswith("ctl-")])
def test_i889_the_witnesses_are_not_partial(tmp_path: Path, name: str) -> None:
    host, kw = next((h, k) for n, h, _, k in TABLE2 if n == name)
    assert _run(tmp_path, **kw).evidence(host)["partial"] is False


def test_i889_a_torn_line_of_the_second_httpx_pass(tmp_path: Path) -> None:
    run = _run(tmp_path, [_rec(A, 403, a=[SCAN_IP])], assets=(H, IP_URL), site=_wall,
               nmap=_nmap_xml({SCAN_IP: [(8080, "http")]}),
               httpx2=[f'{{"url":"http://{H}:8080","status_co'])
    assert run.inv["assets"][0]["ports"] == [8080]
    assert run.verdicts()[H] == "unknown: forbidden"  # the open port that never answered


def test_i889_an_ip_asset_is_named_too(tmp_path: Path) -> None:
    kw: dict[str, Any] = dict(
        assets=("*.x.example", INPUT_IP), subs=(XA,), httpx1=X_OK, katana={UA: f"{UA}/a.js\n"},
        nmap=_nmap_xml({INPUT_IP: [(8080, "http")]}),
        httpx2=[_rec(f"http://{INPUT_IP}:8080", 403, port=8080, host_ip=INPUT_IP)])
    quiet = _run(tmp_path / "q", site=_script("x=1"), **kw)
    assert quiet.verdicts()[INPUT_IP] == "skip: waf-wall"
    named = _run(tmp_path / "n", site=_script(f'x="http://{INPUT_IP}:9000/"+id'), **kw)
    assert named.verdicts()[INPUT_IP] == "unknown: forbidden"


def test_i889_a_host_does_not_name_itself(tmp_path: Path) -> None:
    page = APACHE_403.replace("HOST", XA)
    run = _run(tmp_path, X_WALL, **WILD, site=lambda _: httpx.Response(403, html=page))
    assert run.evidence(XA)["partial"] is False
    assert run.verdicts()[XA] == "skip: waf-wall"


def test_i889_no_received_text_is_persisted(tmp_path: Path) -> None:
    marker = "zqmarker"
    run = _run(tmp_path, X_OK + B_WALL, **PAIR,
               site=_script(f'x="{UB}/{marker}/"+id;'),
               katana={UA: f"{UA}/a.js\npanic {marker} {XB}\n" + _jsonl(f"{UB}/{marker}/{{id}}")},
               gau=f"{XB}:8443/{marker}\n")
    assert run.evidence(XB)["partial"] is run.evidence(XA)["partial"] is True
    ledger = run.memory.endpoints_path.read_text("utf-8")
    for text in (json.dumps(run.inv), run.text, run.notes, ledger):
        assert marker not in text
    assert all(p["path"] != "/a.js" for p in run.evidence(XA)["probes"])  # fixed paths only


OVERLAPS = [("a-b.x.example", "ab.x.example"), ("ab.x.example", "a-b.x.example"),
            ("webapp.x.example", "app.x.example"), ("app.x.example", "webapp.x.example"),
            ("v1.app.x.example", "app.x.example"), ("app.x.example", "app.x.example.test"),
            ("10.0.0.11", "10.0.0.1")]


def test_i889_named_hosts() -> None:
    apex = "x.example"
    hosts = frozenset({XA, XB, apex, SCAN_IP})
    for text in SPELLINGS:
        assert rp.named_hosts(text, frozenset({XA, XB})) == {XB}, text
        assert rp.named_hosts(text, frozenset({XB}), XB) == set(), text
    for text in ("", "zz_unknown", "b.y.example", "x example", "c.example"):
        assert rp.named_hosts(text, frozenset({XA, XB, SCAN_IP})) == set(), text
    assert rp.named_hosts(f"see {SCAN_IP}:9000", hosts) == {SCAN_IP}
    assert rp.named_hosts(f"see {SCAN_IP}", hosts, SCAN_IP) == set()
    half = len(SCAN_IP) // 2
    assert rp.named_hosts(f'"{SCAN_IP[:half]}" + "{SCAN_IP[half:]}"', hosts) == {SCAN_IP}
    for own, other in OVERLAPS:  # letters of one inside the letters of the other
        pair = frozenset({own, other})
        assert rp.named_hosts(f'"https://{own}/x" {own}. {own}:8443', pair, own) == set()
        for text in (other, f'"web":"{other}"', f'v1="https://{own}/";v2="https://{other}/"',
                     " + ".join(f'"{part}."' for part in other.split("."))):
            assert rp.named_hosts(text, pair, own) == {other}, (own, text)
    app, web, test = "app.x.example", "webapp.x.example", "app.x.example.test"
    assert rp.named_hosts(f'"web" + "{app}"', frozenset({app, web}), app) == {web}
    assert rp.named_hosts(f'"{app}" + ".test"', frozenset({app, test}), app) == {test}
    assert rp.named_hosts(f"see {UA}/x", hosts, XA) == set()  # its own suffix is not the apex
    assert rp.named_hosts(f"see {UA} and https://{apex}/", hosts, XA) == {apex}
    assert rp.named_hosts(f"a-{XB}", hosts) == {XB, apex}  # coarse: too many, never too few


def test_i889_output_tap_changes_nothing() -> None:
    calls: list[tuple[Any, ...]] = []
    answer = CommandResult(present=True, returncode=3, stdout=" one \n\ntwo\n", stderr="e")

    class Inner:
        def available(self, tool: str) -> bool:
            return tool == "httpx"

        def run(self, argv: list[str], **kw: Any) -> CommandResult:
            if argv[0] == "boom":
                raise Halt("KILL_SWITCH")
            calls.append((argv, kw))
            return answer

    tap = rp._OutputTap(Inner())
    assert tap.available("httpx") and not tap.available("gau")
    kw: dict[str, Any] = {"stdin": "s", "timeout": 3.0, "env": {"a": "b"}, "cwd": "/x"}
    assert tap.run(["httpx", "-j"], **kw) is answer
    assert calls == [(["httpx", "-j"], kw)]
    with pytest.raises(Halt):
        tap.run(["boom"])
    assert tap.take("gau") == [] and tap.take("httpx") == ["one", "two"]
    assert tap.take("httpx") == []  # forgotten


# === I890 the whole ledger ====================================================================

def _damage(memory: Memory) -> None:
    with memory.endpoints_path.open("a", encoding="utf-8") as fh:
        fh.write('{"id": "ep_broken"}\n')
    with pytest.raises(KeyError):
        memory.endpoints()


def test_i890_cli_import_reads_every_source_and_only_the_scope(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    world = BurpWorld(tmp_path, monkeypatch)
    world.scope()
    host = "cfg.shop.example"  # in scope, absent from the Burp history
    inv = {"schema": SCHEMA, "assets": [{**E_WALL, "host": host}]}
    memory = Memory(world.ws)
    memory.add_endpoint(_ep(f"https://{host}/ping", "ip", where="form", method="POST",
                            source="cmdi_config"))
    memory.add_endpoint(_ep("https://elsewhere.test/x?q=1", "q", source="cmdi_config"))
    (world.ws / "assets.json").write_text(json.dumps(inv), "utf-8")
    view = world.ws / "recon.md"
    view.write_text(render_recon_md(inv, [], [], triage_hosts(inv, [])), "utf-8")
    assert _md_verdicts(view.read_text("utf-8")) == {host: "skip: waf-wall"}
    assert _burp_import(world, capsys)[0] == 0
    got = _md_verdicts(view.read_text("utf-8"))
    assert got.pop(host) == "surface: forms"  # known from the operator's record only
    assert set(got) == {"shop.example", "localhost"}  # imported; never elsewhere.test
    merged = [ep for ep in memory.endpoints() if ep.source in MERGE_SOURCES]
    alone = triage_hosts(inv, merged)
    assert alone is not None
    assert {r.host: r.verdict for r in alone}[host] == "skip: waf-wall"  # the old wrong skip


def test_i890_an_out_of_scope_record_never_appears(tmp_path: Path) -> None:
    stray = _ep("https://elsewhere.test/x?q=1", "q", source="cmdi_config")
    run = _run(tmp_path, WALL, site=_wall, seed=[stray])
    assert _md_verdicts(run.text) == {H: "skip: waf-wall"}
    assert refresh_parameters_view(run.views, run.memory.endpoints(), run.memory,
                                   _guard(_scope([H])))
    assert _md_verdicts((run.views / "recon.md").read_text("utf-8")) == {H: "skip: waf-wall"}


def test_i890_an_unreadable_ledger_is_said_at_recon_and_at_import(tmp_path: Path) -> None:
    run = _run(tmp_path / "i", WALL, site=_wall)
    assert _md_verdicts(run.text) == {H: "skip: waf-wall"}
    eps = run.memory.endpoints()
    _damage(run.memory)
    assert refresh_parameters_view(run.views, eps, run.memory, _guard(_scope([H]))) is True
    assert _section((run.views / "recon.md").read_text("utf-8")) == [STALE]

    root = tmp_path / "r"
    root.mkdir()
    memory = Memory(root / "state")
    memory.add_endpoint(_ep(f"{A}/x?q=1", "q"))
    _damage(memory)
    scope = _scope([H])
    run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(root), memory=memory,
                       runner=Scripted(httpx=["\n".join(OK) + "\n"], katana=STATIC),
                       views_dir=root / "ws")
    text = (root / "ws" / "recon.md").read_text("utf-8")
    assert _section(text) == [STALE] and "\n## Phase 0\n" in text


# === I891 the CLOSED description ==============================================================

ICON = f"{UA}/favicon.ico"


@pytest.mark.parametrize(("status", "page"), [
    (403, NGINX_403), (403, APACHE_403), (403, AKAMAI_403), (403, ""), (403, "Access Denied"),
    (301, NGINX_301), (301, "")])
def test_i891_default_pages_are_plain(tmp_path: Path, status: int, page: str) -> None:
    heads = {**PLAIN_HEADS, **({"location": AWAY} if status == 301 else {})}
    text = page.replace("HOST", XA)
    assert rp._plain(ICON, status, heads, body=text)
    assert not rp._plain(ICON, status, heads, body=text + "zz_unknown")
    assert not rp._plain(ICON, status, heads, body=text + '<a href="/app">x</a>')
    kind = "wall" if status == 403 else "away"
    kw = {**_world(kind), "site": lambda q: httpx.Response(
        status, headers=heads, text=text.replace("favicon&#46;ico", q.url.path[1:]))}
    assert _run(tmp_path, **kw).verdicts()[XA] == KINDS_OF_SKIP[kind]


def test_i891_plain_is_total_and_fails_closed() -> None:
    assert rp._plain(ICON, 403, PLAIN_HEADS) and rp._plain(ICON, 403, PLAIN_HEADS, tech=["Nginx:1"])
    for status in (None, "403", True, 200, 401, 404, 301):
        assert not rp._plain(ICON, status, PLAIN_HEADS), status
    for heads in (None, [], "x", {}, {"content-type": 7}, {"content-type": None},
                  {**PLAIN_HEADS, 7: "x"}, {**PLAIN_HEADS, "location": AWAY},
                  {**PLAIN_HEADS, "location": None}, {**PLAIN_HEADS, "server": ["nginx"]}):
        assert not rp._plain(ICON, 403, heads), heads
    for tech in (None, "nginx", {"nginx": 1}, [None], [7], ["zz_unknown"], ["nginx", "PHP"]):
        assert not rp._plain(ICON, 403, PLAIN_HEADS, tech=tech), tech
    for title in (None, 7, "zz_unknown", "Login"):
        assert not rp._plain(ICON, 403, PLAIN_HEADS, title=title), title


def test_i891_httpx_needs_its_head_fields_and_its_headers_to_agree() -> None:
    rec: dict[str, Any] = {"url": UA, "status_code": 403, "content_type": "text/html",
                           "webserver": "nginx", "header": {"server": "nginx"}, "title": "",
                           "knowledgebase": {"PageType": "error", "pHash": 0}, "failed": False}
    assert rp._httpx_plain(rec)
    for change in ({"zz_unknown": None}, {"webserver": "zz_unknown"}, {"location": "/app"},
                   {"header": {"server": "zz_unknown"}}, {"content_type": "application/json"},
                   {"header": {"content_type": "application/json"}}, {"failed": True},
                   {"method": "POST"}, {"knowledgebase": {"PageType": "login"}},
                   {"knowledgebase": {"zz_unknown": 1}}, {"tech": ["zz_unknown"]},
                   {"title": "zz_unknown"}, {"url": None, "status_code": None}, {"header": None}):
        assert not rp._httpx_plain({**rec, **change}), change
    assert not rp._httpx_plain({})


def test_i891_katana_plain() -> None:
    answer = {"status_code": 403, "headers": {"Content-Type": "text/html"}, "technologies": []}
    good = {"request": {"method": "GET", "endpoint": f"{UA}/"}, "response": answer}
    for line in (UA, f"{UA}/", f"{UA}:443/", json.dumps(good)):
        assert rp._katana_plain(line, UA), line
    for line in ("panic: x", "[1]", "7", "{}", "[" * 100_000, f"{UA}/x", f"{UA}/?q=1", UB,
                 *[json.dumps({**good, **odd}) for odd in (
                     {"error": ""}, {"zz_unknown": 1}, {"request": 7}, {"response": 7},
                     {"request": {"method": "POST", "endpoint": UA}},
                     {"request": {"method": "GET", "endpoint": f"{UA}/users/{{id}}"}},
                     {"response": {**answer, "forms": []}}, {"response": {**answer, "xhr": []}},
                     {"response": {**answer, "status_code": 200}},
                     {"response": {**answer, "status_code": "403"}},
                     {"response": {**answer, "technologies": ["zz_unknown"]}},
                     {"response": {**answer, "headers": {"zz_unknown": "1"}}})]):
        assert not rp._katana_plain(line, UA), line[:80]


def test_i891_linear_on_a_big_answer_and_many_hosts() -> None:
    hosts = frozenset(f"h{i:03d}.x.example" for i in range(300))
    for text in ("a%2" * 350_000, "&amp;" * 200_000, "<p>" * 350_000, "403 forbidden " * 75_000,
                 "\\x25" * 250_000, "\\n" * 500_000, "%25" * 350_000, "&#" * 500_000,
                 ("%" + "25" * 19 + "41") * 25_000, "&" + "a" * 1_000_000, "&#" + "1" * 1_000_000,
                 "\\u{" + "0" * 1_000_000, "\\u{000" * 200_000, "nginx/1. " * 110_000,
                 "reference #1.4d. " * 60_000):
        started = time.monotonic()
        rp.named_hosts(text, hosts, "h000.x.example")
        rp._plain(ICON, 403, PLAIN_HEADS, body=text)
        assert time.monotonic() - started < 10, text[:12]


@pytest.mark.parametrize(("host", "text"), DAMAGED)
def test_i889_undoing_escapes_never_destroys_a_name_in_clear(
        tmp_path: Path, host: str, text: str) -> None:
    assert rp.named_hosts(text, frozenset({XA, host}), XA) == {host}
    run = _run(tmp_path, assets=("*.x.example",), subs=(XA, host), site=_script(f'x="{text}"'),
               httpx1=[*X_OK, _rec(f"https://{host}", 403)], katana={UA: f"{UA}/a.js\n"})
    assert run.evidence(host)["partial"] is True
    assert run.verdicts()[host] == "unknown: forbidden"


def test_i889_the_stages_of_own_do_not_name_the_host_inside_it() -> None:
    own, app = "webapp.x.example", "app.x.example"
    pair = frozenset({own, app})
    for text in (own, own.upper(), *(own.replace(".", d) for d in ("%2E", "\\u002e", "&#46;"))):
        assert rp.named_hosts(f"https://{text}/", pair, own) == set(), text
        for other in (app, app.replace(".", "%2E"), "%61pp.x.example", "%41PP.x.example"):
            assert rp.named_hosts(f"{text} {other}", pair, own) == {app}, (text, other)


# === I893 judging what was received never stops nor delays a run =============================

TOO_LONG = ["&#" + "1" * 5000 + ";", "&#x" + "1" * 9000 + ";", "&#" + "0" * 5000 + "46;",
            "\\u{" + "f" * 5000 + "}", "&#1114112;"]


class _TooSlow(BaseException):
    """Not an ``Exception``: no boundary may swallow it."""


@contextmanager
def _within(seconds: float) -> Iterator[None]:
    def stop(*_: object) -> None:
        raise _TooSlow

    before = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def _hostile(text: str) -> list[tuple[str, dict[str, Any]]]:
    """``text`` on every channel a target or a tool writes to recon by, next to the wall B."""
    line = json.dumps({"request": {"method": "GET", "endpoint": UA},
                       "response": {"status_code": 403, "headers": {"X-A": text}}})
    ok = dict(httpx1=X_OK + B_WALL, site=_wall)
    return [
        ("httpx-title", dict(httpx1=[_rec(UA, 403, title=text), *B_WALL], site=_wall)),
        ("httpx-header", dict(httpx1=[_rec(UA, 403, header={"server": text}), *B_WALL],
                              site=_wall)),
        ("httpx-line", dict(httpx1=[*X_WALL, *B_WALL, text], site=_wall)),
        ("probe-body", dict(httpx1=X_WALL + B_WALL, site=_probe_of_a(text=text))),
        ("probe-header", dict(httpx1=X_WALL + B_WALL, site=_probe_of_a(headers={"server": text}))),
        ("js", dict(httpx1=X_OK + B_WALL, site=_script(text), katana={UA: f"{UA}/a.js\n"})),
        ("katana-header", {**ok, "katana": {UA: line + "\n"}}),
        ("katana-line", {**ok, "katana": {UA: f"{UA}/?x={text}\n"}}),
        ("gau", {**ok, "gau": f"{UA}/?x={text}\n"}),
        ("ffuf", {**ok, "ffuf": {f"{UA}/FUZZ": text + "\n"}}),
        ("nuclei", {**ok, "nuclei": text + "\n"}),
        ("nmap", {**ok, "assets": ("*.x.example", IP_URL), "nmap": text + "\n"})]


HOSTILE_ON = [name for name, _ in _hostile("")]


@pytest.mark.parametrize("channel", HOSTILE_ON)
@pytest.mark.parametrize("code", range(len(TOO_LONG)))
def test_i893_a_code_of_any_length_stops_nothing_and_hides_nothing(
        tmp_path: Path, channel: str, code: int) -> None:
    kw = {**PAIR, **dict(_hostile(f"{TOO_LONG[code]} {UB}/app"))[channel]}
    run = _run(tmp_path, **kw)
    assert _md_verdicts(run.text) == run.verdicts()
    if channel != "nmap":  # nmap reads ports, not names
        assert run.verdicts()[XB] == "unknown: forbidden"


BACKTRACK = ["nginx/1. " * 220 + "x", "nginx/1.1.1.1" * 150 + "x",
             "Reference #18.4d8c. " * 98 + "x",
             "https://errors.edgesuite.net/1.a. " * 55 + "x", "403 Forbidden . " * 120 + "x",
             "found " * 330 + "x", "apache (unix) server " * 90, "max-age=1," * 190 + "x",
             "private, " * 200 + "x", "1" * 1990 + "x", "<a" + " " * 1990, "<" * 1990,
             "//" + "a." * 900 + "?", "timeout=" + "1" * 1900 + "x", "access denied." * 140 + "x"]


@pytest.mark.parametrize("channel", HOSTILE_ON)
def test_i893_no_answer_can_hold_the_recon(tmp_path: Path, channel: str) -> None:
    for i, text in enumerate(BACKTRACK):
        with _within(20):
            _run(tmp_path / str(i), **{**PAIR, **dict(_hostile(text))[channel]})


def test_i893_every_pattern_reads_a_hostile_text_in_one_way() -> None:
    patterns = [rp._PLAIN_TEXT, rp._PLAIN_TAG, rp._ESCAPE, *rp._PLAIN_HEADERS.values()]
    seeds = ["nginx/1.1", "nginx/1.", "apache (unix)", "apache @", "reference #1.a",
             "reference #1.",
             "https://errors.edgesuite.net/a.1", "403 forbidden", "302 found", "found",
             'you don\'t have permission to access "@" on this server', "private", "max-age=1",
             "s-maxage=11", "timeout=1", "//a.b/c", "1.1", "&#1", "&#x0", "\\u{0", "\\u00", "%25",
             "&amp", "<a", "<!-- a padding", "</p", "mon, 01-jan-2024 ", "a", "1", "0", "-", " "]
    texts = [(a + sep + b) * (1999 // len(a + sep + b)) + "\x00"
             for a in seeds for b in ("", *seeds) for sep in ("", " ", ". ", ", ")]
    worst = 0.0
    for pattern in patterns:
        for text in texts:
            started = time.process_time()
            with _within(5):
                pattern.fullmatch(text)
                pattern.sub("", text)
            worst = max(worst, time.process_time() - started)
    assert worst < 1
    for text in ("nginx/1.25.3", "Apache/2.4.57 (Ubuntu) Server at a.x.example Port 443",
                 "Reference #18.4d8c1.1700000000.ab"):
        assert rp._plain(ICON, 403, PLAIN_HEADS, body=f"403 Forbidden {text}"), text


@pytest.mark.parametrize("size", [1999, 2000])
def test_i893_a_long_text_is_not_plain_and_is_never_matched(size: int) -> None:
    body = "403 Forbidden".ljust(size)
    assert rp._plain(ICON, 403, PLAIN_HEADS, body=body) is (size < 2000)
    assert rp._plain(ICON, 403, PLAIN_HEADS, title="403 Forbidden", body=body[13:]) is (size < 2000)
    heads = {**PLAIN_HEADS, "cache-control": ("max-age=" + "1" * size)[:size]}
    assert rp._plain(ICON, 403, heads) is (size < 2000)


SEPARATORS = [" +\n  ", "+\t", "+\r\n", "+\f", "+\v", "+\u2028", "+\x00"]


@pytest.mark.parametrize("spell", ["raw", "json", "json-twice"])
@pytest.mark.parametrize("sep", SEPARATORS)
def test_i893_a_name_over_two_lines_is_found(tmp_path: Path, sep: str, spell: str) -> None:
    text = f'zz="b."{sep}"x.example"'
    for _ in range(["raw", "json", "json-twice"].index(spell)):
        text = json.dumps(text)
    assert rp.named_hosts(text, frozenset({XA, XB}), XA) == {XB}
    for i, kw in enumerate((dict(httpx1=X_OK + B_WALL, site=_script(text),
                                 katana={UA: f"{UA}/a.js\n"}),
                            dict(httpx1=[_rec(UA, 200, title=text), *B_WALL], site=_wall))):
        assert _run(tmp_path / str(i), **PAIR, **kw).verdicts()[XB] == "unknown: forbidden"


@pytest.mark.parametrize(("host", "text"), [
    ("ad.x.example", 's="100%ad."+\\n"x.example"'), ("ad.x.example", 's="100%ad."+\\t"x.example"'),
    ("notify.x.example", 's="a&notify."+\\n"x.example"'),
    ("b.x.example", "b&#" + "0" * 30 + "46;x.example"),
    ("b.x.example", "b&#x" + "0" * 30 + "2e;x.example"),
    ("b.x.example", "b\\u{" + "0" * 30 + "2e}x.example"),
    ("b.x.example", "b\U000e0001.x.example")])
def test_i893_a_damaged_name_over_two_lines_or_a_padded_code(
        tmp_path: Path, host: str, text: str) -> None:
    assert rp.named_hosts(text, frozenset({XA, host}), XA) == {host}
    run = _run(tmp_path, [_rec(UA, 200, title=text), _rec(f"https://{host}", 403)], site=_wall,
               assets=("*.x.example",), subs=(XA, host))
    assert run.verdicts()[host] == "unknown: forbidden"


def test_i893_one_line_that_fails_marks_every_host_and_an_unusable_url_none(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lines = [*X_WALL, *B_WALL, '{"url": "http://[bad"}']
    for i, name in enumerate(("whole", "broken")):
        with monkeypatch.context() as patch:
            if name == "broken":
                hear = rp._hear_httpx
                patch.setattr(rp, "_hear_httpx", lambda line, known, hear=hear: (
                    1 / 0 if "[bad" in line else hear(line, known)))
            run = _run(tmp_path / str(i), lines, site=_wall, **PAIR)
        want = "skip: waf-wall" if name == "whole" else "unknown: forbidden"
        assert run.verdicts() == {XA: want, XB: want}, name


SKIPPED = {"wall": (X_WALL, _wall, "unknown: forbidden"),
           "away": (X_GONE, _to(AWAY), "unknown: redirect")}
ONE: dict[str, Any] = {"assets": ("*.x.example",), "subs": (XA,)}  # gau needs a wildcard


@pytest.mark.parametrize("kind", SKIPPED)
@pytest.mark.parametrize("line", [f"{UA}./app", "https://A.x.example./", f"{XA}./app",
                                  f"{UA}.:443/app", f"{UA}../app"])
def test_i888_a_final_dot_names_the_same_host(tmp_path: Path, kind: str, line: str) -> None:
    records, site, want = SKIPPED[kind]
    assert _run(tmp_path / "0", records, site=site, **ONE).verdicts() == {XA: KINDS_OF_SKIP[kind]}
    run = _run(tmp_path / "1", records, site=site, gau=f"{line}\n", **ONE)
    assert run.verdicts() == {XA: want}  # one row, whatever the ledger wrote
    run = _run(tmp_path / "2", records, site=site, gau=f"{UA}./app?id=1\n", **ONE)
    assert run.verdicts() == {XA: "surface: params"}
    assert f"{XA}." in {ep.host for ep in run.memory.endpoints()}  # the ledger is as it was


def test_i888_an_asset_written_twice_is_one_host_never_skipped() -> None:
    probes = [_fact(p, 403) for p in ("/favicon.ico", "/openapi.json", "/swagger.json")]
    wall = _with(_entry(status=403), answers=[_fact("/", 403)], probes=probes)
    again = {**wall, "host": "A.example."}
    assert [r.verdict for r in _triage(wall)] == ["skip: waf-wall"]
    for entries in ([wall, again], [again, wall], [again], [{**again, "evidence": 5}]):
        assert [(r.host, r.verdict) for r in _triage(*entries)] == [(H, "unknown: forbidden")]
    assert _triage({**wall, "host": "."}) == []


def test_i879_a_redirect_to_oneself_with_a_final_dot(tmp_path: Path) -> None:
    for i, to in enumerate((f"{A}./", f"{A}./app", "http://a.example./")):
        assert _run(tmp_path / str(i), [_redir(A, 301, to)], site=_to(to)).verdicts() == {
            H: "unknown: redirect"}
    assert redirect_class(301, f"{A}./", f"{A}/") == "same-host"
    assert redirect_class(301, f"{A}./", "http://a.example/") == "upgrade"


INTERNAL = ["localhost", "app.localhost", "127.0.0.1:8080", "10.0.0.12", "192.168.1.4:8443",
            "172.16.0.9", "169.254.10.10", "[::1]", "[fe80::1]", "[fd00::5]", "0.0.0.0",
            "srv-web01", "srv-web01.", "srv.corp.local", "srv.internal", "127.1", "2130706433"]


@pytest.mark.parametrize("host", INTERNAL)
def test_i879_a_redirect_to_an_internal_address_is_no_redirector(
        tmp_path: Path, host: str) -> None:
    to = f"http://{host}/"
    assert redirect_class(301, to, f"{A}/") == "unusable"
    assert _run(tmp_path, [_redir(A, 301, to)], site=_to(to)).verdicts() == {
        H: "unknown: redirect"}


@pytest.mark.parametrize("host", ["www.other.test", "8.8.8.8", "internal.other.test",
                                  "localhost.other.test", "xn--p1ai.xn--p1ai"])
def test_i879_a_redirect_to_a_public_host_stays_one(host: str) -> None:
    assert redirect_class(301, f"https://{host}/", f"{A}/") == "cross-host"


def test_i878_the_probes_of_a_port_say_nothing_of_another() -> None:
    paths = ("/favicon.ico", "/openapi.json", "/swagger.json")
    walls = [_fact(p, 403, port=80) for p in paths]
    gone = [_fact("/favicon.ico", 301, "cross-host", port=80)]
    root, away = [_fact("/", 403, port=p) for p in (80, 443)], [
        _fact("/", 301, "cross-host", port=p) for p in (80, 443)]
    for answers, probes, skip, not_yet in (
            (root, walls, "skip: waf-wall", "unknown: forbidden"),
            (away, gone, "skip: redirect-only", "unknown: redirect"),
            (away, walls, "skip: redirect-only", "unknown: redirect")):
        entry = _entry(status=answers[0]["status"])
        other = [{**p, "port": 443} for p in probes]
        for seen, want in ((probes, not_yet), (other, not_yet), ([*probes, *other], skip),
                           ([*probes, *other[1:]], not_yet)):
            assert _verdict(_with(entry, answers=answers, probes=seen)) == want
        assert _verdict(_with(entry, answers=answers[:1], probes=probes)) == skip


def test_i878_a_second_port_beyond_the_cap_forbids_skip(tmp_path: Path) -> None:
    hosts = [f"h{i}.x.example" for i in range(5)]  # the five http origins use up the specs

    def site(request: httpx.Request) -> httpx.Response:
        return (_openapi(request) if request.url.scheme == "https"
                and request.url.path == "/openapi.json" else _wall(request))

    records = [_rec(f"{scheme}://{h}", 403, content_length=i + 1)
               for i, h in enumerate(hosts) for scheme in ("http", "https")]
    run = _run(tmp_path, records, site=site, assets=("*.x.example",), subs=hosts)
    assert run.verdicts() == dict.fromkeys(hosts, "unknown: forbidden")
    run = _run(tmp_path / "one", records[1::2], site=_wall, assets=("*.x.example",), subs=hosts)
    assert run.verdicts() == dict.fromkeys(hosts, "skip: waf-wall")


@pytest.mark.parametrize(("host", "text"), [  # an octal escape of JavaScript ends at \\377
    ("api.4u.x.example", 'u="https://api\\564u\\56x\\56example/v1"'),
    ("api.4u.x.example", 'u="https://api\\0564u\\056x\\056example/v1"'),
    ("b.x.example", 'x="b\\56x\\56example"'), ("b.x.example", '"\\142\\56\\170.example"'),
    (SCAN_IP, 'u="https://' + SCAN_IP.replace(".", "\\56") + '/"')])
def test_i893_an_octal_escape_takes_no_digit_of_the_name(
        tmp_path: Path, host: str, text: str) -> None:
    assert rp.named_hosts(text, frozenset({XA, host}), XA) == {host}
    run = _run(tmp_path, [*X_OK, _rec(f"https://{host}", 403)], site=_script(text),
               assets=("*.x.example", IP_URL), subs=(XA, *([] if host == SCAN_IP else [host])),
               katana={UA: f"{UA}/a.js\n"})
    assert run.verdicts()[host] == "unknown: forbidden"


def _peak(judge: Callable[[], object]) -> int:
    """The bytes ``judge`` had allocated at once, at most."""
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        judge()
        return tracemalloc.get_traced_memory()[1] - before
    finally:
        tracemalloc.stop()


NESTED = ["%" + "25" * 19 + "41", "&" + "amp;" * 18, "\\x25", "\\n\u20ac", "%2e\u20ac"]


@pytest.mark.parametrize("unit", NESTED)
def test_i893_the_stages_of_a_text_are_not_kept(unit: str) -> None:
    size = 2 ** 18
    text = unit * (size // len(unit))
    assert _peak(lambda: rp.named_hosts(text, frozenset({XA, XB}), XA)) < (
        25 if unit.isascii() else 60) * size  # 6 or 15 MiB; 195 times when all are kept
    assert rp.named_hosts(f"{text} {XB}", frozenset({XA, XB}), XA) == {XB}


def test_i893_a_text_too_long_is_not_read_and_marks_every_host() -> None:
    assert rp._MAX_JUDGED == rp.MAX_JS_BYTES == 4 * 2 ** 20
    hosts = frozenset({XA, XB})
    limit = "z" * rp._MAX_JUDGED
    over = limit + "z"
    record = json.dumps({"url": over})
    assert rp.named_hosts(limit, hosts, XA) == set() and rp._json(json.dumps({"url": "z"}))
    for judge in (lambda: rp.named_hosts(over, hosts, XA),
                  lambda: rp._json(record) or {XB}):
        assert _peak(lambda judge=judge: judge()) < 2 ** 16  # type: ignore[misc]
        assert judge() == {XB}
    answer = types.SimpleNamespace(status=403, headers={}, reason="", location=None,
                                   body=b"z" * (rp._MAX_JUDGED + 1))
    log = rp._ProbeLog(_FakeHttp(lambda _: answer), hosts)  # type: ignore[arg-type]
    assert _peak(lambda: log.get(ICON, "ACTIVE_SCANNING")) < 2 ** 16
    assert log.named == hosts


def test_i893_a_small_compressed_answer_costs_little_memory(tmp_path: Path) -> None:
    wire = gzip.compress((NESTED[1] * 2 ** 18)[:8 * 2 ** 20].encode())
    heads = {"content-type": "text/html", "content-encoding": "gzip"}
    assert len(wire) < 2 ** 15

    def site(request: httpx.Request) -> httpx.Response:
        return (httpx.Response(403, headers=heads, content=wire)
                if (request.url.host, request.url.path) == (XA, "/favicon.ico") else _wall(request))

    runs: list[Run] = []
    peak = _peak(lambda: runs.append(_run(tmp_path, X_WALL + B_WALL, site=site, **PAIR)))
    assert peak < 80 * 2 ** 20  # the decoding itself is the client's, as in d0eb847
    assert set(runs[0].verdicts().values()) == {"unknown: forbidden"}


LONG = 4096  # stands for _MAX_JUDGED below


@pytest.mark.parametrize("channel", [c for c in HOSTILE_ON if c != "nmap"])
def test_i893_every_channel_reads_a_bounded_text(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str) -> None:
    monkeypatch.setattr(rp, "_MAX_JUDGED", LONG)
    for size, want in ((LONG // 2, "skip: waf-wall"), (LONG + 1, "unknown: forbidden")):
        kw = dict(_hostile("z" * size))[channel]
        assert _run(tmp_path / str(size), **PAIR, **kw).verdicts()[XB] == want


def test_i893_a_long_output_of_short_lines_stays_judged(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    limit = LONG // 4
    monkeypatch.setattr(rp, "_MAX_JUDGED", limit)
    lines = "".join(f"{UA}/p/{i}\n" for i in range(150))
    assert len(lines) > 3 * limit
    for i, tool in enumerate(("katana", "gau")):
        for named in (False, True):
            text = lines + (f"{UA}/?u={UB}\n" if named else "") + lines
            kw: dict[str, Any] = {tool: {UA: text} if tool == "katana" else text}
            run = _run(tmp_path / f"{i}{named}", X_OK + B_WALL, site=_wall, **PAIR, **kw)
            assert run.verdicts()[XB] == ("unknown: forbidden" if named else "skip: waf-wall")
    sizes: list[int] = []
    monkeypatch.setattr(rp, "named_hosts", lambda text, *_: sizes.append(len(text)) or set())
    for width in (1, 7, limit - 1, limit):
        rp._named_in(["z" * width] * (3 * limit // width), frozenset({XB}))
    rp._named_in([], frozenset({XB}))
    assert max(sizes) == limit and sum(sizes) >= 4 * 2 * limit


def test_i893_no_name_is_lost_at_a_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    rnd = random.Random(4)
    names = [f"h{i}.x.example" for i in range(30)]
    hosts = frozenset(names)
    for limit in (40, 64, 200):
        monkeypatch.setattr(rp, "_MAX_JUDGED", limit)
        for _ in range(500):
            lines = [rnd.choice(["z" * rnd.randint(1, limit), f"https://{rnd.choice(names)}/",
                                 rnd.choice(names).replace(".", "%2E")])
                     for _ in range(rnd.randint(0, 12))]
            alone: set[str] = set()
            for line in lines:
                alone |= rp.named_hosts(line, hosts)
            assert alone <= rp._named_in(lines, hosts), (limit, lines)


def test_i893_the_taps_keep_no_copy() -> None:
    out = "one\ntwo\n" * 3
    answer = CommandResult(present=True, returncode=0, stdout=out, stderr="")
    tap = rp._OutputTap(types.SimpleNamespace(run=lambda *_, **__: answer))  # type: ignore[arg-type]
    tap.run(["gau"])
    assert tap._outputs["gau"][0] is out
    texts = (f"see {XB}", "z" * 100, f"see {XB.upper()}")
    page = ToolPage(op="history", offset=0, texts=texts,  # type: ignore[arg-type]
                    is_error=False, nbytes=0)
    burp = _HistoryTap(types.SimpleNamespace(read_page=lambda *_, **__: page),  # type: ignore[arg-type]
                       frozenset({XA, XB}))
    assert burp.read_page("history", offset=0, count=1) is page  # type: ignore[arg-type]
    assert burp.named == {XB} and set(vars(burp)) == {"_reader", "_hosts", "named"}


def test_i893_a_burp_text_too_long_marks_the_quiet_hosts(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    for size, want in ((10, "skip: waf-wall"), (LONG, "unknown: forbidden")):
        (tmp_path / str(size)).mkdir()
        with monkeypatch.context() as patch:
            world = _burp_after_recon(tmp_path / str(size), patch, "wall", [
                _item("https://elsewhere.test/", body="z" * size)])
            patch.setattr(rp, "_MAX_JUDGED", LONG)
            assert _burp_import(world, capsys)[0] == 0
            assert _md_verdicts((world.ws / "recon.md").read_text("utf-8"))[XC] == want


def test_i878_the_probes_of_a_host_say_nothing_of_another(tmp_path: Path) -> None:
    hosts = [f"h{i}.x.example" for i in range(9)]  # specs are asked of 5 origins only
    run = _run(tmp_path, [_rec(f"https://{h}", 403, content_length=i + 1)
                          for i, h in enumerate(hosts)],
               site=_wall, assets=("*.x.example",), subs=hosts)
    assert [run.verdicts()[h] for h in hosts] == (
        ["skip: waf-wall"] * 5 + ["unknown: forbidden"] * 4)


BAD_URLS = ["http://[bad", "https://a.x.example:99999", "https://a.x.example\u2100/",
            "https://\ud800.x.example/", "", "//", "https://", "a.x.example", "\x00"]


@pytest.mark.parametrize("url", BAD_URLS)
def test_i893_a_url_nobody_can_parse_stops_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    base = _base_pipeline(monkeypatch)
    record = json.dumps({"url": url, "status_code": 200, "title": UB})
    crawl = json.dumps({"request": {"method": "GET", "endpoint": url}, "response": {}})
    ledgers = []
    for name, pipeline in (("old", base.run_recon_pipeline), ("now", run_recon_pipeline)):
        scope = _scope(["*.x.example"])
        runner = Scripted(httpx=["\n".join([*X_OK, *B_WALL, record]) + "\n", "\n"],
                          katana={UA: crawl + "\n"}, 
                          gau=url.encode("utf-8", "replace").decode() + "\n")
        runner.subfinder = "".join(json.dumps({"host": h}) + "\n" for h in (XA, XB))
        memory = Memory(tmp_path / name)
        pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path), memory=memory,
                 runner=runner, http=None, views_dir=tmp_path / name / "ws")
        ledgers.append(_without([json.loads(ln) for ln in memory.endpoints_path.read_text(
            "utf-8").splitlines()], "id", "ts"))
    assert ledgers[0] == ledgers[1]
    view = (tmp_path / "now" / "ws" / "recon.md").read_text("utf-8")
    assert not _md_verdicts(view)[XB].startswith("skip")
    fact = rp._seen_fact(url, 301, url, False)
    assert fact["plain"] is False and fact["port"] in (None, 443)
    assert rp.origin_key(url) or rp._plain(url, 403, PLAIN_HEADS) is False


# Every function that reads what was received, and what its failure must leave of the two walls.
JUDGES = ["_names", "_undo", "_reduced", "_head_names", "_plain", "_json", "_httpx_plain",
          "_katana_plain", "_ffuf_plain", "_nmap_plain", "_hear_httpx", "_seen_fact",
          "_host_evidence", "redirect_class", "_ledger_view_reads", "triage_hosts", "_md_triage"]


def _every_channel(root: Path, monkeypatch: pytest.MonkeyPatch, pipeline: Callable[..., Any]
                   ) -> tuple[list[Any], list[str], list[dict[str, Any]], dict[str, str]]:
    """A run where each of :data:`JUDGES` has something to read. Without a failure A and B are
    ``skip``."""
    _fixed_ids(monkeypatch)
    asked: list[str] = []
    scope = _scope(["*.x.example", IP_URL])
    guard = _guard(scope)
    runner = Scripted(
        httpx=["\n".join([_rec(UA, 403, a=[SCAN_IP]), *B_WALL]) + "\n", "\n"],
        katana={UA: UA + "\n"}, gau="\n",
        nmap=_nmap_xml({SCAN_IP: [(443, "https")]}),
        ffuf={f"{UA}/FUZZ": _ffuf_report()})
    runner.subfinder = "".join(json.dumps({"host": h}) + "\n" for h in (XA, XB))

    def site(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return _wall(request)

    client = httpx.Client(transport=httpx.MockTransport(site))
    memory = Memory(root / "state")
    pipeline(scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner,
             http=HttpClient(guard, client=client), views_dir=root / "ws")
    text = (root / "ws" / "recon.md").read_text("utf-8")
    rows = [json.loads(ln) for ln in memory.endpoints_path.read_text("utf-8").splitlines()]
    stale = rp._MD_TRIAGE_STALE in text
    seen = ({"stale": "stale"} if stale else {} if "## Surface triage" not in text
            else _md_verdicts(text))
    return [(c.argv[0], c.stdin) for c in runner.calls], asked, _without(rows, "id", "ts"), seen


def _break(monkeypatch: pytest.MonkeyPatch, name: str, exc: BaseException) -> list[str]:
    """Make the judge ``name`` raise ``exc`` each time; the list grows at each call."""
    import bughunter.notebook.scoring as scoring
    calls: list[str] = []

    def broken(*_: object, **__: object) -> Any:
        calls.append(name)
        raise exc

    if name == "_ledger_view_reads":
        monkeypatch.setattr(Memory, "endpoints", broken)
    else:
        monkeypatch.setattr(scoring if name == "triage_hosts" else rp, name, broken)
    return calls


@pytest.mark.parametrize("exc", [ValueError("x"), RecursionError(), KeyError("x"), MemoryError()],
                         ids=lambda e: type(e).__name__)
@pytest.mark.parametrize("name", JUDGES)
def test_i893_a_judge_that_fails_costs_a_skip_and_nothing_else(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, exc: Exception) -> None:
    old = _every_channel(tmp_path / "old", monkeypatch,
                         _base_pipeline(monkeypatch).run_recon_pipeline)
    good = _every_channel(tmp_path / "good", monkeypatch, run_recon_pipeline)
    assert good[:3] == old[:3]
    assert good[3][XA] == good[3][XB] == "skip: waf-wall"
    with monkeypatch.context() as patch:
        calls = _break(patch, name, exc)
        bad = _every_channel(tmp_path / "bad", patch, run_recon_pipeline)
    assert calls and bad[:3] == old[:3]  # same commands, same requests, same ledger
    assert ("stale" in bad[3]) is (name in ("_ledger_view_reads", "triage_hosts", "_md_triage"))
    assert not bad[3].get(XA, "").startswith("skip")
    if name not in ("_katana_plain", "_ffuf_plain", "_nmap_plain"):  # these read A alone
        assert not bad[3].get(XB, "").startswith("skip")


@pytest.mark.parametrize("name", JUDGES)
def test_i893_a_halt_goes_through_every_judge(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    calls = _break(monkeypatch, name, Halt("KILL_SWITCH"))
    with pytest.raises(Halt):
        _every_channel(tmp_path, monkeypatch, run_recon_pipeline)
    assert calls


def test_i893_a_name_lost_in_a_failed_answer_marks_every_host() -> None:
    hosts = frozenset({XA, XB})
    for answer in (object(), types.SimpleNamespace(status=200, headers=None, body=b"")):
        log = rp._ProbeLog(_FakeHttp(lambda _, a=answer: a), {XB})  # type: ignore[misc,arg-type]
        assert log.get(ICON, "ACTIVE_SCANNING") is answer
        assert log.named == hosts and log.seen[0][1]["plain"] is False


def test_i893_one_search_per_host_not_per_line(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    names = rp._names
    monkeypatch.setattr(rp, "_names", lambda *a: calls.append(1) or names(*a))
    lines = "".join(f"https://{h}/p/{i}?q={i}\n" for i in range(150) for h in (XA, XB))
    run = _run(tmp_path, **PAIR, httpx1=X_OK + B_WALL, site=_wall, gau=f"zz {UB}\n{lines}")
    assert run.evidence(XB)["partial"] is True and len(calls) < 60


@pytest.mark.parametrize("name", ["_names", "_undo", "triage_hosts", "_md_triage",
                                  "splice_parameters_section"])
def test_i893_a_judge_that_fails_does_not_stop_an_import(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        name: str) -> None:
    world = _burp_after_recon(tmp_path, monkeypatch, "wall", [_item()])
    calls = _break(monkeypatch, name, ValueError("x"))
    assert _burp_import(world, capsys)[0] == 0
    text = (world.ws / "recon.md").read_text("utf-8")
    assert calls and world.imports() and "skip: " not in text


# === I892 what Burp saw is never lost, through the REAL ``burp import`` =======================

XC = "cfg.shop.example"
UC = f"https://{XC}"
COUNTERS = ("fetched", "imported", "updated", "duplicates", "dropped", "truncated")


def _item(url: str = f"{UC}/", status: str = "200 OK", *, method: str = "GET",
          asks: str = "", heads: str = "", body: str = "") -> dict[str, Any]:
    split = urlsplit(url)
    return {"url": url, "request": f"{method} {split.path or '/'} HTTP/1.1\r\nHost: {split.netloc}"
                                   f"\r\n{asks}\r\n",
            "response": f"HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{heads}\r\n{body}"}


COOKIE = "Cookie: sid=zq\r\n"
# :data:`XC` over two lines: the JSON of Burp spells each control character with a LETTER.
OVER_LINES = [f'u="https://cfg."{sep}"shop.example/v1"' for sep in (
    " +\n  ", "+\t", " +\r\n ", "+\f", "+\v", "+\b", "+\u2028", "+\\\n")] + [
    'zz=100%cfg."+\n"shop.example']
BURP_CASES: dict[str, list[Any]] = {
    "200-authenticated": [_item(asks=COOKIE)],
    "200-anonymous": [_item()],
    "200-then-403": [_item(asks=COOKIE), _item(status="403 Forbidden")],
    "403-then-200": [_item(status="403 Forbidden"), _item(asks=COOKIE)],
    "403-powered-by": [_item(status="403 Forbidden", heads="X-Powered-By: Zed\r\n")],
    "403-zz-unknown": [_item(status="403 Forbidden", heads="zz_unknown: 1\r\n")],
    "trace": [_item(method="TRACE")],
    "secret-in-url": [_item(f"{UC}/k/AKIAABCDEFGHIJKLMNOP")],
    "unreadable-text": [f"{UC}/app zz_unknown"],
    "unreadable-item": [{"zz_unknown": f"{UC}/app"}],
    "oversize": [_item(body="z" * (1024 * 1024 + 1))],
    "named-by-another": [_item("https://shop.example/x", body=f"api={UC}/v1")],
    "named-by-another-escaped": [
        _item("https://shop.example/x", body=UC.replace("/", "\\u002F").replace(".", "\\x2e"))],
    "named-by-an-escaped-capital": [
        _item("https://shop.example/x", body="api=%43fg.shop.example")],
    "named-in-clear-after-a-percent": [
        _item("https://shop.example/x", body=f"zz=100%{XC}")],
    "named-in-clear-and-escaped": [
        _item("https://shop.example/x", body="zz=100%cfg%2Eshop%2eexample")],
    **{f"named-over-{i}": [_item("https://shop.example/x", body=text)]
       for i, text in enumerate(OVER_LINES)},
    **{f"code-too-long-{i}": [_item("https://shop.example/x", body=f"{code} {UC}/v1")]
       for i, code in enumerate(TOO_LONG)},
    "named-by-an-out-of-scope-host": [_item("https://elsewhere.test/", body=f"see {XC}")],
    "first-page-of-two": [_item(method="TRACE"), *[
        _item("https://elsewhere.test/", method="TRACE")] * 60],
    "second-page-of-two": [*[_item("https://elsewhere.test/", method="TRACE")] * 60,
                           _item(method="TRACE")],
    "excluded-sibling-naming-it": [_item("https://admin.shop.example/", body=f"see {XC}")],
}
QUIET: dict[str, list[Any]] = {
    "empty": [], "other-host": [_item("https://shop.example/x", body="zz_unknown")]}


class _Reader:
    """The same history as the fake server, for the importer of d0eb847."""

    def __init__(self, history: Sequence[Any]) -> None:
        self.texts = [json.dumps(i) for i in history]

    def read_page(self, op: Any, *, offset: int, count: int) -> ToolPage:
        texts = tuple(self.texts[offset:offset + count])
        return ToolPage(op=op, offset=offset, texts=texts, is_error=False,
                        nbytes=sum(map(len, texts)))


def _base_importer(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    _need_base()
    name = "bughunter.integrations.burp_mcp._bh65_base_importer"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.integrations.burp_mcp"
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(IMPORTER), name, "exec"), module.__dict__)
    assert not hasattr(module, "mark_seen")
    return module


def _burp_after_recon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str,
                      history: Sequence[Any]) -> BurpWorld:
    """A recon that ends in ``skip`` for :data:`XC`, in the workspace the CLI will import into."""
    world = BurpWorld(tmp_path, monkeypatch)
    world.scope()
    world.server.history = list(history)
    site, line = (_wall, _rec(UC, 403)) if kind == "wall" else (_to(AWAY), _redir(UC, 301, AWAY))
    run = _run(tmp_path / "r", [line], site=site, assets=("*.shop.example",), subs=(XC,),
               ws=world.ws)
    assert _md_verdicts(run.text) == {XC: KINDS_OF_SKIP[kind]}
    return world


def _without(records: Sequence[Mapping[str, Any]], *keys: str) -> list[dict[str, Any]]:
    return [{k: v for k, v in r.items() if k not in keys} for r in records]


@pytest.mark.parametrize("kind", KINDS_OF_SKIP)
@pytest.mark.parametrize("name", BURP_CASES)
def test_i892_what_burp_saw_forbids_skip(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        name: str, kind: str) -> None:
    world = _burp_after_recon(tmp_path, monkeypatch, kind, BURP_CASES[name])
    before = world.endpoints()
    old = Memory(tmp_path / "old")
    old.endpoints_path.parent.mkdir(parents=True, exist_ok=True)
    old.endpoints_path.write_bytes((world.ws / "endpoints.jsonl").read_bytes())
    scope = _scope(INGEST_SCOPE["assets"], INGEST_SCOPE["exclusions"])
    assert _burp_import(world, capsys)[0] == 0
    was = _base_importer(monkeypatch).run_import(
        _Reader(BURP_CASES[name]), _guard(scope, INGEST_SCOPE["exclusions"]), old,
        config=world.built[-1])
    text = (world.ws / "recon.md").read_text("utf-8")
    want = "unknown: forbidden" if kind == "wall" else "unknown: redirect"
    assert _md_verdicts(text)[XC] == want and "skip: " not in text

    record = world.imports()[-1]
    assert {k: record[k] for k in COUNTERS} == {k: getattr(was, k) for k in COUNTERS}
    assert [tuple(o.values()) for o in record["dropped_origins"]] == list(was.dropped_origins)
    now = world.endpoints()
    base = [json.loads(ln) for ln in old.endpoints_path.read_text("utf-8").splitlines()]
    assert now[:len(before)] == before  # append only
    assert _without(now[:-1], "id", "ts") == _without(base, "id", "ts")  # ONE line more
    mark = now[-1]
    assert mark["host"] == XC and mark["notes"] == BURP_SEEN
    assert {**mark, "notes": ""} == next(r for r in before if r["id"] == mark["id"])

    ledger = (world.ws / "endpoints.jsonl").read_bytes()
    assert _burp_import(world, capsys)[0] == 0
    assert (world.ws / "endpoints.jsonl").read_bytes() == ledger  # a second import: nothing
    assert (world.ws / "recon.md").read_text("utf-8") == text


@pytest.mark.parametrize("kind", KINDS_OF_SKIP)
@pytest.mark.parametrize("name", QUIET)
def test_i892_a_history_that_does_not_name_the_host_changes_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        name: str, kind: str) -> None:
    world = _burp_after_recon(tmp_path, monkeypatch, kind, QUIET[name])
    before, view = world.endpoints(), world.ws / "recon.md"
    stat, data = view.stat(), view.read_bytes()
    assert _burp_import(world, capsys)[0] == 0
    now = world.endpoints()
    assert now[:len(before)] == before and all(r["host"] != XC for r in now[len(before):])
    assert _md_verdicts(view.read_text("utf-8"))[XC] == KINDS_OF_SKIP[kind]
    if name == "empty":  # identical bytes are not rewritten
        assert now == before and view.read_bytes() == data
        assert (view.stat().st_ino, view.stat().st_mtime_ns) == (stat.st_ino, stat.st_mtime_ns)


@pytest.mark.parametrize("error", [None, BurpError("zz_unknown")])
def test_i892_an_import_refused_on_its_second_page_marks_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        error: BurpError | None) -> None:
    world = _burp_after_recon(tmp_path, monkeypatch, "wall", [])
    assert _burp_import(world, capsys)[0] == 0
    pages: list[int] = []

    def read_page(op: Any, *, offset: int, count: int) -> ToolPage:
        pages.append(offset)
        if len(pages) == 2 and error is not None:
            raise error
        item = json.dumps(_item("https://elsewhere.test/", body=f"see {XC}"))
        return ToolPage(op=op, offset=offset, texts=(item,) * count,
                        is_error=len(pages) == 2, nbytes=1)

    memory = Memory(world.ws)
    before = memory.endpoints_path.read_bytes()
    reader: Any = types.SimpleNamespace(read_page=read_page)
    guard = _guard(_scope(INGEST_SCOPE["assets"]))
    if error is None:
        assert not run_import(reader, guard, memory, config=world.built[-1]).ran
    else:
        with pytest.raises(BurpError):
            run_import(reader, guard, memory, config=world.built[-1])
    assert len(pages) == 2 and memory.endpoints_path.read_bytes() == before


def test_i892_only_a_host_with_nothing_but_bare_recon_records_is_marked(tmp_path: Path) -> None:
    memory = Memory(tmp_path)
    hosts = {n: f"{n}.x.example" for n in ("bare", "burp", "param", "note", "config", "quiet")}
    for host in hosts.values():
        for path in ("/", "/z"):
            memory.add_endpoint(_ep(f"https://{host}{path}", source="recon"))
    memory.add_endpoint(_ep(f"https://{hosts['burp']}/b"))
    memory.add_endpoint(_ep(f"https://{hosts['param']}/p", "q", source="recon"))
    memory.add_endpoint(_ep(f"https://{hosts['note']}/n", source="recon", notes="nuclei:x(info)"))
    memory.add_endpoint(_ep(f"https://{hosts['config']}/c", source="cmdi_config"))
    for host in hosts.values():
        memory.add_endpoint(_ep(f"https://{host}/last", source="recon"))
    before = memory.endpoints_path.read_text("utf-8").splitlines()
    named = {h for n, h in hosts.items() if n != "quiet"}
    for _ in range(2):  # idempotent
        mark_seen(memory, {"zz_unknown", *named})
        after = memory.endpoints_path.read_text("utf-8").splitlines()
        assert after[:len(before)] == before and len(after) == len(before) + 1
    mark = json.loads(after[-1])
    assert mark["host"] == hosts["bare"] and mark["notes"] == BURP_SEEN
    assert {**mark, "notes": ""} in [json.loads(ln) for ln in before]


def test_i892_the_marker_changes_neither_leads_nor_score(tmp_path: Path) -> None:
    run = _run(tmp_path, WALL, site=_wall)
    before = run.memory.endpoints()
    mark_seen(run.memory, {H})
    after = run.memory.endpoints()
    assert after != before
    assert score_assets(run.inv, after) == score_assets(run.inv, before)


def test_i892_the_importer_only_changed_run_import() -> None:
    _need_base()
    base = _definitions(_show(IMPORTER))
    now = _definitions((REPO / IMPORTER).read_text("utf-8"))
    assert {k for k in base if now.get(k) != base[k]} == {"run_import"}
    assert set(now) - set(base) == {"BURP_SEEN", "_HistoryTap", "mark_seen"}
    assert not _git("diff", "--name-only", BH65_BASE, "--",
                    "src/bughunter/integrations/burp_mcp/ingest.py").strip()


# === I891 the audit table of §BH65.3(2): every field received is closed, bounded or justified ==

XW: dict[str, Any] = dict(WILD, httpx1=X_WALL, site=_wall)
OPEN_443 = _nmap_xml({SCAN_IP: [(443, "https")]})
TORN_8443 = (f'<nmaprun><host><address addr="{SCAN_IP}" addrtype="ipv4"/><ports><port '
             'protocol="tcp" portid="8443"><state state="open"/>')
ONE_PORT = '<port protocol="tcp" portid="8443"><state state="{0}"/></port></ports>'
OPEN_8443 = f"<ports>{ONE_PORT.format('open')}"
ODD_NMAP = [
    TORN_8443, "zz_unknown", OPEN_443 + "zz_unknown", "<zz_unknown/>",
    OPEN_443.replace("</ports>", ONE_PORT.format("open|filtered")),
    OPEN_443.replace("</ports>", ONE_PORT.format("zz_unknown")),
    OPEN_443.replace("</ports>", ONE_PORT.replace("tcp", "udp").format("open")),
    OPEN_443.replace("</ports>", ONE_PORT.replace("8443", "99999").format("open")),
    OPEN_443.replace("</ports>", '<port protocol="tcp" portid="8443"/></ports>'),
    OPEN_443.replace('name="https"', 'name="https" product="zz_unknown"'),
    OPEN_443.replace("</nmaprun>", "<zz_unknown/></nmaprun>"),
    OPEN_443.replace("</nmaprun>", '<host><address addr="198.51.100.250" addrtype="ipv4"/>'
                                   "</host></nmaprun>"),
    OPEN_443.replace("</ports>", '<extraports state="open|filtered" count="5"/></ports>'),
    # an open port outside the one place ``ports`` is read from
    *[OPEN_443.replace("</nmaprun>", f"{x}</nmaprun>") for x in (
        f"<host>{OPEN_8443}</host>", OPEN_8443,
        f'<hosthint><address addr="{SCAN_IP}" addrtype="ipv4"/>{OPEN_8443}</hosthint>',
        *(f'<host><address addr="{SCAN_IP}"{kind}/>{OPEN_8443}</host>' for kind in (
            ' addrtype="zz_unknown"', "", ' addrtype="mac"', ' addrtype="ipv4"')),
        '<runstats><finished exit="error" errormsg="zz_unknown"/></runstats>',
        '<runstats><finished exit="error"/></runstats>',
        '<runstats><finished exit="success" errormsg="zz_unknown"/></runstats>',
        "zz_unknown 8443 open")],
    # an attribute, a text, a value or a repetition nobody expected
    *[OPEN_443.replace(tag, f'{tag} zz_unknown="/app"') for tag in (
        "<nmaprun", "<host", "<address", "<ports", "<port ", "<state", "<service")],
    OPEN_443.replace("</ports>", "zz_unknown</ports>"),
    OPEN_443.replace("<ports>", "<ports>zz_unknown"),
    OPEN_443.replace("<ports>", '<status state="down"/><ports>'),
    OPEN_443.replace("<ports>", "<status/><ports>"),
    OPEN_443.replace("</ports>", '<port protocol="tcp" portid="443"><state state="closed"/>'
                                 "</port></ports>"),
    OPEN_443.replace('<state state="open"/>', '<state state="open"/><state state="closed"/>'),
    OPEN_443.replace(f'<address addr="{SCAN_IP}" addrtype="ipv4"/>', ""),
    OPEN_443.replace(' addrtype="ipv4"', ' addrtype="mac"'),
    OPEN_443.replace(' addrtype="ipv4"', ""),
    "<nmaprun></nmaprun>"]
REAL_NMAP = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.94 scan initiated as: nmap -n -Pn -sT -oX - {SCAN_IP} -->
<nmaprun scanner="nmap" args="nmap -n" start="1" version="7.94" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="6" services="80,443"/>
<verbose level="0"/>
<debugging level="0"/>
<host starttime="1" endtime="2"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="{SCAN_IP}" addrtype="ipv4"/>
<hostnames>
</hostnames>
<ports><extraports state="filtered" count="5">
<extrareasons reason="no-response" count="5" proto="tcp" ports="80,8000"/>
</extraports>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="0"/><service \
name="https" method="table" conf="3"/></port>
</ports>
<times srtt="1" rttvar="1" to="1"/>
</host>
<runstats><finished time="2" elapsed="1" summary="done" exit="success"/><hosts up="1" down="0"/>
</runstats>
</nmaprun>
"""


def test_i891_a_real_nmap_document_is_carried_by_ports() -> None:
    lines = [line.strip() for line in REAL_NMAP.splitlines() if line.strip()]  # as _OutputTap
    assert rp._nmap_plain("\n".join(lines), frozenset({SCAN_IP}))
    hint = REAL_NMAP.replace("<host ", '<hosthint><status state="up" reason="unknown-response" '
                             f'reason_ttl="0"/>\n<address addr="{SCAN_IP}" addrtype="ipv4"/>\n'
                             "<hostnames>\n</hostnames>\n</hosthint>\n<host ", 1)
    assert hint != REAL_NMAP and rp._nmap_plain(hint, frozenset({SCAN_IP}))
    assert not rp._nmap_plain(REAL_NMAP, frozenset({SCAN_IP, "198.51.100.250"}))  # one is missing
    assert not rp._nmap_plain("\n".join(lines[:-1]), frozenset({SCAN_IP}))


@pytest.mark.parametrize("nmap", ODD_NMAP)
def test_i891_nmap_output_that_ports_do_not_carry(tmp_path: Path, nmap: str) -> None:
    kw: dict[str, Any] = dict(assets=(H, IP_URL), site=_wall, httpx1=[
        _rec(A, 403, a=[SCAN_IP]), _rec(f"https://{SCAN_IP}", 403, a=[SCAN_IP])])
    whole = OPEN_443.replace("</ports>", ONE_PORT.format("closed"))
    good = _run(tmp_path / "good", nmap=whole, **kw).verdicts()
    assert good[H] == good[SCAN_IP] == "skip: waf-wall"
    odd = _run(tmp_path / "odd", nmap=nmap, **kw)
    assert odd.verdicts()[H] == odd.verdicts()[SCAN_IP] == "unknown: forbidden"


@pytest.mark.parametrize("out", [
    "app\n" + _ffuf_report(), _ffuf_report() + "app\n", _ffuf_report() * 2, "{}\n",
    '{"results": [], "zz_unknown": 1}\n', '{"results": [{"url": "x"}], "results": []}\n'])
def test_i891_ffuf_is_judged_on_every_line(tmp_path: Path, out: str) -> None:
    empty = '{"commandline": "x", "time": "t", "results": [], "config": {}}\n'
    for report in (empty, _ffuf_report()):
        assert _run(tmp_path / str(len(report)), **XW, ffuf={
            f"{UA}/FUZZ": report}).verdicts()[XA] == "skip: waf-wall"
    assert _run(tmp_path / "odd", **XW, ffuf={
        f"{UA}/FUZZ": out}).verdicts()[XA] == "unknown: forbidden"


def _says(reason: str) -> Site:
    return lambda _: httpx.Response(
        403, html="Access Denied", extensions={"reason_phrase": reason.encode()})


def test_i891_the_reason_phrase_is_read(tmp_path: Path) -> None:
    for i, reason in enumerate(("Forbidden", "", "Access Denied")):
        run = _run(tmp_path / str(i), **{**XW, "site": _says(reason)})
        assert run.verdicts()[XA] == "skip: waf-wall", reason
    assert _run(tmp_path / "own", **{**XW, "site": _says("Login required")}).verdicts()[
        XA] == "unknown: forbidden"
    named = _run(tmp_path / "b", **PAIR, httpx1=X_OK + B_WALL, site=lambda q: _says(
        f"see {XB}" if q.url.host == XA else "Forbidden")(q))
    assert named.evidence(XB)["partial"] is True
    assert named.verdicts()[XB] == "unknown: forbidden"


@pytest.mark.parametrize("line", [
    _rec(UA, 403).replace('"status_code"', '"status_code": 200, "status_code"'),
    _rec(f"{UA}:9443", 403, input=XA, failed=True), _rec(f"https://u:p@{XA}/", 200)])
def test_i891_a_second_httpx_line_that_contradicts(tmp_path: Path, line: str) -> None:
    run = _run(tmp_path, **{**XW, "httpx1": [*X_WALL, line]})
    assert not run.verdicts()[XA].startswith("skip")


def test_i891_an_httpx_answer_no_asset_carries_is_partial(tmp_path: Path) -> None:
    """URL asset: the record of another port of the same host is refused by the scope."""
    line = _rec(f"{A}:9443", 200)
    kw: dict[str, Any] = dict(assets=(f"{A}/",), site=_wall)
    assert _run(tmp_path / "w", WALL, **kw).verdicts()[H] == "skip: waf-wall"
    assert _run(tmp_path / "o", [*WALL, line], **kw).verdicts()[H] == "unknown: forbidden"


@pytest.mark.parametrize("url", [f"https://u:p@{XA}/", f"{UA}/#/login", f"{UA}/?q"])
def test_i891_only_the_bare_seed_is_an_echo(url: str) -> None:
    assert rp._katana_plain(f"{UA}/", UA) and rp._katana_plain(f"{UA}:443", UA)
    record = json.dumps({"request": {"method": "GET", "endpoint": url}, "response": {
        "status_code": 403, "headers": PLAIN_HEADS}})
    assert not rp._katana_plain(url, UA) and not rp._katana_plain(record, UA)
    assert rp._katana_plain(record.replace(json.dumps(url), json.dumps(UA)), UA)
    big = json.loads(record.replace(json.dumps(url), json.dumps(UA)))
    big["response"]["content_length"] = 50_000
    assert not rp._katana_plain(json.dumps(big), UA)


CLOSED_VALUES = [
    ("date", "see /app"), ("expires", "login"), ("keep-alive", "app=1"),
    ("referrer-policy", "zz-unknown"), ("cf-cache-status", "zz"), ("cf-ray", "app-cdg"),
    ("x-cache", "lambdageneratedresponse from cloudfront"), ("x-amz-cf-pop", "login"),
    ("via", "1.1 app.cloudfront.net (cloudfront)"), ("content-type", "text/html; charset=zz"),
    ("location", "https://u:p@www.other.test/"), ("location", "https://www.other.test/%3Fnext"),
    ("location", "https://www.other.test/;a"), ("server", "nginx/" + "1" * 13)]


@pytest.mark.parametrize(("name", "value"), CLOSED_VALUES)
def test_i891_header_values_are_closed_not_free_text(name: str, value: str) -> None:
    heads = {**PLAIN_HEADS, "location": AWAY}
    good = {"date": "Tue, 22 Dec 2026 10:00:00 GMT", "expires": "0", "keep-alive": "timeout=5",
            "referrer-policy": "strict-origin-when-cross-origin", "cf-cache-status": "DYNAMIC",
            "cf-ray": "8a1b2c3d4e5f6071-CDG", "x-cache": "Error from cloudfront",
            "x-amz-cf-pop": "CDG50-P1",
            "via": f"1.1 {'0a' * 16}.cloudfront.net (CloudFront)"}
    assert rp._plain(f"{UA}/", 301, {**heads, **good})
    assert not rp._plain(f"{UA}/", 301, {**heads, **good, name: value})
    assert not rp._plain(f"{UA}/", 301, {**heads, "Server": "nginx"})  # a name given twice


@pytest.mark.parametrize(("status", "page"), [
    (301, '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>301 Moved '
          "Permanently</title>\n</head><body>\n<h1>Moved Permanently</h1>\n<p>The document has "
          f'moved <a href="{AWAY}">here</a>.</p>\n<hr>\n<address>Apache Server at a.x.example '
          "Port 443</address>\n</body></html>\n"),
    (302, "<html>\r\n<head><title>302 Found</title></head>\r\n<body>\r\n<center><h1>302 Found"
          "</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")])
def test_i891_default_redirect_pages(status: int, page: str) -> None:
    heads = {**PLAIN_HEADS, "location": AWAY}
    for reason in ("Moved Permanently", "Moved Temporarily", "Found", "See Other", ""):
        assert rp._plain(f"{UA}/", status, heads, title=reason, body=page)
    for odd in ("<!DOCTYPE html SEE /app>", "<!-- a padding to disable login at app -->"):
        assert not rp._plain(f"{UA}/", status, heads, body=page + odd)


# What §BH65.3(2) declares IGNORED, with its reason; everything else admitted must be CLOSED.
IGNORED_HTTPX = frozenset({"timestamp", "time", "input", "cdn", "cdn_name", "cdn_type", "a", "aaaa",
                           "cname", "resolvers", "host", "host_ip"})


def test_i891_every_admitted_key_is_closed_or_declared_ignored() -> None:
    record = json.loads(_rec(UA, 403))
    twice = {"Server": "gunicorn", "server": "nginx"}  # one name, two spellings
    assert not rp._httpx_plain({**record, "header": twice})
    for key in rp._HTTPX_KEYS:
        odd = {**record, key: "zz_unknown /app"}
        assert rp._httpx_plain(odd) is (key in IGNORED_HTTPX), key
    heads = {**PLAIN_HEADS, "location": AWAY}
    for name in rp._PLAIN_HEADERS:
        assert not rp._plain(f"{UA}/", 301, {**heads, name: "zz_unknown /app"}), name
    line = {"timestamp": "t", "request": {"method": "GET", "endpoint": UA}, "response": {
        "status_code": 403, "headers": PLAIN_HEADS}}
    assert rp._katana_plain(json.dumps(line), UA)
    for part, keys in zip((None, "request", "response"), rp._KATANA_KEYS, strict=True):
        for key in keys - {"timestamp"}:
            odd = json.loads(json.dumps(line))
            (odd if part is None else odd[part])[key] = "zz_unknown /app"
            assert not rp._katana_plain(json.dumps(odd), UA), (part, key)
    report = {"results": []}
    for key in rp._FFUF_KEYS:
        odd = {**report, key: "zz_unknown /app"}
        assert rp._ffuf_plain([json.dumps(odd)]) is (key != "results"), key


# --- fourth pass, end to end ------------------------------------------------------------------

@pytest.mark.parametrize(("own", "named", "body"), [
    ("a-b.x.example", "ab.x.example", 'x="https://ab.x.example/v1/"+id'),
    ("ab.x.example", "a-b.x.example", 'x="https://a-b.x.example/v1/"+id'),
    ("webapp.x.example", "app.x.example", '{"web":"app.x.example"}'),
    ("myapi.x.example", "api.x.example", 'var my="//api.x.example/v1/"+id'),
    ("v1.app.x.example", "app.x.example", 'v1="app.x.example"'),
    ("app.x.example", "webapp.x.example", '"web" + "app.x.example"')])
def test_i889_a_name_inside_the_letters_of_the_speaker(
        tmp_path: Path, own: str, named: str, body: str) -> None:
    kw: dict[str, Any] = dict(
        assets=("*.x.example",), subs=(own, named), katana={
            f"https://{own}": f"https://{own}/a.js\n"},
        httpx1=[_rec(f"https://{own}", 200, tech=["Nginx"]), _rec(f"https://{named}", 403)])
    quiet = _run(tmp_path / "q", site=_script(f'x="https://{own}/v1/"+id'), **kw)
    assert quiet.verdicts()[named] == "skip: waf-wall"  # the speaker names itself only
    said = _run(tmp_path / "n", site=_script(body), **kw)
    assert _md_verdicts(said.text)[named] == said.verdicts()[named] == "unknown: forbidden"


def test_i889_an_ip_in_two_literals_end_to_end(tmp_path: Path) -> None:
    half = len(INPUT_IP) // 2
    run = _run(tmp_path, assets=("*.x.example", INPUT_IP), subs=(XA,), httpx1=X_OK,
               katana={UA: f"{UA}/a.js\n"}, nmap=_nmap_xml({INPUT_IP: [(8080, "http")]}),
               httpx2=[_rec(f"http://{INPUT_IP}:8080", 403, port=8080, host_ip=INPUT_IP)],
               site=_script(f'x="{INPUT_IP[:half]}" + "{INPUT_IP[half:]}"'))
    assert run.verdicts()[INPUT_IP] == "unknown: forbidden"


@pytest.mark.parametrize("line", [
    {"tag": "form", "attribute": "action", "source": f"{UA}/login"}, {"size": 50_000}],
    ids=["found-in-a-page", "big"])
def test_i891_katana_says_more_than_the_wall_end_to_end(
        tmp_path: Path, line: dict[str, Any]) -> None:
    page = {k: v for k, v in line.items() if k != "size"}
    record = {"request": {"method": "GET", "endpoint": UA, **page}, "response": {
        "status_code": 403, "headers": PLAIN_HEADS, "content_length": line.get("size", 9)}}
    run = _run(tmp_path, **XW, katana={UA: json.dumps(record) + "\n"})
    assert run.evidence(XA)["partial"] is True
    assert run.verdicts()[XA] == "unknown: forbidden"


@pytest.mark.parametrize("location", ["https://u:p@www.other.test/",
                                      "https://www.other.test/%3Fnext"])
def test_i891_a_location_that_may_carry_a_way_back(tmp_path: Path, location: str) -> None:
    run = _run(tmp_path, [_redir(UA, 301, location)], **WILD, site=_to(location))
    assert run.verdicts()[XA] == "unknown: redirect"


def test_i891_what_contradicts_nothing_keeps_the_skip(tmp_path: Path) -> None:
    cdn = _rec(UA, 403, cdn=True, cdn_name="zz_unknown", cdn_type="zz_unknown")
    for name, kw in (("cdn", {**XW, "httpx1": [cdn]}),
                     ("gau", {**XW, "gau": f"HTTPS://{XA.upper()}/\n"})):
        assert _run(tmp_path / name, **kw).verdicts()[XA] == "skip: waf-wall", name
