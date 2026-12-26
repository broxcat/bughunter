"""BH33 gate: the recon a ``campaign`` runs writes what ``bughunter recon`` writes (PLAN
« Incrément BH33 », I976–I985).

Always through the real commands, in two state folders: ``cli.main(["recon", …])`` and
``cli.main([…, "campaign", "run", …])``, on one fake target and fake tools whose answers depend on
what is ASKED, never on a call number. No network, no model reached; ``time.sleep`` is recorded,
except in I982 (real clock).
"""

from __future__ import annotations

import ast
import itertools
import json
import re
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

from _unattended_rig import CARD, HOST, URig, make_rig
from bughunter import cli
from bughunter.campaign import CampaignStore
from bughunter.orchestrator import recon_pipeline as rp
from bughunter.security import Halt, Scope, detect_scope_asset
from bughunter.security import scope_guard as scope_guard_mod
from bughunter.security.halt import HALT_KINDS, HaltKind
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult
from bughunter.tools.recon.fingerprint import favicon_hash
from test_recon_ffuf_accept import _hermetic, _show
from test_recon_katana_accept import _git, _names, _untracked
from test_recon_orchestration import _guard, _hx, _nmap_xml, _scope
from test_scope_port_exclusion import _changed, _definitions, _imports

__all__ = ["_hermetic"]  # autouse here too: no BUGHUNTER_* variable, no socket

REPO = Path(__file__).resolve().parents[1]
BASE = "e30b9ed"  # the BH33 base (PLAN v1.105)
NEW_TEST = "tests/test_campaign_recon_parity.py"
CLI_PY, PIPELINE = "src/bughunter/cli.py", "src/bughunter/orchestrator/recon_pipeline.py"

ICON = b"icon-bytes"
IP = "192.0.2.7"
A, B, C = "a.example", "b.example", "c.example"
ARTEFACTS = ("openapi", "js-extract", "favicon", "assets.json")
BUNDLE = b"fetch('/api/data?uid=1');"
SPEC = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {"/api/orders": {
    "get": {"parameters": [{"name": "status", "in": "query", "schema": {"type": "string"}}],
            "responses": {}}}}}
Site = Callable[[httpx.Request], httpx.Response]


# === one fake target, two state folders =======================================================

def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _app(request: httpx.Request) -> httpx.Response:
    """An application: a favicon, a spec, a script; 404 elsewhere."""
    path = request.url.path
    if path == "/favicon.ico":
        return httpx.Response(200, content=ICON)
    if path == "/openapi.json":
        return httpx.Response(200, json=SPEC)
    return httpx.Response(200, content=BUNDLE) if path == "/app.js" else httpx.Response(404)


def _wall(_: httpx.Request) -> httpx.Response:
    return httpx.Response(403, html="Access Denied")


def _page(host: str, **kw: Any) -> dict[str, Any]:
    return {"status_code": 200, "title": f"App {host}", "content_length": 100 + len(host),
            "content_type": "text/html", **kw}


@dataclass
class Seen:
    """One request of our client: ``client`` is its rank among the clients built."""

    url: str
    cookie: str | None
    client: int


@dataclass
class Out:
    """What one command did and left."""

    code: int
    tdir: Path
    seen: list[Seen]
    launches: list[tuple[list[str], str | None]]

    def requests(self) -> list[str]:
        return [s.url for s in self.seen]

    def raw(self, name: str = "assets.json") -> bytes:
        return (self.tdir / name).read_bytes()

    def inventory(self, *drop: str) -> dict[str, Any]:
        """``assets.json``, the keys ``drop`` removed from every asset."""
        doc: dict[str, Any] = json.loads(self.raw())
        return {**doc, "assets": [{k: v for k, v in a.items() if k not in drop}
                                  for a in doc["assets"]]}

    def scoped(self) -> dict[str, Any]:
        """What a merged inventory must share with a NEW CLI recon of the same scope."""
        return {k: v for k, v in self.inventory("evidence").items()
                if k not in ("oos_drops", "cdn_excluded")}

    def assets(self) -> dict[str, dict[str, Any]]:
        return {a["host"]: a for a in self.inventory()["assets"]}

    def ledger(self) -> list[dict[str, Any]]:
        path = self.tdir / "endpoints.jsonl"
        lines = path.read_text("utf-8").splitlines() if path.exists() else []
        return [{k: v for k, v in json.loads(ln).items() if k not in ("id", "ts")}
                for ln in lines]

    def sources(self) -> set[str]:
        return {p["source"] for ep in self.ledger() for p in ep["params"]}

    def section(self, title: str) -> str:
        return self.raw("recon.md").decode("utf-8").split(f"{title}\n", 1)[1].split("\n\n", 1)[0]


class Client(HttpClient):
    """The real client, its ``close`` counted."""

    closed = 0

    def close(self) -> None:
        self.closed += 1
        super().close()


@dataclass
class World:
    """The fake target (``pages``: root URL -> its httpx record; ``links``: origin -> what katana
    finds; ``site``: what our client gets) and the commands run on it."""

    rig: URig
    mp: pytest.MonkeyPatch
    assets: list[str]
    exclusions: list[str] = field(default_factory=list)
    pages: dict[str, dict[str, Any]] = field(default_factory=dict)
    links: dict[str, list[str]] = field(default_factory=dict)
    subs: list[str] = field(default_factory=list)
    ports: dict[str, list[tuple[int, str]]] = field(default_factory=dict)
    site: Site = _app
    seen: list[Seen] = field(default_factory=list)
    launches: list[tuple[list[str], str | None]] = field(default_factory=list)
    clients: list[Client] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)  # run_recon_pipeline keywords
    icons: list[object] = field(default_factory=list)          # favicon hashes, per recon
    strip: tuple[str, ...] = ()                                # keywords withheld from it
    naps: list[float] = field(default_factory=list)            # time.sleep
    frozen: bool = False                                       # our client never really waits
    on_tool: Callable[[list[str]], None] = lambda argv: None

    # --- the fake tools (a CommandRunner) ---
    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.launches.append((list(argv), stdin))
        self.on_tool(argv)
        tool, out = argv[0], ""
        if tool == "subfinder":
            out = "".join(json.dumps({"host": h, "input": argv[-1]}) + "\n" for h in self.subs)
        elif tool == "httpx":
            asked = (stdin or "").split()
            for token in asked:  # as httpx 1.12.0: what was asked, or https then http
                tried = [token, token.rstrip("/")] if "//" in token else [
                    f"https://{token}", f"http://{token}"]
                if url := next((u for u in tried if u in self.pages), None):
                    shown = token if "//" in token else url
                    out += _hx(shown, **self.pages[url]) + "\n"
        elif tool == "nmap":
            out = _nmap_xml({ip: found for ip, found in self.ports.items() if ip in argv})
        elif tool == "katana":
            origin = _origin(argv[argv.index("-u") + 1])
            out = "".join(f"{link}\n" for link in self.links.get(origin, []))
        elif tool == "ffuf":
            out = json.dumps({"results": []}) + "\n"
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")

    # --- the client and the pipeline, as the CLI builds and calls them ---
    def client(self, guard: Any, **_kw: Any) -> Client:
        rank = len(self.clients)

        def handler(request: httpx.Request) -> httpx.Response:
            self.seen.append(Seen(str(request.url), request.headers.get("cookie"), rank))
            return self.site(request)

        built = Client(guard, client=httpx.Client(transport=httpx.MockTransport(handler)))
        if self.frozen:  # HttpClient bound time.sleep at its definition
            built._sleep = lambda _s: None
        self.clients.append(built)
        return built

    def pipeline(self, **kw: Any) -> rp.ReconReport:
        self.calls.append(kw)
        report = rp.run_recon_pipeline(**{k: v for k, v in kw.items() if k not in self.strip})
        self.icons += [a["favicon_hash"] for a in report.assets]
        return report

    # --- the commands ---
    def tdir(self, label: str) -> Path:
        return self.rig.tmp / label / f"bughunter_{HOST}"

    def main(self, label: str, *argv: str) -> Out:
        """``cli.main(argv)`` in the state folder ``label``, under the CURRENT scope."""
        tdir = self.tdir(label)
        tdir.mkdir(parents=True, exist_ok=True)
        self.mp.setenv("BUGHUNTER_STATE_DIR", str(tdir.parent))
        (tdir / "scope.json").write_text(
            json.dumps({"assets": self.assets, "exclusions": self.exclusions}), "utf-8")
        seen, launches = len(self.seen), len(self.launches)
        code = cli.main(list(argv))
        return Out(code, tdir, self.seen[seen:], self.launches[launches:])

    def recon(self, label: str = "cli") -> Out:
        out = self.main(label, "recon", HOST)
        assert out.code == 0
        return out

    def fresh(self) -> Out:
        """The oracle: the CLI on the CURRENT scope, in a state folder never used."""
        return self.recon(f"fresh{len(self.calls)}")

    def campaign(self, label: str = "campaign", *extra: str) -> Out:
        return self.main(label, "--model", CARD, "campaign", "run", HOST, "--no-surface", *extra)

    def resume(self, label: str = "campaign", *extra: str) -> Out:
        return self.main(label, "--model", CARD, "campaign", "resume", HOST, *extra)

    def items(self, label: str = "campaign") -> dict[str, Any]:
        store = CampaignStore(self.tdir(label))
        meta = store.load_meta()
        assert meta is not None
        return {i.key: i for i in store.items(meta.id) if i.kind == "asset"}


def _host_site(*urls: str) -> dict[str, list[str]]:
    """Each root links its script, an object id and a query parameter."""
    return {_origin(u): [f"{_origin(u)}/app.js", f"{_origin(u)}/orders/1",
                         f"{_origin(u)}/find?q=1"] for u in urls}


def _apps(*urls: str, **kw: Any) -> dict[str, Any]:
    return {"pages": {u: _page(urlsplit(u).netloc) for u in urls}, "links": _host_site(*urls),
            **kw}


Make = Callable[..., World]


@pytest.fixture
def make(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Make:
    def build(*assets: str, rps: str = "1000", **kw: Any) -> World:
        rig = make_rig(tmp_path, monkeypatch, rps=rps)
        world = World(rig, monkeypatch, list(assets), **kw)
        monkeypatch.setattr(cli, "HttpClient", world.client)
        monkeypatch.setattr(rp, "SubprocessRunner", lambda: world)
        monkeypatch.setattr(cli, "run_recon_pipeline", world.pipeline)
        monkeypatch.setattr(time, "sleep", world.naps.append)
        return world
    return build


# === I976 parity, one asset ===================================================================

WILD = [f"{n}.{HOST}" for n in ("x", "y", "z")]
CASES: dict[str, tuple[str, dict[str, Any]]] = {
    "host": (HOST, _apps(f"https://{HOST}")),
    "url": (f"https://{HOST}:8443/", _apps(f"https://{HOST}:8443")),
    "wildcard": (f"*.{HOST}", _apps(*(f"https://{h}" for h in WILD), subs=WILD)),
    # a favicon is only fetched for an httpx pass-1 host, never for a bare IP: CLI alike
    "ip": (IP, _apps(f"http://{IP}:8080", ports={IP: [(8080, "http")]})),
}


def _same(one: Out, other: Out) -> None:
    """The two commands did and wrote the same thing."""
    assert one.raw() == other.raw()
    assert one.raw("recon.md") == other.raw("recon.md")
    assert one.ledger() == other.ledger()
    assert one.requests() == other.requests()
    assert one.launches == other.launches


@pytest.mark.parametrize("case", list(CASES))
def test_i976_a_one_asset_campaign_writes_what_the_cli_writes(make: Make, case: str) -> None:
    asset, kw = CASES[case]
    world = make(asset, **kw)
    cli_out, camp = world.recon(), world.campaign()
    assert len(world.calls) == 2  # ONE recon each: the campaign stopped at its gate or is done
    _same(cli_out, camp)
    # CONTROL: never an empty comparison
    assert {"openapi", "js-extract"} <= camp.sources()
    assert len(camp.inventory()["assets"]) == max(1, len(world.subs)) and camp.requests()
    icons = {a["favicon_hash"] for a in camp.assets().values()}
    assert icons == ({None} if case == "ip" else {favicon_hash(ICON)})


def test_i976_a_host_that_disappeared_leaves_as_with_the_cli(make: Make) -> None:
    asset, kw = CASES["wildcard"]
    world = make(asset, **kw)
    for label in ("cli", "campaign"):
        assert set(world.recon(label).assets()) == set(WILD)
    world.subs = WILD[:2]
    cli_out, camp = world.recon(), world.campaign()
    _same(cli_out, camp)
    assert set(camp.assets()) == set(WILD[:2])


# === I977 each artefact, named ================================================================

def _lost(make: Make, *strip: str) -> set[str]:
    """The artefacts a one-asset campaign does not produce, ``strip`` withheld."""
    world = make(HOST, **_apps(f"https://{HOST}"), strip=strip)
    out = world.campaign()
    got = {"openapi": "openapi" in out.sources(), "js-extract": "js-extract" in out.sources(),
           "favicon": world.icons == [favicon_hash(ICON)],
           "assets.json": (out.tdir / "assets.json").is_file()}
    assert tuple(got) == ARTEFACTS and out.ledger()
    return {name for name, there in got.items() if not there}


@pytest.mark.parametrize("artefact", ARTEFACTS)
def test_i977_the_campaign_produces(make: Make, artefact: str) -> None:
    assert artefact not in _lost(make), f"{artefact} lost"


def test_i977_without_http_openapi_js_extract_and_favicon_are_lost(make: Make) -> None:
    assert _lost(make, "http") == {"openapi", "js-extract", "favicon"}


def test_i977_without_views_dir_assets_json_is_lost(make: Make) -> None:
    assert _lost(make, "views_dir") == {"assets.json"}


# === I978 several assets ======================================================================

def _three(make: Make, **kw: Any) -> World:
    """a and b are clones, c is not."""
    world = make(A, B, C, **_apps(*(f"https://{h}" for h in (A, B, C))), **kw)
    for host in (A, B):
        world.pages[f"https://{host}"] |= {"title": "Same", "content_length": 9}
    return world


def test_i978_three_assets_give_the_cli_inventory(make: Make) -> None:
    world = _three(make)
    cli_out, camp = world.recon(), world.campaign()
    assert [len(c["scope"].assets) for c in world.calls] == [3, 1, 1, 1]
    assert camp.inventory("evidence") == cli_out.inventory("evidence")
    clones = {h: a["clone_of"] for h, a in camp.assets().items()}
    assert clones == {A: None, B: A, C: None}
    assert camp.inventory()["phase0"]["httpx"] == [A, B, C]
    assert all(a["evidence"]["partial"] is True for a in camp.assets().values())
    for host in (A, B, C):
        assert f"- {host}/orders/{{id}}" in camp.section("## Candidates"), host
        assert f"GET {host}/find: q (query" in camp.section("## Parameters"), host


@pytest.mark.parametrize(("assets", "skipped"), [((A,), True), ((A, B, C), False)])
def test_i978_no_skip_rests_on_a_merged_inventory(make: Make, assets: tuple[str, ...],
                                                 skipped: bool) -> None:
    pages = {f"https://{h}": _page(h, status_code=403, title="Access Denied") for h in assets}
    world = make(*assets, pages=pages, site=_wall)
    cli_out, camp = world.recon(), world.campaign()
    assert "- skip: waf-wall" in cli_out.section("## Surface triage")  # CONTROL
    triage = camp.section("## Surface triage")
    assert ("- skip:" in triage) is skipped and set(camp.assets()) == set(assets)
    if not skipped:
        assert f"- unknown: forbidden (3): {A}, {B}, {C}" in triage


# === I979 one host, several assets ============================================================

def test_i979_one_host_on_two_ports_in_any_order(make: Make) -> None:
    urls = [f"http://{HOST}:3000/", f"http://{HOST}:4000/"]
    world = make(**_apps(*(u.rstrip("/") for u in urls)))
    docs = []
    for rank, order in enumerate((urls, urls[::-1])):
        world.assets = order
        for out in (world.recon(f"r{rank}"), world.campaign(f"c{rank}")):
            assert out.assets()[HOST]["urls"] == urls
            docs.append(out.inventory("evidence"))
    assert docs[0] == docs[1] == docs[2] == docs[3]
    assert docs[0]["assets"][0]["title"] == f"App {HOST}:3000"  # the primary URL's


# Which page a host shows (PLAN §BH33.2-A3): asset values, the ports nmap finds on IP, the URLs
# that answer, and the one whose page facts the CLI keeps.
PAGE_OF: dict[str, tuple[tuple[str, ...], tuple[int, ...], tuple[str, ...], str]] = {
    "same-url": ((f"http://{IP}:8080/", IP), (8080,), (f"http://{IP}:8080",),
                 f"http://{IP}:8080"),
    "smaller-port-found": (
        (f"http://{IP}:8443/", f"http://{IP}:9443/", IP), (8080, 8443, 9443),
        tuple(f"http://{IP}:{p}" for p in (8080, 8443, 9443)), f"http://{IP}:8443"),
    "path": ((f"http://{IP}:8443/app/", IP), (8443,),
             (f"http://{IP}:8443", f"http://{IP}:8443/app/"), f"http://{IP}:8443/app/"),
    "ip-port-80": ((f"http://{IP}:8080/", IP), (80, 8080),
                   (f"http://{IP}:80", f"http://{IP}:8080"), f"http://{IP}:8080"),
    "https": ((A, f"https://{A}:4000/"), (), (f"http://{A}", f"https://{A}:4000"),
              f"https://{A}:4000"),
    "name": ((f"http://{A}:3000/", A), (), (f"http://{A}", f"http://{A}:3000"), f"http://{A}"),
}


@pytest.mark.parametrize("case", list(PAGE_OF))
def test_i979_the_page_is_the_one_the_cli_shows_in_any_order(make: Make, case: str) -> None:
    assets, ports, urls, shown = PAGE_OF[case]
    host = urlsplit(shown).hostname
    pages = {u: _page("h", title=u) for u in urls}
    twin = {"https://z.example": pages[shown]}  # the same page: a clone of the host
    world = make(pages=pages | twin, ports={IP: [(p, "http") for p in ports]})
    for rank, order in enumerate(itertools.permutations(assets)):
        world.assets = [*order, "z.example"]
        cli_out, camp = world.recon(f"r{rank}"), world.campaign(f"c{rank}")
        assert camp.scoped() == cli_out.scoped(), order
        entry = camp.assets()[host]
        assert (entry["title"], entry["favicon_hash"]) == (shown, favicon_hash(ICON)), order
        assert camp.assets()["z.example"]["clone_of"] == host
        for page in pages.values():  # and again, once every page has changed
            page["title"] += " v2"
        again = world.campaign(f"c{rank}")
        assert again.scoped() == world.recon(f"r{rank}").scoped(), order
        assert again.assets()[host]["title"] == f"{shown} v2", order
        for page in pages.values():
            page["title"] = page["title"].removesuffix(" v2")


@pytest.mark.parametrize("swap", [False, True])
def test_i979_a_page_that_never_answers_twice_the_same_keeps_its_favicon(make: Make, swap: bool,
                                                                      ) -> None:
    url, sizes = f"http://{IP}:8080", itertools.count(100)
    world = make(*[f"{url}/", IP][:: -1 if swap else 1], ports={IP: [(8080, "http")]})

    def another(argv: list[str]) -> None:
        if argv[0] == "httpx":
            size = next(sizes)
            world.pages[url] = _page(IP, title=f"t{size}", content_length=size,
                                     header={"server": f"s{size}"})

    world.on_tool = another
    entry = world.campaign().assets()[IP]
    assert (entry["urls"], entry["favicon_hash"]) == ([url, f"{url}/"], favicon_hash(ICON))
    size = entry["content_length"]  # one answer, whole
    assert (entry["title"], entry["headers"]) == (f"t{size}", {"server": f"s{size}"})
    assert entry["cluster_id"] == rp.cluster_id(favicon_hash(ICON), f"t{size}", size)


CORS = {"access_control_allow_origin": "*", "server": "s"}


def _approved(world: World, label: str = "campaign") -> Out:
    """What was discovered, approved then resumed, as an operator does."""
    store = CampaignStore(world.tdir(label))
    meta = store.load_meta()
    assert meta is not None
    ck = store.pending_checkpoint(meta.id)
    assert ck is not None and ck.gate == "after_recon"
    assert world.main(label, "campaign", "approve", HOST, ck.id, "--all").code == 0
    return world.resume(label)


def _known_to_the_cli(out: Out, fresh: Out) -> dict[str, Any]:
    """``out.scoped()`` without the discovered URLs: what is left must be what the CLI wrote."""
    doc, urls = out.scoped(), {u for a in fresh.assets().values() for u in a["urls"]}
    for asset in doc["assets"]:
        asset["urls"] = [u for u in asset["urls"] if u in urls or not u.endswith("/")]
    return doc


@pytest.mark.parametrize("gated", [True, False], ids=["approved", "no-gate"])
def test_i979_a_discovered_url_never_takes_the_page_of_its_host(make: Make, gated: bool) -> None:
    urls = [f"http://{IP}:8080", f"http://{IP}:9000"]
    world = make("192.0.2.0/28", ports={IP: [(8080, "http"), (9000, "http")]},
                 pages={urls[0]: _page(IP, a=[IP], title="P8080", header=CORS),
                        urls[1]: _page(IP, a=[IP], title="P9000")})
    # and one that sorts before the port it is on: https://IP/ < https://IP:443
    other, page = "192.0.2.5", _page("x", header=CORS)
    world.ports[other] = [(443, "http")]
    world.pages |= {f"https://{other}:443": page, f"https://{other}/": page}
    world.links[urls[0]] = [f"https://{other}/x"]
    out = world.campaign("ws") if gated else world.campaign("ws", "--gates", "none")
    if gated:
        assert out.code == 10 and out.scoped() == world.recon("first").scoped()
        out = _approved(world, "ws")
    assert {k for k, i in world.items("ws").items() if i.status == "done"} == {  # CONTROL
        "192.0.2.0/28", *(f"{u}/" for u in urls), f"https://{other}/"}
    fresh = world.recon()
    assert _known_to_the_cli(out, fresh) == fresh.scoped()
    entry = fresh.assets()[IP]
    assert (entry["title"], entry["favicon_hash"], entry["headers"]["server"]) == (
        "P8080", None, "s")
    assert _signals(world, "ws") == _signals(world, "cli") == {"cors-acao"}


def test_i979_the_page_of_an_address_only_discovered_follows_its_changes(make: Make) -> None:
    urls = [f"http://{IP}:8080", f"http://{IP}:9000"]  # IP: the last one of its /29, not scanned
    world = make(A, "192.0.2.0/29", ports={IP: [(8080, "http"), (9000, "http")]}, pages={
        f"https://{A}": _page(A), **{u: _page(IP, a=[IP]) for u in urls}},
        links={f"https://{A}": [f"{urls[1]}/x"]})
    for title in ("old", "new"):
        world.pages[urls[1]] = _page(IP, title=title, a=[IP])
        entry = world.campaign("ws", "--gates", "none").assets()[IP]
        assert (entry["title"], entry["urls"]) == (title, [*urls, f"{urls[1]}/"])
        assert entry["favicon_hash"] == favicon_hash(ICON)  # asked for: the page of that URL
        assert (entry["source"], entry["fmt"]) == ("httpx", "CIDR")  # as an address a name gives


@pytest.mark.parametrize("order", list(itertools.permutations((A, f"https://{A}/", IP))))
def test_i979_a_name_and_its_own_url_give_the_headers_of_the_cli(make: Make,
                                                                order: tuple[str, ...]) -> None:
    world = make(*order, ports={IP: [(8080, "http")]}, pages={
        f"https://{A}": _page(A, a=[IP], content_type=None),  # a page without any kept header
        f"https://{A}/": _page(A, a=[IP], content_type=None, title="asked again"),
        f"http://{A}:8080": _page(A, a=[IP], title="admin", header=CORS)})
    fresh, out = world.recon("cli"), world.campaign("ws")
    assert out.scoped() == fresh.scoped()
    entry = out.assets()[A]  # CONTROL: the title of a page, the headers of the next one
    assert (entry["title"], entry["content_type"]) == (f"App {A}", "text/html")
    assert _signals(world, "ws") == _signals(world, "cli") == {"cors-acao"}


@pytest.mark.parametrize("swap", [False, True])
def test_i979_a_page_without_headers_takes_those_of_the_first_port_found(make: Make,
                                                                        swap: bool) -> None:
    order = (f"http://{IP}:8080/", IP)
    world = make(*order[:: -1 if swap else 1], ports={IP: [(3000, "http"), (8080, "http")]},
                 pages={f"http://{IP}:8080": _page(IP, content_type=None),
                        f"http://{IP}:3000": _page(IP, title="other", header=CORS)})
    fresh = world.recon("cli")
    for _ in range(2):  # and nothing moves when the campaign is run again
        out = world.campaign("ws")
        assert out.scoped() == fresh.scoped()
    entry = out.assets()[IP]
    assert (entry["title"], entry["content_type"]) == (f"App {IP}", "text/html")
    assert _signals(world, "ws") == _signals(world, "cli") == {"cors-acao"}


def test_i979_headers_that_may_be_of_another_page_are_never_taken(make: Make) -> None:
    """The last gap of PLAN §BH33.5: a bare page, and an entry whose headers may be its own."""
    world = make(A, f"https://{A}:4000/", IP, ports={IP: [(9000, "http")]}, pages={
        f"https://{A}:4000": _page(A, content_type=None),  # httpx gave no address for this one
        f"http://{A}": _page(A, a=[IP], header=CORS),
        f"http://{A}:9000": _page(A, a=[IP], header={"server": "s9"})})
    cli, entry = (o.assets()[A] for o in (world.recon(), world.campaign()))
    assert cli["headers"] == {"server": "s9"} and cli["content_type"] == "text/html"
    assert (entry["headers"], entry["content_type"]) == ({}, None)
    assert {k for k in cli if cli[k] != entry[k]} <= {"headers", "content_type", "evidence"}


@pytest.mark.parametrize("swap", [False, True])
def test_i979_source_and_fmt_are_those_of_the_whole_scope(make: Make, swap: bool) -> None:
    order = (f"http://{IP}:8080/", IP, f"*.{HOST}", f"https://{WILD[0]}/", A)
    world = make(*order[:: -1 if swap else 1], subs=WILD[:2], ports={IP: [(8080, "http")]},
                 **_apps(f"http://{IP}:8080", *(f"https://{h}" for h in (*WILD[:2], A))))
    world.links = {}
    out = world.campaign("ws")
    assert out.scoped() == world.recon().scoped()
    world.assets = [f"*.{HOST}", IP]  # the labels of the assets removed leave with them
    out, fresh = world.campaign("ws"), world.fresh()
    got, want = ({h: (a["source"], a["fmt"]) for h, a in o.assets().items()} for o in (out, fresh))
    assert got == want
    assert (got[WILD[0]], got[IP]) == (("subfinder", "WILDCARD_DOMAIN"), ("scope", "IP"))


def test_i979_a_discovered_url_does_not_change_the_label_of_its_host(make: Make) -> None:
    found = f"http://{WILD[0]}:8443"
    world = make(f"*.{HOST}", C, subs=[WILD[0]], links={f"https://{C}": [f"{found}/hello"]},
                 pages={u: _page("h", title=u)
                        for u in (f"https://{WILD[0]}", f"https://{C}", found)})
    out, fresh = world.campaign("ws", "--gates", "none"), world.fresh()
    assert out.assets()[WILD[0]]["urls"] == [f"{found}/", f"https://{WILD[0]}"]  # CONTROL
    assert _known_to_the_cli(out, fresh) == fresh.scoped()
    assert fresh.assets()[WILD[0]]["source"] == "subfinder"


EDGE = {"cdn": True, "cdn_name": "edge"}


@pytest.mark.parametrize(("assets", "root", "page", "lost", "extra"), [
    ((A, IP), f"https://{A}", EDGE, {f"http://{A}:9000"}, set()),
    ((f"http://{A}:3000/", A, IP), f"http://{A}:3000", {}, {f"http://{A}:9000"}, set()),
    ((A, f"http://{IP}:8080/", "192.0.2.0/29"), f"https://{A}", {}, {f"http://{IP}:9000"}, set()),
    ((A, C, f"http://{IP}:8080/"), f"https://{A}", EDGE, set(), {f"http://{C}:9000"}),
], ids=["name-behind-a-cdn", "silent-name", "address-only-a-name-gives", "cdn-of-another-name"])
def test_i979_what_a_recon_per_asset_cannot_see(
        make: Make, assets: tuple[str, ...], root: str, page: dict[str, Any], lost: set[str],
        extra: set[str]) -> None:
    """The gaps of PLAN §BH33.9-S9, pinned: a URL on a port found by nmap, and no host."""
    world = make(*assets, ports={IP: [(9000, "http")]}, pages={
        root: _page(A, a=[IP], **page), f"https://{C}": _page(C, a=[IP]),
        **{f"http://{h}:9000": _page(h, a=[IP]) for h in (A, C, IP)}})
    fresh, out = (o.assets() for o in (world.recon(), world.campaign()))
    assert set(fresh) == set(out)
    cli, camp = ({u for a in assets.values() for u in a["urls"]} for assets in (fresh, out))
    assert (cli - camp, camp - cli) == (lost, extra)
    if not extra:  # the ports are told by the address, whoever scanned it
        assert {h: a["ports"] for h, a in out.items()} == {
            h: a["ports"] for h, a in fresh.items()}


@pytest.mark.parametrize(("assets", "root"), [
    ((A, C), f"https://{C}"), ((f"http://{A}:3000/", f"http://{A}:4000/"), f"http://{A}:4000"),
], ids=["two-hosts", "two-ports"])
def test_i979_what_only_another_asset_cites_is_not_read(make: Make, assets: tuple[str, ...],
                                                        root: str) -> None:
    """The other gap of PLAN §BH33.9-S9, pinned: the ``.js`` and the id path of a spec."""
    spec = {**SPEC, "paths": {"/orders/{id}": SPEC["paths"]["/api/orders"]}}
    first = f"https://{A}" if A in assets else f"http://{A}:3000"

    def site(request: httpx.Request) -> httpx.Response:
        if _origin(str(request.url)) == root and request.url.path == "/openapi.json":
            return httpx.Response(200, json=spec)
        return _app(request)

    world = make(*assets, pages={u: _page(u) for u in (first, root)}, site=site,
                 links={first: [f"{root}/app.js", f"{root}/orders/7"]})
    fresh, out = world.recon(), world.campaign()
    assert (f"{root}/app.js" in fresh.requests(), f"{root}/app.js" in out.requests()) == (
        True, False)
    urls, params = zip(*(({e["url"] for e in o.ledger()}, {
        (e["url"], p["name"]) for e in o.ledger() for p in e["params"]}) for o in (fresh, out)),
        strict=True)
    data = f"{root}/api/data"
    assert urls[0] - urls[1] == {data} and urls[1] <= urls[0]
    assert params[0] - params[1] == {(data, "uid"), (f"{root}/orders/7", "status")}
    assert out.scoped() == fresh.scoped()  # the inventory does not tell
    world.links = {root: world.links[first]}  # CONTROL: cited by its own asset, all is read
    fresh, out = world.fresh(), world.campaign("own")
    assert {e["url"] for e in out.ledger()} == {e["url"] for e in fresh.ledger()}
    assert f"{root}/app.js" in out.requests()


def test_i979_an_entry_without_any_url_never_wins(make: Make) -> None:
    world = make(IP, A, pages={f"http://{IP}:8080": _page(IP), f"https://{A}": _page(A, a=[IP])},
                 ports={IP: [(8080, "http")]})
    # the recon of A alone resolves IP: an entry with no answer, after the one with a page
    world.on_tool = lambda argv: world.pages.pop(f"http://{IP}:8080", None) if (
        argv[0] == "nmap" and len(world.calls) == 2) else None
    entry = world.campaign().assets()[IP]
    assert (entry["status"], entry["title"]) == (200, f"App {IP}")


def _evidence(**kw: Any) -> dict[str, Any]:
    return {"answers": [], "probes": [], "crawled": False, "openapi": False, "partial": False,
            **kw}


def _asset(host: str = A, **kw: Any) -> dict[str, Any]:
    return {"host": host, "ips": [], "fmt": "DOMAIN", "source": "scope", "status": 200,
            "title": "t", "tech": [], "favicon_hash": None, "content_length": 1, "cdn": False,
            "cdn_name": None, "cluster_id": None, "clone_of": None, "ports": [], "urls": [],
            "headers": {}, "content_type": None, "cname": [], "evidence": _evidence(), **kw}


def _doc(*assets: object, **kw: Any) -> dict[str, Any]:
    return {"schema": rp.ASSETS_SCHEMA, "phase0": {"subfinder": [], "httpx": [], "nmap": []},
            "assets": list(assets), "clusters": [], "oos_drops": {}, "cdn_excluded": 0,
            "exclusions": [], **kw}


GUARD = _guard(_scope([A, B, C, "10.0.0.0/24"]))


@pytest.mark.parametrize("swap", [False, True])
def test_i979_merge_unites_one_host_whatever_the_order(swap: bool) -> None:
    fact, other = {"path": "/", "status": 200}, {"path": "/x", "status": 404}
    one = _asset(source="scope", fmt="DOMAIN", ips=["10.0.0.9"], urls=[f"https://{A}"],
                 ports=[443], tech=["PHP"], cname=["x.cdn.example"], cdn=True, cdn_name="edge",
                 status=200, title="primary", cluster_id="c1", content_type="text/html",
                 headers={"server": "s1"}, favicon_hash="f1", content_length=5,
                 evidence=_evidence(answers=[fact], crawled=True, openapi=True))
    two = _asset(source="httpx", fmt="URL", ips=["10.0.0.10", "10.0.0.9"],
                 urls=[f"http://{A}:80", f"https://{A}:8443"], ports=[80, 8443], tech=["Nginx"],
                 cname=["a.cdn.example"], cdn_name="late", status=403, title="2nd", cluster_id="c2",
                 headers={"server": "s2"}, favicon_hash="f2", content_length=6,
                 evidence=_evidence(answers=[fact, other], crawled=False, openapi=False))
    old, new = (two, one) if swap else (one, two)
    merged: Any = rp.merge_inventory(_doc(old), _doc(new), GUARD)
    (entry,) = merged["assets"]
    evidence = entry["evidence"]
    assert entry == {
        **one, "evidence": evidence, "ips": ["10.0.0.9", "10.0.0.10"], "ports": [80, 443, 8443],
        "urls": [f"http://{A}:80", f"https://{A}", f"https://{A}:8443"],
        "tech": ["Nginx", "PHP"], "cname": ["a.cdn.example", "x.cdn.example"]}
    assert sorted(evidence["answers"], key=str) == sorted([fact, other], key=str)
    assert {k: evidence[k] for k in ("crawled", "openapi", "partial")} == {
        "crawled": False, "openapi": True, "partial": True}
    assert merged["clusters"] == [{"id": "c1", "favicon_hash": "f1", "title": "primary",
                                   "content_length": 5, "members": [A]}]


def test_i979_the_cnames_are_the_first_ones_of_both() -> None:
    names = [f"n{i:02}.cdn.example" for i in range(16)]
    prior = _doc(_asset(cname=names[6:], cdn=True, cdn_name="edge"))
    merged: Any = rp.merge_inventory(prior, _doc(_asset(cname=names[:9])), GUARD)
    assert merged["assets"][0]["cdn_name"] == "edge"
    assert merged["assets"][0]["cname"] == names[:rp.MAX_CNAMES] and rp.MAX_CNAMES == 10


def test_i979_a_clone_is_found_between_two_passes() -> None:
    page = {"cluster_id": "c1", "title": "Same", "content_length": 9}
    prior = _doc(_asset(B, **page), _asset(C))
    merged: Any = rp.merge_inventory(prior, _doc(_asset(A, **page)), GUARD)
    got = {a["host"]: a["clone_of"] for a in merged["assets"]}
    assert got == {A: None, B: A, C: None}
    assert merged["clusters"] == [{"id": "c1", "favicon_hash": None, "title": "Same",
                                   "content_length": 9, "members": [A, B]}]


# === I980 the inventory already there =========================================================

def test_i980_a_host_that_went_silent_stays_until_the_scope_drops_it(make: Make) -> None:
    world = make(A, B, C, **_apps(*(f"https://{h}" for h in (A, B, C))))
    assert set(world.recon("ws").assets()) == {A, B, C}
    del world.pages[f"https://{B}"], world.links[f"https://{B}"]
    first = world.campaign("ws")
    kept = first.assets()
    assert set(kept) == {A, B, C}
    assert (kept[B]["urls"], kept[B]["status"], kept[B]["title"]) == (
        [f"https://{B}"], 200, f"App {B}")
    assert world.campaign("ws").raw() == first.raw()  # again: the same bytes
    world.exclusions = [B]
    assert set(world.campaign("ws").assets()) == {A, C}
    world.exclusions, world.assets = [], [A, B]
    assert set(world.campaign("ws").assets()) == {A, B}  # B again: an asset, still silent


GHOST = f"ghost.{HOST}"
PRIORS: dict[str, tuple[bytes, bool]] = {
    "empty": (b"", False), "torn": (b"{", False), "not-utf8": (b"\xff", False),
    "list": (b"[]", False), "null": (b"null", False),
    "@9": (json.dumps(_doc(_asset(GHOST), schema="bughunter/assets@9")).encode(), False),
    "no-schema": (json.dumps({"assets": [_asset(GHOST)]}).encode(), False),
    "listed": (json.dumps([_doc(_asset(GHOST))]).encode(), False),
    "@1": (json.dumps(_doc({k: v for k, v in _asset(GHOST).items() if k not in (
        "headers", "content_type", "cname", "evidence")}, schema="bughunter/assets@1")).encode(),
        True),
    "@2": (json.dumps(_doc(_asset(GHOST))).encode(), True)}


@pytest.mark.parametrize("prior", list(PRIORS))
def test_i980_an_unusable_inventory_counts_for_nothing(make: Make, prior: str) -> None:
    data, kept = PRIORS[prior]
    world = make(A, f"*.{HOST}", **_apps(f"https://{A}"))
    path = world.tdir("campaign") / "assets.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(data)
    out = world.campaign()
    assert set(out.assets()) == ({A, GHOST} if kept else {A})
    assert out.inventory()["schema"] == rp.ASSETS_SCHEMA
    assert "- skip:" not in out.section("## Surface triage")


JUNK: tuple[object, ...] = (None, True, 1, 1.5, "x", "", [], {}, [None, 1, "x", {}, []],
                            {"a": 1}, [[1]])


def test_i980_a_field_of_any_type_never_raises() -> None:
    fresh = _doc(_asset(A, urls=[f"https://{A}"]))
    priors: list[object] = [*JUNK, *(_doc(*JUNK), _doc(_asset(1), _asset([]), _asset({})))]
    for junk in JUNK:
        priors += [_doc(**{k: junk}) for k in ("schema", "phase0", "assets", "clusters")]
        priors += [_doc(phase0={k: junk}) for k in ("subfinder", "httpx", "nmap")]
        priors += [_doc(_asset(h, **{k: junk})) for h in (A, B) for k in _asset() if k != "host"]
        priors += [_doc(_asset(h, evidence=_evidence(**{k: junk}))) for h in (A, B)
                   for k in _evidence()]
    assert len(priors) > 500
    for prior in priors:
        merged: Any = rp.merge_inventory(prior, fresh, GUARD)
        hosts = [a["host"] for a in merged["assets"]]
        assert A in hosts and set(hosts) <= {A, B}
        triage = rp._triage(merged, [])
        assert not [t for t in triage or [] if t.tier == "skip"]
        assert json.dumps(merged) and rp.render_recon_md(merged, [], [], triage or [])


def test_i980_merge_changes_neither_argument() -> None:
    old, new = _doc(_asset(A, ports=[1]), _asset(B)), _doc(_asset(A, ports=[2]))
    before = json.dumps([old, new])
    rp.merge_inventory(old, new, GUARD)
    assert json.dumps([old, new]) == before


# --- a prior inventory is judged again by the current scope (PLAN §BH33.2-A8) ---

OLD, NEW = f"http://{HOST}:3000", f"http://{HOST}:4000"


def _services(make: Make, *assets: str) -> World:
    """One host, two services; the page of the old one comes first and leaks a CORS header."""
    world = make(*assets, **_apps(OLD, NEW, f"https://{A}"))
    world.pages[OLD] = _page(HOST, title="Old", tech=["PHP"], header={
        "access_control_allow_origin": "*", "server": "old-server"})
    world.pages[NEW] = _page(HOST, title="New", tech=["Nginx"])
    return world


def _signals(world: World, label: str) -> set[str]:
    out = world.main(label, "notebook", HOST)
    assert out.code == 0
    return set(re.findall(r"cors-acao", out.raw("leads.json").decode("utf-8")))


def _no_old_service(out: Out) -> None:
    text = out.raw("recon.md").decode("utf-8").split("## Candidates")[0]
    inventory = out.inventory()
    del inventory["exclusions"]
    for word in (":3000", "Old", "PHP", "old-server"):
        assert word not in json.dumps(inventory) and word not in text, word


@pytest.mark.parametrize("excluded", [False, True], ids=["asset-replaced", "port-excluded"])
def test_i980_nothing_of_a_service_out_of_scope_survives(make: Make, excluded: bool) -> None:
    before = [f"{OLD}/", f"{NEW}/", f"https://{A}/"] if excluded else [f"{OLD}/", f"https://{A}/"]
    world = _services(make, *before)
    first = world.campaign("ws")
    assert first.assets()[HOST]["title"] == "Old" and _signals(world, "ws")  # CONTROL
    if excluded:
        world.exclusions = [f"{HOST}:3000"]
    else:
        world.assets = [f"{NEW}/", f"https://{A}/"]
    out, fresh = world.campaign("ws"), world.fresh()
    assert out.scoped() == fresh.scoped()
    assert fresh.assets()[HOST]["title"] == "New"
    _no_old_service(out)
    evidence = fresh.assets()[HOST]["evidence"]
    assert out.assets()[HOST]["evidence"] == {**evidence, "partial": True}
    assert evidence["crawled"] is True and evidence["answers"]
    assert _signals(world, "ws") == set()


def test_i980_a_silent_host_keeps_its_url_in_scope_and_no_page_fact(make: Make) -> None:
    world = _services(make, f"{OLD}/", f"{NEW}/", f"https://{A}/")
    world.campaign("ws")
    world.exclusions, world.pages = [f"{HOST}:3000"], {}
    out = world.campaign("ws")
    entry = out.assets()[HOST]
    assert entry["urls"] == [f"{NEW}/"]
    assert {k: entry[k] for k in (*rp._PRIMARY_KEYS, "tech")} == {
        "status": None, "title": "", "favicon_hash": None, "content_length": None,
        "cluster_id": None, "headers": {}, "content_type": None, "tech": []}
    _no_old_service(out)
    assert out.assets()[A]["title"] == f"App {A}"  # its neighbour lost nothing


def test_i980_a_purged_entry_says_nothing_even_before_its_host_is_seen_again() -> None:
    guard = _guard(_scope([HOST, A]), [f"{HOST}:3000"])
    old = _asset(HOST, urls=[f"{OLD}/", f"{NEW}/"], tech=["PHP"], headers={"server": "old"},
                 cluster_id="c1", favicon_hash="f1", content_type="text/html")
    merged: Any = rp.merge_inventory(_doc(old), _doc(_asset(A)), guard)
    entry = next(a for a in merged["assets"] if a["host"] == HOST)
    assert (entry["urls"], entry["headers"], entry["tech"]) == ([f"{NEW}/"], {}, [])
    assert not any(entry[k] for k in rp._PRIMARY_KEYS) and merged["clusters"] == []


def test_i980_headers_a_page_no_longer_sends_leave_the_inventory(make: Make) -> None:
    url = f"http://{IP}:8080"
    world = make(A, IP, ports={IP: [(8080, "http")]}, pages={url: _page(IP, header=CORS)})
    assert world.campaign("ws").assets()[IP]["headers"]["server"] == "s"
    world.pages[url] = _page(IP, content_type=None)
    out = world.campaign("ws")
    assert (out.assets()[IP]["headers"], out.assets()[IP]["content_type"]) == ({}, None)
    assert out.scoped() == world.fresh().scoped()


def test_i980_a_page_unknown_since_the_scope_changed_never_hides_a_live_one(make: Make) -> None:
    last = f"http://{HOST}:5000"
    world = _services(make, f"{OLD}/", f"{NEW}/", f"{last}/", f"https://{A}/")
    world.pages[last] = _page(HOST, title="Alive")
    world.campaign("ws")
    world.exclusions = [f"{HOST}:3000"]
    del world.pages[NEW]  # in scope, silent: its URL stays, nothing is known of its page
    out, fresh = world.campaign("ws"), world.fresh()
    assert out.assets()[HOST]["urls"] == [f"{NEW}/", f"{last}/"]
    for key in (*rp._PRIMARY_KEYS, "tech"):
        assert out.assets()[HOST][key] == fresh.assets()[HOST][key], key
    assert out.assets()[HOST]["title"] == "Alive"


def test_i980_an_excluded_host_leaves_every_part_of_the_views(make: Make) -> None:
    world = make(A, B, C, **_apps(*(f"https://{h}" for h in (A, B, C))))
    assert B in world.campaign("ws").assets()
    world.exclusions = [B]
    out = world.campaign("ws")
    assert out.scoped() == world.fresh().scoped()
    inventory = out.inventory()
    assert inventory.pop("exclusions") == [B] and B not in json.dumps(inventory)
    lines = [ln for ln in out.raw("recon.md").decode("utf-8").splitlines() if B in ln]
    assert lines == [f"- exclusions: {B}"]


@pytest.mark.parametrize("now", [(A, C), (HOST, A)], ids=["gone", "its-apex-stays"])
def test_i980_a_removed_wildcard_leaves_phase0(make: Make, now: tuple[str, ...]) -> None:
    world = make(f"*.{HOST}", A, **_apps(*(f"https://{h}" for h in (*WILD, A)), subs=WILD))
    assert world.campaign("ws").inventory()["phase0"]["subfinder"] == [HOST]
    world.assets = list(now)
    out = world.campaign("ws")
    assert out.inventory()["phase0"]["subfinder"] == []
    assert out.inventory()["phase0"] == world.fresh().inventory()["phase0"]
    assert set(out.assets()) & set(WILD) == set()


MIXED = (f"*.{HOST}", "192.0.2.0/30", f"http://{HOST}:4000/", A)


@pytest.mark.parametrize("swap", [False, True])
@pytest.mark.parametrize("rule", [None, "192.0.2.1", WILD[0], HOST])
def test_i980_phase0_is_the_cli_one_whatever_the_order(make: Make, rule: str | None,
                                                      swap: bool) -> None:
    world = make(*(MIXED[::-1] if swap else MIXED),
                 **_apps(*(f"https://{h}" for h in (*WILD, A)), subs=WILD))
    world.exclusions = [rule] if rule else []
    out, fresh = world.campaign("ws"), world.fresh()
    assert out.inventory()["phase0"] == fresh.inventory()["phase0"]
    phase = fresh.inventory()["phase0"]  # CONTROL: the CLI lists an excluded IP or apex too
    assert phase["subfinder"] == [HOST] and "192.0.2.1" in phase["nmap"]


@pytest.mark.parametrize(("assets", "exclusions", "ips"), [
    ((A, C), (), []), ((A, IP, C), (IP,), []), ((A, f"http://{IP}/", C), (), [IP]),
], ids=["removed", "excluded", "now-a-url"])
def test_i980_the_ports_of_an_ip_no_longer_scanned_leave(
        make: Make, assets: tuple[str, ...], exclusions: tuple[str, ...], ips: list[str]) -> None:
    page = _page(A, a=[IP])
    world = make(A, IP, C, pages={f"https://{A}": page, f"http://{IP}": _page(IP)},
                 ports={IP: [(8080, "unknown")]})
    before = world.campaign("ws")
    assert (before.assets()[A]["ips"], before.assets()[A]["ports"]) == ([IP], [8080])
    assert before.assets()[IP]["ports"] == [8080]
    world.assets, world.exclusions = list(assets), list(exclusions)
    if ips:  # httpx does not say it again; else nmap would scan it, as an address of A
        world.pages[f"https://{A}"] = _page(A)
    out, fresh = world.campaign("ws"), world.fresh()
    assert {h: a["ports"] for h, a in out.assets().items()} == {
        h: a["ports"] for h, a in fresh.assets().items()} == dict.fromkeys(out.assets(), [])
    assert out.assets()[A]["ips"] == ips
    assert (IP in out.assets()) is (ips == [IP])


def test_i980_an_ip_still_scanned_keeps_its_ports(make: Make) -> None:  # CONTROL
    prior = _doc(_asset(A, ips=["10.0.0.9", IP], ports=[22]), _asset(B, ips=["10.0.0.9"],
                 ports=[22]), phase0={"subfinder": [], "httpx": [A, B], "nmap": ["10.0.0.9"]})
    merged: Any = rp.merge_inventory(prior, _doc(_asset(C)), GUARD)
    got = {a["host"]: (a["ips"], a["ports"]) for a in merged["assets"]}
    # IP is refused, and nothing says which of the two had the port
    assert got == {A: (["10.0.0.9"], []), B: (["10.0.0.9"], [22]), C: ([], [])}


def test_i980_the_new_state_of_a_page_wins(make: Make) -> None:
    world = make(A, C, IP, **_apps(f"https://{A}", f"https://{C}", f"http://{IP}:3000",
                                   f"https://{IP}:8443"),
                 ports={IP: [(3000, "http"), (8443, "http")]})
    world.campaign("ws")
    for url in (f"https://{A}", f"https://{IP}:8443"):
        world.pages[url] = _page(A, title="Changed", status_code=401, content_length=3)
    out = world.campaign("ws")
    assert out.scoped() == world.fresh().scoped()
    for host in (A, IP):
        entry = out.assets()[host]
        assert (entry["title"], entry["status"]) == ("Changed", 401)


@pytest.mark.parametrize(("before", "now", "exclusion"), [
    (A, (f"https://{A}/",), None), (f"*.{HOST}", (f"https://{WILD[0]}/",), None),
    (f"*.{HOST}", (f"https://{WILD[0]}/", f"*.{HOST}"), f"{WILD[0]}:80"),
], ids=["name", "wildcard", "wildcard-that-may-not-ask-for-it"])
@pytest.mark.parametrize("first", ["campaign", "recon"])
def test_i980_a_name_replaced_by_its_url_shows_the_page_of_the_url(
        make: Make, before: str, now: tuple[str, ...], exclusion: str | None, first: str) -> None:
    host = urlsplit(now[0]).hostname or ""
    world = make(before, C, subs=[host], pages={f"https://{h}": _page(h) for h in (host, C)})
    getattr(world, first)("ws")
    assert world.main("ws", "notebook", HOST).code == 0
    world.assets, world.exclusions = [*now, C], [exclusion] if exclusion else []
    for title in ("v2", "v3"):
        world.pages[f"https://{host}"] = _page(host, title=title, header=CORS)
        out, fresh = world.campaign("ws"), world.fresh()
        assert out.assets()[host]["urls"] == [f"https://{host}", f"https://{host}/"]  # CONTROL
        got, want = (o.inventory("evidence", "urls") for o in (out, fresh))
        assert got["assets"] == want["assets"] and out.assets()[host]["title"] == title
    assert _signals(world, "ws") == _signals(world, fresh.tdir.parent.name) == {"cors-acao"}


def test_i979_a_name_found_by_a_wildcard_is_still_asked_for(make: Make) -> None:
    host = WILD[0]
    order = (f"*.{HOST}", f"https://{host}/")
    world = make(*order, subs=[host], pages={
        f"https://{host}": _page(host), f"https://{host}/": _page(host, title="asked again")})
    for assets in (order, order[::-1]):
        world.assets = list(assets)
        assert world.campaign("ws").scoped() == world.fresh().scoped()
    assert world.fresh().assets()[host]["title"] == f"App {host}"  # CONTROL


@pytest.mark.parametrize("now", [f"http://{IP}:8080/", IP], ids=["icon-gone", "now-an-ip"])
def test_i980_the_new_state_wins_even_without_a_favicon(make: Make, now: str) -> None:
    url = f"http://{IP}:8080"
    world = make(f"{url}/", C, pages={url: _page(IP), f"https://{C}": _page(C)},
                 ports={IP: [(8080, "http")]})
    assert world.campaign("ws").assets()[IP]["favicon_hash"] == favicon_hash(ICON)  # CONTROL
    # asked again and refused; or no longer asked for: only a port scan sees the service
    world.assets, world.site = [now, C], lambda _: httpx.Response(404)
    world.pages[url] = _page(IP, title="Changed", status_code=401)
    # the final slash of the asset since removed stays (PLAN §BH33.9-S2)
    out, fresh = (o.inventory("evidence", "urls")
                  for o in (world.campaign("ws"), world.fresh()))
    assert (out["assets"], out["clusters"]) == (fresh["assets"], fresh["clusters"])
    entry = next(a for a in out["assets"] if a["host"] == IP)
    assert (entry["title"], entry["status"], entry["favicon_hash"]) == ("Changed", 401, None)


@pytest.mark.parametrize(("before", "now"), [
    ((HOST, f"https://{A}/"), (HOST, f"https://{A}/")),
    ((f"https://{A}/", HOST), (f"https://{A}/", HOST)),
    ((A, C), (f"http://{A}:4000/", C)),
    ((f"http://{A}:3000/", C), (A, C)),
    (("192.0.2.0/29", C), ("192.0.2.0/30", C)),
], ids=["hosts-first", "hosts-first-swapped", "name-now-a-url", "url-now-a-name", "smaller-cidr"])
def test_i980_phase0_is_the_list_of_the_current_scope(make: Make, before: tuple[str, ...],
                                                     now: tuple[str, ...]) -> None:
    world = make(*before)
    first = world.campaign("ws").inventory()["phase0"]
    assert first == world.fresh().inventory()["phase0"]
    world.assets = list(now)
    out, fresh = world.campaign("ws"), world.fresh()
    assert out.inventory()["phase0"] == fresh.inventory()["phase0"]
    assert (out.section("## Phase 0"), before == now) == (fresh.section("## Phase 0"),
                                                         first == fresh.inventory()["phase0"])


def test_i980_an_asset_discovered_in_a_one_asset_scope_is_merged(make: Make) -> None:
    known, found = WILD[0], WILD[1]
    world = make(f"*.{HOST}", **_apps(f"https://{known}", f"https://{found}"), subs=[known])
    world.links[f"https://{known}"].append(f"https://{found}/hello")
    out = world.campaign("ws", "--gates", "none")
    assert [kw["merge_views"] for kw in world.calls] == [False, True]
    assert {known, found} <= set(out.assets())
    assert out.inventory()["phase0"] == world.fresh().inventory()["phase0"]  # not an asset


def test_i980_a_host_in_capitals_is_one_entry(make: Make) -> None:
    world = make(A, C, **_apps(f"https://{A}", f"https://{C}"))
    path = world.tdir("ws") / "assets.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(_doc(_asset(A.upper()), _asset(B.upper()))), "utf-8")
    assert [a["host"] for a in world.campaign("ws").inventory()["assets"]] == [A, C]


def test_i980_a_lone_surrogate_in_a_title_fails_no_recon(make: Make) -> None:
    world = make(A, C, **_apps(f"https://{A}", f"https://{C}"))
    world.pages[f"https://{A}"]["title"] = "x\ud800y"
    out = world.campaign("ws")
    assert {k: i.status for k, i in world.items("ws").items()} == {A: "done", C: "done"}
    for one in (out, world.fresh()):
        assert "x\\ud800y" in one.section("## Assets in scope")
        assert one.assets()[A]["title"] == "x\ud800y"


# === I981 interruption ========================================================================

@pytest.mark.parametrize("cut", [1, 2, 3])
def test_i981_a_ctrl_c_after_a_write_loses_nothing(make: Make, monkeypatch: pytest.MonkeyPatch,
                                                  cut: int) -> None:
    world = _three(make)
    whole = world.campaign("whole")
    real, writes = rp._write_views, itertools.count(1)

    def write(*args: Any) -> None:
        real(*args)
        if next(writes) == cut:
            raise KeyboardInterrupt

    monkeypatch.setattr(rp, "_write_views", write)
    out = world.campaign()
    assert out.code == 130 and set(out.assets()) == set([A, B, C][:cut])
    assert out.inventory()["phase0"]["httpx"] == [A, B, C][:cut]  # what was looked at, no more
    again = world.resume()
    assert again.raw() == whole.raw()
    assert {i.status for i in world.items().values()} == {"done"}


def test_i981_a_kill_during_a_request_leaves_the_asset_to_recon(make: Make) -> None:
    world = make(HOST, **_apps(f"https://{HOST}"))
    whole = world.campaign("whole")

    def killing(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            assert cli.main(["runner", "kill", "--target", HOST]) == 0
        return _app(request)

    world.site = killing
    out = world.campaign()
    (item,) = world.items().values()
    assert (out.code, item.status, item.attempts) == (14, "to_recon", 0)
    assert out.requests()[-1].endswith("/openapi.json")
    assert out.ledger() == [] and not [n for n in ("assets.json", "recon.md")
                                       if (out.tdir / n).exists()]
    world.site = _app
    assert cli.main(["runner", "unkill", "--target", HOST]) == 0
    again = world.resume()
    assert again.raw() == whole.raw() and again.raw("recon.md") == whole.raw("recon.md")
    assert again.ledger() == whole.ledger()


# === I982 the client ==========================================================================

def _in_campaign(world: World, script: Callable[[Any, Client], None]) -> None:
    """``script(env, the shared client of the hunt)`` inside a campaign that does nothing else."""
    real = cli.run_campaign

    def run(env: Any, meta: Any) -> Any:
        script(env, world.clients[-1])
        return real(env, meta)

    with world.mp.context() as patch:
        patch.setattr(cli, "run_campaign", run)
        assert world.campaign("env", "--skip-recon").code == 0


SUB = Scope(assets=[detect_scope_asset(HOST)], exclusions=[])


def test_i982_a_new_client_per_recon_on_the_same_guard(make: Make) -> None:
    world = _three(make)
    out = world.campaign()
    shared, *own = world.clients
    assert len(own) == 3 and [c["http"] for c in world.calls] == own
    assert all(c["guard"] is shared._guard and c["http"]._guard is shared._guard
               for c in world.calls)
    assert [c.closed for c in own] == [1, 1, 1] and shared.sent_count == 0
    assert {s.client for s in out.seen} == {1, 2, 3}
    assert world.naps == [1.0, 1.0, 1.0]  # one limiter window after each recon


def test_i982_no_wait_after_a_recon_that_sent_nothing(make: Make) -> None:
    world = make(HOST)
    assert world.campaign().requests() == [] and world.naps == []


@pytest.mark.parametrize("exc", [ValueError("x"), KeyboardInterrupt(), Halt("KILL_SWITCH")],
                         ids=["Exception", "KeyboardInterrupt", "Halt"])
def test_i982_the_client_is_closed_whatever_happens(make: Make, monkeypatch: pytest.MonkeyPatch,
                                                   exc: BaseException) -> None:
    def fail(**_kw: Any) -> rp.ReconReport:
        raise exc

    world = make(HOST)
    monkeypatch.setattr(cli, "run_recon_pipeline", fail)

    def script(env: Any, shared: Client) -> None:
        with pytest.raises(type(exc)) as caught:
            env.recon(SUB)
        assert caught.value is exc
        assert world.clients[-1] is not shared
        assert (world.clients[-1].closed, shared.closed) == (1, 0)

    _in_campaign(world, script)
    assert world.naps == []  # nothing was sent


def test_i982_a_recon_that_fails_after_a_request_waits_too(
        make: Make, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**kw: Any) -> rp.ReconReport:
        kw["http"].get(f"https://{A}/", "ACTIVE_SCANNING")
        raise ValueError("x")

    world = make(A)
    monkeypatch.setattr(cli, "run_recon_pipeline", fail)
    sent = world.campaign().requests()  # one per attempt
    assert set(sent) == {f"https://{A}/"} and world.items()[A].status != "done"
    assert world.naps == [1.0] * len(sent)


def test_i982_a_refused_request_waits_once_and_no_more(make: Make) -> None:
    world = make(HOST, rps="1", frozen=True, pages={f"https://{HOST}": _page(HOST)})
    # the clock never moves: the favicon takes the only place, the 7 spec paths are refused
    out = world.campaign()
    assert out.requests() == [f"https://{HOST}/favicon.ico"]
    assert len(rp.SPEC_CANDIDATE_PATHS) == 7 == world.clients[-1].rate_limit_waits


def test_i982_no_cookie_crosses_between_the_recon_and_the_hunt(make: Make) -> None:
    def site(request: httpx.Request) -> httpx.Response:
        name = "hunt" if request.url.path.startswith("/c/") else "recon"
        answer = _app(request)
        answer.headers["set-cookie"] = f"sid={name}; Path=/"
        return answer

    world = make(HOST, **_apps(f"https://{HOST}"), site=site)
    tdir = world.tdir("campaign")
    tdir.mkdir(parents=True)
    (tdir / "accounts.json").write_bytes((world.rig.tdir / "accounts.json").read_bytes())
    out = world.campaign("campaign", "--gates", "none", "--max-steps", "2", "--max-attempts", "1")
    hunt = [s for s in out.seen if "/c/" in s.url]
    assert hunt and len(out.seen) > len(hunt)
    assert not [s for s in hunt if "recon" in (s.cookie or "")]

    def script(env: Any, shared: Client) -> None:
        start = len(world.seen)
        shared.get(f"https://{HOST}/c/1", "ACTIVE_SCANNING")
        env.recon(SUB)
        shared.get(f"https://{HOST}/c/2", "ACTIVE_SCANNING")
        env.recon(SUB)
        for one in world.seen[start:]:
            foreign = "recon" if "/c/" in one.url else "hunt"
            assert foreign not in (one.cookie or ""), one
        assert "sid=hunt" in [s.cookie for s in world.seen[start:]]  # CONTROL: jars do work

    _in_campaign(world, script)


def test_i982_at_two_requests_a_second_nothing_is_refused(
        make: Make, monkeypatch: pytest.MonkeyPatch) -> None:
    sleep = time.sleep
    world = make(HOST, rps="2", pages={f"https://{HOST}": _page(HOST)})
    monkeypatch.setattr(time, "sleep", sleep)  # the REAL clock, everywhere
    monkeypatch.setattr(scope_guard_mod, "time", time)

    def script(env: Any, shared: Client) -> None:
        for path in ("c/1", "c/2"):  # a burst of the hunt
            assert shared.get(f"https://{HOST}/{path}", "ACTIVE_SCANNING").status == 404
        report = env.recon(SUB)
        assert report.assets[0]["favicon_hash"] == favicon_hash(ICON)
        assert [s.url for s in world.seen[2:]] == [f"https://{HOST}/{p}" for p in (
            "favicon.ico", "openapi.json")]
        assert shared.get(f"https://{HOST}/c/3", "ACTIVE_SCANNING").status == 404
        assert shared.rate_limit_waits == 0

    _in_campaign(world, script)


# === I983 the hourly cap ======================================================================

def test_i983_at_the_cap_the_recon_ends_and_the_campaign_goes_on(make: Make) -> None:
    urls = [f"https://{h}" for h in (A, B)]
    world = make(A, B, **_apps(*urls))
    clock, rig = world.rig.clock, world.rig
    assert world.main("campaign", "runner", "kill", "--target", HOST).code == 0
    assert world.campaign().code == 14  # created, nothing dispatched
    assert world.main("campaign", "runner", "unkill", "--target", HOST).code == 0

    def slow_katana(argv: list[str]) -> None:
        if argv[0] == "katana":
            clock.advance(2)  # at 1000/s: 2000 requests, over the 1200 of the hour

    world.on_tool = slow_katana
    crawled: list[str] = []
    for host, code, statuses in ((A, 15, {A: "done", B: "to_recon"}),
                                 (B, 0, {A: "done", B: "done"})):
        out = world.resume("campaign", "--unattended", "--runner-config", str(rig.config()))
        assert out.code == code
        assert {k: i.status for k, i in world.items().items()} == statuses
        # the favicon came BEFORE katana; nothing at all was sent after it
        assert out.requests() == [f"https://{host}/favicon.ico"]
        assert out.assets()[host]["favicon_hash"] == favicon_hash(ICON)
        assert [ep for ep in out.ledger() if ep["host"] == host]
        crawled += [argv[argv.index("-u") + 1] for argv, _ in out.launches if argv[0] == "katana"]
        journal = (world.rig.tmp / "campaign" / ".runner" / "requests" / f"{HOST}.jsonl")
        assert "HOURLY_CAP" in journal.read_text("utf-8")
        clock.advance(3601)
    assert crawled == urls  # no asset was reconned twice


class _Halting:
    def __init__(self, kind: HaltKind) -> None:
        self.halt = Halt(kind)

    def get(self, *_a: object) -> Any:
        raise self.halt


@pytest.mark.parametrize("kind", HALT_KINDS)
def test_i983_only_the_cap_is_converted_and_only_on_request(kind: HaltKind) -> None:
    http: Any = _Halting(kind)
    for kw in ({}, {"skip_over_cap": False}, {"skip_over_cap": True}):
        log = rp._ProbeLog(http, **kw)
        converted = kind == "RATE_CAP" and kw.get("skip_over_cap") is True
        with pytest.raises(RuntimeError if converted else Halt) as caught:
            log.get(f"https://{A}/", "ACTIVE_SCANNING")
        assert converted or caught.value is http.halt
        assert [url for url, _ in log.seen] == [f"https://{A}/"] and log.named == set()


# === I984 nothing else ========================================================================

def test_i984_the_keywords_of_the_recon_and_the_request_bound(make: Make) -> None:
    world = _three(make)
    world.recon()
    world.campaign()
    common = {"scope", "guard", "ctx", "memory", "http", "views_dir"}
    first, *others = world.calls
    # BH38 (PLAN §BH38.7): the recon time cap, None unless configured
    common.add("max_seconds")
    assert all(kw["max_seconds"] is None for kw in world.calls)
    assert set(first) == common | {"light_nuclei", "crawl", "jsluice"}
    assert len(others) == 3
    for kw in others:
        assert set(kw) == common | {"merge_views", "skip_over_cap"}
        assert kw["merge_views"] is True and kw["skip_over_cap"] is True
    assert (rp._MAX_FAVICONS + rp.MAX_REDIRECT_REQUESTS
            + rp.MAX_SPEC_ORIGINS * len(rp.SPEC_CANDIDATE_PATHS) + rp.MAX_JS_FILES) == 105


def test_i984_the_tools_are_launched_as_without_the_client(make: Make) -> None:
    urls = [f"https://{h}" for h in (A, B, C)]
    world = make(A, B, C, **_apps(*urls))
    now = world.campaign("now")
    world.strip = ("http",)
    before = world.campaign("before")
    assert now.launches == before.launches and len(now.launches) > 6
    assert now.requests() and before.requests() == []


# === I985 perimeter, bound to the COMMITTED delta (git; skipped without e30b9ed) ==============

GOLDENS = {f"tests/golden/{n}.json" for n in (
    "burp_off", "routing_single_card", "s4_state_files")}
# per touched test file: (AMENDED, ADDED, REMOVED definitions) — the PLAN §BH33.6 table
TEST_TOUCHES: dict[str, tuple[set[str], set[str], set[str]]] = {
    "tests/test_recon_orchestration.py": (
        set(), {"test_campaign_recon_passes_http_and_views"},
        {"test_campaign_recon_passes_neither_http_nor_views"}),
    "tests/test_campaign_routing.py": (
        {"test_multi_card_campaign_each_phase_on_its_card_through_the_gates",
         "test_two_phases_on_one_card_share_one_logger_and_run_id",
         "test_single_card_campaign_json_unchanged_and_card_use_recorded"}, {"CLIENTS"}, set()),
    "tests/test_cli_routing.py": (
        {"test_single_card_routing_replays_the_golden"}, set(), set()),
    "tests/test_routing_single_card_golden.py": (
        {"test_recorded_behaviour_is_the_single_card_baseline"}, set(), set()),
    "tests/test_burp_off_golden.py": (
        {"test_recorded_behaviour_is_the_burp_off_baseline"}, set(), set()),
    "tests/test_s4_disk_footprint.py": (
        {"test_runner_dir_appears_only_with_an_unattended_child"}, set(), set()),
    "tests/test_llm_stop.py": (
        {"test_no_code_catches_a_halt_without_looking_at_its_kind"}, set(), set()),
    "tests/test_availability_breaker.py": (
        {"test_i654_a_tranche_pins",
         "test_i654_b_pins_match_git_show_of_the_base_and_frozen_paths",
         "test_i648_goldens_and_fixtures_are_untouched"}, {"BH33_CLI_PRE"}, set()),
    "tests/test_escalation_availability.py": ({"FROZEN_PATHS"}, set(), set()),
    "tests/test_escalation_notebook.py": ({"FROZEN_PATHS"}, set(), set()),
    "tests/test_scope_asset_types.py": (
        {"test_i701_changed_files_are_the_declared_set"}, set(), set()),
    "tests/test_scope_identity.py": (
        {"test_i688_test_touches_are_the_declared_set_and_frozen_trees_unchanged"}, set(), set()),
    "tests/test_hunter_toolbelt.py": (
        {"test_i667_auto_hunt_deterministic_path_is_byte_for_byte_the_base",
         "test_i673_fix_perimeter_verifier_probe_react_mcp_vuln_untouched",
         "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}, set(), set()),
    "tests/test_recon_surface_triage.py": (
        {"test_i885_the_goldens_moved_only_by_the_two_views"}, set(), set()),
}
MARK = "BH33 (PLAN §BH33.6)"
EXCLUSION = '":(' + 'exclude)tests/golden/s4_state_files.json"'
EXCLUDING = {"tests/test_availability_breaker.py": 2, "tests/test_hunter_toolbelt.py": 2,
             "tests/test_escalation_availability.py": 1, "tests/test_escalation_notebook.py": 1,
             "tests/test_scope_asset_types.py": 1, "tests/test_scope_identity.py": 1}
README_OLD = """\
[Hunt notebook](#hunt-notebook-huntmd-and-findings)). `campaign` runs the same pipeline but
writes neither `assets.json` nor `recon.md` (open follow-up): run `bughunter recon` for them.
"""
README_NEW = """\
[Hunt notebook](#hunt-notebook-huntmd-and-findings)). `campaign` runs the same recon
once per asset and writes the same files. When the asset is not the whole scope, its results are
MERGED into the existing `assets.json`: no in-scope host is lost, a host that no longer answers
stays, no verdict is `skip`, and `oos_drops` / `cdn_excluded` are those of the last asset only.
`bughunter recon` rewrites the inventory from scratch, and may find a few more web ports: a
campaign misses a port of a name behind a CDN or silent on 80/443, though its IP is in scope too.
A campaign also does not read a `.js` file, nor attach the parameters of an OpenAPI path with an
id, when only the pages of another asset link to them.
"""


def _need() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


def _head() -> str | None:
    """The commit that ADDED this file; None before it (the working tree is then read)."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", NEW_TEST)
    assert out is not None and out.returncode == 0
    commits = out.stdout.decode("ascii").split()
    return commits[-1] if commits else None


def _now(rel: str) -> str:
    head = _head()
    return (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)


def _assert_touch(rel: str, amended: set[str], added: set[str], removed: Iterable[str] = ()
                  ) -> None:
    old, new = ast.parse(_show(rel, BASE)), ast.parse(_now(rel))
    was, now = _definitions(old.body), _definitions(new.body)
    gone = set(removed)
    assert set(now) - set(was) == added, rel
    assert set(was) - set(now) == gone, rel
    kept = {k: v for k, v in was.items() if k not in gone}
    assert [k for k in now if k not in added] == list(kept), rel  # none reordered
    assert _changed(kept, now) == amended, rel
    assert _imports(new) == _imports(old), rel


def test_i985_the_changed_files_are_the_declared_set() -> None:
    _need()
    head = _head()
    changed = _names("diff", "--name-only", "--no-renames", BASE, *([head] if head else []))
    if head is None:
        changed |= _untracked("src", "tests")
    assert changed - {"PLAN.md"} == {CLI_PY, PIPELINE, "README.md", NEW_TEST, *GOLDENS,
                                     *TEST_TOUCHES}


def test_i985_the_sources_change_by_the_declared_definitions() -> None:
    _need()
    _assert_touch(CLI_PY, {"_campaign_env"}, set())
    _assert_touch(PIPELINE, {"_ProbeLog", "run_recon_pipeline", "_write_views"}, {
        "_MERGEABLE", "_PRIMARY_KEYS", "_rejudged", "_merge_evidence",
        "_merge_entry", "merge_inventory"})


def test_i985_every_test_touch_is_declared_and_marked() -> None:
    _need()
    head = _head()
    excluding: dict[str, int] = {}
    for rel, (amended, added, removed) in TEST_TOUCHES.items():
        _assert_touch(rel, amended, added, removed)
        diff = _git("diff", "-U0", BASE, *([head] if head else []), "--", rel)
        assert diff is not None and diff.returncode == 0, rel
        lines = [ln[1:].strip() for ln in diff.stdout.decode("utf-8").splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in lines), rel
        # the campaign_report.json line only gained its comma
        found = [ln for ln in lines if ":(" + "exclude)" in ln
                 and ln != EXCLUSION.replace("s4_state_files", "campaign_report") + ","]
        assert all(re.fullmatch(re.escape(EXCLUSION) + r"[\])]", ln) for ln in found), found
        if found:
            excluding[rel] = len(found)
    assert excluding == EXCLUDING and sum(excluding.values()) == 8


def test_i985_the_readme_changes_by_its_campaign_block_alone() -> None:
    _need()
    old = _show("README.md", BASE)
    assert old.count(README_OLD) == 1
    assert _now("README.md") == old.replace(README_OLD, README_NEW)


@pytest.mark.parametrize("name", ["burp_off", "routing_single_card"])
def test_i985_the_replay_goldens_gain_the_clients_and_the_views(name: str) -> None:
    _need()
    rel = f"tests/golden/{name}.json"
    old, new = json.loads(_show(rel, BASE)), json.loads(_now(rel))
    built, views = [], []
    for step in new["campaign"]:
        rank = len(built)
        was = old["campaign"][rank]
        built.append((was["built"].get("HttpClient"), step["built"].get("HttpClient")))
        added = {k: step["files"].pop(k) for k in set(step["files"]) - set(was["files"])}
        views.append({k.rsplit("/", 1)[1] for k in added})
        if "HttpClient" in was["built"]:
            step["built"]["HttpClient"] = was["built"]["HttpClient"]
    assert new == old
    assert [pair for pair in built if pair[0] != pair[1]] == [(1, 3), (1, 2)]
    assert [v for v in views if v] == [{"assets.json", "recon.md"}] * 2


def test_i985_the_state_golden_gains_the_two_views() -> None:
    _need()
    rel = "tests/golden/s4_state_files.json"
    old, new = _show(rel, BASE).splitlines(), _now(rel).splitlines()
    gained = [ln for ln in new if re.search(r"/(assets\.json|recon\.md)\"", ln)]
    known = [ln for ln in old if re.search(r"/(assets\.json|recon\.md)\"", ln)]
    assert len(gained) - len(known) == 56
    assert sum("assets.json" in ln for ln in gained) - sum("assets.json" in ln
                                                           for ln in known) == 28
    rest = iter(new)
    assert all(ln in rest for ln in old)  # nothing removed, moved nor changed
