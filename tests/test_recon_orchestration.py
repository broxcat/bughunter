"""S6-2 gate: deterministic recon orchestration (PLAN « Incrément S6-2 », I154–I163, I169, I170).

A SCRIPTED fake ``CommandRunner`` (canned stdout keyed by ``argv[0]`` and, for httpx, the call
number) drives the REAL wrappers under a REAL ``ScopeGuard``; the favicon goes through a REAL
``HttpClient`` on an ``httpx.MockTransport`` (no network). Nothing here calls a model.
"""

from __future__ import annotations

import ast
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

import bughunter.orchestrator.recon_pipeline as rp
from bughunter.memory import Memory
from bughunter.notebook.scoring import triage_hosts
from bughunter.orchestrator.recon_pipeline import (
    NUCLEI_DISCOVERY_TAGS,
    OOS_KEYS,
    RECON_MD_HEADER,
    ReconReport,
    cluster_id,
    phase0,
    render_recon_md,
    run_recon_pipeline,
)
from bughunter.security import Halt, Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import (
    NUCLEI_TEMPLATES_ENV,
    RESPONSE_HEADER_ALLOWLIST,
    CommandResult,
    ReconStep,
)
from bughunter.tools.recon.fingerprint import favicon_hash
from bughunter.tools.recon.wordlists import select_wordlist
from test_recon_nuclei_offline import _tdir

SRC = Path(__file__).resolve().parent.parent / "src" / "bughunter"

OOS = "evil.attacker.com"          # a discovered out-of-scope host (every phase)
REFUSED_IP = "192.0.2.99"          # resolved by httpx, refused by the guard
STRAY_IP = "192.0.2.50"            # reported by nmap, never launched
INPUT_IP = "198.51.100.7"          # an IP asset: routed to nmap, admitted by the guard (S6-3)
CDN_IP = "203.0.113.10"            # in scope (URL asset), CDN-fronted
SCAN_IP = "203.0.113.20"           # in scope (URL asset), scanned
BLOCKED = "blocked.ex.com"         # a host exclusion
LONG_TITLE = "Edge | " + "x" * 100
NEVER_WRITTEN = (OOS, REFUSED_IP, STRAY_IP)

ASSETS = ["*.ex.com", "ex.org", "https://app.ex.io/app/", f"https://{CDN_IP}/",
          f"https://{SCAN_IP}/", INPUT_IP]
TOP_KEYS = {"schema", "phase0", "assets", "clusters", "oos_drops", "cdn_excluded", "exclusions"}
ASSET_KEYS_V1 = {"host", "ips", "fmt", "source", "status", "title", "tech", "favicon_hash",
                 "content_length", "cdn", "cdn_name", "cluster_id", "clone_of", "ports", "urls"}
ASSET_KEYS = ASSET_KEYS_V1 | {"headers", "content_type", "cname",  # S10-C1.5: @2 superset
                              "evidence"}  # BH65: additive, optional for the readers
CLUSTER_KEYS = {"id", "favicon_hash", "title", "content_length", "members"}
SECTIONS = ["# Recon", "## Surface triage", "## Phase 0", "## Assets in scope",
            "## Clone clusters", "## CDN", "## Open ports", "## Response signals",
            "## Candidates", "## Parameters", "## Out-of-Scope"]


# --- scripted runner -------------------------------------------------------------------------

@dataclass
class Call:
    argv: list[str]
    stdin: str | None
    words: list[str] | None  # the ffuf wordlist file, read while the tool "runs"


@dataclass
class Scripted:
    """Canned stdout per tool: httpx by call number, katana / ffuf by their ``-u`` URL."""

    subfinder: str = ""
    httpx: list[str] = field(default_factory=list)
    nmap: str = ""
    katana: dict[str, str] = field(default_factory=dict)
    gau: str = ""
    ffuf: dict[str, str] = field(default_factory=dict)
    nuclei: str = ""
    present: set[str] = field(default_factory=lambda: {
        "subfinder", "httpx", "nmap", "katana", "gau", "ffuf", "nuclei"})
    calls: list[Call] = field(default_factory=list)

    def available(self, tool: str) -> bool:
        return tool in self.present

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        tool = argv[0]
        words = None
        if tool == "ffuf" and cwd is not None:
            words = (Path(cwd) / "wordlist.txt").read_text(encoding="utf-8").split()
        n_httpx = sum(1 for c in self.calls if c.argv[0] == "httpx")
        self.calls.append(Call(list(argv), stdin, words))
        if tool == "httpx":
            out = self.httpx[n_httpx] if n_httpx < len(self.httpx) else ""
        elif tool in ("katana", "ffuf"):
            out = getattr(self, tool).get(argv[argv.index("-u") + 1], "")
        else:
            out = str(getattr(self, tool))
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")

    def tools(self) -> list[str]:
        return [c.argv[0] for c in self.calls]

    def of(self, tool: str) -> list[Call]:
        return [c for c in self.calls if c.argv[0] == tool]


def _hx(url: str, **kw: object) -> str:
    return json.dumps({"url": url, **kw})


def _nmap_xml(hosts: Mapping[str, list[tuple[int, str]]]) -> str:
    body = "".join(
        f'<host><address addr="{ip}" addrtype="ipv4"/><ports>'
        + "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/>'
                  f'<service name="{svc}"/></port>' for p, svc in ports)
        + "</ports></host>" for ip, ports in hosts.items())
    return f"<nmaprun>{body}</nmaprun>"


def _ffuf_report(*results: dict[str, object]) -> str:
    return json.dumps({"results": list(results)}) + "\n"


def _scope(assets: list[str], exclusions: list[str] | None = None) -> Scope:
    return Scope(assets=[detect_scope_asset(a) for a in assets], exclusions=exclusions or [])


def _guard(scope: Scope, hosts_excluded: list[str] | None = None) -> ScopeGuard:
    return ScopeGuard(scope.assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=1000,
        host_exclusions=hosts_excluded or []))


def _ctx(root: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=root / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


class Icons:
    """The MockTransport behind the guarded HttpClient: records every favicon request."""

    def __init__(self, answers: Mapping[str, Callable[[], httpx.Response]] | None = None):
        self.answers = dict(answers or {})
        self.seen: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.seen.append(url)
        return self.answers.get(url, lambda: httpx.Response(404))()

    def client(self, guard: ScopeGuard) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(self)))


def _raise_connect() -> httpx.Response:
    raise httpx.ConnectError("refused")


# --- the gate world --------------------------------------------------------------------------

def _world_runner() -> Scripted:
    sig = {"template-id": "tech-detect", "info": {"severity": "info"}}
    return Scripted(
        subfinder="".join(json.dumps({"host": h, "input": "ex.com", "source": "crtsh"}) + "\n"
                          for h in ("a.ex.com", "b.ex.com", "c.ex.com", "cdn.ex.com", OOS,
                                    BLOCKED)),
        httpx=[
            "\n".join([
                _hx("https://a.ex.com/", status_code=200, title="Portal", content_length=100,
                    tech=["PHP"], a=[SCAN_IP]),
                _hx("https://b.ex.com/", status_code=200, title="Portal", content_length=100,
                    tech=["Nginx"]),
                _hx("https://c.ex.com/", status_code=404),
                _hx("https://cdn.ex.com/", status_code=200, title=LONG_TITLE, content_length=10,
                    cdn=True, cdn_name="cloudflare", a=[CDN_IP]),
                _hx("https://ex.org/", status_code=200, title="Org", content_length=50,
                    tech=["WordPress"], a=[SCAN_IP, REFUSED_IP]),
                _hx(f"https://{CDN_IP}/", status_code=200, host_ip=CDN_IP),  # no cdn flag
                _hx(f"https://{OOS}/", status_code=200),
            ]) + "\n",
            _hx("http://ex.org:8080/", status_code=401, title="Org admin", tech=["Express"],
                port=8080, a=[SCAN_IP]) + "\n" + _hx(f"https://{OOS}:8080/") + "\n",
        ],
        nmap=_nmap_xml({SCAN_IP: [(22, "ssh"), (443, "https"), (8080, "http-proxy")],
                        STRAY_IP: [(80, "http")]}),
        katana={"https://a.ex.com/": f"https://a.ex.com/users/42\nhttps://{OOS}/x\n"},
        gau=f"https://a.ex.com/orders/7\nhttps://{OOS}/old\n",
        ffuf={"https://a.ex.com/FUZZ": _ffuf_report(
            {"url": "https://a.ex.com/admin", "status": 403, "length": 1, "words": 1,
             "lines": 1},
            {"url": f"https://{OOS}/admin", "status": 200})},
        nuclei="\n".join(json.dumps({**sig, "matched-at": u})
                         for u in ("https://a.ex.com/", f"https://{OOS}/")) + "\n",
    )


@dataclass
class World:
    root: Path
    runner: Scripted
    icons: Icons
    report: ReconReport
    memory: Memory

    @property
    def views(self) -> Path:
        return self.root / "ws"

    def inventory(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((self.views / "assets.json").read_text("ascii"))
        return data

    def asset(self, host: str) -> dict[str, Any]:
        return next(a for a in self.report.assets if a["host"] == host)


ICON = b"\x00\x01icon-A"


def _run_world(root: Path, monkeypatch: pytest.MonkeyPatch, *, with_http: bool = True,
               views: bool = True, runner: Scripted | None = None) -> World:
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(root))
    scope = _scope(ASSETS, [BLOCKED])
    guard = _guard(scope, [BLOCKED])
    runner = runner or _world_runner()
    icons = Icons({
        "https://a.ex.com/favicon.ico": lambda: httpx.Response(200, content=ICON),
        "https://b.ex.com/favicon.ico": lambda: httpx.Response(200, content=ICON),
        "https://cdn.ex.com/favicon.ico": lambda: httpx.Response(200, content=b""),
        "https://ex.org/favicon.ico": _raise_connect,
    })
    http = icons.client(guard) if with_http else None
    memory = Memory(root / "state")
    report = run_recon_pipeline(
        scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner,
        light_nuclei=True, http=http, views_dir=(root / "ws") if views else None)
    return World(root, runner, icons, report, memory)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    root = tmp_path / "w1"
    root.mkdir()
    return _run_world(root, monkeypatch)


EXPECTED_DROPS = {"phase0": 1, "subfinder": 2, "httpx": 2, "nmap": 1, "httpx_ports": 3,
                  "katana": 1, "gau": 1, "ffuf": 1, "openapi": 0, "nuclei": 1}


# --- I154 Phase 0 ---------------------------------------------------------------------------

def test_phase0_routes_the_three_flows_exactly(tmp_path: Path) -> None:
    scope = _scope(["*.ex.com", "ex.org", "h.ex.net", "intranet", "https://app.ex.io/app/",
                    "198.51.100.10", "198.51.100.0/30", "2001:db8::/64", "2001:db8::1"],
                   ["h.ex.net"])
    seeds = phase0(scope, _guard(scope, ["h.ex.net"]))
    assert seeds.subfinder == ["ex.com"]                 # ex.org (DOMAIN) is NOT enumerated
    assert seeds.httpx_hosts == ["ex.org", "intranet"]   # apex ex.com + excluded h.ex.net out
    assert seeds.httpx_urls == ["https://app.ex.io/app/"]  # never widened to its bare host
    # numeric order (lexical would put .10 before .2), NOT pre-filtered (all refused today)
    assert seeds.nmap_ips == ["198.51.100.1", "198.51.100.2", "198.51.100.10"]
    assert seeds.dropped == 2
    assert seeds.notes == ["ipv6 asset not scanned: 2001:db8::/64",
                           "ipv6 asset not scanned: 2001:db8::1"]
    assert list(tmp_path.iterdir()) == []                # pure: nothing written


def test_phase0_counts_a_distinct_value_once_and_truncates_a_large_cidr() -> None:
    scope = _scope(["*.ex.com", "*.ex.com", "10.0.0.0/22", "https://x.ex.net/a/"])
    seeds = phase0(scope, _guard(scope, ["x.ex.net"]))
    assert seeds.dropped == 2                            # ex.com once + the excluded URL
    assert seeds.httpx_urls == []
    assert seeds.subfinder == ["ex.com"]
    assert len(seeds.nmap_ips) == 256
    assert seeds.nmap_ips[0] == "10.0.0.1" and seeds.nmap_ips[-1] == "10.0.1.0"
    assert seeds.notes == ["cidr 10.0.0.0/22 truncated to 256 hosts"]


def test_phase0_never_launches_anything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = Scripted(present=set())
    scope = _scope(["*.ex.com", INPUT_IP])
    report = run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner)
    assert runner.calls == []
    assert report.steps[0].tool == "phase0" and report.steps[0].ran
    assert report.steps[0].note == "1 apex, 0 host(s), 0 URL(s), 1 IP(s) [oos: 1 dropped]"
    assert [s.tool for s in report.steps] == ["phase0", "subfinder", "httpx", "nmap",
                                              "gau"]  # all tools absent, no host to crawl
    assert all(not s.ran and "[oos:" not in s.note for s in report.steps[1:])  # hyp. 387
    assert report.oos_drops == {**dict.fromkeys(OOS_KEYS, 0), "phase0": 1}


# --- I155 order and the three flows ----------------------------------------------------------

def test_tool_order_and_stdin(world: World) -> None:
    r = world.runner
    assert r.tools() == ["subfinder", "httpx", "nmap", "httpx", *["katana"] * 8, "gau",
                         *["ffuf"] * 6, "nuclei"]
    assert [s.tool for s in world.report.steps] == [
        "phase0", "subfinder", "httpx", "nmap", "httpx", *["katana"] * 8, "gau",
        *["ffuf"] * 6, "openapi", "cap", "nuclei"]  # S10-PD: openapi (no launch) after ffuf
    # MH1 (PLAN §MH1.8, hyp. 903): DELIBERATE — the fixture has 6 live origins, the 6th was
    # dropped SILENTLY by MAX_SPEC_ORIGINS; it is now noted right after the openapi step.
    (cap,) = [s for s in world.report.steps if s.tool == "cap"]
    assert cap.note == "openapi: 1 of 6 live origin(s) dropped by cap 5"
    assert r.of("subfinder")[0].argv[-2:] == ["-d", "ex.com"]
    assert r.of("httpx")[0].stdin == "\n".join([
        "a.ex.com", "b.ex.com", "c.ex.com", "cdn.ex.com", "ex.org",
        f"https://{CDN_IP}/", f"https://{SCAN_IP}/", "https://app.ex.io/app/"])
    assert world.report.hosts == ["a.ex.com", "b.ex.com", "c.ex.com", "cdn.ex.com", "ex.org"]
    assert r.of("gau")[0].argv[-1] == "ex.com"


def test_nmap_argv_scans_the_ip_asset_and_the_url_named_ip(world: World) -> None:
    (nmap,) = world.runner.of("nmap")
    # I183 (S6-3): the IP asset is now admitted by the guard; _ipv4_int order
    assert nmap.argv[nmap.argv.index("-") + 1:] == [INPUT_IP, SCAN_IP]
    assert CDN_IP not in nmap.argv
    assert world.report.oos_drops["nmap"] == 1             # STRAY_IP only: CDN_IP is not OOS
    assert world.inventory()["cdn_excluded"] == 1          # CDN_IP is counted there instead


def test_katana_and_ffuf_skip_the_clone_and_use_the_stack_wordlist(world: World) -> None:
    katana = [c.argv[c.argv.index("-u") + 1] for c in world.runner.of("katana")]
    # sorted URL assets first, then the sorted live URLs (passes 1 + 2) of the non-clones
    assert katana == [f"https://{CDN_IP}/", f"https://{SCAN_IP}/", "https://app.ex.io/app/",
                      "http://ex.org:8080/", "https://a.ex.com/", "https://c.ex.com/",
                      "https://cdn.ex.com/", "https://ex.org/"]
    ffuf = [(c.argv[c.argv.index("-u") + 1], c.words) for c in world.runner.of("ffuf")]
    stack = {"ex.org": ["Express", "WordPress"], "a.ex.com": ["PHP"]}
    expected_urls = ["http://ex.org:8080/", f"https://{CDN_IP}/", "https://a.ex.com/",
                     "https://c.ex.com/", "https://cdn.ex.com/", "https://ex.org/"]
    assert [u for u, _ in ffuf] == [u.rstrip("/") + "/FUZZ" for u in expected_urls]
    for (_, words), url in zip(ffuf, expected_urls, strict=True):
        host = url.split("//")[1].split("/")[0].split(":")[0]
        assert words == select_wordlist(stack.get(host, []))[1]
    assert select_wordlist(["PHP"])[1] != select_wordlist([])[1]   # the stack matters
    assert not any("b.ex.com" in " ".join(c.argv) for c in world.runner.calls
                   if c.argv[0] in ("katana", "ffuf"))


def test_nuclei_runs_with_the_discovery_tags(world: World) -> None:
    (nuclei,) = world.runner.of("nuclei")
    i = nuclei.argv.index("-severity")
    assert nuclei.argv[i + 2:i + 4] == ["-tags", NUCLEI_DISCOVERY_TAGS]
    assert NUCLEI_DISCOVERY_TAGS == "tech,panel,login,exposure,swagger,misconfig"


def test_crawl_and_fuzz_caps(tmp_path: Path) -> None:
    hosts = [f"h{i:02d}.ex.com" for i in range(30)]
    runner = Scripted(subfinder="".join(f"{h}\n" for h in hosts),
                      httpx=["".join(_hx(f"https://{h}/", status_code=200) + "\n"
                                     for h in hosts)])
    scope = _scope(["*.ex.com"])
    run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                       memory=Memory(tmp_path / "state"), runner=runner)
    katana = [c.argv[c.argv.index("-u") + 1] for c in runner.of("katana")]
    assert katana == [f"https://{h}/" for h in hosts[:25]]
    ffuf = [c.argv[c.argv.index("-u") + 1] for c in runner.of("ffuf")]
    assert ffuf == [f"https://{h}/FUZZ" for h in hosts[:10]]


# --- I156 OOS at every step ------------------------------------------------------------------

def test_oos_drops_exact_per_phase_with_suffixes(world: World) -> None:
    drops = world.report.oos_drops
    assert OOS_KEYS == ("phase0", "subfinder", "httpx", "nmap", "httpx_ports", "katana",
                        "gau", "ffuf", "openapi", "nuclei")
    assert list(drops) == list(EXPECTED_DROPS) and drops == EXPECTED_DROPS
    steps = world.report.steps
    for step in steps:
        if step.ran:
            assert step.note.endswith(" dropped]") and step.note.count(" [oos: ") == 1
        else:
            assert "[oos:" not in step.note
    by_pos = {"phase0": [steps[0]], "subfinder": [steps[1]], "httpx": [steps[2]],
              "nmap": [steps[3]], "httpx_ports": [steps[4]], "gau": [steps[13]],
              "nuclei": [steps[-1]]}
    for phase, its in by_pos.items():
        assert its[0].note.endswith(f" [oos: {EXPECTED_DROPS[phase]} dropped]"), phase
    lines = world.report.tool_lines()
    assert "  [ran ] phase0: 1 apex, 1 host(s), 3 URL(s), 1 IP(s) [oos: 1 dropped]" in lines
    assert world.inventory()["oos_drops"] == EXPECTED_DROPS


def _files_outside_raw(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*")
            if p.is_file() and "raw" not in p.relative_to(root).parts}


def test_a_refused_value_is_never_written_nor_reported(world: World) -> None:
    files = _files_outside_raw(world.root)
    assert {"ws/assets.json", "ws/recon.md", "state/endpoints.jsonl"} <= set(files)
    for name, data in files.items():
        for value in NEVER_WRITTEN:
            assert value.encode() not in data, (name, value)
    report_text = repr(world.report.assets) + repr(world.report.hosts) + repr(
        [(e.url, e.host, e.notes) for e in world.report.endpoints])
    notes = " ".join(s.note for s in world.report.steps)
    for value in (*NEVER_WRITTEN, BLOCKED):
        assert value not in report_text and value not in notes
    assert all(a["host"] != BLOCKED for a in world.inventory()["assets"])


@pytest.fixture
def raw_wrappers(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """Every wrapper returns ONE out-of-scope value it did NOT drop: only the pipeline's
    re-filter can remove and count it."""
    calls: dict[str, int] = {}

    def step(tool: str, **kw: Any) -> ReconStep:
        calls[tool] = calls.get(tool, 0) + 1
        return ReconStep(tool=tool, ran=True, note="raw", **kw)

    def rec(url: str, ips: list[str] | None = None) -> dict[str, object]:
        host = url.split("//")[1].split("/")[0].split(":")[0]
        return {"method": "GET", "url": url, "host": host, "path": "/", "auth": False,
                "status": 200, "title": "", "scheme": url.split(":")[0], "port": None,
                "content_length": None, "tech": [], "cdn": False, "cdn_name": None,
                "ips": ips or []}

    def subfinder(*_a: Any, **_k: Any) -> ReconStep:
        return step("subfinder", hosts=["a.ex.com", OOS])

    def httpx_(*_a: Any, **_k: Any) -> ReconStep:
        if calls.get("httpx", 0) == 0:
            eps = [rec("https://a.ex.com/", [SCAN_IP]), rec(f"https://{OOS}/")]
        else:
            eps = [rec("http://a.ex.com:8080/"), rec(f"https://{OOS}:8080/")]
        return step("httpx", endpoints=eps, urls=[str(e["url"]) for e in eps])

    def nmap(*_a: Any, **_k: Any) -> ReconStep:
        svcs: list[dict[str, object]] = [
            {"host": SCAN_IP, "port": 8080, "proto": "tcp", "service": "http", "http": True},
            {"host": STRAY_IP, "port": 80, "proto": "tcp", "service": "http", "http": True}]
        return step("nmap", services=svcs, hosts=[SCAN_IP, STRAY_IP])

    def urls(tool: str) -> Callable[..., ReconStep]:
        return lambda *_a, **_k: step(tool, urls=["https://a.ex.com/k/1", f"https://{OOS}/k"])

    def ffuf(*_a: Any, **_k: Any) -> ReconStep:
        eps: list[dict[str, object]] = [
            {"method": "GET", "url": u, "host": "", "path": "/", "auth": False, "status": 200}
            for u in ("https://a.ex.com/f", f"https://{OOS}/f")]
        return step("ffuf", urls=["https://a.ex.com/f", f"https://{OOS}/f"], endpoints=eps)

    def nuclei(*_a: Any, **_k: Any) -> ReconStep:
        return step("nuclei", endpoints=[
            {"template": "t", "severity": "info", "matched_at": u}
            for u in ("https://a.ex.com/", f"https://{OOS}/")])

    for name, fake in (("run_subfinder", subfinder), ("run_httpx", httpx_), ("run_nmap", nmap),
                       ("run_katana", urls("katana")), ("run_gau", urls("gau")),
                       ("run_ffuf", ffuf), ("run_nuclei", nuclei)):
        monkeypatch.setattr(rp, name, fake)
    return calls


def test_the_pipeline_refilter_removes_and_counts_at_every_phase(
        tmp_path: Path, raw_wrappers: dict[str, int]) -> None:
    scope = _scope(["*.ex.com", f"https://{SCAN_IP}/"])
    guard = _guard(scope)
    memory = Memory(tmp_path / "state")
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(tmp_path), memory=memory,
                                runner=Scripted(), light_nuclei=True, views_dir=tmp_path / "ws")
    # katana: 1 seed URL + 2 live URLs; ffuf: 2 live URLs — one refusal per step
    assert raw_wrappers == {"subfinder": 1, "httpx": 2, "nmap": 1, "katana": 3, "gau": 1,
                            "ffuf": 2, "nuclei": 1}
    assert list(report.oos_drops) == list(OOS_KEYS)
    assert report.oos_drops == {"phase0": 1, "subfinder": 1, "httpx": 1, "nmap": 1,
                                "httpx_ports": 2, "katana": 3, "gau": 1, "ffuf": 2,
                                "openapi": 0,  # no http client => no openapi step
                                "nuclei": 1}  # httpx_ports = re-filter 1 + R1 (SCAN_IP:8080)
    for s in report.steps[1:]:
        assert s.note == f"raw [oos: {2 if s is report.steps[4] else 1} dropped]"
        assert OOS not in repr(s) and STRAY_IP not in repr(s)
    for name, data in _files_outside_raw(tmp_path).items():
        assert OOS.encode() not in data and STRAY_IP.encode() not in data, name
    assert all(OOS not in e.url for e in report.endpoints)
    assert report.steps[4].urls == ["http://a.ex.com:8080/"]


# --- I157 CDN --------------------------------------------------------------------------------

def test_cdn_ip_is_excluded_from_nmap_but_not_counted_oos(world: World) -> None:
    inv = world.inventory()
    assert inv["cdn_excluded"] == 1
    assert world.report.oos_drops == EXPECTED_DROPS        # CDN never touches oos_drops
    assert world.asset("cdn.ex.com")["cdn"] is True
    assert world.asset("cdn.ex.com")["cdn_name"] == "cloudflare"
    assert world.asset("cdn.ex.com")["ips"] == [CDN_IP]
    assert world.asset(CDN_IP)["cdn"] is False             # its own record has no cdn flag


def test_an_input_ip_is_never_cdn_excluded(tmp_path: Path) -> None:
    scope = _scope([f"https://{CDN_IP}/", CDN_IP])
    runner = Scripted(httpx=[_hx(f"https://{CDN_IP}/", status_code=200, cdn=True,
                                 cdn_name="akamai", a=[CDN_IP]) + "\n"], nmap=_nmap_xml({}))
    report = run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner,
                                crawl=False, views_dir=tmp_path / "ws")
    (nmap,) = runner.of("nmap")
    assert nmap.argv[-1] == CDN_IP
    inv = json.loads((tmp_path / "ws" / "assets.json").read_text("ascii"))
    assert inv["cdn_excluded"] == 0 and report.oos_drops["nmap"] == 0


@pytest.mark.parametrize("cdn", [True, False])
def test_a_resolved_ip_under_a_cidr_asset_is_scanned_unless_cdn(tmp_path: Path,
                                                               cdn: bool) -> None:
    """I183 (S6-3): an IP resolved in pass 1, covered by a CIDR asset but outside the Phase 0
    seeds (10.0.0.0/22 is truncated to 10.0.0.1..10.0.1.0, I154), is admitted by the guard.
    A cdn-flagged record keeps it out of nmap (cdn_excluded, never an oos drop); a Phase 0
    seed resolved by the same record is never CDN-excluded (I157)."""
    resolved, seed = "10.0.2.7", "10.0.0.5"
    scope = _scope(["ex.org", "10.0.0.0/22"])
    flags: dict[str, object] = {"cdn": True, "cdn_name": "akamai"} if cdn else {}
    runner = Scripted(httpx=[_hx("https://ex.org/", status_code=200, a=[resolved, seed],
                                 **flags) + "\n"], nmap=_nmap_xml({}))
    report = run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner,
                                crawl=False, views_dir=tmp_path / "ws")
    (nmap,) = runner.of("nmap")
    targets = nmap.argv[nmap.argv.index("-") + 1:]
    inv = json.loads((tmp_path / "ws" / "assets.json").read_text("ascii"))
    assert seed in targets and (resolved in targets) is not cdn
    assert len(targets) == 256 + (0 if cdn else 1)
    assert inv["cdn_excluded"] == (1 if cdn else 0)
    assert report.oos_drops == dict.fromkeys(OOS_KEYS, 0)  # never an oos drop either way


# --- I158 pass-2 reinjection -----------------------------------------------------------------

def test_http_ports_are_reinjected_into_httpx_pass_2(world: World) -> None:
    second = world.runner.of("httpx")[1]
    # 8080 of an IP listed by the DOMAIN ex.org (and by a.ex.com): reinjected; 443 of pass-1
    # hosts: absent; SCAN_IP itself (covered only by a URL asset): absent, R1-counted (x2)
    assert second.stdin == "a.ex.com:8080\nex.org:8080"
    assert world.report.oos_drops["httpx_ports"] == 3      # 1 OOS record + 2 R1 refusals
    ex_org = world.asset("ex.org")
    assert ex_org["urls"] == ["http://ex.org:8080/", "https://ex.org/"]
    assert ex_org["tech"] == ["Express", "WordPress"] and ex_org["status"] == 200
    assert ex_org["ports"] == [22, 443, 8080] and ex_org["ips"] == [SCAN_IP]
    eps = {e.url: e for e in world.report.endpoints}
    assert eps["http://ex.org:8080/"].status == 401 and eps["http://ex.org:8080/"].auth
    assert ex_org["title"] == "Org"                        # the pass-1 primary wins


def test_pass_2_fills_a_missing_status_only(tmp_path: Path) -> None:
    scope = _scope(["ex.org", f"https://{SCAN_IP}/"])
    runner = Scripted(httpx=[_hx("https://ex.org/", a=[SCAN_IP]) + "\n",
                             _hx("http://ex.org:8080/", status_code=401, title="P2",
                                 tech=["Express"]) + "\n"],
                      nmap=_nmap_xml({SCAN_IP: [(8080, "http")]}))
    report = run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner, crawl=False)
    assert runner.of("httpx")[1].stdin == "ex.org:8080"
    (ex_org,) = [a for a in report.assets if a["host"] == "ex.org"]
    assert (ex_org["status"], ex_org["title"], ex_org["tech"]) == (401, "", ["Express"])


def test_no_http_service_means_no_pass_2(tmp_path: Path) -> None:
    scope = _scope(["ex.org", f"https://{SCAN_IP}/"])
    runner = Scripted(httpx=[_hx("https://ex.org/", a=[SCAN_IP]) + "\n"],
                      nmap=_nmap_xml({SCAN_IP: [(22, "ssh")]}))
    report = run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner, crawl=False)
    assert len(runner.of("httpx")) == 1
    assert [s.tool for s in report.steps] == ["phase0", "httpx", "nmap"]


# --- I159 clustering -------------------------------------------------------------------------

def test_clone_clustering(world: World) -> None:
    fav = favicon_hash(ICON)
    expected = "c" + hashlib.sha256(json.dumps([fav, "Portal", 100]).encode()).hexdigest()[:10]
    assert cluster_id(fav, "Portal", 100) == expected
    a, b = world.asset("a.ex.com"), world.asset("b.ex.com")
    assert a["favicon_hash"] == b["favicon_hash"] == fav
    assert a["cluster_id"] == b["cluster_id"] == expected
    assert (a["clone_of"], b["clone_of"]) == (None, "a.ex.com")
    assert world.asset("c.ex.com")["cluster_id"] is None   # null key
    assert world.asset(CDN_IP)["cluster_id"] is None
    clusters = world.inventory()["clusters"]
    assert [c["id"] for c in clusters] == sorted(c["id"] for c in clusters)
    ab = next(c for c in clusters if c["id"] == expected)
    assert ab == {"id": expected, "favicon_hash": fav, "title": "Portal",
                  "content_length": 100, "members": ["a.ex.com", "b.ex.com"]}
    assert len(clusters) == 3                               # ab + 2 singletons (cdn, ex.org)


def test_three_clones_share_one_id_stable_across_member_changes(tmp_path: Path) -> None:
    def run(hosts: list[str], root: Path) -> ReconReport:
        runner = Scripted(subfinder="".join(f"{h}\n" for h in hosts), httpx=["".join(
            _hx(f"https://{h}/", title="Same", content_length=7) + "\n" for h in hosts)])
        scope = _scope(["*.ex.com"])
        return run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(root),
                                  memory=Memory(root / "state"), runner=runner)

    three = run(["z.ex.com", "m.ex.com", "k.ex.com"], tmp_path / "a")
    two = run(["z.ex.com", "m.ex.com"], tmp_path / "b")
    ids = {a["cluster_id"] for a in three.assets}
    assert ids == {cluster_id(None, "Same", 7)} == {a["cluster_id"] for a in two.assets}
    assert {a["host"]: a["clone_of"] for a in three.assets} == {
        "k.ex.com": None, "m.ex.com": "k.ex.com", "z.ex.com": "k.ex.com"}
    assert {a["host"]: a["clone_of"] for a in two.assets} == {
        "m.ex.com": None, "z.ex.com": "m.ex.com"}


# --- I160 assets.json ------------------------------------------------------------------------

def test_assets_json_schema_types_and_order(world: World) -> None:
    raw = (world.views / "assets.json").read_bytes()
    inv = world.inventory()
    assert raw == (json.dumps(inv, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()
    assert set(inv) == TOP_KEYS and inv["schema"] == "bughunter/assets@2"
    assert inv["phase0"] == {
        "subfinder": ["ex.com"],
        "httpx": ["ex.org", f"https://{CDN_IP}/", f"https://{SCAN_IP}/",
                  "https://app.ex.io/app/"],
        "nmap": [INPUT_IP]}
    assert inv["exclusions"] == [BLOCKED]
    assert set(inv["oos_drops"]) == set(OOS_KEYS) and isinstance(inv["cdn_excluded"], int)
    hosts = [a["host"] for a in inv["assets"]]
    assert hosts == sorted(hosts) == [INPUT_IP, CDN_IP, SCAN_IP, "a.ex.com", "app.ex.io",
                                      "b.ex.com", "c.ex.com", "cdn.ex.com", "ex.org"]
    for a in inv["assets"]:
        assert set(a) == ASSET_KEYS
        assert isinstance(a["host"], str) and isinstance(a["fmt"], str)
        assert a["source"] in ("scope", "subfinder", "httpx")
        assert a["status"] is None or type(a["status"]) is int
        assert isinstance(a["title"], str) and type(a["cdn"]) is bool
        for key in ("favicon_hash", "cdn_name", "cluster_id", "clone_of"):
            assert a[key] is None or isinstance(a[key], str)
        assert a["content_length"] is None or type(a["content_length"]) is int
        for key in ("ips", "tech", "urls"):
            assert all(isinstance(v, str) for v in a[key])
        assert a["tech"] == sorted(a["tech"]) and a["urls"] == sorted(set(a["urls"]))
        assert all(type(p) is int for p in a["ports"]) and a["ports"] == sorted(a["ports"])
        assert isinstance(a["headers"], dict) and all(
            k in RESPONSE_HEADER_ALLOWLIST and isinstance(v, str) and v
            for k, v in a["headers"].items())
        assert a["content_type"] is None or (isinstance(a["content_type"], str)
                                             and a["content_type"])
        assert isinstance(a["cname"], list) and a["cname"] == sorted(set(a["cname"]))
    for c in inv["clusters"]:
        assert set(c) == CLUSTER_KEYS and c["members"] == sorted(c["members"])
    assert inv["assets"] == world.report.assets
    fmt_source = {a["host"]: (a["source"], a["fmt"]) for a in inv["assets"]}
    assert fmt_source == {
        INPUT_IP: ("scope", "IP"),                     # I183 (S6-3): admitted, so recorded
        CDN_IP: ("scope", "URL"), SCAN_IP: ("scope", "URL"), "app.ex.io": ("scope", "URL"),
        "ex.org": ("scope", "DOMAIN"), "a.ex.com": ("subfinder", "WILDCARD_DOMAIN"),
        "b.ex.com": ("subfinder", "WILDCARD_DOMAIN"), "c.ex.com": ("subfinder", "WILDCARD_DOMAIN"),
        "cdn.ex.com": ("subfinder", "WILDCARD_DOMAIN")}
    assert world.asset(SCAN_IP)["ips"] == [SCAN_IP]
    assert world.asset(SCAN_IP)["ports"] == [22, 443, 8080]
    assert world.asset("a.ex.com")["ports"] == [22, 443, 8080]
    assert world.asset("c.ex.com")["status"] == 404
    assert world.asset("cdn.ex.com")["title"] == LONG_TITLE


def test_assets_json_is_byte_deterministic_and_atomic(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    roots = [tmp_path / "r1", tmp_path / "r2"]
    for root in roots:
        root.mkdir()
    one, two = (_run_world(root, monkeypatch) for root in roots)
    for name in ("assets.json", "recon.md"):
        assert (one.views / name).read_bytes() == (two.views / name).read_bytes()
    assert sorted(p.name for p in one.views.iterdir()) == ["assets.json", "recon.md"]


def test_no_views_dir_writes_no_view(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = _run_world(tmp_path, monkeypatch, views=False)
    assert not (tmp_path / "ws").exists()
    assert not list(tmp_path.rglob("assets.json")) and not list(tmp_path.rglob("recon.md"))
    assert len(w.report.assets) == 9                       # the report still carries them


# --- I161 recon.md ---------------------------------------------------------------------------

def test_recon_md_sections_escaping_and_determinism(world: World) -> None:
    text = (world.views / "recon.md").read_text(encoding="utf-8")
    lines = text.split("\n")
    assert lines[0] == RECON_MD_HEADER == (
        "<!-- GENERATED by bughunter recon from assets.json — not authoritative, do not edit -->")
    assert text.endswith("\n") and not text.endswith("\n\n")
    positions = [lines.index(s) for s in SECTIONS]
    assert positions == sorted(positions)
    for pos in positions:
        assert lines[pos - 1] == ""                        # sections separated by a blank line
    assert text == render_recon_md(world.inventory(), [
        "a.ex.com/orders/{id}", "a.ex.com/users/{id}"], world.report.endpoints,
        triage_hosts(world.inventory(), world.memory.endpoints()))  # BH65
    row = next(ln for ln in lines if ln.startswith("| cdn.ex.com |"))
    title_cell = row.split(" | ")[2]
    assert title_cell.startswith("Edge \\| xxx") and len(title_cell) == 80
    fav_id = world.asset("a.ex.com")["cluster_id"]
    assert f"- {fav_id} (Portal): a.ex.com, b.ex.com" in lines
    assert "- cdn.ex.com (cloudflare)" in lines
    assert f"- {SCAN_IP}: 22, 443, 8080" in lines
    assert lines[lines.index("## Candidates") + 1:lines.index("## Candidates") + 3] == [
        "- a.ex.com/orders/{id}", "- a.ex.com/users/{id}"]
    params = lines[lines.index("## Parameters") + 1:lines.index("## Out-of-Scope") - 1]
    assert params == ["- by source: katana-js 0, form 0, url-query 0, path-id 2, openapi 0",
                      "- GET a.ex.com/orders/7: id (path, path-id)",
                      "- GET a.ex.com/users/42: id (path, path-id)"]
    oos = lines[lines.index("## Out-of-Scope") + 1:]
    assert oos[:12] == [f"- exclusions: {BLOCKED}",
                        *(f"- {k}: {EXPECTED_DROPS[k]}" for k in OOS_KEYS),
                        "- cdn_excluded: 1"]


def test_render_recon_md_is_pure_and_cleans_cells() -> None:
    inv: dict[str, object] = {
        "phase0": {"subfinder": [], "httpx": ["h|x"], "nmap": []},
        "assets": [{"host": "h", "status": None, "title": "a\r\nb|c" + "y" * 90, "tech": [],
                    "cdn": False, "cluster_id": None, "ports": [], "cdn_name": None}],
        "clusters": [], "oos_drops": dict.fromkeys(OOS_KEYS, 0), "cdn_excluded": 0,
        "exclusions": []}
    text = render_recon_md(inv, [])
    assert text == render_recon_md(inv, [])
    lines = text.split("\n")
    assert "- httpx: h\\|x" in lines and "- subfinder: -" in lines
    row = lines[lines.index("## Assets in scope") + 3]
    assert row.startswith("| h | - | ab\\|cyyy") and "\r" not in text
    assert len(row.split(" | ")[2]) == 80
    for section in ("## Clone clusters", "## CDN", "## Open ports", "## Response signals",
                    "## Candidates"):
        assert lines[lines.index(section) + 1] == "- none"
    assert "- exclusions: -" in lines


def _signals_inv(*assets: dict[str, object]) -> dict[str, object]:
    return {"phase0": {}, "assets": list(assets), "clusters": [],
            "oos_drops": dict.fromkeys(OOS_KEYS, 0), "cdn_excluded": 0, "exclusions": []}


def _signal_lines(text: str) -> list[str]:
    lines = text.split("\n")
    start = lines.index("## Response signals")
    return lines[start + 1:lines.index("", start)]


def test_i271_response_signals_section_format_cap_and_cleaning() -> None:
    """S10-C1.8: one line per asset carrying a signal, in asset order; the pinned example."""
    long_csp = "default-src 'self' | x\r\ny" + "z" * 200
    quiet: dict[str, object] = {"host": "a.example", "content_type": None, "cname": [],
                                "headers": {}}
    inv = _signals_inv(
        quiet,
        {"host": "app.example", "content_type": "application/json",
         "cname": ["app.herokudns.com"],
         "headers": {"server": "nginx", "access-control-allow-origin": "*"}},
        {"host": "b.example", "content_type": None, "cname": ["b.github.io", "c.github.io"],
         "headers": {}},
        {"host": "c.example", "content_type": None, "cname": [],
         "headers": {"content-security-policy": long_csp}},
        {"host": "d.example", "content_type": "text/html"},
    )
    text = render_recon_md(inv, [])
    assert text == render_recon_md(inv, [])
    lines = text.split("\n")
    assert lines.index("## Open ports") < lines.index("## Response signals") \
        < lines.index("## Candidates")
    got = _signal_lines(text)
    assert got[:2] == [
        "- app.example: type=application/json; cname=app.herokudns.com; "
        "access-control-allow-origin=*; server=nginx",
        "- b.example: type=-; cname=b.github.io, c.github.io",
    ]
    csp_value = got[2].split("; content-security-policy=", 1)[1]
    assert got[2].startswith("- c.example: type=-; cname=-; content-security-policy=")
    assert len(csp_value) == 120 and csp_value.startswith("default-src 'self' \\| xyzz")
    assert "\r" not in text and got[3] == "- d.example: type=text/html; cname=-"
    assert len(got) == 4  # a.example carries no signal: no line
    assert _signal_lines(render_recon_md(_signals_inv(quiet), [])) == ["- none"]


def _param_lines(text: str) -> list[str]:
    lines = text.split("\n")
    return lines[lines.index("## Parameters") + 1:lines.index("## Out-of-Scope") - 1]


def test_i338_parameters_section_format_merge_sort_cap_and_cleaning() -> None:
    """S10-PD.6: after Candidates, before Out-of-Scope, always present; ``by source`` over the
    MERGED params of every (host, path, method) group before the cap; sorted rows; cap 50 +
    ``(+k more)``; ``_md_clean`` on every piece; never a query string nor a value."""
    from bughunter.memory import Endpoint

    def ep(url: str, params: list[dict[str, object]], method: str = "GET",
           host: str = "a.example", path: str | None = None) -> Endpoint:
        return Endpoint(id="ep_x", ts="", method=method, url=url, host=host,
                        path=path if path is not None else "/" + url.split("/", 3)[3]
                        .split("?")[0], params=params, source="recon")

    def item(name: str, where: str, source: str) -> dict[str, object]:
        return {"name": name, "in": where, "source": source}

    eps = [
        # one group, two records (https + another port): the params MERGE, katana-js wins
        ep("https://a.example/s?q=VALUE1", [item("q", "query", "url-query")]),
        ep("http://a.example:8080/s?q=VALUE2", [item("q", "query", "katana-js"),
                                                item("x", "body", "openapi")]),
        ep("https://a.example/s", [item("t", "form", "form")], method="POST"),
        ep("https://a.example/w|x/1", [item("id", "path", "path-id")]),   # "|" in a path
        ep("https://a.example/none", []),                                 # no param: no row
        ep("https://0.example/z", [{"name": "bad name", "in": "query", "source": "openapi"},
                                   item("k", "query", "openapi")], host="0.example"),
    ]
    inv = _signals_inv()
    text = render_recon_md(inv, [], eps)
    assert text == render_recon_md(inv, [], list(reversed(eps)))   # input order irrelevant
    lines = text.split("\n")
    assert lines.index("## Candidates") < lines.index("## Parameters") \
        < lines.index("## Out-of-Scope")
    assert _param_lines(text) == [
        "- by source: katana-js 1, form 1, url-query 0, path-id 1, openapi 2",
        "- GET 0.example/z: k (query, openapi)",
        "- GET a.example/s: x (body, openapi); q (query, katana-js)",
        "- POST a.example/s: t (form, form)",
        "- GET a.example/w\\|x/1: id (path, path-id)",
    ]
    assert "VALUE" not in text and not any("?" in ln for ln in _param_lines(text))
    # always present, even with no endpoint at all
    assert _param_lines(render_recon_md(inv, [])) == [
        "- by source: katana-js 0, form 0, url-query 0, path-id 0, openapi 0"]
    # cap: 53 groups => 50 rows + (+3 more); the counts are taken BEFORE the cap
    many = [ep(f"https://a.example/p{i:02d}", [item("q", "query", "url-query")])
            for i in range(53)]
    capped = _param_lines(render_recon_md(inv, [], many))
    assert capped[0] == "- by source: katana-js 0, form 0, url-query 53, path-id 0, openapi 0"
    assert capped[1] == "- GET a.example/p00: q (query, url-query)"
    assert capped[50] == "- GET a.example/p49: q (query, url-query)"
    assert capped[51:] == ["- (+3 more)"]
    exact = _param_lines(render_recon_md(inv, [], many[:50]))
    assert len(exact) == 51 and not exact[-1].startswith("- (+")
    oos = text.split("\n")[lines.index("## Out-of-Scope") + 1:]
    assert oos[1:1 + len(OOS_KEYS)] == [f"- {k}: 0" for k in OOS_KEYS]
    assert oos[OOS_KEYS.index("openapi") + 1] == "- openapi: 0"


def test_i337_oos_keys_and_assets_schema_unchanged(world: World) -> None:
    from bughunter.notebook.scoring import ASSETS_SCHEMAS

    assert OOS_KEYS == ("phase0", "subfinder", "httpx", "nmap", "httpx_ports", "katana",
                        "gau", "ffuf", "openapi", "nuclei")
    inv = world.inventory()
    assert inv["schema"] == "bughunter/assets@2" == rp.ASSETS_SCHEMA
    assert list(inv["oos_drops"]) == sorted(OOS_KEYS) and inv["oos_drops"]["openapi"] == 0
    assert ASSETS_SCHEMAS == ("bughunter/assets@1", "bughunter/assets@2")
    for a in inv["assets"]:
        assert "params" not in a                                # no param summary in assets


def test_no_src_code_reads_recon_md() -> None:
    users = [p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py")
             if "recon.md" in p.read_text(encoding="utf-8")
             or "RECON_MD_FILE" in p.read_text(encoding="utf-8")]
    assert users == ["orchestrator/recon_pipeline.py"]
    text = (SRC / "orchestrator" / "recon_pipeline.py").read_text(encoding="utf-8")
    uses = [ln.strip() for ln in text.splitlines() if "RECON_MD_FILE" in ln]
    assert uses[0].startswith("RECON_MD_FILE: Final") and len(uses) == 3
    assert "_write_atomic(views_dir / RECON_MD_FILE" in uses[1]
    assert uses[2] == "path = views_dir / RECON_MD_FILE"


# --- I162 endpoints.jsonl --------------------------------------------------------------------

def test_endpoints_jsonl_always_written_with_ffuf_hits(world: World, tmp_path: Path) -> None:
    eps = {e.url: e for e in world.memory.endpoints()}
    assert eps["https://a.ex.com/admin"].status == 403        # ffuf hit with its status
    assert eps["https://a.ex.com/users/42"].params == [
        {"name": "id", "in": "path", "source": "path-id"}]  # S10-PD.2: the legacy id item
    assert "nuclei:tech-detect(info)" in eps["https://a.ex.com/"].notes
    urls = [json.loads(ln)["url"] for ln in
            world.memory.endpoints_path.read_text(encoding="utf-8").splitlines()]
    assert urls == sorted(urls)
    bare = tmp_path / "bare"
    scope = _scope(["ex.org"])
    memory = Memory(bare / "state")
    run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(bare), memory=memory,
                       runner=Scripted(present=set()), views_dir=bare / "ws")
    assert [e.url for e in memory.endpoints()] == ["https://ex.org/"]
    assert memory.endpoints_path.is_file() and (bare / "ws" / "assets.json").is_file()


# --- I163 favicon ----------------------------------------------------------------------------

def _icons_seen(icons: Icons) -> list[str]:
    """The favicon GETs only: the S10-PD spec GETs go through the same client."""
    return [u for u in icons.seen if u.endswith("/favicon.ico")]


def test_favicon_requests_go_through_the_guarded_client(world: World) -> None:
    seen = _icons_seen(world.icons)
    assert seen == sorted(seen) == [
        f"https://{CDN_IP}/favicon.ico", "https://a.ex.com/favicon.ico",
        "https://b.ex.com/favicon.ico", "https://c.ex.com/favicon.ico",
        "https://cdn.ex.com/favicon.ico", "https://ex.org/favicon.ico"]
    for host in ("c.ex.com", "cdn.ex.com", "ex.org", CDN_IP):   # 404 / empty / exception
        assert world.asset(host)["favicon_hash"] is None
    for call in world.runner.calls:                      # never a tool's -favicon (F2)
        assert not any(a.startswith("-favicon") or a.endswith("/favicon.ico")
                       for a in call.argv)
        assert "favicon.ico" not in (call.stdin or "")


def _many(n: int) -> tuple[Scope, Scripted]:
    hosts = [f"h{i:02d}.ex.com" for i in range(n)]
    return _scope(["*.ex.com", "https://app.ex.io/app/"]), Scripted(
        subfinder="".join(f"{h}\n" for h in hosts),
        httpx=["".join(_hx(f"https://{h}/", status_code=200) + "\n" for h in hosts)
               + _hx("https://app.ex.io/app/", status_code=200) + "\n"],
        present={"subfinder", "httpx"})


def test_favicon_cap_filter_then_cap_and_path_assets(tmp_path: Path) -> None:
    scope, runner = _many(30)
    guard = _guard(scope)
    icons = Icons({f"https://h{i:02d}.ex.com/favicon.ico":
                   (lambda: httpx.Response(200, content=ICON)) for i in range(30)})
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner,
                                http=icons.client(guard))
    # app.ex.io/favicon.ico is outside the URL asset's path: filtered BEFORE the cap
    assert _icons_seen(icons) == [f"https://h{i:02d}.ex.com/favicon.ico" for i in range(25)]
    fav = {a["host"]: a["favicon_hash"] for a in report.assets}
    assert fav["h24.ex.com"] == favicon_hash(ICON) and fav["h25.ex.com"] is None
    assert fav["app.ex.io"] is None


def test_favicon_halt_propagates_and_no_client_means_no_request(tmp_path: Path) -> None:
    scope, runner = _many(2)
    guard = _guard(scope)

    def halt() -> httpx.Response:
        raise Halt("RATE_CAP", "test")

    icons = Icons({"https://h00.ex.com/favicon.ico": halt})
    with pytest.raises(Halt):
        run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(tmp_path / "a"),
                           memory=Memory(tmp_path / "a" / "state"), runner=runner,
                           http=icons.client(guard))
    quiet = Icons()
    _client = quiet.client(guard)  # built, never handed to the pipeline
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(tmp_path / "b"),
                                memory=Memory(tmp_path / "b" / "state"),
                                runner=_many(2)[1], http=None)
    assert quiet.seen == [] and _client.sent_count == 0
    assert all(a["favicon_hash"] is None for a in report.assets)


# --- I169 zero model / I170 skill ------------------------------------------------------------

def _imports(path: Path) -> tuple[set[str], set[str]]:
    """(runtime imports, TYPE_CHECKING-only imports) of ``path``."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    guarded: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and ast.unparse(node.test) == "TYPE_CHECKING":
            for sub in ast.walk(node):
                if isinstance(sub, ast.ImportFrom) and sub.module:
                    guarded.add(sub.module)
    runtime: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            runtime |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.module not in guarded:
            runtime.add(("." * node.level) + node.module)
    return runtime, guarded


@pytest.mark.parametrize("rel", ["orchestrator/recon_pipeline.py",
                                 "tools/recon/fingerprint.py", "tools/recon/wordlists.py"])
def test_zero_model_imports(rel: str) -> None:
    runtime, guarded = _imports(SRC / rel)
    for mod in runtime | guarded:
        assert not mod.startswith(("bughunter.llm", "bughunter.agents", "anthropic", "openai",
                                   ".llm", ".agents")), mod
    if rel.startswith("orchestrator"):
        # BH65: types only; the classifier itself is imported inside the functions (cycle)
        assert guarded == {"bughunter.tools.http", "bughunter.notebook.scoring"}
        assert "bughunter.tools.http" not in runtime


def test_recon_skill_carries_the_frozen_line_once() -> None:
    lines = (SRC / "skills" / "recon" / "SKILL.md").read_text(encoding="utf-8").splitlines()
    anchor = lines.index("param (IDOR leads). Recon never writes hypotheses or findings.")
    line = ("The deterministic `recon` also writes `assets.json` (consolidated asset "
            "inventory); `recon.md` is only its human view.")
    assert lines[anchor + 1] == line and lines.count(line) == 1


# --- S6-2.8(2) wiring: CLI `recon` and MCP `recon` pass `http` + `views_dir` ----------------

def _wired(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Scripted, Icons]:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.chdir(tmp_path)
    runner = Scripted(httpx=[_hx("https://example.com/", status_code=200) + "\n"],
                      present={"httpx"})
    monkeypatch.setattr(rp, "SubprocessRunner", lambda: runner)
    icons = Icons({"https://example.com/favicon.ico":
                   lambda: httpx.Response(200, content=ICON)})
    return runner, icons


def test_cli_recon_wires_the_guarded_client_and_the_views(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from bughunter import cli, config

    _, icons = _wired(tmp_path, monkeypatch)
    built: list[HttpClient] = []

    def client(guard: ScopeGuard) -> HttpClient:
        built.append(icons.client(guard))
        return built[-1]

    monkeypatch.setattr(cli, "HttpClient", client)
    assert cli.main(["recon", "example.com"]) == 0
    assert _icons_seen(icons) == ["https://example.com/favicon.ico"] and len(built) == 1
    inv = json.loads((config.target_dir("example.com") / "assets.json").read_text("ascii"))
    assert inv["assets"][0]["favicon_hash"] == favicon_hash(ICON)
    assert (config.target_dir("example.com") / "recon.md").is_file()


def test_mcp_recon_wires_the_runtime_client_and_the_views(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from bughunter import config
    from bughunter.mcp import McpRuntime

    _, icons = _wired(tmp_path, monkeypatch)
    scope = _scope(["example.com"])
    runtime = McpRuntime(target="example.com", scope=scope, guard=_guard(scope), card=None,
                         http_factory=icons.client)
    with runtime:
        out = runtime.run_recon({"crawl": False})
    assert "[ran ] phase0: 0 apex, 1 host(s), 0 URL(s), 0 IP(s) [oos: 0 dropped]" in out.text
    assert icons.seen == ["https://example.com/favicon.ico"]
    assert (config.target_dir("example.com") / "assets.json").is_file()


def test_campaign_recon_passes_http_and_views() -> None:
    # BH33 (PLAN §BH33.6): the contract of hyp. 384 is inverted; behaviour: I976, I977
    text = (SRC / "cli.py").read_text(encoding="utf-8")
    assert text.count("scope=sub, guard=guard, ctx=recon_ctx, memory=memory, http=own,\n") == 1


# --- S6-2.12 (v1.34.1): pass-1 bare-host gate, endpoint seed, nuclei sweep, fallback --------

F7 = ["*.ex.com", "https://ex.com/shop/"]  # check_host("ex.com") true, neither root covered


def _endpoint_urls(memory: Memory) -> list[str]:
    return [json.loads(ln)["url"]
            for ln in memory.endpoints_path.read_text(encoding="utf-8").splitlines()]


def test_pass1_gate_requires_both_scheme_roots(tmp_path: Path) -> None:
    # I171 + I172: ex.com (path-restricted URL asset only), ex.net (https root only), ex.org
    # (http root only) never go bare to httpx — neither as Phase-0 apexes nor as subfinder
    # discoveries (the wrapper keeps them: check_host is true) — while their URL assets do.
    scope = _scope([*F7, "*.ex.net", "https://ex.net/", "*.ex.org", "http://ex.org/"])
    guard = _guard(scope)
    assert all(guard.check_host(h).allow for h in ("ex.com", "ex.net", "ex.org"))
    runner = Scripted(subfinder="ex.com\na.ex.com\nex.net\nex.org\n", present={
        "subfinder", "httpx"})
    memory = Memory(tmp_path / "state")
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(tmp_path), memory=memory,
                                runner=runner)
    assert runner.of("httpx")[0].stdin == "\n".join(
        ["a.ex.com", "http://ex.org/", "https://ex.com/shop/", "https://ex.net/"])
    assert report.hosts == ["a.ex.com"]
    assert report.oos_drops["phase0"] == 3                 # the 3 apexes
    assert report.oos_drops["subfinder"] == 9              # 3 per apex run (3 runs)
    subs = [s for s in report.steps if s.tool == "subfinder"]
    assert [s.hosts for s in subs] == [["a.ex.com"]] * 3
    assert all(s.note.endswith(" [oos: 3 dropped]") for s in subs)
    urls = _endpoint_urls(memory)
    assert "https://ex.com/shop/" in urls and "https://a.ex.com/" in urls
    for root in ("https://ex.com/", "https://ex.net/x", "https://ex.org/"):
        assert root not in urls
    assert phase0(scope, guard).httpx_hosts == []


def _with_upstream(monkeypatch: pytest.MonkeyPatch, *, hosts: tuple[str, ...] = (),
                   urls: tuple[str, ...] = ()) -> None:
    """Simulate an UPSTREAM regression: Phase 0 hands over values the gate would refuse."""
    from dataclasses import replace

    real = rp.phase0

    def leaky(scope: Scope, guard: ScopeGuard) -> rp.ReconSeeds:
        seeds = real(scope, guard)
        return replace(seeds, httpx_hosts=sorted({*seeds.httpx_hosts, *hosts}),
                       httpx_urls=sorted({*seeds.httpx_urls, *urls}))

    monkeypatch.setattr(rp, "phase0", leaky)


def test_nuclei_sweep_is_filtered_before_launch(tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    # I173: an uncovered URL injected upstream never reaches nuclei's stdin; counted.
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(tmp_path))
    _with_upstream(monkeypatch, urls=("https://ex.com/",))
    scope = _scope(F7)
    runner = Scripted(present={"httpx", "nuclei"})
    report = run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner,
                                crawl=False, light_nuclei=True)
    (nuclei,) = runner.of("nuclei")
    assert (nuclei.stdin or "").split("\n") == ["https://ex.com/shop/"]
    assert report.oos_drops["nuclei"] == 1
    assert report.steps[-1].note.endswith(" [oos: 1 dropped]")


def test_katana_fallback_and_endpoint_seed_stay_under_covers_url(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # I174 (+ I172 in depth): httpx absent => katana falls back to the covered host roots only
    def run(root: Path) -> tuple[Scripted, Memory]:
        scope = _scope(F7)
        runner = Scripted(subfinder="ex.com\na.ex.com\n", present={"subfinder", "katana"})
        memory = Memory(root / "state")
        run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(root), memory=memory,
                           runner=runner)
        return runner, memory

    for root, leak in ((tmp_path / "plain", ()), (tmp_path / "leak", ("ex.com",))):
        if leak:  # the gate regressed upstream: ex.com IS a candidate host
            _with_upstream(monkeypatch, hosts=leak)
        runner, memory = run(root)
        targets = [c.argv[c.argv.index("-u") + 1] for c in runner.of("katana")]
        assert targets == ["https://ex.com/shop/", "https://a.ex.com/"], leak
        assert "https://ex.com/" not in _endpoint_urls(memory), leak


def test_r1_refuses_a_target_whose_https_root_is_uncovered(tmp_path: Path) -> None:
    # I175: an http-only URL asset on 8080; nmap finds 8080/http on its IP => https://t:p/ is
    # refused, so t:p is NOT reinjected and is counted under httpx_ports.
    ip = "203.0.113.10"
    scope = _scope([f"http://{ip}:8080/"])
    guard = _guard(scope)
    assert guard.covers_url(f"http://{ip}:8080/") and not guard.covers_url(f"https://{ip}:8080/")
    runner = Scripted(httpx=[_hx(f"http://{ip}:8080/", status_code=200, host_ip=ip) + "\n",
                             _hx(f"http://{ip}:8080/", status_code=200) + "\n"],
                      nmap=_nmap_xml({ip: [(8080, "http-proxy")]}), present={"httpx", "nmap"})
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner, crawl=False)
    assert runner.of("nmap")[0].argv[-1] == ip
    assert len(runner.of("httpx")) == 1                    # nothing reinjected
    assert report.oos_drops["httpx_ports"] == 1
    assert report.steps[-1].note == "no in-scope hosts to probe [oos: 1 dropped]"


def test_refilter_drops_an_endpoint_absent_from_urls(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    # I176: a wrapper returns an out-of-scope ENDPOINT whose url is not in `urls`
    def ffuf(*_a: Any, **_k: Any) -> ReconStep:
        eps: list[dict[str, object]] = [
            {"method": "GET", "url": u, "host": "", "path": "/", "auth": False, "status": 200}
            for u in ("https://a.ex.com/f", f"https://{OOS}/g")]
        return ReconStep(tool="ffuf", ran=True, note="raw", urls=["https://a.ex.com/f"],
                         endpoints=eps)

    monkeypatch.setattr(rp, "run_ffuf", ffuf)
    scope = _scope(["*.ex.com"])
    runner = Scripted(subfinder="a.ex.com\n", httpx=[_hx("https://a.ex.com/") + "\n"],
                      present={"subfinder", "httpx"})
    memory = Memory(tmp_path / "state")
    report = run_recon_pipeline(scope=scope, guard=_guard(scope), ctx=_ctx(tmp_path),
                                memory=memory, runner=runner, views_dir=tmp_path / "ws")
    (step,) = [s for s in report.steps if s.tool == "ffuf"]
    assert report.oos_drops["ffuf"] == 1 and step.note == "raw [oos: 1 dropped]"
    assert [e["url"] for e in step.endpoints] == ["https://a.ex.com/f"]
    assert "https://a.ex.com/f" in _endpoint_urls(memory)
    for name, data in _files_outside_raw(tmp_path).items():
        assert OOS.encode() not in data, name
