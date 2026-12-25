"""HL1 gate: the httpx probe sends ``Accept: */*``, and two 3xx hosts are clones only if they
lead to the same URL (PLAN « Incrément HL1 », I763–I773).

httpx sends no ``Accept`` header of its own, so a server that drops such a request looked dead
while any normal client reached it. The fake web below MODELS that server: a ``picky`` one
answers only when the httpx argv carries an Accept header. It proves nothing about the real
binary (PLAN §HL1.1 holds that measure). A 3xx has its real empty-body shape: length 0, NO
title key, a Location. Fake hosts only (``*.test``), fake runners and a
MockTransport: no network, no real binary, no model.
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import json
import os
import socket
import subprocess
import sys
import types
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bughunter.memory import Memory
from bughunter.orchestrator.recon_pipeline import (
    CAP_STEP_TOOL,
    REDIRECT_STEP_TOOL,
    ReconReport,
    _cluster,
    cluster_id,
    run_recon_pipeline,
)
from bughunter.security import Scope, ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.recon.external import (
    CommandResult,
    ReconIdentity,
    ReconStep,
    nuclei_argv,
    run_ffuf,
    run_httpx,
    run_katana,
)
from test_recon_orchestration import Icons, _ctx, _hx, _nmap_xml, _scope

REPO = Path(__file__).resolve().parent.parent
BASE = "c8dc52d"
EXTERNAL = "src/bughunter/tools/recon/external.py"
PIPELINE = "src/bughunter/orchestrator/recon_pipeline.py"
REDIRECTS = (301, 302, 303, 307, 308)  # spelled out, never derived from the code
RESEARCHER = ("X-Test-Researcher", "alice")
SCAN_IP = "198.51.100.7"  # TEST-NET-2, read by the fake nmap only
# the c8dc52d httpx argv for `_guard`'s identity, spelled out LITERALLY
OLD_ARGV = ["httpx", "-duc", "-json", "-silent", "-rl", "7", "-nfs", "-cdn", "-title", "-cl",
            "-td", "-irh", "-ct", "-cname", "-H", "User-Agent: bh/1.0",
            "-H", "X-Test-Researcher: alice"]


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in an HL1 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# === the fake web =============================================================================

def _header_values(argv: Sequence[str], name: str) -> list[str]:
    """Every ``-H "<name>: <value>"`` of ``argv`` (name compared case-insensitively)."""
    pairs = [argv[i + 1].partition(": ") for i, a in enumerate(argv) if a == "-H"]
    return [value for got, _, value in pairs if got.lower() == name.lower()]


@dataclass(frozen=True)
class Server:
    status: int = 200
    location: str = ""
    picky: bool = False  # drops a request without an Accept header
    body: Mapping[str, object] | None = None  # forced title / content_length keys


@dataclass
class Launch:
    argv: list[str]
    stdin: str | None


@dataclass
class Web:
    """Fake recon tools over ``servers`` (keyed by ``host`` or ``host:port``): a target absent
    from it never answers. A 3xx has an EMPTY body (length 0, no title key); any other answer
    has its own title / length (equal ones are legitimate clones), unless ``body`` says so."""

    servers: Mapping[str, Server]
    subdomains: Sequence[str] = ()
    nmap: str = ""
    launches: list[Launch] = field(default_factory=list)

    def available(self, tool: str) -> bool:
        return True

    def _answer(self, target: str, argv: Sequence[str]) -> str:
        url = target if "://" in target else f"https://{target}"
        key = urlsplit(url).netloc
        server = self.servers.get(key)
        if server is None or (server.picky and not _header_values(argv, "Accept")):
            return ""
        body: Mapping[str, object] = {"content_length": 0}
        if server.body is not None:
            body = server.body
        elif server.status not in REDIRECTS:
            body = {"title": f"page of {key}",
                    "content_length": 100 + sorted(self.servers).index(key)}
        extra: dict[str, object] = (
            {"header": {"location": server.location}} if server.location else {})
        return _hx(f"https://{key}/", status_code=server.status, **body, **extra) + "\n"

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.launches.append(Launch(list(argv), stdin))
        out = ""
        if argv[0] == "httpx":
            out = "".join(self._answer(t, argv) for t in (stdin or "").split("\n") if t)
        elif argv[0] == "subfinder":
            out = "".join(json.dumps({"host": h}) + "\n" for h in self.subdomains)
        elif argv[0] == "nmap":
            out = self.nmap
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")

    def argvs(self, tool: str) -> list[list[str]]:
        return [ln.argv for ln in self.launches if ln.argv[0] == tool]

    def crawled(self) -> list[str]:
        return [argv[argv.index("-u") + 1] for argv in self.argvs("katana")]


def _guard(scope: Scope, headers: Sequence[tuple[str, str]] = (RESEARCHER,)) -> ScopeGuard:
    return ScopeGuard(scope.assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=7, required_headers=list(headers)))


@dataclass
class Recon:
    web: Web
    icons: Icons
    report: ReconReport
    memory: Memory
    views: Path

    def clusters(self) -> dict[str, tuple[str | None, str | None]]:
        """``{host: (cluster_id, clone_of)}`` of every asset of ``assets.json``."""
        assets = json.loads((self.views / "assets.json").read_text("utf-8"))["assets"]
        return {a["host"]: (a["cluster_id"], a["clone_of"]) for a in assets}

    def step(self, tool: str) -> ReconStep:
        (found,) = [s for s in self.report.steps if s.tool == tool]
        return found


def _recon(root: Path, web: Web, assets: Sequence[str]) -> Recon:
    root.mkdir(parents=True, exist_ok=True)
    scope = _scope(list(assets))
    guard = _guard(scope)
    icons = Icons()
    # the production pacing is not under test: the mock client gets its own fast policy
    fast = ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="bh/1.0",
                                                    requests_per_second=1000))
    memory = Memory(root / "state")
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(root), memory=memory,
                                runner=web, http=icons.client(fast), views_dir=root / "views")
    return Recon(web, icons, report, memory, root / "views")


def _probe_argv(root: Path, headers: Sequence[tuple[str, str]] = (RESEARCHER,)) -> list[str]:
    guard = _guard(_scope(["h.test"]), headers)
    web = Web({"h.test": Server()})
    run_httpx(web, guard, _ctx(root), ["h.test"], ReconIdentity.from_guard(guard), env={})
    (argv,) = web.argvs("httpx")
    return argv


# === git helpers (I767 / I769 / I772 / I773 base runs, I770) ==================================

def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _need_base() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


def _show(rel: str, rev: str = BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _base_module(monkeypatch: pytest.MonkeyPatch, rel: str) -> Any:
    """``rel`` of c8dc52d executed in a THROWAWAY module (the MH1 pattern)."""
    _need_base()
    package = ".".join(Path(rel).parent.parts[1:])
    name = f"{package}._hl1_base_{Path(rel).stem}"
    module = types.ModuleType(name)
    module.__package__ = package
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(rel), name, "exec"), module.__dict__)
    return module


def _base_external(monkeypatch: pytest.MonkeyPatch) -> Any:
    return _base_module(monkeypatch, EXTERNAL)


# === I763 any HTTP response makes the host live and crawlable =================================

@pytest.mark.parametrize("picky", [False, True])
def test_i763_every_status_is_live_and_crawled_and_a_silent_host_is_not(
        tmp_path: Path, picky: bool) -> None:
    statuses = (200, *REDIRECTS, 401, 403, 404, 406, 500, 503)
    servers = {f"s{code}.h.test": Server(code, "/login" if code in REDIRECTS else "", picky)
               for code in statuses}
    web = Web(servers, subdomains=[*servers, "silent.h.test"])
    recon = _recon(tmp_path, web, ["*.h.test"])  # NO URL asset: discovery alone is enough
    probed = web.launches[[ln.argv[0] for ln in web.launches].index("httpx")].stdin or ""
    assert "silent.h.test" in probed.split("\n")  # it WAS probed, it just never answered
    assert recon.step("httpx").hosts == sorted(servers)
    followed = [f"https://s{code}.h.test/login" for code in REDIRECTS]  # RF1
    assert sorted(web.crawled()) == sorted([*(f"https://{h}/" for h in servers), *followed])


# === I764 argv ================================================================================

def test_i764_argv_is_the_old_one_plus_one_accept_at_the_end(tmp_path: Path) -> None:
    argv = _probe_argv(tmp_path)
    assert argv[-2:] == ["-H", "Accept: */*"]
    assert argv[:-2] == OLD_ARGV
    assert _header_values(argv, "Accept") == ["*/*"]
    assert _header_values(argv, "User-Agent") == ["bh/1.0"]
    assert not {"-retries", "-fr", "-follow-redirects", "-fhr", "-follow-host-redirects"} & set(
        argv)


# === I765 the operator's Accept wins ==========================================================

@pytest.mark.parametrize("name", ["Accept", "accept", "ACCEPT"])
def test_i765_the_operator_accept_wins_and_is_never_duplicated(tmp_path: Path,
                                                               name: str) -> None:
    argv = _probe_argv(tmp_path, [RESEARCHER, (name, "application/json")])
    assert _header_values(argv, "Accept") == ["application/json"]
    assert argv == [*OLD_ARGV, "-H", f"{name}: application/json"]


@pytest.mark.parametrize("name", ["Accept-Language", "accept-encoding", "X-Accept"])
def test_i765_a_neighbour_header_does_not_suppress_the_accept(tmp_path: Path,
                                                              name: str) -> None:
    argv = _probe_argv(tmp_path, [RESEARCHER, (name, "fr")])
    assert _header_values(argv, "Accept") == ["*/*"]
    assert argv == [*OLD_ARGV, "-H", f"{name}: fr", "-H", "Accept: */*"]


# === I766 both passes, every batch ============================================================

def test_i766_both_httpx_passes_carry_the_accept(tmp_path: Path) -> None:
    port = f"{SCAN_IP}:8080"
    web = Web({"h.test": Server(picky=True), port: Server(302, picky=True)},
              nmap=_nmap_xml({SCAN_IP: [(8080, "http-proxy")]}))
    recon = _recon(tmp_path, web, ["h.test", SCAN_IP])
    probes = [ln for ln in web.launches if ln.argv[0] == "httpx"]
    assert [ln.stdin for ln in probes] == ["h.test", port]
    assert [_header_values(ln.argv, "Accept") for ln in probes] == [["*/*"], ["*/*"]]
    assert [s.urls for s in recon.report.steps if s.tool == "httpx"] == [
        ["https://h.test/"], [f"https://{port}/"]]
    assert f"https://{port}/" in web.crawled()


def test_i766_every_batch_carries_the_accept(tmp_path: Path) -> None:
    hosts = [f"b{i:02d}.h.test" for i in range(51)]
    guard = _guard(_scope(["*.h.test"]))
    web = Web({h: Server(picky=True) for h in hosts})
    step = run_httpx(web, guard, _ctx(tmp_path), hosts, ReconIdentity.from_guard(guard), env={})
    assert [len((ln.stdin or "").split("\n")) for ln in web.launches] == [50, 1]
    assert [_header_values(ln.argv, "Accept") for ln in web.launches] == [["*/*"], ["*/*"]]
    assert step.hosts == hosts


# === I767 a picky server ======================================================================

def test_i767_a_picky_302_server_is_live_and_crawled(tmp_path: Path) -> None:
    servers = {"h.test": Server(200), "picky.h.test": Server(302, "/login", picky=True)}
    web = Web(servers, subdomains=["picky.h.test"])
    # h.test is live: the « no live host at all » fallback cannot explain the crawl
    recon = _recon(tmp_path, web, ["h.test", "*.h.test"])
    assert recon.step("httpx").hosts == ["h.test", "picky.h.test"]
    (record,) = [e for e in recon.step("httpx").endpoints if e["host"] == "picky.h.test"]
    assert record["status"] == 302
    assert sorted(web.crawled()) == ["https://h.test/", "https://picky.h.test/",
                                     "https://picky.h.test/login"]


def test_i767_control_the_c8dc52d_probe_misses_the_same_server(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_external(monkeypatch)
    guard = _guard(_scope(["h.test"]))
    steps = {}
    for label, run, identity in (("old", base.run_httpx, base.ReconIdentity.from_guard(guard)),
                                 ("new", run_httpx, ReconIdentity.from_guard(guard))):
        steps[label] = run(Web({"h.test": Server(302, picky=True)}), guard,
                           _ctx(tmp_path / label), ["h.test"], identity, env={})
    assert steps["old"].ran is True and steps["old"].endpoints == []
    assert steps["new"].hosts == ["h.test"]


# === I768 an out-of-scope redirect ============================================================

def test_i768_out_of_scope_redirect_host_is_live_and_the_target_is_never_touched(
        tmp_path: Path) -> None:
    web = Web({"h.test": Server(302, location="https://elsewhere.test/landing", picky=True)})
    recon = _recon(tmp_path, web, ["h.test"])
    assert recon.step("httpx").hosts == ["h.test"]
    assert web.crawled() == ["https://h.test/"]
    for launch in web.launches:
        assert "elsewhere.test" not in " ".join([*launch.argv, launch.stdin or ""])
    assert recon.icons.seen  # the guarded client did run
    assert not [u for u in recon.icons.seen if "elsewhere.test" in u]
    assert {e.host for e in recon.memory.endpoints()} == {"h.test"}
    note = recon.step(REDIRECT_STEP_TOOL).note
    # another host is another origin: RF1 counts it cross-origin, its first matching reason
    assert note.startswith("0 followed, 1 ignored (out-of-scope: 0, cross-origin: 1,"), note


# === I769 no regression =======================================================================

@dataclass
class Canned:
    """Every tool prints ``stdout``, whatever the argv."""

    stdout: str = ""
    argvs: list[list[str]] = field(default_factory=list)

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.argvs.append(list(argv))
        return CommandResult(present=True, returncode=0, stdout=self.stdout, stderr="")


def test_i769_the_same_stdout_gives_the_same_step(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_external(monkeypatch)
    guard = _guard(_scope(["*.h.test"]))
    stdout = "\n".join([
        _hx("https://a.h.test/", status_code=200, title="A", content_length=5, tech=["PHP"],
            a=[SCAN_IP], header={"server": "nginx", "set_cookie": "sid=1"}),
        _hx("https://b.h.test/", status_code=302, header={"location": "/login"}),
        _hx("http://c.h.test:8080/", status_code=503, port="8080"),
        _hx("https://b.h.test/", status_code=404),  # a duplicate URL
        _hx("https://elsewhere.test/", status_code=200),  # dropped: out of scope
        "not json"]) + "\n"  # dropped too: read as a bare URL line, out of scope
    hosts = ["a.h.test", "b.h.test", "c.h.test"]
    old_runner, new_runner = Canned(stdout), Canned(stdout)
    old = asdict(base.run_httpx(old_runner, guard, _ctx(tmp_path / "old"), hosts,
                                base.ReconIdentity.from_guard(guard), env={}))
    new = asdict(run_httpx(new_runner, guard, _ctx(tmp_path / "new"), hosts,
                           ReconIdentity.from_guard(guard), env={}))
    assert old.pop("raw_ref") != new.pop("raw_ref")  # two workspaces
    assert new == old
    assert new["hosts"] == hosts and new["dropped_out_of_scope"] == 2  # never vacuous
    assert old_runner.argvs == [OLD_ARGV]
    assert new_runner.argvs == [[*OLD_ARGV, "-H", "Accept: */*"]]


def _other_argvs(module: Any, root: Path) -> list[list[str]]:
    guard = _guard(_scope(["h.test"]))
    identity = module.ReconIdentity.from_guard(guard)
    runner = Canned()
    module.run_katana(runner, guard, _ctx(root), "https://h.test/", identity, env={})
    module.run_ffuf(runner, guard, _ctx(root), "https://h.test/", identity, ["admin"], env={})
    return [*runner.argvs, module.nuclei_argv("/templates", identity, "low")]


_NOW = types.SimpleNamespace(ReconIdentity=ReconIdentity, run_katana=run_katana,
                             run_ffuf=run_ffuf, nuclei_argv=nuclei_argv)


def test_i769_the_shared_headers_and_the_other_tools_get_no_accept(tmp_path: Path) -> None:
    identity = ReconIdentity.from_guard(_guard(_scope(["h.test"])))
    assert identity.header_args() == ["-H", "User-Agent: bh/1.0",
                                      "-H", "X-Test-Researcher: alice"]
    argvs = _other_argvs(_NOW, tmp_path)
    assert [argv[0] for argv in argvs] == ["katana", "ffuf", "nuclei"]
    # BH52 (PLAN §BH52.6): katana now sends the Accept too
    # BH60 (PLAN §BH60.6): so does ffuf; nuclei still none, on purpose (§BH60.1)
    accepts = {"katana": ["*/*"], "ffuf": ["*/*"], "nuclei": []}
    for argv in argvs:
        assert _header_values(argv, "User-Agent") == ["bh/1.0"], argv
        assert _header_values(argv, "Accept") == accepts[argv[0]], argv


def _auto_calibrated(argv: Sequence[str]) -> list[str]:
    """BH70 (PLAN §BH70.6): an older ffuf argv + ``-ac``, right before its first ``-acc``."""
    at = list(argv).index("-acc")
    return [*argv[:at], "-ac", *argv[at:]]


def test_i769_the_other_tools_argv_is_the_c8dc52d_one(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_external(monkeypatch)
    katana, ffuf, nuclei = _other_argvs(_NOW, tmp_path / "new")
    old_katana, old_ffuf, old_nuclei = _other_argvs(base, tmp_path / "old")
    # BH52 (PLAN §BH52.6): katana == c8dc52d + the Accept, last
    assert katana == [*old_katana, "-H", "Accept: */*"]
    # BH60 (PLAN §BH60.6): so is ffuf; nuclei unchanged
    # BH70 (PLAN §BH70.6): + -ac, right before the first -acc
    assert ffuf == [*_auto_calibrated(old_ffuf), "-H", "Accept: */*"]
    assert nuclei == old_nuclei


# === I771 clones among the 3xx ================================================================

ABC = ("a.h.test", "b.h.test", "c.h.test")
ROOTS = [f"https://{h}/" for h in ABC]
NOT_A_CLONE = (None, None)  # (cluster_id, clone_of)
FOUND = {"title": "302 Found", "content_length": 138}  # a server's stock redirect page


def _three(root: Path, *servers: Server) -> Recon:
    """``a`` / ``b`` / ``c`` ``.h.test``, all discovered by subfinder."""
    return _recon(root, Web(dict(zip(ABC, servers, strict=True)), subdomains=ABC), ["*.h.test"])


@pytest.mark.parametrize("body", [None, FOUND], ids=["empty-body", "stock-page"])
@pytest.mark.parametrize("paths", [("/login", "/app", "/portal"), ("/login",) * 3],
                         ids=["distinct-paths", "same-relative-location"])
@pytest.mark.parametrize("status", REDIRECTS)
def test_i771_redirects_to_their_own_origin_are_all_crawled_and_followed(
        tmp_path: Path, status: int, paths: Sequence[str],
        body: Mapping[str, object] | None) -> None:
    recon = _three(tmp_path, *(Server(status, p, body=body) for p in paths))
    followed = [f"https://{h}{p}" for h, p in zip(ABC, paths, strict=True)]
    assert recon.web.crawled() == [*ROOTS, *followed]
    assert recon.step(REDIRECT_STEP_TOOL).note.startswith("3 followed, 0 ignored")
    found = recon.clusters()
    assert [found[h][1] for h in ABC] == [None] * 3
    ids = {found[h][0] for h in ABC}
    assert len(ids) == 3 and None not in ids  # three clusters of one, not three null keys


@pytest.mark.parametrize("locations", [
    ("https://sso.h.test/login",) * 3,
    tuple(f"https://sso.h.test/login?next={h}" for h in ABC)], ids=["same", "other-query"])
@pytest.mark.parametrize("status", REDIRECTS)
def test_i771_redirects_to_one_common_url_still_collapse(
        tmp_path: Path, status: int, locations: Sequence[str]) -> None:
    recon = _three(tmp_path, *(Server(status, loc) for loc in locations))
    assert recon.step("httpx").hosts == list(ABC)  # all live...
    assert recon.web.crawled() == ROOTS[:1]  # ...one representative crawled
    found = recon.clusters()
    assert [found[h][1] for h in ABC] == [None, "a.h.test", "a.h.test"]
    assert len({found[h][0] for h in ABC}) == 1


@pytest.mark.parametrize("location", ["", "mailto:a@h.test", "/" + "a" * 600,
                                      "https://[2001:db8::1]/x"],
                         ids=["absent", "not-http", "truncated", "ipv6"])
def test_i771_a_3xx_without_a_usable_target_is_never_a_clone(tmp_path: Path,
                                                             location: str) -> None:
    recon = _three(tmp_path, *[Server(302, location)] * 3)
    assert recon.web.crawled() == ROOTS
    assert [recon.clusters()[h] for h in ABC] == [NOT_A_CLONE] * 3
    assert "unusable: 3" in recon.step(REDIRECT_STEP_TOOL).note


def test_i771_the_crawl_cap_still_bounds_thirty_redirecting_hosts(tmp_path: Path) -> None:
    hosts = [f"r{i:02d}.h.test" for i in range(30)]
    web = Web({h: Server(302, f"/{i}") for i, h in enumerate(hosts)}, subdomains=hosts)
    recon = _recon(tmp_path, web, ["*.h.test"])
    assert web.crawled() == [f"https://{h}/" for h in hosts[:25]]
    notes = [s.note for s in recon.report.steps if s.tool == CAP_STEP_TOOL]
    assert "katana: 35 of 60 crawl target(s) dropped by cap 25" in notes


def test_i771_an_out_of_scope_target_is_compared_but_never_requested(tmp_path: Path) -> None:
    recon = _three(tmp_path, *(Server(302, f"https://elsewhere.test/{p}") for p in "xyy"))
    assert recon.web.crawled() == ROOTS[:2]  # /x on its own, the two /y collapse
    assert recon.clusters()["c.h.test"][1] == "b.h.test"
    assert recon.icons.seen and not [u for u in recon.icons.seen if "elsewhere.test" in u]
    for launch in recon.web.launches:
        assert "elsewhere.test" not in " ".join([*launch.argv, launch.stdin or ""])
    assert not {e.host for e in recon.memory.endpoints()} - {*ABC, "h.test"}


# === I772 any other answer keeps its key ======================================================

def _primaries(root: Path, servers: Mapping[str, Server]) -> dict[str, dict[str, object]]:
    """Host -> its record, as the REAL httpx parser builds it."""
    guard = _guard(_scope(["*.h.test"]))
    step = run_httpx(Web(servers), guard, _ctx(root), list(servers),
                     ReconIdentity.from_guard(guard), env={})
    assert len(step.endpoints) == len(servers)
    return {str(e["host"]): e for e in step.endpoints}


def _formula(*key: object) -> str:
    return "c" + hashlib.sha256(json.dumps(list(key)).encode("utf-8")).hexdigest()[:10]


NOT_3XX = (200, 201, 300, 304, 403, 404, 503)


def _not_3xx(root: Path, status: int) -> dict[str, dict[str, object]]:
    """Two identical pages + another one, each with its OWN Location (which must not count)."""
    same = {"title": "Same", "content_length": 5}
    return _primaries(root, {
        "a.h.test": Server(status, "/one", body=same),
        "b.h.test": Server(status, "/two", body=same),
        "c.h.test": Server(status, "/three", body={"content_length": 0})})


def test_i772_the_three_argument_cluster_id_is_the_s6_2_5_formula() -> None:
    for key in (("f" * 8, "T", 5), (None, "", 0), (None, "T", None), ("f" * 8, "", None)):
        assert cluster_id(*key) == _formula(*key)
    assert cluster_id(None, "", None) is None


@pytest.mark.parametrize("status", NOT_3XX)
def test_i772_a_non_redirect_is_clustered_on_the_base_key_only(tmp_path: Path,
                                                               status: int) -> None:
    got = _cluster(_not_3xx(tmp_path, status), {})
    same, empty = _formula(None, "Same", 5), _formula(None, "", 0)
    assert got.ids == {"a.h.test": same, "b.h.test": same, "c.h.test": empty}
    assert got.clone_of == {"a.h.test": None, "b.h.test": "a.h.test", "c.h.test": None}


def test_i772_non_redirect_clusters_are_the_c8dc52d_ones(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_module(monkeypatch, PIPELINE)
    for status in NOT_3XX:
        primaries = _not_3xx(tmp_path / str(status), status)
        for icons in ({}, {"a.h.test": "11", "b.h.test": "22"}, {"c.h.test": "33"}):
            assert asdict(_cluster(primaries, icons)) == asdict(
                base._cluster(primaries, icons)), (status, icons)


# === I773 the 3xx rule displaces nobody =======================================================

_PIPELINE_NOW = types.SimpleNamespace(_cluster=_cluster)


def test_i773_every_c8dc52d_non_clone_stays_a_non_clone(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_module(monkeypatch, PIPELINE)
    bodies: list[Mapping[str, object]] = [{}, {"content_length": 0}, FOUND]
    locations = ["", "/login", "/app", "https://sso.h.test/login"]
    pool = [Server(status, loc, body=body)
            for status, loc, body in itertools.product((200, 302, 308), locations, bodies)]
    freed = 0
    parsed = [_primaries(tmp_path / str(i), {"a.h.test": s, "b.h.test": s})
              for i, s in enumerate(pool)]
    for left, right in itertools.product(parsed, repeat=2):
        primaries = {"a.h.test": left["a.h.test"], "b.h.test": right["b.h.test"]}
        old, new = ({h for h, rep in module._cluster(primaries, {}).clone_of.items()
                     if rep is None} for module in (base, _PIPELINE_NOW))
        assert old <= new, primaries
        freed += len(new - old)
    assert freed > 0  # never vacuous: the rule does split some c8dc52d clusters


def test_i773_two_3xx_with_the_null_base_key_are_never_clones(tmp_path: Path) -> None:
    servers = {h: Server(302, "https://sso.h.test/login", body={}) for h in ABC[:2]}
    recon = _recon(tmp_path, Web(servers, subdomains=ABC[:2]), ["*.h.test"])
    assert recon.web.crawled() == ROOTS[:2]
    assert [recon.clusters()[h] for h in ABC[:2]] == [NOT_A_CLONE] * 2
    assert cluster_id(None, "", None, "https://sso.h.test/login") is None


def test_i773_a_newly_visible_redirect_does_not_displace_a_crawled_host(tmp_path: Path) -> None:
    # `b` answered c8dc52d already; `a` (first in order) answers only with the HL1 Accept
    servers = {"a.h.test": Server(302, "/login", picky=True), "b.h.test": Server(302, "/login")}
    recon = _recon(tmp_path, Web(servers, subdomains=ABC[:2]), ["*.h.test"])
    assert recon.web.crawled() == [*ROOTS[:2], "https://a.h.test/login",
                                   "https://b.h.test/login"]


def test_i773_limit_identical_error_pages_still_collapse(tmp_path: Path) -> None:
    """PINNED LIMIT (PLAN §HL1.5 L4), not a wish: an identical non-3xx page is still a clone,
    even when its representative became visible only with HL1."""
    page = {"title": "403 Forbidden", "content_length": 150}
    servers = {"a.h.test": Server(403, picky=True, body=page),
               "b.h.test": Server(403, body=page)}
    recon = _recon(tmp_path, Web(servers, subdomains=ABC[:2]), ["*.h.test"])
    assert recon.step("httpx").hosts == ["a.h.test", "b.h.test"]
    assert recon.web.crawled() == ROOTS[:1]
    assert recon.clusters()["b.h.test"][1] == "a.h.test"


# === I770 perimeter (git; skipped without c8dc52d) ============================================

# PC1 (PLAN §PC1.7): I770 compares BASE..HL1_HEAD, the delivered HL1 state; the working tree is
# taken over by I783
HL1_HEAD = "9fd0ace"

NEW_TEST = "tests/test_recon_httpx_accept.py"
MARK = "HL1 (PLAN §HL1.6)"
# per touched src file: (AMENDED definitions, ADDED definitions)
SRC_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    EXTERNAL: (frozenset({"run_httpx"}), frozenset({"HTTPX_ACCEPT", "_httpx_accept_args"})),
    PIPELINE: (frozenset({"cluster_id", "_cluster"}), frozenset()),
}
# per touched test file: (AMENDED definitions, ADDED definitions) — the PLAN §HL1.6 table
TEST_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "tests/test_recon_s6_2_tooling.py": (
        frozenset({"test_httpx_argv_is_exact_with_nfs_and_never_favicon"}), frozenset()),
    "tests/test_recon_httpx_signals.py": (
        frozenset({"test_i264_httpx_argv_signal_flags_exact"}), frozenset()),
    "tests/test_recon_isolation.py": (frozenset({"_expected_argv"}), frozenset()),
    "tests/test_multihost_fanout.py": (frozenset({
        "_expected_argv",
        "test_i702_httpx_splits_inputs_into_ordered_batches_with_the_same_argv",
        "test_i705_one_batch_without_timeout_is_byte_identical"}), frozenset()),
    "tests/test_recon_follow_redirects.py": (
        frozenset({"test_i728_katana_keeps_dr_and_tools_are_untouched"}), frozenset()),
    "tests/test_multihost_dedup.py": (
        frozenset({"test_i742_no_new_finding_semantics_elsewhere"}), frozenset()),
    "tests/test_finding_idempotency.py": (frozenset({
        "test_i754_no_new_semantics_elsewhere",
        "test_i755_perimeter_definitions_imports_and_test_touches_are_exact",
        "test_i755_b_tripwire_touches_are_commented_and_add_no_exclude",
        "test_i762_bh25_1_perimeter_is_exact"}), frozenset({"BH25_1_HEAD"})),
    "tests/test_hunter_toolbelt.py": (frozenset({
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}), frozenset()),
}


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment
    (the I654 / I688 / I715 / I729 / I743 / I755 helper, copied locally)."""
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        for name in names:
            out[name] = hashlib.sha256(segment.encode("utf-8")).hexdigest()
    return out


def _imports(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return sorted(out)


def _names(*argv: str) -> set[str]:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return {ln for ln in out.stdout.decode("utf-8").splitlines() if ln.strip()}


def _touched() -> Iterator[tuple[str, frozenset[str], frozenset[str]]]:
    for rel, (amended, added) in {**SRC_TOUCHES, **TEST_TOUCHES}.items():
        yield rel, amended, added


def _need_head() -> None:
    probe = _git("cat-file", "-e", f"{HL1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {HL1_HEAD} is absent")


def test_i770_perimeter_definitions_and_imports_are_exact() -> None:
    _need_base()
    _need_head()
    changed = _names("diff", "--name-only", BASE, HL1_HEAD)
    allowed = {"PLAN.md", NEW_TEST, *SRC_TOUCHES, *TEST_TOUCHES}
    assert changed <= allowed, changed - allowed
    assert _names("diff", "--name-only", BASE, HL1_HEAD, "--", "src/") == set(SRC_TOUCHES)
    assert NEW_TEST in changed  # never stale
    quiet = _git("diff", "--quiet", BASE, HL1_HEAD, "--", "tests/golden", "tests/fixtures",
                 "tests/conftest.py", "packaging", "README.md", ".claude", "models")
    assert quiet is not None and quiet.returncode == 0
    for rel, amended, added in _touched():
        base_src = _show(rel)
        now_src = _show(rel, HL1_HEAD)
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added, rel
        assert set(base) <= set(now), rel
        assert {k for k in base if now[k] != base[k]} == amended, rel  # exact, never stale
        assert _imports(now_src) == _imports(base_src), rel


def test_i770_every_test_touch_is_marked_and_adds_no_exclude() -> None:
    _need_base()
    _need_head()
    exclude = ":(" + "exclude)"  # split: this file never carries the pathspec literally
    for rel in TEST_TOUCHES:
        diff = _git("diff", "-U0", BASE, HL1_HEAD, "--", rel)
        assert diff is not None and diff.returncode == 0, rel
        added = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in added), rel
        assert not any(exclude in ln for ln in added), rel
