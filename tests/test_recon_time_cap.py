"""BH38 gate: the wall-clock cap of ONE recon (PLAN « Incrément BH38 », I1010–I1023).

The REAL pipeline, wrappers, guard and client on scripted tools and an ``httpx.MockTransport``. A
fake clock moves by one second per tool launch and per request: the cap ``k`` lets exactly the
first ``k`` of them start. No network, no model, no real time.
"""

from __future__ import annotations

import ast
import itertools
import json
import re
import socket
import sys
import threading
import time
import types
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import nullcontext, suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast

import httpcore
import httpx
import pytest
from httpcore._backends.sync import SyncBackend, SyncStream, TLSinTLSStream
from httpcore._sync.http11 import HTTP11Connection
from httpcore._synchronization import ThreadLock

import bughunter.mcp.runtime as mcp_runtime
import bughunter.orchestrator.recon_pipeline as rp
import bughunter.tools.recon.external as external
import test_campaign_recon_parity as parity
from bughunter import cli, config
from bughunter.mcp import McpRuntime, McpServer
from bughunter.memory import Memory
from bughunter.security import Halt, HaltSource, KillSwitch, Scope, ScopeGuard
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import (
    NUCLEI_TEMPLATES_ENV,
    CommandResult,
    ReconIdentity,
    run_httpx,
)
from test_recon_ffuf_accept import _hermetic, _show
from test_recon_katana_accept import _git, _names, _untracked
from test_recon_orchestration import (
    ASSETS,
    BLOCKED,
    ICON,
    Scripted,
    _ctx,
    _guard,
    _hx,
    _nmap_xml,
    _scope,
    _tdir,
    _world_runner,
)
from test_s9b_nmap_real import NOLUA_STDERR
from test_scope_port_exclusion import _changed, _definitions, _imports

__all__ = ["_hermetic"]  # autouse here too: no BUGHUNTER_* variable, no socket

REPO = Path(__file__).resolve().parents[1]
BASE = "e332c80"  # the BH38 base (PLAN v1.108.1)
NEW_TEST = "tests/test_recon_time_cap.py"
VAR = "BUGHUNTER_RECON_MAX_SECONDS"
EXTERNAL = "src/bughunter/tools/recon/external.py"
PIPELINE = "src/bughunter/orchestrator/recon_pipeline.py"
CONFIG_PY, CLI_PY = "src/bughunter/config.py", "src/bughunter/cli.py"
RUNTIME = "src/bughunter/mcp/runtime.py"

SPEC = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "paths": {"/api/x": {"get": {"responses": {}}}}}
Event = tuple[Any, ...]
HOST, _apps, make = parity.HOST, parity._apps, parity.make  # make: the fixture of the real commands


# === the world ================================================================================

class Clock:
    """The pipeline's clock: ``reads`` counts how often it was looked at."""

    def __init__(self) -> None:
        self.now, self.reads = 0.0, 0

    def __call__(self) -> float:
        self.reads += 1
        return self.now


@dataclass
class Tools:
    """``inner``, each launch logged as the tool gets it, then ``tick`` seconds long."""

    inner: Scripted
    clock: Clock
    events: list[Event]
    root: Path
    tick: float = 1.0

    def available(self, tool: str) -> bool:
        return self.inner.available(tool)

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        shown = [a.replace(str(self.root), "<root>") for a in argv]
        self.events.append(("launch", shown, stdin, timeout))
        self.clock.now += self.tick
        return self.inner.run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)


def _site(request: httpx.Request) -> httpx.Response:
    """Two equal favicons, a spec, two scripts, and /hop1 -> /hop2 -> a page."""
    url = str(request.url)
    if url in ("https://a.ex.com/favicon.ico", "https://b.ex.com/favicon.ico"):
        return httpx.Response(200, content=ICON)
    if url == "https://a.ex.com/openapi.json":
        return httpx.Response(200, json=SPEC)
    if request.url.path.endswith(".js"):
        return httpx.Response(200, content=b"fetch('/api/data?uid=1');")
    if request.url.path == "/hop1":
        return httpx.Response(302, headers={"location": "/hop2"})
    return httpx.Response(404)


def _full_runner() -> Scripted:
    """:func:`_world_runner`, plus a 3xx chain and two scripts: no phase without a target."""
    runner = _world_runner()
    runner.subfinder += json.dumps({"host": "r.ex.com", "input": "ex.com"}) + "\n"
    runner.httpx[0] += _hx("https://r.ex.com/", status_code=302, content_length=7,
                           header={"location": "/hop1"}) + "\n"
    runner.katana["https://a.ex.com/"] += "https://a.ex.com/app.js\nhttps://a.ex.com/lib.js\n"
    return runner


@dataclass
class Run:
    root: Path
    views: Path
    memory: Memory
    guard: ScopeGuard
    clock: Clock
    events: list[Event]
    report: Any
    gates: list[float]  # the time of each check_launch

    @property
    def doc(self) -> dict[str, Any]:
        doc: dict[str, Any] = json.loads(self.raw("assets.json"))
        return doc

    @property
    def md(self) -> str:
        return self.raw("recon.md").decode("utf-8")

    def raw(self, name: str) -> bytes:
        return (self.views / name).read_bytes()

    def ledger(self) -> list[dict[str, Any]]:
        lines = self.memory.endpoints_path.read_text("utf-8").splitlines()
        return [{k: v for k, v in json.loads(ln).items() if k not in ("id", "ts")}
                for ln in lines]

    def missed(self) -> dict[str, list[str]]:
        (cut,) = self.doc["truncated"]
        return {item["phase"]: item["hosts"] for item in cut["not_reached"]}

    def last(self) -> str:
        line: str = self.report.tool_lines()[-1]
        return line

    def note(self, tool: str) -> str:
        (step,) = [s for s in self.report.steps if s.tool == tool]
        return str(step.note)

    def verdicts(self) -> dict[str, str]:
        rows = rp._triage(self.doc, self.memory.endpoints())
        assert rows is not None
        return {r.host: r.verdict for r in rows}

    def gets(self) -> list[str]:
        return [e[1] for e in self.events if e[0] == "get"]

    def probes(self) -> list[dict[str, Any]]:
        return [p for a in self.doc["assets"] for p in a["evidence"]["probes"]]


def _play(root: Path, mp: pytest.MonkeyPatch, cap: float | None = None, *,
          assets: Sequence[str] = ASSETS, runner: Scripted | None = None, module: Any = rp,
          site: Callable[[httpx.Request], httpx.Response] = _site, tick: float = 1.0,
          views: Path | None = None, state: Path | None = None, whole: Scope | None = None,
          halts: HaltSource | None = None, nuclei: bool = True, **kw: Any) -> Run:
    """One recon under the cap ``cap`` (None: the keyword is not even passed)."""
    root.mkdir(parents=True, exist_ok=True)
    clock = Clock()
    events: list[Event] = []
    gates: list[float] = []
    mp.setattr(module, "_monotonic", clock)
    mp.setenv(NUCLEI_TEMPLATES_ENV, _tdir(root))
    scope = _scope(list(assets), [BLOCKED])
    guard = _guard(whole or scope, [BLOCKED])
    guard.halts = halts
    asked = guard.check_launch

    def gate(*a: Any, **k: Any) -> Any:
        gates.append(clock.now)
        return asked(*a, **k)

    mp.setattr(guard, "check_launch", gate)

    def answer(request: httpx.Request) -> httpx.Response:
        events.append(("get", str(request.url)))
        clock.now += 1
        return site(request)

    client = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(answer)))
    memory = Memory(state or root / "state")
    report = module.run_recon_pipeline(
        scope=scope, guard=guard, ctx=_ctx(root), memory=memory, http=client,
        runner=Tools(runner or _full_runner(), clock, events, root, tick),
        views_dir=views or root / "ws", light_nuclei=nuclei,
        **({} if cap is None else {"max_seconds": float(cap)}), **kw)
    return Run(root, views or root / "ws", memory, guard, clock, events, report, gates)


def _lines(run: Run) -> list[str]:
    lines: list[str] = run.report.tool_lines()
    return lines


def _outputs(run: Run) -> tuple[Any, ...]:
    """Everything a recon does and leaves, but the random ``id`` / ``ts`` of the ledger."""
    return (run.events, _lines(run), run.raw("assets.json"), run.raw("recon.md"), run.ledger(),
            run.report.hosts, run.report.assets, run.report.oos_drops)


def _pages(*hosts: str, **kw: Any) -> list[str]:
    """One httpx pass: a page per host, all different."""
    return ["".join(_hx(f"https://{h}/", status_code=200, title=h, **kw) + "\n" for h in hosts)]


def _tools(run: Run) -> list[str]:
    return [e[1][0] if e[0] == "launch" else "get" for e in run.events]


# === the e332c80 modules (skipped without git history) ========================================

def _need() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


def _exec(rel: str, name: str, mp: pytest.MonkeyPatch) -> Any:
    module = types.ModuleType(name)
    module.__package__ = name.rpartition(".")[0]
    mp.setitem(sys.modules, name, module)
    exec(compile(_show(rel, BASE), name, "exec"), module.__dict__)
    return module


@pytest.fixture
def base(monkeypatch: pytest.MonkeyPatch) -> Any:
    """``recon_pipeline.py`` of e332c80 on ITS ``external.py``, in two THROWAWAY modules."""
    _need()
    external = _exec(EXTERNAL, "bughunter.tools.recon._bh38_base_external", monkeypatch)
    with pytest.MonkeyPatch.context() as swap:
        swap.setitem(sys.modules, "bughunter.tools.recon.external", external)
        pipeline = _exec(PIPELINE, "bughunter.orchestrator._bh38_base_pipeline", monkeypatch)
    assert pipeline.run_httpx is external.run_httpx
    return pipeline


# === I1010 configuration ======================================================================

@pytest.mark.parametrize(("raw", "want"), [
    (None, None), ("", None), ("1800", 1800.0), ("0.5", 0.5), ("1e3", 1000.0)])
def test_i1010_the_values_accepted(monkeypatch: pytest.MonkeyPatch, raw: str | None,
                                   want: float | None) -> None:
    if raw is not None:
        monkeypatch.setenv(VAR, raw)
    assert config.recon_max_seconds() == want


BAD = ["0", "-1", "-0.5", "nan", "inf", "-inf", " ", "10s", "s3cr3t"]
REFUSAL = ("invalid config file $BUGHUNTER_RECON_MAX_SECONDS: environment variable must be a "
           "finite number of seconds greater than 0")


@pytest.mark.parametrize("raw", BAD)
def test_i1010_any_other_value_is_refused_and_never_shown(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        raw: str) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "st"))
    monkeypatch.setenv(VAR, raw)
    with pytest.raises(config.ReconMaxSecondsEnvError) as info:
        config.recon_max_seconds()
    assert isinstance(info.value, config.ConfigFileError) and str(info.value) == REFUSAL
    assert info.value.__context__ is None or info.value.__suppress_context__
    assert cli.main(["recon", "a.ex.com"]) == 2
    out = capsys.readouterr()
    assert REFUSAL in out.err and "s3cr3t" not in out.out + out.err
    assert not (tmp_path / "st").exists()


def test_i1010_a_campaign_refuses_it_once_before_anything(
        make: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    world = make("a.example", "b.example", **_apps("https://a.example", "https://b.example"))
    monkeypatch.setenv(VAR, "10s")
    out = world.campaign()
    assert out.code == 2 and capsys.readouterr().err.count(REFUSAL) == 1
    assert {p.name for p in out.tdir.iterdir()} == {".campaign.lock", "scope.json", "scope.md"}
    assert (world.calls, world.clients, world.launches) == ([], [], [])


@pytest.mark.parametrize("mode", ["attended", "unattended"])
def test_i1010_a_campaign_resume_refuses_it_before_any_recon(
        make: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        mode: str) -> None:
    world = make("a.example", **_apps("https://a.example"))
    extra = [] if mode == "attended" else ["--unattended", "--runner-config",
                                           str(world.rig.config())]
    # a campaign whose next step is the recon: a kill stopped it before anything
    assert world.main("campaign", "runner", "kill", "--target", HOST).code == 0
    assert world.campaign().code == 14
    assert world.main("campaign", "runner", "unkill", "--target", HOST).code == 0
    before = world.items()
    clients = len(world.clients)
    capsys.readouterr()
    monkeypatch.setenv(VAR, "s3cr3t")
    assert world.resume("campaign", *extra).code == 2
    out = capsys.readouterr()
    assert out.err.count(REFUSAL) == 1 and "s3cr3t" not in out.out + out.err
    assert (world.calls, world.launches) == ([], []) and len(world.clients) == clients
    assert world.items() == before
    monkeypatch.setenv(VAR, "900")  # CONTROL: the same command, a usable value
    world.resume("campaign", *extra)
    assert [kw["max_seconds"] for kw in world.calls] == [900.0]


def _serve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, list[dict[str, Any]]]:
    """The MCP ``recon`` tool called once, the pipeline replaced by a spy."""
    calls: list[dict[str, Any]] = []

    def spy(**kw: Any) -> rp.ReconReport:
        calls.append(kw)
        return rp.ReconReport(steps=[], endpoints=[], hosts=[])

    monkeypatch.setattr(mcp_runtime, "run_recon_pipeline", spy)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    scope = _scope(["a.ex.com"])
    with McpRuntime(target="a.ex.com", scope=scope, guard=_guard(scope)) as runtime:
        answer = McpServer(runtime).handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "recon", "arguments": {}}})
    return answer, calls


def test_i1010_the_mcp_tool_refuses_it_or_hands_it_over(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(VAR, "s3cr3t")
    answer, calls = _serve(tmp_path, monkeypatch)
    assert "result" not in answer and answer["error"]["message"] == (
        f"ReconMaxSecondsEnvError: {REFUSAL}")
    assert calls == []
    monkeypatch.setenv(VAR, "900")
    answer, calls = _serve(tmp_path, monkeypatch)
    assert answer["result"]["isError"] is False
    assert [kw["max_seconds"] for kw in calls] == [900.0]


@pytest.mark.parametrize("how", ["environment", "dotenv"])
def test_i1010_recon_and_campaign_hand_it_over(make: Any, monkeypatch: pytest.MonkeyPatch,
                                               how: str) -> None:
    world = make("a.example", **_apps("https://a.example"))
    monkeypatch.setenv(VAR, "900")  # recorded, so what .env adds is undone
    if how == "dotenv":
        monkeypatch.delenv(VAR)
        (world.rig.tmp / ".env").write_text(f"{VAR}=900\n", "utf-8")
    world.recon()
    world.campaign()
    assert [kw["max_seconds"] for kw in world.calls] == [900.0, 900.0]


# === I1011 no cap: the recon of e332c80 =======================================================

SHAPES: dict[str, dict[str, Any]] = {
    "cli": {}, "campaign": {"merge_views": True, "skip_over_cap": True},
    "no-crawl": {"crawl": False, "nuclei": False},
}


@pytest.mark.parametrize("shape", list(SHAPES))
def test_i1011_without_a_cap_it_is_the_recon_of_the_base(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, base: Any, shape: str) -> None:
    was = _play(tmp_path / "base", monkeypatch, module=base, **SHAPES[shape])
    now = _play(tmp_path / "now", monkeypatch, **SHAPES[shape])
    assert _outputs(now) == _outputs(was)
    assert now.clock.reads == was.clock.reads == 0
    assert "truncated" not in now.doc and "Truncated" not in now.md and not now.report.truncated
    # CONTROL: never an empty comparison
    phases = {"subfinder", "httpx", "nmap", "get"}
    if shape != "no-crawl":
        phases |= {"katana", "gau", "ffuf", "nuclei"}
        assert now.note("redirects").endswith("; 2 hop request(s)")
        assert now.note("openapi").startswith("1 spec(s) from 5 origin(s)")
        assert now.note("js-extract").startswith("2 of 2 JS file(s) parsed")
    assert set(_tools(now)) == phases


@pytest.mark.parametrize("shape", list(SHAPES))
def test_i1011_two_recons_without_a_cap_are_those_of_the_base(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, base: Any, shape: str) -> None:
    """The second one finds the files of the first."""
    def twice(name: str, module: Any) -> list[tuple[Any, ...]]:
        root = tmp_path / name
        return [_outputs(_play(root / str(i), monkeypatch, module=module, views=root / "ws",
                               state=root / "state", **SHAPES[shape])) for i in range(2)]
    assert twice("now", rp) == twice("base", base)


# === I1012 a cap that is not reached ==========================================================

def test_i1012_a_cap_not_reached_changes_nothing(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    full = _play(tmp_path / "full", monkeypatch)
    n = len(full.events)
    assert full.clock.now == n
    for cap in (1e9, n + 1, n):  # n: the cap is reached when nothing is left to do
        run = _play(tmp_path / str(cap), monkeypatch, cap)
        assert _outputs(run) == _outputs(full), cap
        assert not run.report.truncated and "time-cap" not in "\n".join(_lines(run))


def test_i1012_phases_with_nothing_to_do_past_the_cap_are_not_a_cut(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=["a.ex.com"], runner=Scripted(),
                crawl=False, nuclei=False)
    assert _tools(run) == ["httpx"] and run.clock.now == 1  # the cap, exactly
    assert not run.report.truncated and "truncated" not in run.doc
    assert run.last() == "  [ran ] nmap: no in-scope IPs to scan [oos: 0 dropped]"


# === I1013 the sweep ==========================================================================

def test_i1013_every_cut_is_a_prefix_of_the_whole_recon(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    full = _play(tmp_path / "full", monkeypatch)
    n = len(full.events)
    order = ["subfinder", "httpx", "favicon", "nmap", "httpx_ports", "redirects", "katana", "gau",
             "ffuf", "openapi", "js-extract", "nuclei"]
    firsts = set()
    for k in range(1, n):
        run = _play(tmp_path / str(k), monkeypatch, k)
        assert run.events == full.events[:k], k  # argv, stdin and timeouts included
        assert run.report.truncated and run.last().startswith(
            f"  [skip] time-cap: truncated at the recon time cap ({k} s): not reached = "), k
        assert run.gates == [at for at in full.gates if at < k], k  # past the cap: none
        missed = run.missed()
        firsts.add(next(iter(missed)))
        assert list(missed) == order[order.index(next(iter(missed))):], k
        assert next(iter(missed.values())), k  # what was cut first is always named
        assert run.doc["truncated"][0]["cap_seconds"] == float(k)
        assert "- skip: " not in run.md and ", skip 0)" in run.md, k
        assert "## Truncated at the recon time cap\n" in run.md
        assert run.memory.endpoints() and run.ledger(), k
        assert sorted(p.name for p in run.views.iterdir()) == ["assets.json", "recon.md"], k
        assert len(run.probes()) == sum(not u.endswith((".js", "/hop1", "/hop2"))
                                        for u in run.gets()), k
    assert firsts == set(order) - {"subfinder"}  # one apex: launched first, never cut


# === I1014 the httpx note =====================================================================

HOSTS = [f"h{i:03d}.ex.com" for i in range(120)]
SIZES = (50, 50, 20)
RESULTS = {"timeout": CommandResult(True, 124, "", "timeout", timed_out=True),
           "refused": CommandResult(True, 126, "", "refused [OUTSIDE_TIME_WINDOW]")}


@dataclass
class Batches:
    """httpx answers batch ``i`` of :data:`HOSTS` as ``fates[i]`` says."""

    fates: Sequence[str]
    launched: list[str]

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        first = (stdin or "").split("\n")[0]
        self.launched.append(first)
        fate = self.fates[HOSTS.index(first) // 50]
        return RESULTS.get(fate) or CommandResult(
            True, 0, _hx(f"https://{first}/", status_code=200) + "\n", "")


def _probe(root: Path, fates: Sequence[str], hosts: list[str], module: Any = None,
           **kw: Any) -> tuple[Any, list[str]]:
    scope = _scope(["*.ex.com"])
    guard = _guard(scope)
    runner = Batches(fates, [])
    step = (run_httpx if module is None else module.run_httpx)(
        runner, guard, _ctx(root), hosts, ReconIdentity.from_guard(guard), **kw)
    return step, runner.launched


@pytest.mark.parametrize("fates", list(itertools.product(
    ("probed", "timeout", "refused", "unreached"), repeat=3)), ids="-".join)
def test_i1014_the_httpx_note_adds_up(tmp_path: Path, base: Any, fates: tuple[str, ...]) -> None:
    size = {f: sum(s for s, g in zip(SIZES, fates, strict=True) if g == f)
            for f in ("probed", "timeout", "refused", "unreached")}
    step, launched = _probe(tmp_path, fates, HOSTS,
                            skip=lambda b: fates[HOSTS.index(b[0]) // 50] == "unreached")
    note = (f"{fates.count('probed')} live in-scope URL(s), 0 dropped out of scope; batches: 3, "
            f"timed out: {fates.count('timeout')}, targets probed: {size['probed']}/120, "
            f"not probed (timeout): {size['timeout']}")
    if "refused" in fates:
        note += (f", refused: {fates.count('refused')}, "
                 f"not probed (refused): {size['refused']}")
    if "unreached" in fates:
        note += f", not probed (recon time cap): {size['unreached']}"
    assert step.ran and step.note == note
    assert sum(map(int, re.findall(r"(?:probed|\)): (\d+)", note))) == 120
    assert launched == [HOSTS[50 * i] for i, f in enumerate(fates) if f != "unreached"]
    if "unreached" not in fates:
        assert step.note == _probe(tmp_path, fates, HOSTS, base)[0].note
        assert step.note == _probe(tmp_path, fates, HOSTS)[0].note  # no ``skip`` at all


def test_i1014_a_single_unreached_batch_is_visible(tmp_path: Path) -> None:
    step, launched = _probe(tmp_path, ["probed"], HOSTS[:5], skip=lambda _: True)
    assert launched == [] and step.note == (
        "0 live in-scope URL(s), 0 dropped out of scope; batches: 1, timed out: 0, targets "
        "probed: 0/5, not probed (timeout): 0, not probed (recon time cap): 5")


# === I1015 the final line =====================================================================

def test_i1015_the_lines_of_a_cut_during_the_first_batch(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=HOSTS,
                runner=Scripted(httpx=_pages(HOSTS[0])))
    assert _lines(run)[1:] == [
        "  [ran ] httpx: 1 live in-scope URL(s), 0 dropped out of scope; batches: 3, timed out: "
        "0, targets probed: 50/120, not probed (timeout): 0, not probed (recon time cap): 70 "
        "[oos: 0 dropped]",
        "  [skip] nmap: not reached (recon time cap)",
        "  [ran ] openapi: 0 spec(s) from 0 origin(s), 0 operation(s), 0 templated unmatched; "
        "not sent (recon time cap): up to 7 request(s) [oos: 0 dropped]",
        "  [skip] nuclei: not reached (recon time cap)",
        "  [skip] time-cap: truncated at the recon time cap (1 s): not reached = httpx: 70 "
        "host(s) (h050.ex.com, h051.ex.com, h052.ex.com, h053.ex.com, h054.ex.com, +65 more); "
        "favicon: 1 host(s) (h000.ex.com); nmap: targets not known; httpx_ports: targets not "
        "known; redirects: targets not known; katana: 1 host(s) (h000.ex.com); ffuf: 1 host(s) "
        "(h000.ex.com); openapi: 1 host(s) (h000.ex.com); js-extract: targets not known; nuclei: "
        "120 host(s) (h000.ex.com, h001.ex.com, h002.ex.com, h003.ex.com, h004.ex.com, "
        "+115 more)",
    ]
    assert run.report.steps[-1].ran is False and set(run.report.oos_drops.values()) == {0}
    # recon.md: ALL the hosts
    assert f"- not reached, httpx: 70 host(s): {', '.join(HOSTS[50:])}\n" in run.md


def test_i1015_every_target_left_of_each_loop_is_listed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Three apexes, two live hosts: a loop goes on past what it does not start."""
    assets = ["*.a.ex", "*.b.ex", "*.c.ex", "x.ex.com", "y.ex.com"]
    subs = "".join(json.dumps({"host": h, "input": "i"}) + "\n" for h in ("w.a.ex", "w.b.ex"))

    def cut(k: int) -> Run:
        return _play(tmp_path / str(k), monkeypatch, k, assets=assets, nuclei=False,
                     runner=Scripted(subfinder=subs, httpx=_pages("x.ex.com", "y.ex.com")))
    first = cut(1)
    assert first.missed()["subfinder"] == ["b.ex", "c.ex"]
    assert first.note("httpx") == (  # known targets: the batch note, never a bare "not reached"
        "0 live in-scope URL(s), 0 dropped out of scope; batches: 1, timed out: 0, targets probed: "
        "0/4, not probed (timeout): 0, not probed (recon time cap): 4 [oos: 0 dropped]")
    assert first.missed()["gau"] == ["a.ex", "b.ex", "c.ex"]
    assert first.last() == (
        "  [skip] time-cap: truncated at the recon time cap (1 s): not reached = subfinder: "
        "2 host(s) (b.ex, c.ex); httpx: 4 host(s) (w.a.ex, w.b.ex, x.ex.com, y.ex.com); favicon: "
        "targets not known; nmap: targets not known; httpx_ports: targets not known; redirects: "
        "targets not known; katana: targets not known; gau: 3 host(s) (a.ex, b.ex, c.ex); ffuf: "
        "targets not known; openapi: targets not known; js-extract: targets not known")
    # 3 subfinder, 1 httpx, 2 favicons, then katana x2, gau x3, ffuf x2
    assert _tools(cut(14))[:13] == [*["subfinder"] * 3, "httpx", "get", "get", "katana", "katana",
                                    *["gau"] * 3, "ffuf", "ffuf"]
    assert cut(6).missed()["katana"] == ["x.ex.com", "y.ex.com"]
    assert cut(8).missed()["gau"] == ["a.ex", "b.ex", "c.ex"]
    assert cut(11).missed()["ffuf"] == ["x.ex.com", "y.ex.com"]


NO_HOST = "no in-scope hosts to probe"


def test_i1015_no_known_host_after_a_cut_subfinder_is_not_reached(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def cut(*assets: str) -> Run:
        return _play(tmp_path / str(len(assets)), monkeypatch, 1, assets=assets, nuclei=False,
                     runner=Scripted())
    two = cut("*.a.ex", "*.b.ex")
    assert _lines(two)[2] == "  [skip] httpx: not reached (recon time cap)"
    assert NO_HOST not in "\n".join(_lines(two))
    assert two.missed()["subfinder"] == ["b.ex"] and two.missed()["httpx"] == []
    one = cut("*.a.ex")  # subfinder was whole: there IS no host
    assert _lines(one)[2] == f"  [ran ] httpx: {NO_HOST} [oos: 0 dropped]"
    assert list(one.missed()) == ["gau", "ffuf", "openapi", "js-extract"]


SECTION = """\
# Recon

## Truncated at the recon time cap
- this inventory is INCOMPLETE: nothing was started after the cap. A host was not looked at, or \
only in part, by a phase that lists it; targets not known = they depend on a phase above
- recon of a.ex.com, b.ex.com, stopped at its cap of 1.5 s
- not reached, favicon: 1 host(s): b.ex.com
- not reached, nmap: targets not known
- not reached, httpx_ports: targets not known

## Surface triage
"""


def test_i1015_the_inventory_and_the_view_say_it(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1.5, assets=["b.ex.com", "a.ex.com"], crawl=False,
                nuclei=False, runner=Scripted(httpx=_pages("a.ex.com", "b.ex.com")))
    assert run.doc["truncated"] == [{
        "assets": ["a.ex.com", "b.ex.com"], "cap_seconds": 1.5, "not_reached": [
            {"phase": "favicon", "hosts": ["b.ex.com"]}, {"phase": "nmap", "hosts": []},
            {"phase": "httpx_ports", "hosts": []}]}]
    assert "not_asked" not in run.doc  # both were asked
    assert run.doc["schema"] == "bughunter/assets@2"
    assert SECTION in run.md and run.md.count("Truncated") == 1


def test_i1015_a_label_is_a_host_never_a_url(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    runner = Scripted(httpx=_pages("a.ex.com"), gau="https://a.ex.com/cb?token=s3cr3t\n")
    run = _play(tmp_path / "r", monkeypatch, 5, assets=["*.ex.com", "https://a.ex.com/"],
                runner=runner)
    assert _tools(run) == ["subfinder", "httpx", "get", "katana", "gau"]
    assert "https://a.ex.com/cb?token=s3cr3t" in {ep["url"] for ep in run.ledger()}  # CONTROL
    assert run.missed() == {"ffuf": ["a.ex.com"], "openapi": ["a.ex.com"], "js-extract": [],
                            "nuclei": ["a.ex.com"]}
    for text in (run.last(), json.dumps(run.doc["truncated"]),
                 run.md.split("## Surface triage")[0]):
        assert "s3cr3t" not in text and "://" not in text.replace("https://a.ex.com/", "", 1)


def _timed(world: Any, monkeypatch: pytest.MonkeyPatch) -> Clock:
    """The fake clock behind the commands of ``world``: one second per tool launch."""
    clock = Clock()

    def tick(_argv: list[str]) -> None:
        clock.now += 1

    world.on_tool = tick
    monkeypatch.setattr(rp, "_monotonic", clock)
    return clock


def test_i1015_a_cut_recon_command_exits_0(make: Any, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    world = make("a.example", "b.example", **_apps("https://a.example", "https://b.example"))
    _timed(world, monkeypatch)
    monkeypatch.setenv(VAR, "2")
    out = world.recon()  # asserts the exit code
    assert [argv[0] for argv, _ in out.launches] == ["httpx", "katana"]
    lines = capsys.readouterr().out.splitlines()
    (at,) = [i for i, ln in enumerate(lines) if "] time-cap: truncated at the recon" in ln]
    assert "endpoints recorded" in lines[at + 1]


# === I1016 the native phases ==================================================================

HOP = "https://r.ex.com/hop1"


def _cut_at(tmp_path: Path, mp: pytest.MonkeyPatch, url: str) -> Run:
    """The reference world, the cap reached just BEFORE the request of ``url``."""
    full = _play(tmp_path / "full", mp)
    run = _play(tmp_path / "cut", mp, full.events.index(("get", url)))
    assert url in full.gets() and url not in run.gets()
    return run


def test_i1016_favicons(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _cut_at(tmp_path, monkeypatch, "https://b.ex.com/favicon.ico")
    assert run.missed()["favicon"] == ["b.ex.com", "c.ex.com", "cdn.ex.com", "ex.org", "r.ex.com"]
    probed = {a["host"] for a in run.doc["assets"] if a["evidence"]["probes"]}
    assert probed == {"203.0.113.10", "a.ex.com"} and len(run.probes()) == 2


def test_i1016_redirect_hops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    said = ("{} followed, 0 ignored (out-of-scope: 0, cross-origin: 0, loop: 0, cap: 0, known: 0, "
            "unsafe: 0, unusable: 0); {} hop request(s); not sent (recon time cap): 1 request(s)")
    none = _cut_at(tmp_path / "1", monkeypatch, HOP)
    assert none.note("redirects") == said.format(1, 0)
    one = _cut_at(tmp_path / "2", monkeypatch, "https://r.ex.com/hop2")
    assert one.note("redirects") == said.format(2, 1)
    assert one.missed()["redirects"] == none.missed()["redirects"] == ["r.ex.com"]


SPECS = ("0 spec(s) from {} origin(s), 0 operation(s), 0 templated unmatched; not sent (recon time "
         "cap): up to {} request(s) [oos: 0 dropped]")


@pytest.mark.parametrize(("url", "asked", "unsent", "hosts"), [
    ("http://ex.org:8080/openapi.json", 0, 35,
     ["ex.org", "203.0.113.10", "a.ex.com", "c.ex.com", "cdn.ex.com"]),
    ("http://ex.org:8080/swagger.json", 1, 34,  # asked in part: counted, and still listed
     ["ex.org", "203.0.113.10", "a.ex.com", "c.ex.com", "cdn.ex.com"]),
    ("https://a.ex.com/openapi.json", 2, 21, ["a.ex.com", "c.ex.com", "cdn.ex.com"]),
], ids=["none", "mid-origin", "between"])
def test_i1016_specs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str, asked: int,
                     unsent: int, hosts: list[str]) -> None:
    run = _cut_at(tmp_path, monkeypatch, url)
    assert run.note("openapi") == SPECS.format(asked, unsent)
    assert run.missed()["openapi"] == hosts
    assert not [p for a in run.doc["assets"] if a["host"] == "a.ex.com"
                for p in a["evidence"]["probes"] if p["path"] != "/favicon.ico"]


def test_i1016_specs_count_origins_not_hosts(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    urls = ["https://ex.org/", "https://ex.org:8443/"]
    pages = "".join(_hx(u, status_code=200) + "\n" for u in urls)

    def play(cap: float | None) -> Run:
        return _play(tmp_path / str(cap), monkeypatch, cap, assets=urls, nuclei=False,
                     runner=Scripted(httpx=[pages]))
    at = play(None).events.index(("get", "https://ex.org:8443/swagger.json"))
    run = play(at)
    assert run.note("openapi") == SPECS.format(2, 6)
    assert run.missed()["openapi"] == ["ex.org"]


def test_i1016_scripts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _cut_at(tmp_path, monkeypatch, "https://a.ex.com/lib.js")
    assert run.note("js-extract") == (
        "1 of 2 JS file(s) parsed, 1 endpoint(s), 1 param name(s), 0 dynamic skipped, 0 relative "
        "skipped, 0 too large; not sent (recon time cap): 1 request(s) [oos: 0 dropped]")
    assert run.missed() == {"js-extract": ["a.ex.com"], "nuclei": run.missed()["nuclei"]}


def test_i1016_an_unsent_request_leaves_no_fact() -> None:
    cap = rp._TimeCap(0)
    cap.enter("favicon")
    log = rp._ProbeLog(HttpClient(_guard(_scope(["a.ex.com"]))), time_cap=cap)
    with pytest.raises(RuntimeError, match="^recon time cap: request not sent$"):
        log.get("https://a.ex.com/favicon.ico", "ACTIVE_SCANNING")
    assert log.seen == [] and log.named == set()


# === I1017 the triage =========================================================================

def _wall(_: httpx.Request) -> httpx.Response:
    return httpx.Response(403, html="Access Denied")


def test_i1017_a_cut_recon_never_says_skip(tmp_path: Path,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    def wall(cap: float | None) -> Run:
        page = _hx("https://a.ex.com/", status_code=403, content_type="text/html") + "\n"
        return _play(tmp_path / str(cap), monkeypatch, cap, assets=["a.ex.com"], site=_wall,
                     runner=Scripted(httpx=[page]))
    full = wall(None)
    assert full.verdicts() == {"a.ex.com": "skip: waf-wall"}  # CONTROL
    cut = wall(len(full.events) - 1)  # only nuclei is missing
    assert list(cut.missed()) == ["nuclei"]
    assert cut.verdicts() == {"a.ex.com": "unknown: forbidden"}


def test_i1017_not_asked_is_not_no_response(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=HOSTS, crawl=False,
                runner=Scripted(httpx=_pages(HOSTS[0])))
    verdicts = run.verdicts()
    assert verdicts[HOSTS[0]] == "unknown: not-crawled"
    assert {verdicts[h] for h in HOSTS[1:50]} == {"unknown: no-response"}  # asked, silent
    assert {verdicts[h] for h in HOSTS[50:]} == {"unknown: not-reached"}
    triage = run.md.split("## Surface triage\n")[1].split("\n\n")[0].splitlines()
    assert [ln.split(":")[1].strip() for ln in triage[2:]] == [
        "not-crawled (1)", "no-response (49)", "not-reached (70)"]  # last


def test_i1017_only_a_host_not_asked_changes_verdict() -> None:
    def row(host: str, verdict: str) -> Any:
        return triage_row(host, "unknown", verdict, 0, "P4")
    from bughunter.notebook.scoring import HostTriage as triage_row
    rows = [row("a", "unknown: http-404"), row("b", "unknown: no-response"),
            row("c", "unknown: no-response")]
    doc = {"truncated": [{"not_reached": [{"phase": "httpx", "hosts": ["a", "b", "c"]}]}],
           "not_asked": ["a", "b"]}
    assert rp._unasked(rows, doc) == [
        rows[0], rows[2], replace(rows[1], verdict="unknown: not-reached")]


NO_ANSWER, NOT_REACHED = "unknown: no-response", "unknown: not-reached"
NO_HTTPX = {"subfinder", "nmap", "katana", "gau", "ffuf", "nuclei"}
ADDRESS = "198.51.100.7"


def _no_home(mp: pytest.MonkeyPatch) -> None:
    real = external.isolated_home

    def home(tool: str) -> Any:
        if tool == "httpx":
            raise OSError("no")
        return real(tool)

    mp.setattr(external, "isolated_home", home)


def _refuse_the_first(mp: pytest.MonkeyPatch) -> None:
    real, calls = ScopeGuard.check_launch, itertools.count()

    def gate(self: ScopeGuard, *a: Any, **k: Any) -> Any:
        if next(calls) == 0:
            return types.SimpleNamespace(allow=False, reason="OUTSIDE_TIME_WINDOW")
        return real(self, *a, **k)

    mp.setattr(ScopeGuard, "check_launch", gate)


@pytest.mark.parametrize("why", ["absent", "home", "refused"])
def test_i1017_without_httpx_only_the_crawled_host_was_asked(
        why: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if why == "home":
        _no_home(monkeypatch)
    if why == "refused":
        _refuse_the_first(monkeypatch)
    runner = Scripted(present=NO_HTTPX) if why == "absent" else Scripted()
    run = _play(tmp_path / "r", monkeypatch, 1, assets=["a.ex.com", "b.ex.com"], runner=runner)
    assert _tools(run) == ["katana"] and run.missed()["katana"] == ["b.ex.com"]
    assert run.verdicts() == {"a.ex.com": NO_ANSWER, "b.ex.com": NOT_REACHED}
    assert "not-reached (1): b.ex.com" in run.md
    before = run.md  # the notebook only has assets.json
    rp.refresh_parameters_view(run.views, [], run.memory, run.guard)
    assert run.md == before


def test_i1017_a_timed_out_batch_was_asked(tmp_path: Path,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=HOSTS[:60],
                runner=cast(Scripted, Batches(["timeout", "refused"], [])))
    assert ", timed out: 1," in run.note("httpx")
    assert run.verdicts() == {**dict.fromkeys(HOSTS[:50], NO_ANSWER),
                              **dict.fromkeys(HOSTS[50:60], NOT_REACHED)}


def test_i1017_asked_and_silent_is_no_response(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 2, assets=["a.ex.com", "b.ex.com"],
                runner=Scripted())
    assert run.missed()["katana"] == ["b.ex.com"]
    assert set(run.verdicts().values()) == {NO_ANSWER}


@pytest.mark.parametrize(("ports", "verdict"), [([], NO_ANSWER), ([(8080, "http")], NOT_REACHED)])
def test_i1017_no_crawl_a_scanned_address(ports: list[tuple[int, str]], verdict: str,
                                          tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=["a.ex.com", ADDRESS], crawl=False,
                runner=Scripted(present=NO_HTTPX, nmap=_nmap_xml({ADDRESS: ports} if ports
                                                                 else {})))
    assert _tools(run) == ["nmap"] and run.missed() == {"nuclei": ["a.ex.com"]}
    assert run.verdicts() == {"a.ex.com": NOT_REACHED, ADDRESS: verdict}


def test_i1017_a_host_that_answered_was_asked(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 3, assets=["a.ex.com", ADDRESS], crawl=False,
                runner=Scripted(httpx=_pages("a.ex.com", a=[ADDRESS]),
                                nmap=_nmap_xml({ADDRESS: [(8080, "http")]})))
    assert _tools(run) == ["httpx", "get", "nmap"]
    assert run.missed()["httpx_ports"] == [ADDRESS, "a.ex.com"]  # port 8080 of both
    assert run.doc["not_asked"] == [ADDRESS]


def test_i1017_a_passive_source_asks_nobody(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 2, assets=["*.ex.com", "ex.com"],
                runner=Scripted(present=NO_HTTPX - {"katana"}, gau="https://old.ex.com/x\n"))
    assert _tools(run) == ["subfinder", "gau"]
    assert run.missed() == {"nuclei": ["ex.com", "old.ex.com"]}
    assert run.verdicts() == {"ex.com": NOT_REACHED, "old.ex.com": NOT_REACHED}


@pytest.mark.parametrize(("item", "host"), [
    ("a.ex.com", "a.ex.com"), ("a.ex.com.", "a.ex.com"), ("A.EX.com", "a.ex.com"),
    ("a.ex.com:8080", "a.ex.com"), ("198.51.100.7:8080", ADDRESS),
    ("https://A.ex.com.:8443/x?t=1", "a.ex.com"), ("2001:db8::1", "2001:db8::1"),
    ("2001:DB8::1", "2001:db8::1"), ("[2001:db8::1]", "2001:db8::1"),
    ("[2001:DB8::1]:8443", "2001:db8::1"), ("https://[2001:DB8::1]:8443/x", "2001:db8::1")])
def test_i1017_a_host_has_one_form(item: str, host: str) -> None:
    assert rp._host_label(item) == host
    assert rp._host_label(host) == host


def test_i1017_a_dotted_asset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def play(cap: float) -> Run:
        return _play(tmp_path / str(cap), monkeypatch, cap, assets=["https://Z.ex.com./"],
                     runner=Scripted())
    never, silent = play(0), play(1)
    assert never.verdicts() == {"z.ex.com": NOT_REACHED}
    assert never.doc["not_asked"] == ["z.ex.com"]
    assert _tools(silent) == ["httpx"] and silent.missed()["katana"] == ["z.ex.com"]
    assert silent.verdicts() == {"z.ex.com": NO_ANSWER}
    assert "not_asked" not in silent.doc


@pytest.mark.parametrize(("url", "host"), [
    ("https://old.ex.com./x", "old.ex.com"), ("https://OLD.EX.com/x", "old.ex.com"),
    ("https://[2001:DB8::1]:8443/x", "2001:db8::1")])
def test_i1017_a_passive_host_in_any_form(url: str, host: str, tmp_path: Path,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 2, assets=["*.ex.com", "ex.com", "2001:db8::1"],
                runner=Scripted(present=NO_HTTPX - {"katana"}, gau=f"{url}\n"))
    assert url in {ep["url"] for ep in run.ledger()}  # CONTROL
    assert run.missed() == {"nuclei": ["ex.com", host]}
    assert run.verdicts() == {"ex.com": NOT_REACHED, host: NOT_REACHED}
    assert run.doc["not_asked"] == sorted(["ex.com", host])


def test_i1017_a_dotted_name_from_a_tool_that_asked_it_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listed = json.dumps({"host": "q.ex.com.", "input": "ex.com"}) + "\n"
    found = _play(tmp_path / "subfinder", monkeypatch, 1, assets=["*.ex.com"],
                  runner=Scripted(subfinder=listed))
    assert _tools(found) == ["subfinder"] and found.missed()["httpx"] == ["q.ex.com"]
    assert found.verdicts() == {"q.ex.com": NOT_REACHED}
    linked = _play(tmp_path / "katana", monkeypatch, 1, assets=["*.ex.com", "a.ex.com"],
                   runner=Scripted(present={"katana", "gau"},
                                   katana={"https://a.ex.com/": "https://c.ex.com./x\n"}))
    assert _tools(linked) == ["katana"]
    assert "https://c.ex.com./x" in {ep["url"] for ep in linked.ledger()}  # CONTROL
    assert linked.verdicts() == {"a.ex.com": NO_ANSWER, "c.ex.com": NOT_REACHED}
    assert linked.doc["not_asked"] == ["c.ex.com"]


# === I1018 no false conclusion ================================================================

def test_i1018_a_cut_first_pass_is_not_a_silent_one(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=HOSTS[:60], runner=Scripted())
    assert run.missed()["httpx"] == HOSTS[50:60]
    assert run.missed()["katana"] == []  # not the 60 roots


def test_i1018_a_silent_first_pass_keeps_its_fallback(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=["a.ex.com", "b.ex.com"],
                runner=Scripted())
    assert _tools(run) == ["httpx"]
    assert run.missed()["katana"] == ["a.ex.com", "b.ex.com"] and "httpx" not in run.missed()
    whole = _play(tmp_path / "w", monkeypatch, None, assets=["a.ex.com", "b.ex.com"],
                  runner=Scripted())
    assert _tools(whole) == ["httpx", "katana", "katana", "nuclei"]


def test_i1018_a_favicon_not_asked_makes_no_clone(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = ["a.ex.com", "b.ex.com", "c.ex.com", "d.ex.com"]

    def twins(cap: float | None) -> Run:
        page = "".join(_hx(f"https://{h}/", status_code=200, title="T", content_length=5) + "\n"
                       for h in hosts)
        return _play(tmp_path / str(cap), monkeypatch, cap, assets=hosts,
                     runner=Scripted(httpx=[page]), site=lambda _: httpx.Response(404))

    def clones(run: Run) -> dict[str, str | None]:
        return {a["host"]: a["clone_of"] for a in run.doc["assets"]}
    assert clones(twins(None)) == {**dict.fromkeys(hosts, "a.ex.com"), "a.ex.com": None}  # CONTROL
    cut = twins(3)  # httpx, then the favicons of a and b
    assert clones(cut) == {**dict.fromkeys(hosts), "b.ex.com": "a.ex.com"}
    assert [c["members"] for c in cut.doc["clusters"]] == [["a.ex.com", "b.ex.com"]]
    assert cut.missed()["favicon"] == ["c.ex.com", "d.ex.com"]
    for phase in ("katana", "ffuf", "openapi"):
        assert cut.missed()[phase] == ["a.ex.com", "c.ex.com", "d.ex.com"], phase


def test_i1018_a_dotted_host_without_a_favicon_is_no_clone(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    urls = ["https://A.ex.com./", "https://b.ex.com./"]

    def twins(cap: float | None) -> Run:
        page = "".join(_hx(u, status_code=200, title="T", content_length=5) + "\n" for u in urls)
        return _play(tmp_path / str(cap), monkeypatch, cap, assets=urls,
                     runner=Scripted(httpx=[page]), site=lambda _: httpx.Response(404))
    whole, cut = twins(None), twins(1)
    assert [a["clone_of"] for a in whole.doc["assets"]] == [None, "a.ex.com."]  # CONTROL
    assert [a["clone_of"] for a in cut.doc["assets"]] == [None, None]
    assert cut.doc["clusters"] == []
    for phase in ("favicon", "katana", "ffuf", "openapi"):
        assert cut.missed()[phase] == ["a.ex.com", "b.ex.com"], phase


def test_i1018_the_count_caps_say_what_they_said(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = HOSTS[:30]

    def caps(cap: float | None) -> list[str]:
        run = _play(tmp_path / str(cap), monkeypatch, cap, assets=hosts,
                    runner=Scripted(httpx=_pages(*hosts)))
        return [s.note for s in run.report.steps if s.tool == "cap"]
    assert caps(1) == caps(None) == [
        "favicon: 5 of 30 favicon URL(s) dropped by cap 25",
        "katana: 5 of 30 crawl target(s) dropped by cap 25",
        "ffuf: 20 of 30 live URL(s) dropped by cap 10",
        "openapi: 25 of 30 live origin(s) dropped by cap 5"]


# === I1019 what runs is left to finish ========================================================

def test_i1019_the_output_of_the_tool_that_crosses_the_cap_is_used(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "sub", monkeypatch, 500, tick=1000)
    assert _tools(run) == ["subfinder"]
    assert {"a.ex.com", "r.ex.com"} <= set(run.report.hosts)
    assert {"https://a.ex.com/", "https://r.ex.com/"} <= {ep["url"] for ep in run.ledger()}
    run = _play(tmp_path / "httpx", monkeypatch, 1500, tick=1000)
    assert _tools(run) == ["subfinder", "httpx"]
    assert run.note("httpx") == ("7 live in-scope URL(s), 1 dropped out of scope "
                                 "[oos: 2 dropped]")
    assert {a["host"]: a["status"] for a in run.doc["assets"]}["c.ex.com"] == 404


def test_i1019_no_timeout_is_reduced_near_the_cap(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    full = _play(tmp_path / "full", monkeypatch)
    want = {"subfinder": 120.0, "httpx": 120.0, "nmap": 300.0, "katana": 180.0, "gau": 180.0,
            "ffuf": 120.0, "nuclei": 300.0}
    for tool, seconds in want.items():
        at = next(i for i, e in enumerate(full.events) if e[0] == "launch" and e[1][0] == tool)
        run = _play(tmp_path / tool, monkeypatch, at + 0.01)  # a hundredth of a second left
        (_, argv, _, timeout) = run.events[-1]
        assert (argv[0], timeout, len(run.events)) == (tool, seconds, at + 1)
        if tool == "ffuf":
            assert argv[argv.index("-maxtime") + 1] == "115"


class NoNse(Scripted):
    """An nmap without NSE: refuses ``--script-args``, then scans."""

    def run(self, argv: list[str], **kw: Any) -> CommandResult:
        done = super().run(argv, **kw)
        return CommandResult(True, 255, "", NOLUA_STDERR) if "--script-args" in argv else done


def test_i1019_nmap_is_relaunched_past_the_cap(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    ip = "198.51.100.7"
    run = _play(tmp_path / "r", monkeypatch, 0.5, assets=[ip],
                runner=NoNse(nmap=_nmap_xml({ip: [(8080, "http")]})))
    assert _tools(run) == ["nmap", "nmap"]
    assert [("--script-args" in e[1], e[3]) for e in run.events] == [(True, 300.0), (False, 300.0)]
    assert run.note("nmap") == ("1 open port(s) on 1 in-scope host(s), 0 dropped out of scope; "
                                "nmap without NSE: --script-args dropped [oos: 0 dropped]")
    assert run.missed()["httpx_ports"] == [ip] and run.doc["assets"][0]["ports"] == [8080]
    assert run.verdicts() == {ip: "unknown: not-reached"}


# === I1020 the merge ==========================================================================

A, B = "a.ex.com", "b.ex.com"


@dataclass
class Series:
    """Recons one after the other in ONE workspace, as a campaign does."""

    root: Path
    mp: pytest.MonkeyPatch
    whole: Sequence[str] = (A, B)
    done: int = 0

    def go(self, *assets: str, cap: float | None = None, merge: bool = True) -> Run:
        self.done += 1
        return _play(self.root / str(self.done), self.mp, cap, assets=assets, crawl=False,
                     nuclei=False, runner=Scripted(httpx=_pages(*assets)), merge_views=merge,
                     views=self.root / "ws", state=self.root / "state",
                     whole=_scope(list(self.whole)))


def test_i1020_not_asked_lasts_until_the_host_is_asked(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    series = Series(tmp_path, monkeypatch)
    assert series.go(A, cap=0).verdicts() == {A: NOT_REACHED}
    assert series.go(B).verdicts() == {A: NOT_REACHED, B: "unknown: not-crawled"}
    assert NOT_REACHED not in series.go(A).verdicts().values()


def _cuts(run: Run) -> list[list[str]]:
    return [cut["assets"] for cut in run.doc.get("truncated", [])]


def test_i1020_a_cut_is_said_until_its_asset_is_done_again(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    series = Series(tmp_path, monkeypatch)
    first = series.go(A, cap=1)
    assert _cuts(first) == [[A]]
    entry = first.doc["truncated"][0]
    second = series.go(B)
    assert second.doc["truncated"] == [entry]  # untouched, and B is not in it
    assert "- recon of a.ex.com, stopped at its cap of 1.0 s\n" in second.md
    assert not second.report.truncated  # THIS recon was whole
    assert _cuts(series.go(B, cap=1)) == [[A], [B]]
    assert _cuts(series.go(A)) == [[B]]
    last = series.go(B)
    assert "truncated" not in last.doc and "Truncated" not in last.md


def test_i1020_an_entry_of_two_assets_loses_the_one_done_again(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    series = Series(tmp_path, monkeypatch)
    assert _cuts(series.go(A, B, cap=1, merge=False)) == [[A, B]]
    assert _cuts(series.go(A)) == [[B]]
    assert _cuts(series.go(A, cap=1)) == [[B], [A]]


def test_i1020_an_asset_out_of_the_scope_leaves_the_entry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    series = Series(tmp_path, monkeypatch, (A, B, "c.ex.com"))
    assert _cuts(series.go(A, B, cap=1, merge=False)) == [[A, B]]
    series.whole = (B, "c.ex.com")
    assert _cuts(series.go("c.ex.com")) == [[B]]


def test_i1020_the_apex_of_a_wildcard_out_of_the_scope_is_forgotten() -> None:
    doc = {"truncated": [{"assets": ["*.a.ex", "*.b.ex"], "not_reached": [
        {"phase": p, "hosts": ["a.ex", "b.ex"]} for p in ("subfinder", "gau")]}]}
    (cut,) = rp._merge_truncated(doc, {}, set(), _guard(_scope(["*.b.ex"])))
    assert cut["assets"] == ["*.b.ex"]
    assert [item["hosts"] for item in cut["not_reached"]] == [["b.ex"], ["b.ex"]]


def test_i1020_a_cli_recon_starts_over(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    series = Series(tmp_path, monkeypatch)
    assert _cuts(series.go(A, B, cap=1, merge=False)) == [[A, B]]
    assert "truncated" not in series.go(A, B, merge=False).doc


JUNK: tuple[Any, ...] = (None, True, 1, 1.5, "x", "", [], {}, [1, 2], ["x"], [None, {}, []],
                         [{"assets": 1}], {"a": 1}, [[1]])
CUT = {"assets": [A], "cap_seconds": 1.0, "not_reached": [{"phase": "httpx", "hosts": [A]}]}


def test_i1020_a_hand_written_key_never_raises(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    series = Series(tmp_path, monkeypatch)
    clean = series.go(A, B, merge=False).doc
    priors = [*JUNK, *([{**CUT, key: junk}] for key in CUT for junk in JUNK),
              *([{**CUT, "not_reached": [{"phase": p, "hosts": h}]}] for p in JUNK for h in JUNK)]
    guard = _guard(_scope([A, B]))
    for prior in priors:
        doc = {**clean, "truncated": prior}
        cuts = rp._merge_truncated(doc, {}, {B}, guard)
        assert all(cut["assets"] == [A] for cut in cuts), prior
        triage = rp._triage(doc, [])
        assert triage is not None and rp.render_recon_md(
            json.loads(json.dumps({**doc, "truncated": cuts})), [], [], triage), prior
    for prior in ("x", 1, [1, 2]):
        (tmp_path / "ws" / "assets.json").write_text(json.dumps({**clean, "truncated": prior}))
        assert "truncated" not in series.go(B).doc


def test_i1020_what_is_excluded_since_the_cut_is_forgotten(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _play(tmp_path / "r", monkeypatch, 0, assets=["*.ex.com", A, B],
                runner=Scripted()).doc
    assert doc["not_asked"] == [A, B]
    scope = _scope(["*.ex.com", A, B])
    first = {"phase": "subfinder", "hosts": ["ex.com"]}  # an apex, in the scope or not
    assert doc["truncated"][0]["not_reached"][0] == first
    guard = _guard(scope, [B])
    (cut,) = rp._merge_truncated(doc, {}, set(), guard)
    assert cut["not_reached"][:2] == [first, {"phase": "httpx", "hosts": [A]}]
    assert {"phase": "nmap", "hosts": []} in cut["not_reached"]  # targets not known, still
    assert B not in json.dumps(cut["not_reached"])
    assert rp._not_asked(doc, [], set(), guard) == [A]
    (gone,) = rp._merge_truncated(doc, {}, set(), _guard(scope, [A, B]))
    phases = [item["phase"] for item in gone["not_reached"]]
    assert "httpx" not in phases and "nmap" in phases  # never an emptied "targets not known"
    scope = _scope(["*.ex.com", "ex.com", A])  # the apex is a host too, excluded as such
    doc = {"truncated": [{"assets": ["*.ex.com"], "not_reached": [
        {"phase": p, "hosts": ["ex.com", A]} for p in ("subfinder", "gau", "httpx")]}]}
    (cut,) = rp._merge_truncated(doc, {}, set(), _guard(scope, ["ex.com"]))
    assert [item["hosts"] for item in cut["not_reached"]] == [["ex.com", A], ["ex.com", A], [A]]


@pytest.mark.parametrize("asset", ["https://z.ex.com./", "https://z.ex.com:8443/a/",
                                   "https://[2001:db8::1]:8443/", "198.51.100.0/30"])
def test_i1020_a_label_is_allowed_as_its_asset_writes_it(asset: str) -> None:
    host = {"z": "z.ex.com", "[": "2001:db8::1"}.get(asset.partition("//")[2][:1], "198.51.100.1")
    scope = _scope([asset])
    assert rp._not_asked({"not_asked": [host]}, [], set(), _guard(scope)) == [host]
    assert rp._not_asked({"not_asked": [host]}, [], set(), _guard(scope, [host])) == []


@pytest.mark.parametrize("text", [None, "", "{", "[1, 2]", "[" * 100_000, "\xff", "{}",
                                  *(json.dumps({"not_asked": j, "truncated": j}) for j in JUNK),
                                  json.dumps({"not_asked": ["[", "http://[", "\ud800", "", " ",
                                                            "\x00", "a b", 1, None, B]})])
def test_i1020_any_previous_file_is_read(text: str | None, tmp_path: Path,
                                         monkeypatch: pytest.MonkeyPatch) -> None:
    series = Series(tmp_path, monkeypatch)
    (tmp_path / "ws").mkdir()
    if text is not None:
        (tmp_path / "ws" / "assets.json").write_bytes(text.encode("latin-1", "replace"))
    run = series.go(A, merge=False)
    assert run.doc.get("not_asked") == ([B] if text is not None and B in text else None)
    assert "truncated" not in run.doc


# === I1024 several recons of one workspace ====================================================

APEXES = ("a.ex", "b.ex")
SILENT = ("w.a.ex", "w.b.ex")
WORLD = (*SILENT, "v.a.ex", "v.b.ex", "g.a.ex", "g.b.ex")


@dataclass
class TwoApexes(Scripted):
    """``*.a.ex`` and ``*.b.ex``: under each, w is silent, v answers, only gau knows g."""

    found: str = "vw"

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        apex = next((a for a in argv if a in APEXES), "")
        self.subfinder = "".join(json.dumps({"host": f"{h}.{apex}", "input": apex}) + "\n"
                                 for h in self.found)
        self.gau = f"https://g.{apex}/x\n"
        self.httpx = ["".join(_pages(*(h for h in (stdin or "").split() if h[0] == "v")))] * 9
        return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)


@dataclass
class Workspace:
    """Recons in ONE workspace. After each: what was REALLY launched, read from the launches."""

    root: Path
    mp: pytest.MonkeyPatch
    asked: set[str] = field(default_factory=set)  # by any recon
    met: dict[str, bool] = field(default_factory=dict)  # host -> first met by a cut recon
    done: int = 0

    def go(self, cap: float | None, *apexes: str, merge: bool = False, **world: Any) -> Run:
        self.done += 1
        run = _play(self.root / str(self.done), self.mp, cap, nuclei=False,
                    assets=[f"*.{a}" for a in apexes or APEXES], runner=TwoApexes(**world),
                    site=lambda _: httpx.Response(404), merge_views=merge,
                    views=self.root / "ws", state=self.root / "state",
                    whole=_scope([f"*.{a}" for a in APEXES]))
        now = {h for e in run.events if e[0] == "launch" and e[1][0] not in ("subfinder", "gau")
               for h in WORLD if h in f"{e[1]} {e[2]}"}
        self.asked |= now
        for ep in run.memory.endpoints():
            self.met.setdefault(ep.host, run.report.truncated)
        for host, verdict in run.verdicts().items():
            if verdict == NO_ANSWER:  # hyp. 1287: met by a whole recon that did not ask it
                assert host in self.asked or not self.met[host], (host, self.done)
            if verdict == NOT_REACHED:
                assert host not in now, (host, self.done)
        assert not set(run.doc.get("not_asked", [])) & now
        before = run.md
        rp.refresh_parameters_view(run.views, [], run.memory, run.guard)
        assert run.md == before
        return run


def _caps(tmp_path: Path, mp: pytest.MonkeyPatch, *apexes: str, **world: Any) -> list[float | None]:
    """No cap, then a cut before each launch and before the last event: only a launch asks."""
    tools = _tools(Workspace(tmp_path, mp).go(None, *apexes, **world))
    return [None, *(k for k, tool in enumerate(tools) if tool != "get" or k == len(tools) - 1)]


SECOND: dict[str, dict[str, Any]] = {
    "same": {}, "nothing found": {"found": ""}, "no httpx": {"present": NO_HTTPX},
    "nothing at all": {"found": "", "present": {"subfinder"}}}


@pytest.mark.parametrize("second", list(SECOND))
def test_i1024_two_recons_cut_anywhere(second: str, tmp_path: Path,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    one = _caps(tmp_path / "n1", monkeypatch)
    two = _caps(tmp_path / "n2", monkeypatch, **SECOND[second])
    cuts = ends = 0
    for k in one:
        for j in two:
            place = Workspace(tmp_path / f"{k}-{j}", monkeypatch)
            cuts += bool(place.go(k).doc.get("not_asked"))
            ends += bool(place.go(j, **SECOND[second]).doc.get("not_asked"))
    assert cuts and ends  # CONTROL


@pytest.mark.parametrize("order", ["aba", "abb"])
def test_i1024_a_campaign_cut_anywhere(order: str, tmp_path: Path,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    points = _caps(tmp_path / "n", monkeypatch, "a.ex")
    for caps in itertools.product(points, repeat=3):
        place = Workspace(tmp_path / "-".join(map(str, caps)), monkeypatch)
        for cap, apex in zip(caps, order, strict=True):
            place.go(cap, f"{apex}.ex", merge=True)


def test_i1024_the_sequences(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def last(name: str, *steps: tuple[Any, ...]) -> dict[str, str]:
        place = Workspace(tmp_path / name, monkeypatch)
        for cap, *apexes in steps:
            run = place.go(cap, *apexes, merge=bool(apexes))
        seen = run.verdicts()
        return {h[2]: {NO_ANSWER: "silent", NOT_REACHED: "not reached"}[seen[h]]
                for h in SILENT if h in seen}
    whole, a, b = None, "a.ex", "b.ex"
    out, no = "not reached", "silent"
    assert last("1", (2,)) == {"a": out, "b": out}
    assert last("2", (2,), (1,)) == {"a": out, "b": out}  # R1: b is not even listed again
    assert last("3", (2,), (3,)) == {"a": no, "b": no}
    assert last("4", (2,), (whole,)) == {"a": no, "b": no}
    assert last("5", (whole,), (2,)) == {"a": out, "b": out}  # said of the LAST recon
    assert last("6", (whole,), (1,)) == {"a": out, "b": no}
    assert last("7", (whole,), (2,), (whole,)) == {"a": no, "b": no}
    assert last("8", (1, a), (1, b)) == {"a": out, "b": out}
    assert last("9", (1, a), (whole, b)) == {"a": out, "b": no}
    assert last("10", (1, a), (0, a)) == {"a": out}
    assert last("11", (1, a), (whole, b), (whole, a)) == {"a": no, "b": no}
    assert last("12", (whole, a), (1, b), (whole, a)) == {"a": no, "b": out}


def test_i1024_a_host_no_longer_found_stays_said(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    place = Workspace(tmp_path, monkeypatch)
    place.go(2)
    run = place.go(None, found="")
    assert "truncated" not in run.doc and not run.report.truncated  # THIS recon was whole
    assert run.doc["not_asked"] == ["v.a.ex", "v.b.ex", *SILENT]
    assert "not-reached (4): v.a.ex, v.b.ex, w.a.ex, w.b.ex" in run.md
    legend = ("; not-reached = left unasked by a recon cut at its time cap, and not asked since\n")
    assert run.md.count(legend) == 1  # there is no other word about it
    whole = place.go(None)
    assert "not-reached" not in whole.md


def test_i1024_another_asset_may_ask_the_host(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    place = Workspace(tmp_path, monkeypatch)
    first = place.go(1, "a.ex", merge=True)
    assert first.verdicts()["w.a.ex"] == NOT_REACHED
    last = place.go(None, "b.ex", "a.ex", merge=True)
    assert last.verdicts()["w.a.ex"] == NO_ANSWER and "not_asked" not in last.doc


def test_i1024_never_cut_never_a_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    place = Workspace(tmp_path, monkeypatch)
    for world in SECOND.values():
        run = place.go(None, **world)
        assert "not_asked" not in run.doc and "truncated" not in run.doc and not run.clock.reads


# === I1021 the refresh ========================================================================

def test_i1021_a_refresh_keeps_the_section_and_the_verdict(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _play(tmp_path / "r", monkeypatch, 1, assets=HOSTS[:60],
                runner=Scripted(httpx=_pages(HOSTS[0])))
    before = run.raw("recon.md")
    assert b"unknown: not-reached (10): h050.ex.com" in before
    stored = run.memory.endpoints()
    assert rp.refresh_parameters_view(run.views, stored, run.memory, run.guard)
    assert run.raw("recon.md") == before
    found = replace(stored[0], params=[{"name": "q", "in": "query", "source": "burp"}])
    assert rp.refresh_parameters_view(run.views, [found], run.memory, run.guard)
    after = run.md
    assert after != before.decode("utf-8") and "q (query, burp)" in after
    title = "## Truncated at the recon time cap"
    for part in (title, "## Surface triage"):
        assert after.split(part)[1].split("\n\n")[0] == (
            before.decode("utf-8").split(part)[1].split("\n\n")[0])


# === I1022 the campaign, the kill =============================================================

NOTE = ("the recon of an asset was truncated at its time cap: the recon view lists what was not "
        "reached")


def test_i1022_a_campaign_gives_each_asset_a_new_cap(
        make: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    world = make("a.example", "b.example", **_apps("https://a.example", "https://b.example"))
    _timed(world, monkeypatch)
    monkeypatch.setenv(VAR, "2")
    out = world.campaign()
    assert [argv[0] for argv, _ in out.launches] == ["httpx", "katana"] * 2
    assert len(world.calls) == 2
    items = world.items()
    assert {k: i.status for k, i in items.items()} == {"a.example": "done", "b.example": "done"}
    assert all(i.last is not None and i.last.event == "RECON_DONE" for i in items.values())
    err = capsys.readouterr().err
    said = [ln for ln in err.splitlines() if "time cap" in ln]
    assert len(said) == 2 and all(ln.endswith(NOTE) for ln in said)
    assert not any(h in ln for ln in said for h in ("a.example", "b.example", "example"))
    assert [c["assets"] for c in out.inventory()["truncated"]] == [["a.example"], ["b.example"]]
    # never done again: the same cap would cut at the same place, for ever
    assert world.resume().launches == [] and len(world.calls) == 2


def test_i1022_a_whole_campaign_recon_says_nothing(
        make: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    world = make("a.example", **_apps("https://a.example"))
    _timed(world, monkeypatch)
    monkeypatch.setenv(VAR, "900")
    assert "truncated" not in world.campaign().inventory()
    assert "time cap" not in capsys.readouterr().err


class Killer(Scripted):
    """Engages the kill flag while ``subfinder`` runs."""

    flag: Path

    def run(self, argv: list[str], **kw: Any) -> CommandResult:
        if argv[0] == "subfinder":
            self.flag.touch()
        return super().run(argv, **kw)


@pytest.mark.parametrize("cap", [None, 1000, 1])
def test_i1022_a_kill_halts_before_the_cap_and_finds_nothing_to_stop_after(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cap: float | None) -> None:
    runner = Killer(**vars(_full_runner()))
    runner.flag = tmp_path / "KILL"

    def go() -> Run:
        return _play(tmp_path / "r", monkeypatch, cap, runner=runner,
                     halts=HaltSource(kill=KillSwitch((runner.flag,))))
    if cap != 1:
        with pytest.raises(Halt) as info:
            go()
        assert info.value.kind == "KILL_SWITCH" and runner.tools() == ["subfinder"]
        assert not (tmp_path / "r" / "ws").exists()
        return
    run = go()
    assert run.report.truncated and runner.tools() == ["subfinder"] and run.ledger()
    assert run.gates == [0.0]  # one check_launch, before the cap


# === I1025 a native request that never ends ===================================================

_CONNECT = socket.socket.connect  # before the hermetic fixture refuses it
SPEC_PATH, SCRIPT = "/openapi.json", "/app.js"
SLOW = {"favicon": "/favicon.ico", "redirects": "/hop1", "openapi": SPEC_PATH,
        "js-extract": SCRIPT}
FULL = b"HTTP/1.1 200 OK\r\nContent-Length: 400\r\nX-A: " + b"a" * 400 + b"\r\n\r\n" + b"b" * 400
DRIPS = {"status": b"", "headers": FULL[:50], "body": FULL[:-390],
         "tls": b"\x16\x03\x03\x40\x00\x02"}
GONE = "; sent, then abandoned (recon time cap): 1 request(s)"


def _waits() -> list[Any]:
    """Where httpcore waits for the network."""
    return [SyncBackend.connect_tcp, *(getattr(c, n) for c in (SyncStream, TLSinTLSStream)
                                       for n in ("start_tls", "read", "write"))]


WAITS = _waits()


class Slow:
    """A server on 127.0.0.1. At ``path`` it sends ``DRIPS[how]``, then one byte every 20 ms, for
    8 s at most: without a bound the recon would END, late and whole, never hang the suite."""

    def __init__(self, path: str, how: str) -> None:
        self.path, self.how, self.asked = path, how, list[str]()
        self.stop, self.late = threading.Event(), threading.Event()
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.origin = f"http{'s' * (how == 'tls')}://127.0.0.1:{self.sock.getsockname()[1]}"
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        with suppress(OSError):
            while True:
                peer, _ = self.sock.accept()
                threading.Thread(target=self._answer, args=(peer,), daemon=True).start()

    def _answer(self, peer: socket.socket) -> None:
        with suppress(OSError), peer:
            while head := peer.recv(65536):
                path = SLOW["favicon"] if self.how == "tls" else head.split()[1].decode("ascii")
                self.asked.append(path)
                if path != self.path:
                    peer.sendall(b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n")
                    continue
                self.late.set()
                sent = DRIPS[self.how]
                peer.sendall(sent)
                for _ in range(400):
                    if self.stop.wait(0.02):
                        return
                    peer.sendall((FULL[len(sent):] or b"\0")[:1])
                    sent += b"."
                if self.how != "tls":
                    peer.sendall(FULL[len(sent):])

    def __call__(self) -> float:
        """The recon's clock: past the cap as soon as the slow path was asked."""
        return 10.0 if self.late.is_set() else 0.0


@pytest.fixture
def slow(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str, str], Slow]]:
    def connect(sock: socket.socket, address: Any) -> None:
        assert address[0] == "127.0.0.1"
        _CONNECT(sock, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(rp, "_REQUEST_SECONDS", -1.6)  # + 2 windows of 1 s = 0.4 s
    servers: list[Slow] = []

    def start(path: str, how: str) -> Slow:
        servers.append(Slow(path, how))
        monkeypatch.setattr(rp, "_monotonic", servers[-1])
        return servers[-1]

    yield start
    for server in servers:
        server.stop.set()
        server.sock.close()


def _native(root: Path, server: Slow, http: HttpClient | None = None, **kw: Any) -> Run:
    """One recon with a REAL client; every phase has something to ask ``server``."""
    url = f"{server.origin}/"
    scope = _scope([url])
    guard = _guard(scope)
    memory = Memory(root / "state")
    http = http or HttpClient(guard)
    page = _hx(url, status_code=302, title="T", header={"location": "/hop1"}) + "\n"
    report = rp.run_recon_pipeline(
        scope=scope, guard=guard, ctx=_ctx(root), memory=memory, http=http,
        runner=Scripted(httpx=[page], katana={url: f"{server.origin}{SCRIPT}\n"}),
        views_dir=root / "ws", max_seconds=0.1, **kw)
    return Run(root, root / "ws", memory, guard, Clock(), [], report, [])


@pytest.mark.parametrize(("phase", "how"), [
    *((phase, how) for phase in SLOW for how in ("status", "headers", "body")),
    ("favicon", "tls")])
def test_i1025_a_dripping_answer_is_abandoned_and_said(
        phase: str, how: str, tmp_path: Path, slow: Any) -> None:
    server = slow(SLOW[phase], how)
    threads = {t for t in threading.enumerate() if t.daemon is False}
    started = time.monotonic()
    run = _native(tmp_path, server)
    assert time.monotonic() - started < 6  # 8 s of drip, 0.4 s allowed
    assert server.asked[-1] == SLOW[phase]  # CONTROL, and nothing after it
    assert run.report.truncated and next(iter(run.missed())) == phase
    assert run.missed()[phase] == ["127.0.0.1"]
    assert f"not reached = {phase}: 1 host(s) (127.0.0.1)" in run.last()
    if phase != "favicon":
        assert GONE in run.note(phase)
    assert sum(GONE in s.note for s in run.report.steps) == (phase != "favicon")
    assert "## Truncated at the recon time cap" in run.md and run.memory.endpoints()
    assert run.verdicts()["127.0.0.1"].startswith("unknown")
    (asset,) = run.doc["assets"]
    assert asset["evidence"]["partial"] is True and "not_asked" not in run.doc  # httpx asked it
    # nothing is left behind
    assert _waits() == WAITS
    assert {t for t in threading.enumerate() if t.daemon is False} == threads


def test_i1025_what_is_said_of_the_abandoned_request(tmp_path: Path, slow: Any) -> None:
    run = _native(tmp_path / "f", slow("/favicon.ico", "body"))
    probes = run.probes()
    assert [(p["path"], p["status"]) for p in probes] == [("/favicon.ico", None)]  # sent, no answer
    run = _native(tmp_path / "h", slow("/hop1", "body"))
    assert "; 1 hop request(s)" + GONE in run.note("redirects")
    run = _native(tmp_path / "s", slow(SPEC_PATH, "headers"))
    assert run.note("openapi") == (
        "0 spec(s) from 1 origin(s), 0 operation(s), 0 templated unmatched; not sent (recon time "
        "cap): up to 6 request(s)" + GONE + " [oos: 0 dropped]")
    run = _native(tmp_path / "j", slow(SCRIPT, "status"))
    assert run.note("js-extract").endswith(GONE + " [oos: 0 dropped]")
    assert "not sent" not in run.note("js-extract")
    assert list(run.missed()) == ["js-extract"]  # the very last thing to do: truncated all the same


class Journal:
    """A request journal that only remembers."""

    def __init__(self) -> None:
        self.done: list[tuple[Any, ...]] = []

    def before_send(self, **_: Any) -> int:
        return 7

    def after_send(self, seq: int, *, status: int | None, error: str | None,
                   elapsed_ms: int) -> None:
        self.done.append((seq, status, error))

    def __getattr__(self, name: str) -> Any:
        return lambda **_: 7


def test_i1025_the_client_survives_an_abandoned_request(tmp_path: Path, slow: Any) -> None:
    server = slow("/favicon.ico", "body")
    guard = _guard(_scope([f"{server.origin}/"]))
    guard.audit = cast(Any, Journal())
    http = HttpClient(guard)
    _native(tmp_path, server, http)
    assert cast(Any, guard.audit).done == [(7, None, "ReadTimeout")]
    assert http.sent_count == 1 and http.availability_signals == ()
    for _ in range(3):  # the shared client of the MCP server goes on
        assert http.get(f"{server.origin}/ok", "ACTIVE_SCANNING").status == 404
    assert http.sent_count == 4
    http.close()


def test_i1025_a_slow_answer_within_its_time_is_kept(tmp_path: Path, slow: Any,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rp, "_REQUEST_SECONDS", 28.0)
    monkeypatch.setattr(sys.modules[__name__], "FULL", FULL[:-385])  # 5 bytes left to drip
    monkeypatch.setitem(DRIPS, "body", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
    run = _native(tmp_path, slow(SCRIPT, "body"))
    assert not run.report.truncated and "truncated" not in run.doc  # last, late, but whole
    assert run.note("js-extract").startswith("1 of 1 JS file(s) parsed")


class Plain:
    """A client that is not httpx: what surrounds the transport."""

    def __init__(self, act: Callable[[], Any]) -> None:
        self.act = act

    def get(self, *_: Any) -> Any:
        return self.act()


def _bounded(act: Callable[[], Any], cap: float | None = 0.05) -> tuple[Any, Any]:
    timer = rp._TimeCap(cap, (0.02 - rp._REQUEST_SECONDS) / 2)  # 50 ms in all
    timer.enter("favicon")
    return timer, rp._ProbeLog(cast(Any, Plain(act)), time_cap=timer)


def test_i1025_only_the_transport_is_cut() -> None:
    """Neither the wait for the rate, nor the guard, nor the journal."""
    timer, log = _bounded(lambda: time.sleep(0.3) or "answer")
    assert log.get("https://a.ex.com/", "ACTIVE_SCANNING") == "answer"
    assert timer.missed == {} and timer.abandoned is None


@pytest.mark.parametrize("late", [0.0, 0.1])
@pytest.mark.parametrize("error", [Halt("KILL_SWITCH", "x"), KeyboardInterrupt(), ValueError("x"),
                                   httpx.ConnectError("x")])
def test_i1025_every_other_end_is_untouched(error: BaseException, late: float) -> None:
    def act() -> None:
        time.sleep(late)
        raise error
    timer, log = _bounded(act)
    with pytest.raises(type(error)) as caught:
        log.get("https://a.ex.com/", "ACTIVE_SCANNING")
    assert caught.value is error and timer.missed == {} and _waits() == WAITS


def test_i1025_a_plain_timeout_before_the_bound_is_not_an_abandon(
        monkeypatch: pytest.MonkeyPatch) -> None:
    hands = Hands(monkeypatch)

    def act() -> None:
        hands.now = 899.9
        raise httpx.ReadTimeout("x")
    timer, log = _bounded(act, 900)
    with pytest.raises(httpx.ReadTimeout):
        log.get("https://a.ex.com/", "ACTIVE_SCANNING")
    assert timer.missed == {} and timer.abandoned is None


def _limits(mp: pytest.MonkeyPatch) -> list[float]:
    """The time each bounded block was given."""
    seen: list[float] = []

    def ends_by(limit: float) -> Any:
        seen.append(limit - time.monotonic())
        return nullcontext()
    mp.setattr(rp, "_ends_by", ends_by)
    return seen


@pytest.mark.parametrize(("cap", "window", "seconds"), [
    (3, 1.0, 32), (3, 10.0, 50), (900, 1.0, 900), (1e300, 1.0, 1e300)])
def test_i1025_the_bound(cap: float, window: float, seconds: float,
                         monkeypatch: pytest.MonkeyPatch) -> None:
    """Never before the cap, nor before 30 s and the longest wait for the rate."""
    monkeypatch.setattr(rp, "_monotonic", lambda: 0.0)
    timer, seen = rp._TimeCap(cap, window), _limits(monkeypatch)
    with timer.bounded("https://a.ex.com/"):
        pass
    assert len(seen) == 1 and seconds - 1 <= seen[0] <= seconds


def test_i1025_the_pipeline_gives_the_window_of_its_limiter(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _limits(monkeypatch)
    run = _play(tmp_path / "r", monkeypatch, 5)
    check, *left = seen
    assert check == float("inf") and len(left) == len(run.gets()) > 0
    assert all(31 < x <= 32 for x in left)


def test_i1025_the_wait_for_the_rate_uses_the_same_time(tmp_path: Path, slow: Any) -> None:
    """Nothing is cut while waiting for the rate; the transport then has nothing left."""
    server = slow("/favicon.ico", "headers")
    http = HttpClient(_guard(_scope([f"{server.origin}/"])))
    timer, log = _bounded(lambda: (time.sleep(0.2), http.get(
        f"{server.origin}/favicon.ico", "ACTIVE_SCANNING")))
    with pytest.raises(RuntimeError, match="request abandoned"):
        log.get(f"{server.origin}/favicon.ico", "ACTIVE_SCANNING")
    assert timer.abandoned == "favicon" and http.sent_count == 1


def test_i1025_without_a_cap_httpcore_is_left_alone(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _limits(monkeypatch)
    assert _play(tmp_path / "r", monkeypatch).gets() and not seen
    assert _play(tmp_path / "c", monkeypatch, 900).gets() and seen  # CONTROL


def test_i1025_a_cap_holds_off_the_main_thread(tmp_path: Path, slow: Any) -> None:
    server, runs = slow("/favicon.ico", "body"), list[Run]()
    thread = threading.Thread(target=lambda: runs.append(_native(tmp_path, server)), daemon=True)
    thread.start()
    thread.join(6)  # 8 s of drip
    assert runs and runs[0].missed()["favicon"] == ["127.0.0.1"]


@pytest.mark.parametrize("name", ["connect_tcp", "read", "write", "start_tls"])
def test_i1025_a_changed_httpcore_is_refused_before_any_launch(
        name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Swallowed later, as the failure of each request, it would make a silent recon."""
    runner = _full_runner()
    with monkeypatch.context() as mp:
        mp.delattr(SyncBackend if name == "connect_tcp" else SyncStream, name)
        with pytest.raises(KeyError, match=name):  # the base class still has the name
            _play(tmp_path / "a", mp, 900, runner=runner)
        assert not runner.calls
        assert _play(tmp_path / "b", mp).gets()  # without a cap nothing depends on it
    monkeypatch.setitem(sys.modules, "httpcore._backends.sync", cast(Any, None))
    with pytest.raises(ImportError):
        rp._TimeCap(900)
    rp._TimeCap(None)


class Hands:
    """``time`` for the pipeline: the hands move only when told."""

    def __init__(self, mp: pytest.MonkeyPatch) -> None:
        self.now, self.reads, self.late = 0.0, 0, 0
        mp.setattr(rp, "time", types.SimpleNamespace(monotonic=self))

    def __call__(self) -> float:
        self.reads += 1
        if self.reads == self.late:
            self.now = 1e9
        return self.now


@pytest.fixture
def pair() -> Iterator[tuple[SyncStream, socket.socket]]:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.settimeout(5)
        yield SyncStream(ours), theirs


def test_i1025_data_always_ready_does_not_escape_the_bound(
        pair: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    (stream, peer), hands = pair, Hands(monkeypatch)
    peer.sendall(b"abc")
    with rp._ends_by(10.0):
        assert stream.read(1, timeout=5) == b"a"
        kept = SyncStream.read
        hands.now = 10.0
        for wait in (lambda: stream.read(1, timeout=5), lambda: stream.write(b"x", timeout=5)):
            with pytest.raises(httpcore.ReadTimeout):
                wait()
    # what a Ctrl-C could leave in place bounds nothing any more
    assert kept is not SyncStream.read and kept(stream, 1, 5) == b"b"
    with rp._ends_by(1e300):  # no timeout asked, a cap very far away; by name, as for SOCKS
        assert stream.read(max_bytes=1) == b"c"
    assert _waits() == WAITS


def test_i1025_every_wait_gets_the_time_left(monkeypatch: pytest.MonkeyPatch) -> None:
    hands, given = Hands(monkeypatch), list[Any]()
    for cls, name in ((SyncStream, "start_tls"), *itertools.product(
            (SyncStream, TLSinTLSStream), ("read", "write"))):
        monkeypatch.setattr(cls, name, lambda *a, name=name, **k: given.append(
            (name, k.get("timeout", a[-1]))))
    stream, inner = SyncStream(cast(Any, None)), object.__new__(TLSinTLSStream)
    with rp._ends_by(20.0):
        for hands.now in (0.0, 15.0):
            stream.read(1, timeout=10)
            stream.write(b"x", 10)
            stream.start_tls(ssl_context=cast(Any, None), server_hostname="h", timeout=10)
        stream.read(1)
        hands.now = 30.0
        stream.start_tls(cast(Any, None), "h", 10)  # httpcore closes the socket on ITS timeout
    assert given == [("read", 10), ("write", 10), ("start_tls", 10), ("read", 5), ("write", 5),
                     ("start_tls", 5), ("read", 5), ("start_tls", 0.001)]
    given.clear()
    with rp._ends_by(35.0):  # TLS in TLS: behind an https:// proxy
        inner.read(1, timeout=10)
        inner.write(b"x", 10)
        hands.now = 35.0
        for wait in (lambda: inner.read(1, timeout=10), lambda: inner.write(b"x", 10)):
            with pytest.raises(httpcore.ReadTimeout):
                wait()
    assert given == [("read", 5), ("write", 5)]


def test_i1025_a_name_with_many_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    hands, given = Hands(monkeypatch), list[Any]()
    fates, others = list[Any](), list[Any]()

    def connect(_self: Any, host: str, port: int, timeout: float, **options: Any) -> Any:
        given.append((host, port, timeout))
        others.append(options)
        hands.now += timeout
        fate = fates.pop(0) if fates else httpcore.ConnectTimeout("x")
        if isinstance(fate, Exception):
            raise fate
        return fate
    monkeypatch.setattr(SyncBackend, "connect_tcp", connect)
    monkeypatch.setattr(socket, "getaddrinfo", lambda _host, port, type: [
        (10 if n == 2 else 2, type, 6, "", (f"192.0.2.{n}", port)) for n in range(1, 6)])
    with rp._ends_by(25.0), pytest.raises(httpcore.ConnectTimeout):
        SyncBackend().connect_tcp(host="a.ex.com", port=443, timeout=10)
    assert given == [("192.0.2.1", 443, 10), ("192.0.2.2", 443, 10), ("192.0.2.3", 443, 5)]
    hands.now, fates[:] = 0.0, [httpcore.ConnectError("refused"), "stream"]
    with rp._ends_by(25.0):
        assert SyncBackend().connect_tcp(host="a.ex.com", port=443, timeout=10,
                                         socket_options=[]) == "stream"
    assert others[-1] == {"socket_options": []}
    # refused until the limit: cut while an address is left, an ordinary refusal after the last one
    for limit, end in ((25.0, httpcore.ConnectTimeout), (45.0, httpcore.ConnectError)):
        hands.now, fates[:] = 0.0, [httpcore.ConnectError("refused") for _ in range(5)]
        with rp._ends_by(limit), pytest.raises(end):
            SyncBackend().connect_tcp(host="a.ex.com", port=443, timeout=10)
        assert hands.now == limit
    fates.clear()
    hands.now = 0.0
    given.clear()
    with rp._ends_by(900.0), pytest.raises(httpcore.ConnectTimeout):  # far bound: as without
        SyncBackend().connect_tcp(host="a.ex.com", port=443, timeout=10)
    assert [t for *_, t in given] == [10] * 5

    def unknown(*_: Any, **__: Any) -> Any:
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", unknown)
    with rp._ends_by(25.0), pytest.raises(httpcore.ConnectError, match="not known"):
        SyncBackend().connect_tcp(host="a.ex.com", port=443, timeout=10)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: [])
    with rp._ends_by(25.0), pytest.raises(httpcore.ConnectError, match="no address"):
        SyncBackend().connect_tcp(host="a.ex.com", port=443, timeout=10)


def test_i1025_the_last_request_of_all_refused_at_the_limit(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every request is refused by two addresses; the time ends during the very last request."""
    hands, tries, last = Hands(monkeypatch), list[int](), 0

    def refuse(*_: Any, **__: Any) -> Any:
        tries.append(1)
        if len(tries) == last:
            hands.now = 1e9
        raise httpcore.ConnectError("refused")
    monkeypatch.setattr(SyncBackend, "connect_tcp", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", lambda _host, port, type: [
        (2, type, 6, "", (f"192.0.2.{n}", port)) for n in (1, 2)])
    server = cast(Any, types.SimpleNamespace(origin="http://127.0.0.1:9"))
    whole = _native(tmp_path / "whole", server)
    assert not whole.report.truncated and len(tries) >= 6  # CONTROL
    last = len(tries) - 1  # one address of the last request is left untried
    tries.clear()
    run = _native(tmp_path / "cut", server)
    assert run.report.truncated and run.missed() == {"js-extract": ["127.0.0.1"]}
    assert GONE in run.note("js-extract") and "## Truncated at the recon time cap" in run.md
    last += 1  # its last address answered: nothing is missing
    tries.clear()
    hands.now = 0.0
    run = _native(tmp_path / "tried", server)
    assert hands.now == 1e9 and len(tries) == last  # CONTROL
    assert not run.report.truncated and "truncated" not in run.doc


def test_i1025_a_stall_between_two_clock_reads_never_gives_two_abandons(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The limit is never before the cap: past it nothing more is sent."""
    hands, stall, limits = Hands(monkeypatch), [0.0], list[float]()

    def read() -> float:
        now = hands.now
        hands.now += stall[0]  # the process sleeps after each look at the clock
        return now

    def act() -> None:
        stall[0], hands.now = 0.0, limits[-1]  # the answer drips until the limit
        raise httpx.ReadTimeout("x")
    timer, log = _bounded(act, 10)
    monkeypatch.setattr(rp, "time", types.SimpleNamespace(monotonic=read))
    monkeypatch.setattr(rp, "_ends_by", lambda limit: (limits.append(limit), nullcontext())[1])
    stall[0] = 1.0
    with pytest.raises(RuntimeError, match="request abandoned"):
        log.get("https://a.ex.com/", "ACTIVE_SCANNING")
    with pytest.raises(RuntimeError, match="request not sent"):
        log.get("https://b.ex.com/", "ACTIVE_SCANNING")
    assert limits == [11.0]  # cap at 10, one stall
    assert timer.missed == {"favicon": ["a.ex.com", "b.ex.com"]} and timer.count() == 1


def _still_sound(http: HttpClient, server: Slow) -> None:
    """The next request and ``close()`` both come back."""
    done: list[Any] = []

    def go() -> None:
        done.append(http.get(f"{server.origin}/ok", "ACTIVE_SCANNING").status)
        http.close()
        done.append("closed")
    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    thread.join(10)
    assert done == [404, "closed"]


@pytest.mark.parametrize("warm", [False, True])
def test_i1025_the_client_is_sound_wherever_the_time_ends(
        warm: bool, slow: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The time ends at the n-th look at the clock, for every n of one request."""
    server, ended = slow("/none", "body"), 0
    for n in itertools.count(1):
        http = HttpClient(_guard(_scope([f"{server.origin}/"])))
        if warm:
            http.get(f"{server.origin}/warm", "ACTIVE_SCANNING")
        with monkeypatch.context() as mp:
            hands = Hands(mp)
            hands.late = n
            try:
                with rp._ends_by(1e6):
                    http.get(f"{server.origin}/x", "ACTIVE_SCANNING")
            except httpx.TimeoutException:
                ended += 1
            whole = hands.reads < n
        _still_sound(http, server)
        if whole:
            break
    assert ended >= 3  # CONTROL: the write, then the reads


@pytest.mark.parametrize("n", [1, 2, 3])
def test_i1025_the_time_ends_while_the_pool_is_locked(n: int, slow: Any,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    server = slow("/favicon.ico", "body")
    http, locks = HttpClient(_guard(_scope([f"{server.origin}/"]))), list[int]()

    def enter(self: ThreadLock) -> ThreadLock:
        assert self._lock.acquire(timeout=5), "the lock was left held"  # red, never stuck
        locks.append(1)
        if len(locks) == n:
            time.sleep(0.3)  # past the 50 ms allowed, the lock held
        return self
    monkeypatch.setattr(ThreadLock, "__enter__", enter)
    timer, log = _bounded(lambda: http.get(f"{server.origin}/favicon.ico", "ACTIVE_SCANNING"))
    with pytest.raises(RuntimeError, match="request abandoned"):
        log.get(f"{server.origin}/favicon.ico", "ACTIVE_SCANNING")
    assert len(locks) >= n and timer.abandoned == "favicon"
    _still_sound(http, server)


def test_i1025_a_ctrl_c_is_never_replaced(slow: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The time ends while httpx cleans up after it."""
    server, closed = slow("/favicon.ico", "body"), list[int]()
    http, close = HttpClient(_guard(_scope([f"{server.origin}/"]))), HTTP11Connection.close

    def ctrl_c(*_: Any, **__: Any) -> Any:
        raise KeyboardInterrupt

    def slowly(self: HTTP11Connection) -> None:
        closed.append(1)
        time.sleep(0.3)
        close(self)
    timer, log = _bounded(lambda: http.get(f"{server.origin}/favicon.ico", "ACTIVE_SCANNING"))
    with monkeypatch.context() as mp:
        mp.setattr(SyncStream, "read", ctrl_c)
        mp.setattr(HTTP11Connection, "close", slowly)
        with pytest.raises(KeyboardInterrupt):
            log.get(f"{server.origin}/favicon.ico", "ACTIVE_SCANNING")
    assert closed and timer.missed == {} and _waits() == WAITS
    _still_sound(http, server)


# === I1023 the perimeter ======================================================================

def _head() -> str | None:
    """The commit that ADDED this file; None before it (the working tree is then read)."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", NEW_TEST)
    assert out is not None and out.returncode == 0
    commits = out.stdout.decode("ascii").split()
    return commits[-1] if commits else None


def _now(rel: str) -> str:
    head = _head()
    return (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)


# file -> (AMENDED, ADDED definitions, new imports): the PLAN §BH38.7 table
SOURCES: dict[str, tuple[set[str], set[str], list[str]]] = {
    CONFIG_PY: (set(), {"RECON_MAX_SECONDS_ENV_PATH", "RECON_MAX_SECONDS_ENV_REASON",
                        "ReconMaxSecondsEnvError", "recon_max_seconds"}, []),
    CLI_PY: ({"cmd_recon", "_campaign_env"}, set(), []),
    RUNTIME: ({"McpRuntime"}, set(), []),
    EXTERNAL: ({"run_httpx"}, {"HTTPX_UNREACHED_NOTE"}, []),
    PIPELINE: ({"ReconReport", "_OutputTap", "_ProbeLog", "_md_triage", "_triage",
                "render_recon_md", "run_recon_pipeline"}, {
        "TIME_CAP_STEP_TOOL", "TIME_CAP_NOTE", "TIME_CAP_SKIPPED", "TIME_CAP_REQUESTS",
        "TIME_CAP_ABANDONED", "_REQUEST_SECONDS", "_MD_TRIAGE_NOT_REACHED",
        "_ends_by",
        "_MAX_NOTE_HOSTS", "_MD_TRUNCATED_TITLE", "_MD_TRUNCATED_LEGEND", "_NOT_REACHED", "_some",
        "_PASSIVE_PHASES", "_allows_label", "_not_asked",
        "_TimeCap", "_host_label", "_unasked", "_md_truncated", "_merge_truncated"},
        ["bughunter.tools.recon.external._launch_refused", "collections.abc.Iterator",
         "contextlib.contextmanager", "dataclasses.replace", "socket", "typing.Any", "httpx",
         "httpcore", "httpcore._backends.sync.SyncBackend", "httpcore._backends.sync.SyncStream",
         "httpcore._backends.sync.TLSinTLSStream"]),
}
TESTS = {"tests/test_availability_breaker.py", "tests/test_campaign_recon_parity.py",
         "tests/test_escalation_availability.py", "tests/test_hunter_toolbelt.py"}


def test_i1023_the_changed_files_are_the_declared_set() -> None:
    _need()
    head = _head()
    changed = _names("diff", "--name-only", "--no-renames", BASE, *([head] if head else []))
    if head is None:
        changed |= _untracked("src", "tests")
    assert changed - {"PLAN.md"} == {*SOURCES, *TESTS, "README.md", NEW_TEST}


@pytest.mark.parametrize("rel", list(SOURCES))
def test_i1023_the_sources_change_by_the_declared_definitions(rel: str) -> None:
    _need()
    amended, added, imports = SOURCES[rel]
    old, new = ast.parse(_show(rel, BASE)), ast.parse(_now(rel))
    was, now = _definitions(old.body), _definitions(new.body)
    assert set(now) - set(was) == added
    assert [k for k in now if k not in added] == list(was)  # nothing removed nor reordered
    assert _changed(was, now) == amended
    assert _imports(new) == sorted(_imports(old) + imports)


def test_i1023_the_mcp_runtime_gains_one_line() -> None:
    _need()
    line = "            max_seconds=config.recon_max_seconds(),\n"
    now = _now(RUNTIME)
    assert now.count(line) == 1 and now.replace(line, "") == _show(RUNTIME, BASE)


def test_i1023_the_readme_gains_one_paragraph() -> None:
    _need()
    now = _now("README.md")
    start = now.index("**Time cap (off by default).**")
    end = now.index("Every step's output is re-filtered", start)
    assert "\n\n" not in now[start:end].removesuffix("\n\n")
    assert now[:start] + now[end:] == _show("README.md", BASE)
