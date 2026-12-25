"""BH52 gate: katana sends ``Accept: */*`` by default, and an ``Accept`` the operator declares
is kept as it is, never overwritten nor doubled (PLAN « Incrément BH52 », I839–I845).

HL1 fixed the httpx probe only: a host that drops a request without an ``Accept`` header was
detected, then its katana crawl came back empty. katana keeps the LAST ``-H Accept`` it is
given (PLAN §BH52.1, measured on the real binary), so the header is added at the END of the
argv and only when the operator declares none (the :func:`_httpx_accept_args` rule of HL1).

The fake web below MODELS that server: a ``picky`` host answers katana only when its argv
carries an Accept header, else its root alone, in 406. It proves nothing about the real
binary (PLAN §BH52.1 holds that measure, hyp. 1054). Fake hosts only (``*.test``), fake
runners and a MockTransport: no network, no real binary, no model.
"""

from __future__ import annotations

import ast
import copy
import json
import os
import socket
import subprocess
import sys
import types
from collections.abc import Mapping, Sequence
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bughunter.memory import Memory
from bughunter.orchestrator import recon_pipeline
from bughunter.orchestrator.recon_pipeline import ReconReport, run_recon_pipeline
from bughunter.security import Scope, ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.recon.external import (
    HTTPX_ACCEPT,
    CommandResult,
    ReconIdentity,
    ReconStep,
    nuclei_argv,
    run_ffuf,
    run_httpx,
    run_katana,
)
from test_recon_httpx_accept import (
    Launch,
    Server,
    Web,
    _auto_calibrated,
    _definition_hashes,
    _header_values,
    _imports,
)
from test_recon_isolation import NEVER
from test_recon_orchestration import Icons, _ctx, _scope

REPO = Path(__file__).resolve().parent.parent
BASE = "b1f76c6"  # the BH52 base (PLAN v1.92)
# BH61 (PLAN §BH61.6): this perimeter guard diffed the WORKING TREE, so any stacked tranche
# tripped it. Re-pinned to BASE..BH52_HEAD (BH52's delivered, immutable delta) — the habitual
# cross-tranche re-pin (as HF1 did for GUIDE1's test_i824, BH52 for VA1's test_i838).
BH52_HEAD = "1dbd9d8"
BH68_BASE = "1fb6a16"  # BH68 (PLAN §BH68.7): the later committed bound of the I845 test touches
EXTERNAL = "src/bughunter/tools/recon/external.py"
NEW_TEST = "tests/test_recon_katana_accept.py"
GOLDEN = "tests/golden/burp_off.json"
ACCEPT_ARGS = ["-H", "Accept: */*"]  # spelled out, never derived from the code
RESEARCHER = ("X-Test-Researcher", "alice")
ROOT = "https://h.test/"
LINKED = "https://h.test/linked"


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a BH52 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# === the fake web: httpx from HL1, plus a katana that depends on the argv =====================

def _record(endpoint: str, status: int, source: str | None = None) -> str:
    """One katana jsonl line, in the real record shape (cf. ``test_recon_katana_jsonl``)."""
    request: dict[str, object] = {"method": "GET", "endpoint": endpoint}
    if source is not None:
        request.update({"tag": "a", "attribute": "href", "source": source})
    return json.dumps({"timestamp": "2026-12-21T00:00:00Z", "request": request,
                       "response": {"status_code": status}})


class CrawlWeb(Web):
    """:class:`Web` (HL1) whose katana crawls ``-u``: a known host gives its root and its
    ``/linked`` page, but a ``picky`` one without an Accept ``-H`` gives its root alone, 406."""

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        if argv[0] != "katana":
            return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
        self.launches.append(Launch(list(argv), stdin))
        url = argv[argv.index("-u") + 1]
        parts = urlsplit(url)
        server = self.servers.get(parts.netloc)
        out = ""
        if server is not None:
            if server.picky and not _header_values(argv, "Accept"):
                out = _record(url, 406) + "\n"
            else:
                linked = f"{parts.scheme}://{parts.netloc}/linked"
                out = _record(url, 200) + "\n" + _record(linked, 200, source=url) + "\n"
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


class Spy:
    """Every tool prints nothing; every argv is kept."""

    def __init__(self) -> None:
        self.argvs: list[list[str]] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.argvs.append(list(argv))
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


def _guard(headers: Sequence[tuple[str, str]] = (RESEARCHER,), rps: int = 7,
           assets: Sequence[str] = ("h.test",)) -> ScopeGuard:
    return ScopeGuard(_scope(list(assets)).assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=rps, required_headers=list(headers)))


# === git helpers (base runs, I845) ============================================================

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


@cache
def _show(rel: str) -> str:
    shown = _git("show", f"{BASE}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _delivered(rel: str) -> str:
    """``rel`` as BH52 delivered it: its committed delta, never the working tree."""
    shown = _git("show", f"{BH52_HEAD}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _base_external(monkeypatch: pytest.MonkeyPatch) -> Any:
    """``external.py`` of b1f76c6 executed in a THROWAWAY module (the MH1 / HL1 pattern)."""
    _need_base()
    package = "bughunter.tools.recon"
    name = f"{package}._bh52_base_external"
    module = types.ModuleType(name)
    module.__package__ = package
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(EXTERNAL), name, "exec"), module.__dict__)
    return module


def _katana_argv(module: Any, root: Path, headers: Sequence[tuple[str, str]], *,
                 jsluice: bool = False, rps: int = 7, depth: int = 2) -> list[str]:
    """The argv ``module.run_katana`` launches for ``ROOT`` under that identity."""
    identity = module.ReconIdentity(user_agent="bh/1.0", rate_per_second=rps,
                                    extra_headers=list(headers))
    spy = Spy()
    module.run_katana(spy, _guard(headers, rps), _ctx(root), ROOT, identity, depth=depth,
                      env={}, jsluice=jsluice)
    (argv,) = spy.argvs
    return argv


_NOW = types.SimpleNamespace(ReconIdentity=ReconIdentity, run_katana=run_katana,
                             run_httpx=run_httpx, run_ffuf=run_ffuf, nuclei_argv=nuclei_argv)


# === I839 the tranche invariant ===============================================================

@pytest.mark.parametrize("jsluice", [False, True])
def test_i839_katana_sends_the_accept_by_default_last(tmp_path: Path, jsluice: bool) -> None:
    argv = _katana_argv(_NOW, tmp_path, [RESEARCHER], jsluice=jsluice)
    assert _header_values(argv, "Accept") == ["*/*"]
    assert argv[-2:] == ACCEPT_ARGS
    assert HTTPX_ACCEPT == "Accept: */*"


@pytest.mark.parametrize("value", ["text/html", "application/json", "*/*"])
@pytest.mark.parametrize("jsluice", [False, True])
def test_i839_a_declared_accept_is_the_only_one_sent(tmp_path: Path, jsluice: bool,
                                                     value: str) -> None:
    argv = _katana_argv(_NOW, tmp_path, [RESEARCHER, ("Accept", value)], jsluice=jsluice)
    assert _header_values(argv, "Accept") == [value]


# === I840 the default argv ====================================================================

def _literal(*, jsluice: bool, rps: int, depth: int, extra: Sequence[str]) -> list[str]:
    return ["katana", "-duc", "-fs", "fqdn", "-dr", "-silent", "-jc", "-fx", "-j", "-or", "-ob",
            *(["-jsl"] if jsluice else []), "-u", ROOT, "-depth", str(depth),
            "-rate-limit", str(rps), "-H", "User-Agent: bh/1.0", *extra, *ACCEPT_ARGS]


@pytest.mark.parametrize("depth", [2, 3])
@pytest.mark.parametrize("rps", [7, 100])
@pytest.mark.parametrize("headers", [(), (RESEARCHER,)], ids=["no-extra", "researcher"])
@pytest.mark.parametrize("jsluice", [False, True])
def test_i840_default_argv_is_the_base_one_plus_the_accept_at_the_end(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, jsluice: bool,
        headers: Sequence[tuple[str, str]], rps: int, depth: int) -> None:
    base = _base_external(monkeypatch)
    argv = _katana_argv(_NOW, tmp_path / "new", headers, jsluice=jsluice, rps=rps, depth=depth)
    old = _katana_argv(base, tmp_path / "old", headers, jsluice=jsluice, rps=rps, depth=depth)
    assert argv == [*old, *ACCEPT_ARGS]
    extra = [x for name, value in headers for x in ("-H", f"{name}: {value}")]
    assert argv == _literal(jsluice=jsluice, rps=rps, depth=depth, extra=extra)
    assert argv.count("Accept: */*") == 1
    assert _header_values(argv, "User-Agent") == ["bh/1.0"]
    assert not {"-retries", "-fr", *NEVER["katana"].split()} & set(argv)


@pytest.mark.parametrize("name", ["Accept-Language", "accept-encoding", "X-Accept"])
def test_i840_a_neighbour_header_does_not_suppress_the_accept(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    base = _base_external(monkeypatch)
    headers = [RESEARCHER, (name, "fr")]
    argv = _katana_argv(_NOW, tmp_path / "new", headers)
    assert argv == [*_katana_argv(base, tmp_path / "old", headers), *ACCEPT_ARGS]
    assert _header_values(argv, "Accept") == ["*/*"]
    assert _header_values(argv, name) == ["fr"]


# === I841 the declared Accept is respected, byte for byte =====================================

@pytest.mark.parametrize("first", [True, False], ids=["first", "last"])
@pytest.mark.parametrize("value", ["text/html", "application/json", "*/*"])
@pytest.mark.parametrize("name", ["Accept", "accept", "ACCEPT", "aCcEpT"])
@pytest.mark.parametrize("jsluice", [False, True])
def test_i841_a_declared_accept_leaves_the_base_argv_byte_identical(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, jsluice: bool, name: str, value: str,
        first: bool) -> None:
    base = _base_external(monkeypatch)
    declared = (name, value)
    headers = [declared, RESEARCHER] if first else [RESEARCHER, declared]
    argv = _katana_argv(_NOW, tmp_path / "new", headers, jsluice=jsluice)
    old = _katana_argv(base, tmp_path / "old", headers, jsluice=jsluice)
    assert len(argv) == len(old)
    assert all(a == b for a, b in zip(argv, old, strict=True))
    assert _header_values(argv, "Accept") == [value]
    assert argv.count("Accept: */*") == (1 if f"{name}: {value}" == "Accept: */*" else 0)


# === I842 a picky server is crawled ===========================================================

def test_i842_a_picky_server_is_crawled_and_the_base_crawl_is_empty(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_external(monkeypatch)
    guard = _guard()
    steps: dict[str, ReconStep] = {}
    for label, module in (("new", _NOW), ("old", base)):
        web = CrawlWeb({"h.test": Server(picky=True)})
        steps[label] = module.run_katana(web, guard, _ctx(tmp_path / label), ROOT,
                                         module.ReconIdentity.from_guard(guard), env={})
    assert LINKED in steps["new"].urls
    assert LINKED in [e["url"] for e in steps["new"].endpoints]
    # CONTROL, never vacuous: the base katana did run, and got the bare 406 root only
    assert steps["old"].ran is True and steps["old"].urls == [ROOT]
    assert LINKED not in [e["url"] for e in steps["old"].endpoints]


def test_i842_a_lenient_server_is_crawled_the_same_way_before_and_after(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_external(monkeypatch)
    guard = _guard()
    urls = [module.run_katana(CrawlWeb({"h.test": Server()}), guard, _ctx(tmp_path / label),
                              ROOT, module.ReconIdentity.from_guard(guard), env={}).urls
            for label, module in (("new", _NOW), ("old", base))]
    assert urls == [[ROOT, LINKED]] * 2


def _pipeline(root: Path, web: Web, assets: Sequence[str],
              headers: Sequence[tuple[str, str]] = (RESEARCHER,)) -> tuple[ReconReport, Memory]:
    root.mkdir(parents=True, exist_ok=True)
    scope: Scope = _scope(list(assets))
    guard = ScopeGuard(scope.assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=7, required_headers=list(headers)))
    # the production pacing is not under test: the mock client gets its own fast policy
    fast = ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="bh/1.0",
                                                    requests_per_second=1000))
    memory = Memory(root / "state")
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_ctx(root), memory=memory,
                                runner=web, http=Icons().client(fast), views_dir=root / "views")
    return report, memory


def _katana_urls(report: ReconReport) -> list[str]:
    return [u for s in report.steps if s.tool == "katana" for u in s.urls]


def test_i842_pipeline_a_host_that_needs_an_accept_is_live_and_crawled(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    web = CrawlWeb({"h.test": Server(picky=True)})
    report, memory = _pipeline(tmp_path / "new", web, ["h.test"])
    (httpx_step,) = [s for s in report.steps if s.tool == "httpx"]
    assert httpx_step.hosts == ["h.test"]  # HL1: detected
    assert web.crawled() == [ROOT]  # a katana -u target
    assert LINKED in _katana_urls(report)  # BH52: its linked surface is recovered
    assert LINKED in {e.url for e in memory.endpoints()}
    # CONTROL: the same pipeline with the b1f76c6 katana is the half-fix (live, crawl empty)
    base = _base_external(monkeypatch)
    monkeypatch.setattr(recon_pipeline, "run_katana", base.run_katana)
    control = CrawlWeb({"h.test": Server(picky=True)})
    old_report, old_memory = _pipeline(tmp_path / "old", control, ["h.test"])
    assert control.crawled() == [ROOT]
    assert [s.hosts for s in old_report.steps if s.tool == "httpx"] == [["h.test"]]
    assert LINKED not in _katana_urls(old_report)
    assert LINKED not in {e.url for e in old_memory.endpoints()}


# === I843 every crawl target ==================================================================

def _many() -> CrawlWeb:
    """Three live 200 hosts and a same-origin 302 (an RF1 crawl seed), all picky."""
    servers = {f"{h}.h.test": Server(picky=True) for h in "abc"}
    servers["d.h.test"] = Server(302, "/login", picky=True)
    return CrawlWeb(servers, subdomains=sorted(servers))


def test_i843_every_katana_launch_carries_the_accept_last(tmp_path: Path) -> None:
    web = _many()
    report, memory = _pipeline(tmp_path, web, ["*.h.test"])
    hosts = [f"{h}.h.test" for h in "abcd"]
    assert sorted(web.crawled()) == sorted([*(f"https://{h}/" for h in hosts),
                                            "https://d.h.test/login"])  # the RF1 seed
    for argv in web.argvs("katana"):
        assert argv[-2:] == ACCEPT_ARGS, argv
        assert _header_values(argv, "Accept") == ["*/*"], argv
    assert {f"https://{h}/linked" for h in hosts} <= {e.url for e in memory.endpoints()}
    assert web.argvs("httpx") and all(
        _header_values(a, "Accept") == ["*/*"] for a in web.argvs("httpx"))


def test_i843_a_declared_accept_is_the_only_one_of_every_launch(tmp_path: Path) -> None:
    web = _many()
    _pipeline(tmp_path, web, ["*.h.test"], [RESEARCHER, ("accept", "text/html")])
    assert "https://d.h.test/login" in web.crawled()
    assert len(web.argvs("katana")) == 5 and web.argvs("httpx")
    for argv in [*web.argvs("katana"), *web.argvs("httpx")]:
        assert _header_values(argv, "Accept") == ["text/html"], argv
        assert "Accept: */*" not in argv, argv


# === I844 the other tools are unchanged =======================================================

def _others(module: Any, root: Path,
            headers: Sequence[tuple[str, str]]) -> dict[str, list[list[str]]]:
    guard = _guard(headers)
    identity = module.ReconIdentity.from_guard(guard)
    out: dict[str, list[list[str]]] = {}
    for tool, call in (
            ("httpx", lambda s: module.run_httpx(s, guard, _ctx(root), ["h.test"], identity,
                                                 env={})),
            ("ffuf", lambda s: module.run_ffuf(s, guard, _ctx(root), ROOT, identity, ["admin"],
                                               env={}))):
        spy = Spy()
        call(spy)
        out[tool] = spy.argvs
    out["nuclei"] = [module.nuclei_argv("/templates", identity, "low")]
    out["header_args"] = [identity.header_args()]
    return out


@pytest.mark.parametrize("headers", [(RESEARCHER,), (RESEARCHER, ("Accept", "text/html"))],
                         ids=["no-accept", "declared-accept"])
def test_i844_httpx_ffuf_nuclei_argv_are_the_base_ones(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        headers: Sequence[tuple[str, str]]) -> None:
    base = _base_external(monkeypatch)
    now = _others(_NOW, tmp_path / "new", headers)
    old = _others(base, tmp_path / "old", headers)
    declared = len(headers) > 1
    # BH60 (PLAN §BH60.6): ffuf == b1f76c6 + the Accept, last, unless one is declared; the
    # others are still the b1f76c6 ones
    # BH70 (PLAN §BH70.6): + -ac, declared Accept or not
    old_ffuf = _auto_calibrated(*old["ffuf"])
    assert now == {**old, "ffuf": [old_ffuf if declared else [*old_ffuf, *ACCEPT_ARGS]]}
    for tool in ("httpx", "ffuf"):
        assert [_header_values(a, "Accept") for a in now[tool]] == [
            ["text/html"] if declared else ["*/*"]], tool
    for tool in ("nuclei", "header_args"):
        (argv,) = now[tool]
        assert _header_values(argv, "Accept") == (["text/html"] if declared else []), tool
        assert "Accept: */*" not in argv, tool


def _top_level_segments(source: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        out.update(dict.fromkeys(names, segment))
    return out


def test_i844_the_shared_definitions_are_the_base_ones() -> None:
    _need_base()
    base = _top_level_segments(_show(EXTERNAL))
    # BH60 (PLAN §BH60.6): the BH52 delta is read as committed; I957 guards the later one
    now = _top_level_segments(_delivered(EXTERNAL))
    for name in ("HTTPX_ACCEPT", "_httpx_accept_args", "run_httpx", "ReconIdentity",
                 "run_ffuf", "nuclei_argv", "parse_katana_output"):
        assert now[name] == base[name], name
    assert list(now).index("_httpx_accept_args") < list(now).index("run_katana")


# === I845 perimeter (git; skipped without b1f76c6) ============================================

# per touched test file: (AMENDED definitions, ADDED definitions) — the PLAN §BH52.6 table
TEST_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "tests/test_recon_isolation.py": (frozenset({"_expected_argv"}), frozenset()),
    "tests/test_recon_katana_jsonl.py": (frozenset({
        "test_argv_default_has_param_flags_and_no_jsluice", "test_argv_jsluice_opt_in"}),
        frozenset()),
    "tests/test_recon_httpx_accept.py": (frozenset({
        "test_i769_the_shared_headers_and_the_other_tools_get_no_accept",
        "test_i769_the_other_tools_argv_is_the_c8dc52d_one"}), frozenset()),
    "tests/test_verifier_attribution.py": (
        frozenset({"test_i838_only_the_three_declared_source_files_changed"}),
        frozenset({"VA1_HEAD"})),
    "tests/test_hunter_toolbelt.py": (frozenset({
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}), frozenset()),
}
MARK = "BH52 (PLAN §BH52.6)"
INTACT = ("tests/fixtures", "tests/conftest.py", "packaging", "README.md", ".claude", "models",
          "src/bughunter/models")


def _names(*argv: str) -> set[str]:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return {ln for ln in out.stdout.decode("utf-8").splitlines() if ln.strip()}


def _untracked(*paths: str) -> set[str]:
    return _names("ls-files", "--others", "--exclude-standard", "--", *paths)


def test_i845_the_changed_files_are_the_declared_set() -> None:
    _need_base()
    changed = _names("diff", "--name-only", BASE, BH52_HEAD)  # BH61: committed range, not worktree
    allowed = {"PLAN.md", EXTERNAL, NEW_TEST, GOLDEN, *TEST_TOUCHES}
    assert changed <= allowed, changed - allowed
    assert {EXTERNAL, NEW_TEST} <= changed  # never stale
    assert {p for p in changed if p.startswith("src/")} == {EXTERNAL}
    assert _untracked("src", "tests") <= {NEW_TEST}
    assert _names("diff", "--name-only", BASE, BH52_HEAD, "--", "tests/golden") <= {GOLDEN}
    quiet = _git("diff", "--quiet", BASE, BH52_HEAD, "--", *INTACT)
    assert quiet is not None and quiet.returncode == 0
    assert not _untracked(*INTACT)


def _strip_docstring(fn: ast.FunctionDef) -> ast.FunctionDef:
    out = copy.deepcopy(fn)
    head = out.body[0]
    if isinstance(head, ast.Expr) and isinstance(head.value, ast.Constant) and isinstance(
            head.value.value, str):
        out.body = out.body[1:]
    return out


def _function(source: str, name: str) -> ast.FunctionDef:
    (fn,) = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
             and n.name == name]
    return fn


def _argv_list(fn: ast.FunctionDef) -> ast.List:
    (node,) = [n.value for n in fn.body if isinstance(n, ast.Assign)
               and [ast.unparse(t) for t in n.targets] == ["argv"]
               and isinstance(n.value, ast.List)]
    assert isinstance(node, ast.List)
    return node


def test_i845_external_only_run_katana_gains_one_last_argv_element() -> None:
    _need_base()
    # BH60 (PLAN §BH60.6): the BH52 delta is read as committed; I957 guards the later one
    base_src, now_src = _show(EXTERNAL), _delivered(EXTERNAL)
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) == set(base)  # nothing added, nothing removed
    assert {k for k in base if now[k] != base[k]} == {"run_katana"}
    assert _imports(now_src) == _imports(base_src)
    old_fn = _strip_docstring(_function(base_src, "run_katana"))
    new_fn = _strip_docstring(_function(now_src, "run_katana"))
    elements = _argv_list(new_fn).elts
    assert ast.unparse(elements[-1]) == "*_httpx_accept_args(identity)"
    del elements[-1]
    assert ast.dump(new_fn) == ast.dump(old_fn)
    assert "BH52 (PLAN §BH52.3)" in (ast.get_docstring(_function(now_src, "run_katana")) or "")


def _katana_argvs(node: object) -> list[list[str]]:
    """Every katana argv under a ``runner_argvs`` key of the golden."""
    found: list[list[str]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "runner_argvs" and isinstance(value, list):
                found += [a for a in value if isinstance(a, list) and a[:1] == ["katana"]]
            else:
                found += _katana_argvs(value)
    elif isinstance(node, list):
        for item in node:
            found += _katana_argvs(item)
    return found


def test_i845_the_golden_differs_only_by_the_five_katana_accepts() -> None:
    _need_base()
    live = _katana_argvs(json.loads((REPO / GOLDEN).read_text("utf-8")))
    assert len(live) == 5 and all(argv[-2:] == ACCEPT_ARGS for argv in live)
    # BH65 (PLAN §BH65.6): the DELTA is read on BH52's immutable blob, not the working tree
    shown = _git("show", f"{BH52_HEAD}:{GOLDEN}")
    assert shown is not None and shown.returncode == 0
    now = json.loads(shown.stdout.decode("utf-8"))
    argvs = _katana_argvs(now)
    assert len(argvs) == 5
    assert all(argv[-2:] == ACCEPT_ARGS for argv in argvs)
    for argv in argvs:
        del argv[-2:]  # in place: `now` loses exactly the BH52 elements
    assert now == json.loads(_show(GOLDEN))


def test_i845_every_test_touch_is_the_table_marked_and_adds_no_exclude() -> None:
    _need_base()
    exclude = ":(" + "exclude)"  # split: this file never carries the pathspec literally
    # BH58 / BH68 (PLAN §BH58.8, §BH68.7): committed ranges, never the working tree, so a later
    # stacked tranche's own additions to a touched file are out of range. Every file of the table is
    # a BH52 touch, so its exact delta is BASE..BH52_HEAD (BH58); BASE..BH68_BASE (BH68, before
    # I943 takes over) adds that no tranche in between amended or excluded anything else there.
    for head in (BH52_HEAD, BH68_BASE):
        for rel, (amended, added) in TEST_TOUCHES.items():
            shown = _git("show", f"{head}:{rel}")
            assert shown is not None and shown.returncode == 0, (head, rel)
            base_src, now_src = _show(rel), shown.stdout.decode("utf-8")
            base, now = _definition_hashes(base_src), _definition_hashes(now_src)
            assert set(now) - set(base) == added, (head, rel)
            assert set(base) <= set(now), (head, rel)
            # exact, never stale
            assert {k for k in base if now[k] != base[k]} == amended, (head, rel)
            diff = _git("diff", "-U0", BASE, head, "--", rel)
            assert diff is not None and diff.returncode == 0, (head, rel)
            lines = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
                     if ln.startswith("+") and not ln.startswith("+++")]
            assert any(MARK in ln for ln in lines), (head, rel)
            assert not any(exclude in ln for ln in lines), (head, rel)
