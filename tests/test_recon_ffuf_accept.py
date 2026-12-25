"""BH60 gate: ffuf sends ``Accept: */*`` by default, an ``Accept`` the operator declares is kept
as it is, and nuclei is left alone on purpose (PLAN « Incrément BH60 », I951–I957).

Third use of the HL1 rule (:func:`_httpx_accept_args`), after httpx and katana: ffuf sends no
``Accept`` of its own, so a server that answers 406 without one was fuzzed in vain, SILENTLY
(406 is not a status ffuf reports). ffuf keeps the LAST ``-H Accept`` it is given (PLAN §BH60.1,
measured on the real binary): the header goes at the END, only when the operator declares none.

The fake ffuf below MODELS that server; it proves nothing about the real binary (PLAN §BH60.1
holds that measure). Fake hosts only (``*.test``), fake runners and a MockTransport: no network,
no real binary, no model.
"""

from __future__ import annotations

import ast
import os
import socket
import sys
import types
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from bughunter.orchestrator import recon_pipeline
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.recon.external import (
    FFUF_URL_REFUSALS,
    CommandResult,
    ReconIdentity,
    nuclei_argv,
    run_ffuf,
    run_httpx,
    run_katana,
    run_nuclei,
)
from test_recon_httpx_accept import (
    Launch,
    Server,
    _auto_calibrated,
    _definition_hashes,
    _header_values,
    _imports,
)
from test_recon_katana_accept import (
    CrawlWeb,
    _argv_list,
    _function,
    _git,
    _names,
    _pipeline,
    _strip_docstring,
    _untracked,
)
from test_recon_nmap_ffuf import _hit, _report
from test_recon_nuclei_offline import _tdir
from test_recon_orchestration import _ctx, _scope

REPO = Path(__file__).resolve().parent.parent
BASE = "d865666"  # the BH60 base (PLAN v1.102)
EXTERNAL = "src/bughunter/tools/recon/external.py"
NEW_TEST = "tests/test_recon_ffuf_accept.py"
ACCEPT_ARGS = ["-H", "Accept: */*"]  # spelled out, never derived from the code
RESEARCHER = ("X-Test-Researcher", "alice")
ROOT = "https://h.test/"
APP = "https://h.test/app/"
ADMIN = "https://h.test/admin"
WORDS = ["admin", "login"]
# what ffuf reports without -mc (PLAN §BH60.1): a 406 or a 404 never shows
FFUF_DEFAULT_MC = (*range(200, 300), 301, 302, 307, 401, 403, 405, 500)


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a BH60 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# === the d865666 module (skipped without git history) =========================================

def _need_base() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


@cache
def _show(rel: str, rev: str = BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, (rev, rel)
    return shown.stdout.decode("utf-8")


@pytest.fixture
def base(monkeypatch: pytest.MonkeyPatch) -> Any:
    """``external.py`` of d865666 executed in a THROWAWAY module (the MH1 / HL1 / BH52 pattern)."""
    _need_base()
    package = "bughunter.tools.recon"
    name = f"{package}._bh60_base_external"
    module = types.ModuleType(name)
    module.__package__ = package
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(EXTERNAL), name, "exec"), module.__dict__)
    return module


_NOW = types.SimpleNamespace(
    ReconIdentity=ReconIdentity, run_httpx=run_httpx, run_katana=run_katana, run_ffuf=run_ffuf,
    run_nuclei=run_nuclei, nuclei_argv=nuclei_argv)


# === runners and launches =====================================================================

@dataclass
class Shot:
    """Everything one launch gives the tool, read AT launch."""

    argv: list[str]
    stdin: str | None
    timeout: float
    env: dict[str, str]
    wordlist: bytes | None


@dataclass
class Camera:
    """Every tool prints ``stdout``; every launch is kept."""

    stdout: str = ""
    shots: list[Shot] = field(default_factory=list)

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        assert cwd is not None
        path = Path(cwd) / "wordlist.txt"
        self.shots.append(Shot(list(argv), stdin, timeout, dict(env or {}),
                               path.read_bytes() if path.exists() else None))
        return CommandResult(present=True, returncode=0, stdout=self.stdout, stderr="")


def _guard(headers: Sequence[tuple[str, str]] = (RESEARCHER,), *, rps: int = 7,
           assets: Sequence[str] = ("h.test",), exclusions: Sequence[str] = ()) -> ScopeGuard:
    return ScopeGuard(_scope(list(assets)).assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=rps, required_headers=list(headers),
        url_exclusions=list(exclusions)))


def _ffuf_shot(module: Any, root: Path, headers: Sequence[tuple[str, str]], *, rps: int = 7,
               timeout: float = 120.0, url: str = ROOT) -> Shot:
    """What ``module.run_ffuf`` launches for ``url`` (in scope) under that identity."""
    identity = module.ReconIdentity(user_agent="bh/1.0", rate_per_second=rps,
                                    extra_headers=list(headers))
    camera = Camera()
    module.run_ffuf(camera, _guard(headers, rps=rps), _ctx(root), url, identity, WORDS,
                    timeout=timeout, env={})
    (shot,) = camera.shots
    return shot


def _accept_count(argv: Sequence[str]) -> int:
    """Elements naming an ``Accept`` header, whatever the flag or the spacing around ``:``."""
    return sum(1 for a in argv if a.partition(":")[0].strip().lower() == "accept")


# === I951 the default argv ====================================================================

@pytest.mark.parametrize(("timeout", "maxtime"), [(120.0, "115"), (42, "37")])
@pytest.mark.parametrize("rps", [7, 100])
@pytest.mark.parametrize("headers", [(), (RESEARCHER,)], ids=["no-extra", "researcher"])
def test_i951_default_argv_is_the_base_one_plus_the_accept_at_the_end(
        tmp_path: Path, base: Any, headers: Sequence[tuple[str, str]], rps: int, timeout: float,
        maxtime: str) -> None:
    argv = _ffuf_shot(_NOW, tmp_path / "new", headers, rps=rps, timeout=timeout).argv
    old = _ffuf_shot(base, tmp_path / "old", headers, rps=rps, timeout=timeout).argv
    assert _accept_count(old) == 0  # CONTROL: d865666 sends none
    # BH70 (PLAN §BH70.6): + -ac, right before the first -acc
    assert argv == [*_auto_calibrated(old), *ACCEPT_ARGS]
    extra = [x for name, value in headers for x in ("-H", f"{name}: {value}")]
    assert argv == [
        "ffuf", "-s", "-noninteractive", "-u", "https://h.test/FUZZ", "-w", "wordlist.txt",
        "-ac", "-acc", "bhcal-4f1c9e27", "-acc", "bhcal-a83d06b5e21f7c94", "-of", "json",
        "-o", "/dev/stdout", "-rate", str(rps), "-maxtime", maxtime,
        "-H", "User-Agent: bh/1.0", *extra, "-H", "Accept: */*"]
    assert argv[-2:] == ACCEPT_ARGS
    assert _accept_count(argv) == 1 and _header_values(argv, "Accept") == ["*/*"]


@pytest.mark.parametrize("name", ["Accept-Language", "accept-encoding", "X-Accept"])
def test_i951_a_neighbour_header_does_not_suppress_the_accept(tmp_path: Path, base: Any,
                                                              name: str) -> None:
    headers = [RESEARCHER, (name, "fr")]
    argv = _ffuf_shot(_NOW, tmp_path / "new", headers).argv
    old = _ffuf_shot(base, tmp_path / "old", headers).argv
    assert argv == [*_auto_calibrated(old), *ACCEPT_ARGS]  # BH70 (PLAN §BH70.6): + -ac
    assert _header_values(argv, "Accept") == ["*/*"]
    assert _header_values(argv, name) == ["fr"]


@pytest.mark.parametrize("url", ["http://h.test/", "http://h.test:8080/app/",
                                 "https://h.test:8443/"])
def test_i951_the_scheme_and_the_port_do_not_matter(tmp_path: Path, base: Any, url: str) -> None:
    argv = _ffuf_shot(_NOW, tmp_path / "new", (RESEARCHER,), url=url).argv
    assert argv[argv.index("-u") + 1] == f"{url}FUZZ"
    old = _ffuf_shot(base, tmp_path / "old", (RESEARCHER,), url=url).argv
    assert argv == [*_auto_calibrated(old), *ACCEPT_ARGS]  # BH70 (PLAN §BH70.6): + -ac


# === I952 the declared Accept is respected, byte for byte =====================================

@pytest.mark.parametrize("first", [True, False], ids=["first", "last"])
@pytest.mark.parametrize("value", ["application/json", "text/html", "*/*"])
@pytest.mark.parametrize("name", ["Accept", "accept", "ACCEPT", "aCcEpT"])
def test_i952_a_declared_accept_leaves_the_base_argv_byte_identical(
        tmp_path: Path, base: Any, name: str, value: str, first: bool) -> None:
    declared = (name, value)
    headers = [declared, RESEARCHER] if first else [RESEARCHER, declared]
    argv = _ffuf_shot(_NOW, tmp_path / "new", headers).argv
    # BH70 (PLAN §BH70.6): the base argv + -ac, the declared Accept still untouched
    old = _auto_calibrated(_ffuf_shot(base, tmp_path / "old", headers).argv)
    assert len(argv) == len(old)
    assert all(a == b for a, b in zip(argv, old, strict=True))
    assert _header_values(argv, "Accept") == [value]  # not overwritten...
    assert _accept_count(argv) == 1  # ...nor doubled
    assert f"{name}: {value}" in argv  # the operator's own spelling


# === I953 nuclei is unchanged, on purpose =====================================================
# nuclei ALREADY sends `Accept: */*` by itself, and a `-H Accept` would OVERWRITE the one a
# template declares: 11 discovery templates declare one (PLAN §BH60.1, measured on the real
# binary). ffuf alone was the USER'S decision (2026-12-24). A red test here is not to be
# « fixed »: it asks to reopen that decision.

NUCLEI_HEADERS = pytest.mark.parametrize(
    "headers", [(RESEARCHER,), (RESEARCHER, ("accept", "text/html"))],
    ids=["no-accept", "declared-accept"])


@NUCLEI_HEADERS
@pytest.mark.parametrize("tags", [None, "tech,panel"])
def test_i953_nuclei_argv_is_the_base_one(base: Any, tags: str | None,
                                          headers: Sequence[tuple[str, str]]) -> None:
    argvs = [module.nuclei_argv("/templates", module.ReconIdentity.from_guard(_guard(headers)),
                                "info,low", tags) for module in (_NOW, base)]
    assert argvs[0] == argvs[1]
    assert argvs[0][0] == "nuclei" and ("-tags" in argvs[0]) is (tags is not None)
    assert _header_values(argvs[0], "User-Agent") == ["bh/1.0"]
    assert _header_values(argvs[0], "Accept") == (["text/html"] if len(headers) > 1 else [])
    assert _accept_count(argvs[0]) == len(headers) - 1


@NUCLEI_HEADERS
@pytest.mark.parametrize("tags", [None, "tech,panel"])
def test_i953_run_nuclei_launches_the_base_argv(tmp_path: Path, base: Any, tags: str | None,
                                                headers: Sequence[tuple[str, str]]) -> None:
    templates = _tdir(tmp_path)
    guard = _guard(headers)
    argvs = []
    for label, module in (("new", _NOW), ("old", base)):
        camera = Camera()
        step = module.run_nuclei(camera, guard, _ctx(tmp_path / label), [ROOT],
                                 module.ReconIdentity.from_guard(guard), env={}, tags=tags,
                                 templates_dir=templates)
        assert step.ran is True
        (shot,) = camera.shots  # never vacuous: it was launched
        argvs.append(shot.argv)
    assert argvs[0] == argvs[1]
    assert argvs[0][0] == "nuclei" and templates in argvs[0]
    assert _header_values(argvs[0], "Accept") == (["text/html"] if len(headers) > 1 else [])
    assert _accept_count(argvs[0]) == len(headers) - 1


# === I954 everything else is identical before / after =========================================

SOURCE_ENV = {"PATH": "/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
              "HTTP_PROXY": "http://127.0.0.9:1", "USER": "bh", "API_KEY": "canary"}
# under /app/ with /app/secret excluded: 3 kept, 2 dropped out of scope, 5 invalid
MIXED_WORDS = ["login", "secret", "../x", "api/v1/", "secret/deep", "a b", "a%2e", "/abs", "~u",
               "login", ""]
KEPT = b"login\napi/v1/\n~u\n"
OLD_STDOUT = "login\n" + _report([
    _hit("login", 200, url=f"{APP}login"), _hit("api/v1/", 401, url=f"{APP}api/v1/"),
    _hit("secret", 200, url=f"{APP}secret"),  # excluded
    _hit("x", 200, url="https://elsewhere.test/app/x"),  # another host
    _hit("login", 500, url=f"{APP}login"),  # a duplicate
    "not-a-dict"])


def _runs(root: Path, base: Any, guard: ScopeGuard, url: str, words: Sequence[str],
          stdout: str = OLD_STDOUT, **kw: Any) -> list[tuple[Camera, dict[str, Any], bytes]]:
    """``(camera, step without raw_ref, raw file)`` of the current run_ffuf, then d865666's."""
    out = []
    for label, module in (("new", _NOW), ("old", base)):
        camera = Camera(stdout)
        step = asdict(module.run_ffuf(camera, guard, _ctx(root / label), url,
                                      module.ReconIdentity.from_guard(guard), list(words),
                                      env=SOURCE_ENV, **kw))
        raw_ref = step.pop("raw_ref")
        out.append((camera, step, Path(raw_ref).read_bytes() if raw_ref else b""))
    return out


@pytest.mark.parametrize("headers", [(RESEARCHER,), (RESEARCHER, ("accept", "text/html"))],
                         ids=["no-accept", "declared-accept"])
@pytest.mark.parametrize(("rps", "timeout", "maxtime"), [(7, 120.0, "115"), (40, 300.0, "295")])
def test_i954_the_launch_is_the_base_one_but_for_the_accept(
        tmp_path: Path, base: Any, headers: Sequence[tuple[str, str]], rps: int, timeout: float,
        maxtime: str) -> None:
    guard = _guard(headers, rps=rps, exclusions=["/app/secret"])
    runs = _runs(tmp_path, base, guard, APP, MIXED_WORDS, timeout=timeout)
    (new,), (old,) = runs[0][0].shots, runs[1][0].shots
    for shot in (new, old):
        argv = shot.argv
        assert _header_values(argv, "User-Agent") == ["bh/1.0"]
        assert _header_values(argv, "X-Test-Researcher") == ["alice"]
        for flag, values in (("-rate", [str(rps)]), ("-maxtime", [maxtime]),
                             ("-acc", ["bhcal-4f1c9e27", "bhcal-a83d06b5e21f7c94"]),
                             ("-u", [f"{APP}FUZZ"]), ("-w", ["wordlist.txt"])):
            assert [argv[i + 1] for i, a in enumerate(argv) if a == flag] == values, flag
        # BH70 (PLAN §BH70.6): the only other delta
        assert argv.count("-ac") == (1 if shot is new else 0)
        assert shot.wordlist == KEPT  # the bytes ffuf reads: nothing excluded nor invalid
    assert (new.stdin, new.timeout, new.wordlist) == (old.stdin, old.timeout, old.wordlist)
    assert new.stdin is None and new.timeout == timeout
    assert set(new.env) == set(old.env)
    assert not {"HTTP_PROXY", "USER", "API_KEY"} & set(new.env)
    private = {"HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "TMPDIR"}  # one temp dir per run
    assert {k: v for k, v in new.env.items() if k not in private} == {
        k: v for k, v in old.env.items() if k not in private}


def test_i954_the_same_report_gives_the_same_step(tmp_path: Path, base: Any) -> None:
    guard = _guard(exclusions=["/app/secret"])
    (_, new, new_raw), (_, old, old_raw) = _runs(tmp_path, base, guard, APP, MIXED_WORDS)
    assert new == old
    assert new_raw == old_raw != b""
    # never vacuous: results kept, results re-filtered out of scope, words refused
    assert new["urls"] == [f"{APP}api/v1/", f"{APP}login"] and new["hosts"] == ["h.test"]
    assert new["dropped_out_of_scope"] == 4  # secret, secret/deep; then /secret, elsewhere.test
    assert new["note"] == "2 in-scope hit(s), 4 dropped out of scope, 5 invalid word(s)"


_REFUSED = {  # one URL per closed refusal reason
    "not an http(s) URL": "ftp://h.test/app/",
    "query or fragment": "https://h.test/app/?a=1",
    "credentials in URL": "https://u:p@h.test/app/",
    "contains FUZZ": "https://h.test/FUZZ",
    "dot segment or escape in path": "https://h.test/app/../x",
    "out of scope": "https://elsewhere.test/",
}


@pytest.mark.parametrize(("url", "words", "exclusions", "note"), [
    *((url, WORDS, (), f"skipped: ffuf url refused: {reason}")
      for reason, url in _REFUSED.items()),
    (APP, WORDS, ("/app/bhcal-a83d",), "skipped: ffuf calibration refused"),
    (APP, [], (), "empty wordlist (0 invalid, 0 dropped out of scope)"),
    (APP, ["../x", "secret"], ("/app/secret",),
     "empty wordlist (1 invalid, 1 dropped out of scope)"),
], ids=[*_REFUSED, "calibration", "no-word", "no-word-kept"])
def test_i954_every_refusal_is_the_base_one_and_launches_nothing(
        tmp_path: Path, base: Any, url: str, words: Sequence[str], exclusions: Sequence[str],
        note: str) -> None:
    assert tuple(_REFUSED) == FFUF_URL_REFUSALS == base.FFUF_URL_REFUSALS  # none forgotten
    guard = _guard(exclusions=exclusions)
    (new_cam, new, new_raw), (old_cam, old, old_raw) = _runs(tmp_path, base, guard, url, words)
    assert new == old and new["note"] == note
    assert new_cam.shots == old_cam.shots == [] and new_raw == old_raw == b""


# === I955 a picky server ======================================================================

def _picky_ffuf(argv: Sequence[str], cwd: str | None, words: list[str]) -> str:
    """A fake ffuf run on a server that answers 406 to a request without ``Accept``, else 200
    on ``admin`` and 404 elsewhere. The report holds the default statuses only; the words read
    from the wordlist file are appended to ``words``."""
    assert cwd is not None
    words += (Path(cwd) / "wordlist.txt").read_text("utf-8").split()
    target = argv[argv.index("-u") + 1]
    hits: list[str] = []
    for word in words:
        status = 406 if not _header_values(argv, "Accept") else 200 if word == "admin" else 404
        if status in FFUF_DEFAULT_MC:
            hits.append(word)
    return "".join(f"{w}\n" for w in hits) + _report(
        [_hit(w, 200, url=target.replace("FUZZ", w)) for w in hits])


@dataclass
class FuzzWeb(CrawlWeb):
    """:class:`CrawlWeb` (BH52) whose ffuf fuzzes a picky server; ``fuzzed`` = the words of
    each ffuf launch."""

    fuzzed: list[list[str]] = field(default_factory=list)

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        if argv[0] != "ffuf":
            return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
        self.launches.append(Launch(list(argv), stdin))
        words: list[str] = []
        out = _picky_ffuf(argv, cwd, words)
        self.fuzzed.append(words)
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


@pytest.mark.parametrize("declared", [False, True], ids=["no-accept", "declared-accept"])
def test_i955_a_picky_server_gives_its_paths_and_the_base_run_finds_nothing(
        tmp_path: Path, base: Any, declared: bool) -> None:
    guard = _guard([RESEARCHER, *([("accept", "application/json")] if declared else [])])
    steps = {}
    for label, module in (("new", _NOW), ("old", base)):
        web = FuzzWeb({"h.test": Server(picky=True)})
        steps[label] = module.run_ffuf(web, guard, _ctx(tmp_path / label), ROOT,
                                       module.ReconIdentity.from_guard(guard), WORDS, env={})
        assert len(web.argvs("ffuf")) == 1 and web.fuzzed == [WORDS]
    found = [steps["new"], *([steps["old"]] if declared else [])]
    for step in found:
        assert step.urls == [ADMIN]
        assert [(e["url"], e["status"]) for e in step.endpoints] == [(ADMIN, 200)]
    if not declared:
        # CONTROL, never vacuous: the d865666 ffuf ran, its report was read, and it is empty
        old = steps["old"]
        assert old.ran is True and old.urls == [] and old.endpoints == []
        assert old.note == "0 in-scope hit(s), 0 dropped out of scope, 0 invalid word(s)"


def test_i955_pipeline_the_path_of_a_picky_host_enters_the_ledger(
        tmp_path: Path, base: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    web = FuzzWeb({"h.test": Server(picky=True)})
    report, memory = _pipeline(tmp_path / "new", web, ["h.test"])
    assert "admin" in web.fuzzed[0]
    assert ADMIN in {e.url for e in memory.endpoints()}
    assert [s.urls for s in report.steps if s.tool == "ffuf"] == [[ADMIN]]
    # CONTROL: the same pipeline with the d865666 ffuf launches it, and learns nothing
    monkeypatch.setattr(recon_pipeline, "run_ffuf", base.run_ffuf)
    control = FuzzWeb({"h.test": Server(picky=True)})
    old_report, old_memory = _pipeline(tmp_path / "old", control, ["h.test"])
    assert control.fuzzed == web.fuzzed
    assert [(s.ran, s.urls) for s in old_report.steps if s.tool == "ffuf"] == [(True, [])]
    known = {e.url for e in old_memory.endpoints()}
    assert ROOT in known and ADMIN not in known


# === I956 every launch, and parity with httpx and katana ======================================

HOSTS = [f"{h}.h.test" for h in "abcd"]


def _many() -> FuzzWeb:
    return FuzzWeb({h: Server(picky=True) for h in HOSTS}, subdomains=HOSTS)


def _launches(web: FuzzWeb) -> list[list[str]]:
    """Every httpx / katana / ffuf argv; one ffuf launch per live host, never fewer."""
    assert [a[a.index("-u") + 1] for a in web.argvs("ffuf")] == [
        f"https://{h}/FUZZ" for h in HOSTS]
    assert len(web.argvs("katana")) == len(HOSTS) and web.argvs("httpx")
    return [*web.argvs("httpx"), *web.argvs("katana"), *web.argvs("ffuf")]


def test_i956_every_launch_ends_with_the_accept(tmp_path: Path) -> None:
    web = _many()
    _, memory = _pipeline(tmp_path, web, ["*.h.test"])
    for argv in _launches(web):
        assert argv[-2:] == ACCEPT_ARGS, argv
        assert _accept_count(argv) == 1, argv
    assert {f"https://{h}/admin" for h in HOSTS} <= {e.url for e in memory.endpoints()}


def test_i956_a_declared_accept_is_the_only_one_of_every_launch(tmp_path: Path) -> None:
    web = _many()
    _pipeline(tmp_path, web, ["*.h.test"], [RESEARCHER, ("accept", "text/html")])
    for argv in _launches(web):
        assert _header_values(argv, "Accept") == ["text/html"], argv
        assert _accept_count(argv) == 1, argv


@pytest.mark.parametrize(("headers", "tail"), [
    ((), ["-H", "Accept: */*"]), ((RESEARCHER,), ["-H", "Accept: */*"]),
    ((RESEARCHER, ("accept", "text/html")), ["-H", "accept: text/html"]),
], ids=["no-extra", "researcher", "declared-accept"])
def test_i956_the_three_tools_end_the_same_way(tmp_path: Path,
                                               headers: Sequence[tuple[str, str]],
                                               tail: list[str]) -> None:
    guard = _guard(headers)
    identity = ReconIdentity.from_guard(guard)
    camera = Camera()
    ctx = _ctx(tmp_path)
    run_httpx(camera, guard, ctx, ["h.test"], identity, env={})
    run_katana(camera, guard, ctx, ROOT, identity, env={})
    run_ffuf(camera, guard, ctx, ROOT, identity, WORDS, env={})
    assert [(s.argv[0], s.argv[-2:]) for s in camera.shots] == [
        ("httpx", tail), ("katana", tail), ("ffuf", tail)]


# === I957 perimeter, bound to the COMMITTED delta (git; skipped without d865666) ==============

# per touched test file: (AMENDED definitions, ADDED definitions) — the PLAN §BH60.6 table
TEST_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "tests/test_recon_nmap_ffuf.py": (
        frozenset({"_ffuf_argv", "test_ffuf_argv_is_exact"}), frozenset()),
    "tests/test_recon_httpx_accept.py": (frozenset({
        "test_i769_the_shared_headers_and_the_other_tools_get_no_accept",
        "test_i769_the_other_tools_argv_is_the_c8dc52d_one"}), frozenset()),
    "tests/test_recon_katana_accept.py": (frozenset({
        "test_i844_httpx_ffuf_nuclei_argv_are_the_base_ones",
        "test_i844_the_shared_definitions_are_the_base_ones",
        "test_i845_external_only_run_katana_gains_one_last_argv_element"}),
        frozenset({"_delivered"})),
    "tests/test_hunter_toolbelt.py": (frozenset({
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}), frozenset()),
}
MARK = "BH60 (PLAN §BH60.6)"


def _head() -> str | None:
    """The commit that ADDED this file, or None before it (PLAN §BH60.4): the guard reads the
    working tree until then, and that immutable commit ever after. No later tranche has to
    re-bind it."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", NEW_TEST)
    assert out is not None and out.returncode == 0
    commits = out.stdout.decode("ascii").split()
    return commits[-1] if commits else None


def _revs(head: str | None) -> list[str]:
    return [BASE] if head is None else [BASE, head]


def _now(rel: str, head: str | None) -> str:
    return (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)


def test_i957_the_changed_files_are_exactly_the_declared_ones() -> None:
    _need_base()
    head = _head()
    changed = _names("diff", "--name-only", "--no-renames", *_revs(head))
    if head is None:
        changed |= _untracked("src", "tests")
    # exact: no golden, fixture, conftest, packaging, README, .claude nor models file
    assert changed - {"PLAN.md"} == {EXTERNAL, NEW_TEST, *TEST_TOUCHES}


def test_i957_external_only_run_ffuf_gains_one_last_argv_element() -> None:
    _need_base()
    base_src, now_src = _show(EXTERNAL), _now(EXTERNAL, _head())
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) == set(base)  # nothing added, nothing removed
    assert {k for k in base if now[k] != base[k]} == {"run_ffuf"}
    assert _imports(now_src) == _imports(base_src)
    old_fn = _strip_docstring(_function(base_src, "run_ffuf"))
    new_fn = _strip_docstring(_function(now_src, "run_ffuf"))
    elements = _argv_list(new_fn).elts
    assert ast.unparse(elements[-1]) == "*_httpx_accept_args(identity)"
    del elements[-1]
    assert ast.dump(new_fn) == ast.dump(old_fn)
    assert "BH60 (PLAN §BH60.3)" in (ast.get_docstring(_function(now_src, "run_ffuf")) or "")


def test_i957_every_test_touch_is_the_table_marked_and_adds_no_exclude() -> None:
    _need_base()
    head = _head()
    exclude = ":(" + "exclude)"  # split: this file never carries the pathspec literally
    for rel, (amended, added) in TEST_TOUCHES.items():
        base, now = _definition_hashes(_show(rel)), _definition_hashes(_now(rel, head))
        assert set(now) - set(base) == added, rel
        assert set(base) <= set(now), rel
        assert {k for k in base if now[k] != base[k]} == amended, rel  # exact, never stale
        diff = _git("diff", "-U0", *_revs(head), "--", rel)
        assert diff is not None and diff.returncode == 0, rel
        lines = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in lines), rel
        assert not any(exclude in ln for ln in lines), rel
