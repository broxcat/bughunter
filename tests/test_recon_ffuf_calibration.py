"""BH70 gate: ffuf's auto-calibration is really ON, and only with bughunter's two guarded
strings (PLAN « Incrément BH70 », I958–I964).

The fake ffuf below MODELS the measured binary (PLAN §BH70.1); it proves nothing about the
binary itself, whose measure is in the PLAN. Fake hosts, fake runners: no network, no model.
"""

from __future__ import annotations

import ast
import sys
import types
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from bughunter.orchestrator import recon_pipeline
from bughunter.tools.recon.external import CommandResult
from test_recon_ffuf_accept import (
    _NOW,
    ACCEPT_ARGS,
    FFUF_DEFAULT_MC,
    RESEARCHER,
    _ffuf_shot,
    _guard,
    _hermetic,
    _show,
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
from test_recon_orchestration import _ctx

__all__ = ["_hermetic"]  # autouse here too: no BUGHUNTER_* variable, no socket

REPO = Path(__file__).resolve().parent.parent
BASE = "3f329ff"  # the BH70 base (PLAN v1.103)
EXTERNAL = "src/bughunter/tools/recon/external.py"
NEW_TEST = "tests/test_recon_ffuf_calibration.py"
ROOT = "https://h.test/"
APP = "https://h.test/app/"
# spelled out, never derived from the code
CAL = ("bhcal-4f1c9e27", "bhcal-a83d06b5e21f7c94")
CAL_ARGS = ["-ac", "-acc", CAL[0], "-acc", CAL[1]]
# the kind of strings a bare -ac requests, one per ffuf strategy (PLAN §BH70.1)
BUILT_IN = ("adminVpkzRdfyyGrrQyFE", ".htaccessyBSgqAqQ", "almVPuPz")
WORDS = ["login", "api", "dashboard", "config", "users", "static", "backup", "robots.txt"]
REAL = {"login": (200, "<h1>Sign in please</h1>"), "api": (200, '{"v":1}'), "dashboard": (302, ""),
        "config": (403, "forbidden"), "users": (401, "auth needed")}
# (status, body) of a path
Answer = Callable[[str], tuple[int, str]]


def _constant(_word: str) -> tuple[int, str]:
    return 200, "<html>welcome to the app</html>"


def _mirror(word: str) -> tuple[int, str]:
    return 200, f"<html>no page at {word} sorry</html>"


def _forbidden(_word: str) -> tuple[int, str]:
    return 403, "blocked by policy"


def _normal(_word: str) -> tuple[int, str]:
    return 404, "not found"


def _with_real(rest: Answer) -> Answer:
    """The 5 real paths, and ``rest`` everywhere else."""
    return lambda word: REAL.get(word) or rest(word)


CATCH_ALLS = pytest.mark.parametrize("answer", [_constant, _mirror, _forbidden],
                                     ids=["constant", "mirror", "403"])


# === the 3f329ff module (skipped without git history) =========================================

def _need() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


@pytest.fixture
def base(monkeypatch: pytest.MonkeyPatch) -> Any:
    """``external.py`` of 3f329ff executed in a THROWAWAY module (the BH60 pattern)."""
    _need()
    package = "bughunter.tools.recon"
    name = f"{package}._bh70_base_external"
    module = types.ModuleType(name)
    module.__package__ = package
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(EXTERNAL, BASE), name, "exec"), module.__dict__)
    return module


# === the fake ffuf ============================================================================

def _sizes(body: str) -> tuple[int, int, int]:
    """(size, words, lines), counted as ffuf does."""
    return len(body), len(body.split(" ")), len(body.split("\n"))


def _calibrating_ffuf(argv: Sequence[str], cwd: str | None, answer: Answer,
                      asked: list[str]) -> str:
    """The measured ffuf: calibrates only with ``-ac``; with ``-acc``, on those strings alone,
    else on strings of its own; keeps the calibration answers of a reported status and filters
    on what they share: size, else words, else lines."""
    assert cwd is not None
    words = (Path(cwd) / "wordlist.txt").read_text("utf-8").split()
    given = [argv[i + 1] for i, a in enumerate(argv) if a == "-acc"]
    calibration = [*(given or BUILT_IN)] if "-ac" in argv else []
    asked += [*calibration, *words]
    samples = [_sizes(b) for s, b in map(answer, calibration) if s in FFUF_DEFAULT_MC]
    axis = next((i for i in range(3) if samples and len({x[i] for x in samples}) == 1), None)
    hits = []
    for word in words:
        status, body = answer(word)
        size = _sizes(body)
        if status in FFUF_DEFAULT_MC and (axis is None or size[axis] != samples[0][axis]):
            hits.append((word, status, size))
    target = argv[argv.index("-u") + 1]
    return "".join(f"{w}\n" for w, _, _ in hits) + _report(
        [_hit(w, s, *z, url=target.replace("FUZZ", w)) for w, s, z in hits])


@dataclass
class SoftWeb(CrawlWeb):
    """:class:`CrawlWeb` (BH52) whose ffuf is the one above, on a server that gives ``answer``
    for each path; ``asked`` = every string each ffuf launch requested."""

    answer: Answer = _normal
    asked: list[list[str]] = field(default_factory=list)

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        if argv[0] != "ffuf":
            return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
        self.launches.append(Launch(list(argv), stdin))
        asked: list[str] = []
        out = _calibrating_ffuf(argv, cwd, self.answer, asked)
        self.asked.append(asked)
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


def _fuzz(module: Any, root: Path, answer: Answer, *, url: str = ROOT,
          words: Sequence[str] = WORDS,
          exclusions: Sequence[str] = ()) -> tuple[list[str], SoftWeb]:
    """``module.run_ffuf`` on that server: (the paths it returns, the server)."""
    guard = _guard(exclusions=exclusions)
    web = SoftWeb({"h.test": Server()}, answer=answer)
    step = module.run_ffuf(web, guard, _ctx(root), url, module.ReconIdentity.from_guard(guard),
                           list(words), env={})
    assert step.ran is True and len(web.asked) == 1
    return [u.removeprefix(url) for u in step.urls], web


# === I958 the argv ============================================================================

@pytest.mark.parametrize("headers", [(), (RESEARCHER,), (RESEARCHER, ("accept", "text/html"))],
                         ids=["no-extra", "researcher", "declared-accept"])
def test_i958_the_argv_is_the_base_one_plus_ac_before_the_first_acc(
        tmp_path: Path, base: Any, headers: Sequence[tuple[str, str]]) -> None:
    argv = _ffuf_shot(_NOW, tmp_path / "new", headers).argv
    old = _ffuf_shot(base, tmp_path / "old", headers).argv
    assert "-ac" not in old and old.count("-acc") == 2  # CONTROL
    assert argv == _auto_calibrated(old)
    at = argv.index("-ac")
    assert argv[at:at + 5] == CAL_ARGS
    assert argv.count("-ac") == 1 and argv.count("-acc") == 2
    assert not {"-ach", "-acs", "-ack"} & set(argv)
    assert len(_header_values(argv, "Accept")) == 1
    if ("accept", "text/html") not in headers:
        assert argv[-2:] == ACCEPT_ARGS


# === I959 never a string the guard did not see ================================================

def test_i959_ffuf_requests_only_guarded_strings(tmp_path: Path) -> None:
    exclusions = ["/app/admin"]
    guard = _guard(exclusions=exclusions)
    _, web = _fuzz(_NOW, tmp_path, _constant, url=APP, words=[*WORDS, "admin"],
                   exclusions=exclusions)
    (asked,) = web.asked
    assert asked == [*CAL, *WORDS]  # neither a string of ffuf's own nor the excluded word
    assert all(guard.covers_url(APP + s) for s in asked)
    # CONTROL: a bare -ac would request at least one path the guard refuses
    assert not all(guard.covers_url(APP + s) for s in BUILT_IN)


# === I960 a catch-all host ====================================================================

@CATCH_ALLS
def test_i960_a_catch_all_host_gives_no_result(tmp_path: Path, base: Any,
                                               answer: Answer) -> None:
    # CONTROL, never vacuous: at 3f329ff every word comes back
    assert _fuzz(base, tmp_path / "old", answer)[0] == sorted(WORDS)
    assert _fuzz(_NOW, tmp_path / "new", answer)[0] == []


# === I961 the real paths are still found ======================================================

def test_i961_a_normal_host_gives_the_same_real_paths(tmp_path: Path, base: Any) -> None:
    old, old_web = _fuzz(base, tmp_path / "old", _with_real(_normal))
    new, new_web = _fuzz(_NOW, tmp_path / "new", _with_real(_normal))
    assert new == old == sorted(REAL)
    assert old_web.asked == [WORDS]
    assert new_web.asked == [[*CAL, *WORDS]]  # 2 more requests, and only ours


@CATCH_ALLS
def test_i961_the_real_paths_stand_out_of_a_catch_all(tmp_path: Path, base: Any,
                                                      answer: Answer) -> None:
    assert _fuzz(base, tmp_path / "old", _with_real(answer))[0] == sorted(WORDS)  # CONTROL
    assert _fuzz(_NOW, tmp_path / "new", _with_real(answer))[0] == sorted(REAL)


# === I962 the pipeline ========================================================================

def test_i962_pipeline_only_the_real_path_of_each_catch_all_enters_the_ledger(
        tmp_path: Path, base: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = [f"{h}.h.test" for h in "abcd"]

    def known(root: Path) -> tuple[set[str], SoftWeb]:
        web = SoftWeb({h: Server() for h in hosts}, subdomains=hosts,
                      answer=lambda w: REAL["login"] if w == "login" else _constant(w))
        _, memory = _pipeline(root, web, ["*.h.test"])
        return {e.url for e in memory.endpoints()}, web

    urls, web = known(tmp_path / "new")
    argvs = web.argvs("ffuf")
    assert [a[a.index("-u") + 1] for a in argvs] == [f"https://{h}/FUZZ" for h in hosts]
    for argv in argvs:
        at = argv.index("-ac")
        assert argv[at:at + 5] == CAL_ARGS, argv
    fuzzed = {f"https://{h}/{w}" for h, asked in zip(hosts, web.asked, strict=True)
              for w in asked if w not in CAL}
    login = {f"https://{h}/login" for h in hosts}
    assert login < fuzzed and urls & fuzzed == login
    # CONTROL: the same pipeline with the 3f329ff ffuf fills the ledger with the wordlist
    monkeypatch.setattr(recon_pipeline, "run_ffuf", base.run_ffuf)
    old_urls, old_web = known(tmp_path / "old")
    assert len(old_web.argvs("ffuf")) == len(hosts) and fuzzed <= old_urls


# === I963 known limits: this DESCRIBES ffuf, it does not judge it (PLAN §BH70.5, L1 and L2) ===

def test_i963_l1_a_real_page_of_the_catch_all_size_is_dropped(tmp_path: Path, base: Any) -> None:
    twin = "<html>sign in, login now</html>"
    assert twin != _constant("")[1] and len(twin) == len(_constant("")[1])

    def answer(word: str) -> tuple[int, str]:
        return (200, twin) if word == "login" else REAL["api"] if word == "api" else _constant(word)

    assert "login" in _fuzz(base, tmp_path / "old", answer)[0]  # returned before BH70, in the noise
    assert _fuzz(_NOW, tmp_path / "new", answer)[0] == ["api"]  # /login is lost, /api is not


def test_i963_l2_a_catch_all_with_nothing_in_common_is_not_filtered(tmp_path: Path) -> None:
    def answer(word: str) -> tuple[int, str]:
        return 200, "a " * len(word) + "\n" * len(word)

    first, second = (_sizes(answer(c)[1]) for c in CAL)
    assert all(a != b for a, b in zip(first, second, strict=True))  # size, words, lines
    found, web = _fuzz(_NOW, tmp_path, answer)
    assert web.asked == [[*CAL, *WORDS]]  # calibrated, to no effect
    assert found == sorted(WORDS)


# === I964 perimeter, bound to the COMMITTED delta (git; skipped without 3f329ff) ==============

# per touched test file: (AMENDED definitions, ADDED definitions) — the PLAN §BH70.6 table
TEST_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "tests/test_recon_nmap_ffuf.py": (frozenset({
        "_ffuf_argv", "_FFUF_FORBIDDEN", "test_ffuf_argv_is_exact",
        "test_calibration_strings_are_covered_by_the_real_guard"}), frozenset()),
    "tests/test_recon_ffuf_accept.py": (frozenset({
        "test_i951_default_argv_is_the_base_one_plus_the_accept_at_the_end",
        "test_i951_a_neighbour_header_does_not_suppress_the_accept",
        "test_i951_the_scheme_and_the_port_do_not_matter",
        "test_i952_a_declared_accept_leaves_the_base_argv_byte_identical",
        "test_i954_the_launch_is_the_base_one_but_for_the_accept"}), frozenset()),
    "tests/test_recon_httpx_accept.py": (frozenset({
        "test_i769_the_other_tools_argv_is_the_c8dc52d_one"}), frozenset({"_auto_calibrated"})),
    "tests/test_recon_katana_accept.py": (frozenset({
        "test_i844_httpx_ffuf_nuclei_argv_are_the_base_ones"}), frozenset()),
    "tests/test_hunter_toolbelt.py": (frozenset({
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}), frozenset()),
}
MARK = "BH70 (PLAN §BH70.6)"
README_OLD = """\
its calibration: 2 fixed bughunter strings (`-acc`), checked by the guard like every word —
never ffuf's built-in strategies (`-ac`); a base URL with a `.`/`..` segment or an escape
(`%2e`, `%2f`, `%5c`, `\\`) is refused; httpx, katana and nuclei resolve names through
"""
README_NEW = """\
its calibration (`-ac`): 2 fixed bughunter strings (`-acc`), checked by the guard like every
word — never the random strings `-ac` alone would request. Those 2 requests go right after the
first answer, outside `-rate`; every result that looks like their answers (same size, else same
word count, else same line count) is dropped, so on a server that answers every path alike, a
real page that looks like that answer is dropped too. A base URL with a `.`/`..` segment or an
escape (`%2e`, `%2f`, `%5c`, `\\`) is refused; httpx, katana and nuclei resolve names through
"""


def _head() -> str | None:
    """The commit that ADDED this file; None before it (the working tree is then read)."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", NEW_TEST)
    assert out is not None and out.returncode == 0
    commits = out.stdout.decode("ascii").split()
    return commits[-1] if commits else None


def _now(rel: str, head: str | None) -> str:
    return (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)


def test_i964_the_changed_files_are_the_declared_set() -> None:
    _need()
    head = _head()
    changed = _names("diff", "--name-only", "--no-renames", BASE, *([head] if head else []))
    if head is None:
        changed |= _untracked("src", "tests")
    assert changed - {"PLAN.md"} == {EXTERNAL, "README.md", NEW_TEST, *TEST_TOUCHES}


def test_i964_the_readme_changes_by_its_ffuf_block_alone() -> None:
    _need()
    old = _show("README.md", BASE)
    assert old.count(README_OLD) == 1
    assert _now("README.md", _head()) == old.replace(README_OLD, README_NEW)


def test_i964_external_only_run_ffuf_gains_one_argv_element() -> None:
    _need()
    base_src, now_src = _show(EXTERNAL, BASE), _now(EXTERNAL, _head())
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) == set(base)  # nothing added, nothing removed
    assert {k for k in base if now[k] != base[k]} == {"run_ffuf"}
    assert _imports(now_src) == _imports(base_src)
    old_fn = _strip_docstring(_function(base_src, "run_ffuf"))
    new_fn = _strip_docstring(_function(now_src, "run_ffuf"))
    elements = _argv_list(new_fn).elts
    flags = [ast.unparse(e) for e in elements]
    assert flags.count("'-ac'") == 1 and flags.index("'-ac'") + 1 == flags.index("'-acc'")
    at = flags.index("'-ac'")
    del elements[at]
    assert ast.dump(new_fn) == ast.dump(old_fn)
    assert "BH70 (PLAN §BH70.3)" in (ast.get_docstring(_function(now_src, "run_ffuf")) or "")


def test_i964_every_test_touch_is_declared_and_marked() -> None:
    _need()
    head = _head()
    exclude = ":(" + "exclude)"
    for rel, (amended, added) in TEST_TOUCHES.items():
        base, now = _definition_hashes(_show(rel, BASE)), _definition_hashes(_now(rel, head))
        assert set(now) - set(base) == added, rel
        assert set(base) <= set(now), rel
        assert {k for k in base if now[k] != base[k]} == amended, rel
        diff = _git("diff", "-U0", BASE, *([head] if head else []), "--", rel)
        assert diff is not None and diff.returncode == 0, rel
        lines = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in lines), rel
        assert not any(exclude in ln for ln in lines), rel
