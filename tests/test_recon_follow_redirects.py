"""RF1 gate: bounded, same-origin, in-scope 3xx follow at recon (PLAN « Incrément RF1 », I716–I729).

I986–I1003 (PLAN §BH36, end of the file) kill the mutants those tests left alive.

A 3xx of a live httpx record is followed ONLY to a same-origin (scheme + host + effective port),
in-scope (``guard.covers_url``), safe (``is_safe_read_url``), NEW target, at most
``MAX_REDIRECT_HOPS`` per chain and ``MAX_REDIRECT_REQUESTS`` hop GETs per run, never in a loop;
the target becomes one more crawl seed (katana keeps ``-dr``) and one endpoint. Fake hosts only
(``h.test``, ``*.h.test``, ``app.test``), the SCRIPTED runner and the MockTransport client of
``test_recon_orchestration``: no network, no model.
"""

from __future__ import annotations

import ast
import functools
import hashlib
import itertools
import json
import subprocess
import sys
import types
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, cast

import httpx
import pytest

import bughunter.orchestrator.recon_pipeline as rp
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.recon_pipeline import (
    CAP_STEP_TOOL,
    MAX_REDIRECT_HOPS,
    MAX_REDIRECT_REQUESTS,
    REDIRECT_NOTE,
    REDIRECT_STATUSES,
    REDIRECT_STEP_TOOL,
    ReconReport,
    RedirectTally,
    follow_redirects,
    origin_key,
    redirect_target,
    run_recon_pipeline,
)
from bughunter.security import Halt, Scope, ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope_guard import Decision
from bughunter.tools import requestlog
from bughunter.tools.base import ScopeViolation
from bughunter.tools.http import HttpClient, HttpResponse, OriginQuarantined
from bughunter.tools.recon.external import (
    KATANA_PINS,
    NUCLEI_TEMPLATES_ENV,
    ReconStep,
    scrub_header_value,
)
from bughunter.tools.recon.openapi import SPEC_CANDIDATE_PATHS
from test_recon_nuclei_offline import _tdir
from test_recon_orchestration import (
    ASSETS,
    BLOCKED,
    ICON,
    Icons,
    Scripted,
    _ctx,
    _hx,
    _nmap_xml,
    _raise_connect,
    _scope,
    _world_runner,
)

REPO = Path(__file__).resolve().parent.parent
BASE = "95893e7"
# BH24 (PLAN §BH24.9): I729 re-bounded to the DELIVERED RF1 range, compensated by I743
RF1_HEAD = "f5463f8"
ROOT = "https://h.test/"
DASH = "https://h.test/dashboard"
CLOCK = 1_700_000_000.0


def _note(followed: int = 0, *, requests: int = 0, **ignored: int) -> str:
    """The FIXED note, spelled out LITERALLY (never derived from REDIRECT_NOTE)."""
    b = {k: ignored.get(k, 0) for k in ("out_of_scope", "cross_origin", "loop", "cap", "known",
                                        "unsafe", "unusable")}
    return (f"{followed} followed, {sum(b.values())} ignored (out-of-scope: {b['out_of_scope']}, "
            f"cross-origin: {b['cross_origin']}, loop: {b['loop']}, cap: {b['cap']}, "
            f"known: {b['known']}, unsafe: {b['unsafe']}, unusable: {b['unusable']}); "
            f"{requests} hop request(s)")


# === shared world ============================================================================

def _guard(scope: Scope, *, hosts_excluded: Sequence[str] = (),
           url_exclusions: Sequence[str] = ()) -> ScopeGuard:
    return ScopeGuard(scope.assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=1000,
        host_exclusions=list(hosts_excluded), url_exclusions=list(url_exclusions)))


def _subfinder(*hosts: str) -> str:
    return "".join(json.dumps({"host": h, "input": "h.test", "source": "crtsh"}) + "\n"
                   for h in hosts)


def _loc(status: int, location: str) -> Callable[[], httpx.Response]:
    return lambda: httpx.Response(status, headers={"location": location})


def _ok() -> httpx.Response:
    return httpx.Response(200)


def _is_hop(url: str) -> bool:
    """A request that is neither a favicon nor an OpenAPI candidate (nor a .js)."""
    return not url.endswith(("/favicon.ico", ".js", *SPEC_CANDIDATE_PATHS))


@dataclass
class Rf:
    root: Path
    runner: Scripted
    icons: Icons
    client: HttpClient | None
    report: ReconReport
    memory: Memory

    def katana(self) -> list[str]:
        return [c.argv[c.argv.index("-u") + 1] for c in self.runner.of("katana")]

    def katana_argv(self, url: str) -> list[str]:
        return next(c.argv for c in self.runner.of("katana") if url in c.argv)

    def notes(self) -> list[str]:
        return [s.note for s in self.report.steps if s.tool == REDIRECT_STEP_TOOL]

    def eps(self) -> dict[str, Endpoint]:
        return {e.url: e for e in self.memory.endpoints()}

    def hops(self) -> list[str]:
        return [u for u in self.icons.seen if _is_hop(u)]

    def tools(self) -> list[str]:
        return [s.tool for s in self.report.steps]


def _rf(root: Path, records: Sequence[str], *, assets: Sequence[str] = ("h.test",),
        answers: Mapping[str, Callable[[], httpx.Response]] | None = None,
        with_http: bool = True, crawl: bool = True, subfinder: str = "",
        hosts_excluded: Sequence[str] = (), url_exclusions: Sequence[str] = (),
        guard: ScopeGuard | None = None, http: object | None = None,
        nmap: str = "", pass2: Sequence[str] = (),
        pipeline: Callable[..., Any] = run_recon_pipeline) -> Rf:
    root.mkdir(parents=True, exist_ok=True)
    scope = _scope(list(assets))
    guard = guard or _guard(scope, hosts_excluded=hosts_excluded, url_exclusions=url_exclusions)
    runner = Scripted(subfinder=subfinder, nmap=nmap, httpx=[
        "\n".join(records) + "\n", *(["\n".join(pass2) + "\n"] if pass2 else [])])
    icons = Icons(answers)
    client = icons.client(guard) if with_http and http is None else None
    memory = Memory(root / "state")
    report = pipeline(scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner,
                      crawl=crawl, http=http if http is not None else client)
    return Rf(root, runner, icons, client, report, memory)


def _itdash(root: Path, **kw: Any) -> Rf:
    kw.setdefault("answers", {DASH: _ok})
    return _rf(root, [_hx(ROOT, status_code=302, header={"location": "/dashboard"})], **kw)


# === git helpers (I724 / I726 base runs, I728, I729) ==========================================

def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _base_available() -> bool:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    return probe is not None and probe.returncode == 0


def _show(rel: str, rev: str = BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _base_pipeline(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType | None:
    """``recon_pipeline.py`` of 95893e7 executed in a THROWAWAY module (I705 pattern)."""
    if not _base_available():
        return None
    name = "bughunter.orchestrator._rf1_base_recon_pipeline"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.orchestrator"
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show("src/bughunter/orchestrator/recon_pipeline.py"), name, "exec"),
         module.__dict__)
    return module


# === I716 redirect_target ======================================================================

def test_i716_redirect_target_resolves_scrubs_and_refuses_placeholders() -> None:
    assert redirect_target("/dashboard", ROOT) == DASH
    assert redirect_target("next", "https://h.test/a/b") == "https://h.test/a/next"
    assert redirect_target("https://h.test/z", ROOT) == "https://h.test/z"
    assert redirect_target("https://h.test:8443/z", ROOT) == "https://h.test:8443/z"  # kept as is
    assert redirect_target("/login?next=%2F#x", ROOT) == "https://h.test/login"
    assert redirect_target("https://u:p@h.test/x", ROOT) == "https://h.test/x"
    assert redirect_target("https://h.test", ROOT) == "https://h.test/"
    for non in (None, "", "   ", 7, ["a"], b"/x", {"a": 1}):
        assert redirect_target(non, ROOT) is None, non
    assert redirect_target("[REDACTED URL]", ROOT) is None
    secret_seg = "/api/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop/x"
    assert "[REDACTED]" in (scrub_header_value("location", secret_seg, ROOT) or "")  # vacuity
    assert redirect_target(secret_seg, ROOT) is None
    long = "/page" * 200
    assert (scrub_header_value("location", long, ROOT) or "").endswith("[TRUNCATED]")
    assert redirect_target(long, ROOT) is None
    long_query = "/x?" + "a=1&" * 200  # cut INSIDE the query: the mark would leave with it
    assert (scrub_header_value("location", long_query, ROOT) or "").endswith("[TRUNCATED]")
    assert redirect_target(long_query, ROOT) is None
    for scheme in ("javascript:alert(1)", "ftp://h.test/x", "mailto:a@h.test", "data:,x",
                   "file:///etc/passwd"):
        assert redirect_target(scheme, ROOT) is None, scheme
    assert redirect_target("https://[::1]/x", ROOT) is None              # hyp. 917
    assert redirect_target("https://[2001:db8::1]:8443/x", ROOT) is None
    # idempotence: the httpx signal is the SAME scrub
    for raw in ("/dashboard", "/login?next=%2F&code=SECRET#frag", "https://u:p@h.test/a/b?c=1",
                "next", "https://h.test:8443/p?q=1"):
        scrubbed = scrub_header_value("location", raw, ROOT)
        assert scrubbed is not None
        assert redirect_target(scrubbed, ROOT) == redirect_target(raw, ROOT) is not None, raw
    marks = rp._REDIRECT_UNUSABLE_MARKS
    assert marks == ("[REDACTED", "[TRUNCATED]")
    assert requestlog.REDACTED.startswith(marks[0])
    assert requestlog.TRUNCATED_SUFFIX.endswith(marks[1])
    # the query value never survives into the target (OAuth code, tokens…)
    assert redirect_target("/cb?code=SECRET&state=S2", ROOT) == "https://h.test/cb"


# === I717 same origin ==========================================================================

def test_i717_origin_key_normalises_case_and_default_ports_only() -> None:
    assert origin_key("HTTPS://H.test/") == origin_key("https://h.test:443/x") == (
        "https", "h.test", 443)
    assert origin_key("http://h.test/") != origin_key("https://h.test/")
    assert origin_key("https://h.test:8443/") != origin_key("https://h.test/")
    assert origin_key("http://h.test:80/") == origin_key("http://h.test/") == ("http", "h.test", 80)
    assert origin_key("https://h.test:8443/a") == ("https", "h.test", 8443)
    assert origin_key("http://h.test:443/") == ("http", "h.test", 443)  # not https
    for bad in ("https://h.test:99999/", "https://h.test:abc/", "ftp://h.test/", "h.test/x",
                "https:///x", "", "javascript:alert(1)", "https://[::1/"):
        assert origin_key(bad) is None, bad
    assert rp._redirect_key("https://h.test/a?b=1#c") == (("https", "h.test", 443), "/a", "b=1")
    assert rp._redirect_key("https://H.test:443") == (("https", "h.test", 443), "/", "")
    assert rp._redirect_key("https://[::1/") == (None, "https://[::1/", "")


# === I718 ITDash (MANDATORY) ===================================================================

def test_i718_root_302_to_dashboard_same_origin_is_followed_and_crawled(tmp_path: Path) -> None:
    run = _itdash(tmp_path / "a")
    assert run.katana() == [ROOT, DASH]  # AFTER the existing target
    root_argv = run.katana_argv(ROOT)
    assert run.katana_argv(DASH) == [DASH if a == ROOT else a for a in root_argv]
    assert "-dr" in run.katana_argv(DASH)
    ep = run.eps()[DASH]
    assert (ep.method, ep.source, ep.status, ep.host, ep.path) == (
        "GET", "recon", None, "h.test", "/dashboard")
    assert run.notes() == [
        "1 followed, 0 ignored (out-of-scope: 0, cross-origin: 0, loop: 0, cap: 0, known: 0, "
        "unsafe: 0, unusable: 0); 1 hop request(s)"]
    assert run.icons.seen.count(DASH) == 1
    assert run.hops() == [DASH]
    # the same scenario without a client: hop 1 only, no request at all
    bare = _itdash(tmp_path / "b", with_http=False)
    assert bare.katana() == [ROOT, DASH]
    assert DASH in bare.eps() and bare.eps()[DASH].status is None
    assert bare.notes() == [
        "1 followed, 0 ignored (out-of-scope: 0, cross-origin: 0, loop: 0, cap: 0, known: 0, "
        "unsafe: 0, unusable: 0); 0 hop request(s)"]
    assert bare.icons.seen == []


# === I719 cross-origin ignored (MANDATORY) =====================================================

CROSS_CASES = {
    "other-host": ("https://a.h.test/", "https://b.h.test/x"),
    "scheme-upgrade": ("http://a.h.test/", "https://a.h.test/"),
    "other-port": ("https://a.h.test/", "https://a.h.test:8443/"),
}


@pytest.mark.parametrize("case", list(CROSS_CASES))
def test_i719_cross_origin_redirect_is_ignored(case: str, tmp_path: Path) -> None:
    src, target = CROSS_CASES[case]
    kw: dict[str, Any] = {"assets": ("*.h.test",), "subfinder": _subfinder("a.h.test")}
    assert _guard(_scope(["*.h.test"])).covers_url(target)  # IN scope: only the origin differs
    run = _rf(tmp_path / "r", [_hx(src, status_code=302, header={"location": target})], **kw)
    calm = _rf(tmp_path / "c", [_hx(src, status_code=200)], **kw)
    assert run.notes() == [
        "0 followed, 1 ignored (out-of-scope: 0, cross-origin: 1, loop: 0, cap: 0, known: 0, "
        "unsafe: 0, unusable: 0); 0 hop request(s)"]
    assert run.katana() == calm.katana() == [src]
    assert target not in run.katana()
    assert sorted(run.eps()) == sorted(calm.eps())
    assert run.icons.seen == calm.icons.seen and target not in run.icons.seen
    tally = follow_redirects([(src, 302, target)], [src], lambda u: True, None)
    assert (tally.followed, tally.cross_origin, tally.ignored) == ([], 1, 1)


def test_i719_b_cross_origin_at_hop_two_keeps_the_followed_target(tmp_path: Path) -> None:
    b = "https://h.test/b"
    run = _rf(tmp_path / "r", [_hx(ROOT, status_code=302, header={"location": "/b"})],
              assets=("h.test", "other.h.test"),
              answers={b: _loc(302, "https://other.h.test/x")})
    assert run.notes() == [_note(1, requests=1, cross_origin=1)]
    assert run.katana() == [ROOT, b]
    assert "https://other.h.test/x" not in run.icons.seen
    assert "https://other.h.test/x" not in run.eps() and b in run.eps()


# === I720 out of scope ignored (MANDATORY) =====================================================

def _spy_guard(monkeypatch: pytest.MonkeyPatch) -> tuple[list[str], list[str]]:
    checked: list[str] = []
    redirected: list[str] = []
    check_url, check_redirect = ScopeGuard.check_url, ScopeGuard.check_redirect

    def spy_url(self: ScopeGuard, url: str, *a: Any, **k: Any) -> Decision:
        checked.append(url)
        return check_url(self, url, *a, **k)

    def spy_redirect(self: ScopeGuard, location: str, *a: Any, **k: Any) -> Decision:
        redirected.append(location)
        return check_redirect(self, location, *a, **k)

    monkeypatch.setattr(ScopeGuard, "check_url", spy_url)
    monkeypatch.setattr(ScopeGuard, "check_redirect", spy_redirect)
    return checked, redirected


OOS_CASES: dict[str, tuple[dict[str, Any], str, str, str]] = {
    "url-asset-path": ({"assets": ("https://app.test/app/",)}, "https://app.test/app/",
                       "/admin", "https://app.test/admin"),
    "url-exclusion": ({"url_exclusions": ("/private",)}, ROOT, "/private/x",
                      "https://h.test/private/x"),
}


@pytest.mark.parametrize("case", list(OOS_CASES))
def test_i720_out_of_scope_redirect_is_ignored(case: str, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    kw, src, location, target = OOS_CASES[case]
    checked, redirected = _spy_guard(monkeypatch)
    run = _rf(tmp_path / "r", [_hx(src, status_code=302, header={"location": location})],
              answers={target: _ok}, **kw)
    assert run.notes() == [
        "0 followed, 1 ignored (out-of-scope: 1, cross-origin: 0, loop: 0, cap: 0, known: 0, "
        "unsafe: 0, unusable: 0); 0 hop request(s)"]
    assert target not in run.icons.seen and target not in run.katana()
    assert target not in run.eps()
    assert target not in checked  # never checked (the spy itself is proven live by I727)
    assert redirected == []
    assert run.hops() == []


def test_i720_b_excluded_host_is_out_of_scope() -> None:
    guard = _guard(_scope(["*.h.test"]), hosts_excluded=["x.h.test"])
    tally = follow_redirects([("https://x.h.test/", 302, "/y")], [], guard.covers_url, None)
    assert (tally.followed, tally.out_of_scope, tally.ignored) == ([], 1, 1)


# === I721 loop (MANDATORY) =====================================================================

def test_i721_loop_a_b_a_is_stopped(tmp_path: Path) -> None:
    b = "https://h.test/b"
    run = _rf(tmp_path / "aba", [_hx(ROOT, status_code=302, header={"location": "/b"})],
              answers={b: _loc(302, "/")})
    assert run.notes() == [_note(1, requests=1, loop=1)]
    assert run.hops() == [b]
    assert ROOT not in run.icons.seen  # / never re-requested by the redirect step
    assert run.katana() == [ROOT, b]
    self_loop = _rf(tmp_path / "aa", [_hx(ROOT, status_code=302, header={"location": "/"})])
    assert self_loop.notes() == [_note(0, requests=0, loop=1)]
    assert self_loop.hops() == [] and self_loop.katana() == [ROOT]
    # function level: exact tally, fetch calls
    asked: list[str] = []

    def fetch(url: str) -> tuple[int, str | None]:
        asked.append(url)
        return (302, "/") if url == b else (200, None)

    tally = follow_redirects([(ROOT, 302, "/b")], [ROOT], lambda u: True, fetch)
    assert (tally.followed, tally.loop, tally.requests, asked) == ([b], 1, 1, [b])
    tally = follow_redirects([(ROOT, 302, "/")], [ROOT], lambda u: True, fetch)
    assert (tally.followed, tally.loop, tally.requests) == ([], 1, 0)
    # a loop that does not pass through the source: A -> B -> C -> B
    c = "https://h.test/c"
    asked.clear()
    tally = follow_redirects([(ROOT, 302, "/b")], [ROOT], lambda u: True,
                             lambda u: (asked.append(u), (302, "/c" if u == b else "/b"))[1])
    assert (tally.followed, tally.loop, tally.requests, asked) == ([b, c], 1, 2, [b, c])


# === I722 hop cap + request budget (MANDATORY) =================================================

def _chain(url: str) -> tuple[int, str | None]:
    k = int(url.rsplit("/", 1)[1])
    return 302, f"/{k + 1}"


def test_i722_hop_cap_and_request_budget(tmp_path: Path) -> None:
    assert MAX_REDIRECT_HOPS == 5 and MAX_REDIRECT_REQUESTS == 25
    asked: list[str] = []

    def fetch(url: str) -> tuple[int, str | None]:
        asked.append(url)
        return _chain(url)

    tally = follow_redirects([(ROOT, 302, "/1")], [ROOT], lambda u: True, fetch)
    assert tally.followed == [f"https://h.test/{k}" for k in range(1, 6)]
    assert (tally.cap, tally.requests, tally.ignored) == (1, 5, 1)
    assert asked == tally.followed and "https://h.test/6" not in asked
    # the same chain through the pipeline and the guarded client
    answers = {f"https://h.test/{k}": _loc(302, f"/{k + 1}") for k in range(1, 10)}
    run = _rf(tmp_path / "chain", [_hx(ROOT, status_code=302, header={"location": "/1"})],
              answers=answers)
    assert run.notes() == [_note(5, requests=5, cap=1)]
    assert run.hops() == [f"https://h.test/{k}" for k in range(1, 6)]
    assert run.katana() == [ROOT, *(f"https://h.test/{k}" for k in range(1, 6))]
    assert "https://h.test/6" not in run.eps()
    # the per-run budget: 30 chains that keep redirecting => EXACTLY 25 requests
    asked.clear()

    def endless(url: str) -> tuple[int, str | None]:
        asked.append(url)
        return 302, url.rsplit("/", 1)[0] + f"/n{len(asked)}"

    sources = [(f"https://s{i:02d}.h.test/", 302, "/t") for i in range(30)]
    tally = follow_redirects(sources, [s for s, _, _ in sources], lambda u: True, endless)
    assert tally.requests == len(asked) == 25
    assert len(tally.followed) == 25 + (30 - 5)  # budget spent: hop 1 still followed, unresolved
    # max_hops=1: / -> /1 -> /2
    asked.clear()
    tally = follow_redirects([(ROOT, 302, "/1")], [ROOT], lambda u: True, fetch, max_hops=1)
    assert (tally.followed, tally.requests, tally.cap) == (["https://h.test/1"], 1, 1)
    # max_requests=0: hop 1 only
    tally = follow_redirects([(ROOT, 302, "/1")], [ROOT], lambda u: True, fetch, max_requests=0)
    assert (tally.followed, tally.requests, tally.cap) == (["https://h.test/1"], 0, 0)


# === I723 safety / known / unusable / statuses =================================================

def test_i723_unsafe_known_unusable_and_statuses(tmp_path: Path) -> None:
    unsafe = _rf(tmp_path / "u", [_hx(ROOT, status_code=302, header={"location": "/logout"})],
                 answers={"https://h.test/logout": _ok})
    assert unsafe.notes() == [_note(unsafe=1)]
    assert "https://h.test/logout" not in unsafe.icons.seen
    assert "https://h.test/logout" not in unsafe.katana() + list(unsafe.eps())
    known = _rf(tmp_path / "k", [_hx(ROOT, status_code=302, header={"location": "/home"})],
                assets=("h.test", "https://h.test/home"))
    assert known.notes() == [_note(known=1)]
    assert known.katana() == ["https://h.test/home", ROOT]
    bare = _rf(tmp_path / "n", [_hx(ROOT, status_code=302)])
    assert bare.notes() == [_note(unusable=1)]
    assert bare.katana() == [ROOT]
    # two sources towards the SAME new target: 1 followed + 1 known
    tally = follow_redirects([("https://h.test/a", 302, "/z"), ("https://h.test/b", 302, "/z")],
                             [], lambda u: True, None)
    assert (tally.followed, tally.known) == (["https://h.test/z"], 1)
    # classification order: cross-origin AND out of scope => cross-origin
    tally = follow_redirects([(ROOT, 302, "https://evil.test/")], [], lambda u: False, None)
    assert (tally.cross_origin, tally.out_of_scope) == (1, 0)
    # out of scope AND unsafe => out-of-scope; unsafe AND known => unsafe
    tally = follow_redirects([(ROOT, 302, "/logout")], [], lambda u: False, None)
    assert (tally.out_of_scope, tally.unsafe) == (1, 0)
    tally = follow_redirects([(ROOT, 302, "/logout")], ["https://h.test/logout"],
                             lambda u: True, None)
    assert (tally.unsafe, tally.known) == (1, 0)
    # loop AND known (the source is a crawl target) => loop
    tally = follow_redirects([(ROOT, 302, "/")], [ROOT], lambda u: True, None)
    assert (tally.loop, tally.known) == (1, 0)
    # unusable before anything
    tally = follow_redirects([(ROOT, 302, "javascript:x")], [], lambda u: False, None)
    assert (tally.unusable, tally.cross_origin, tally.out_of_scope) == (1, 0, 0)
    # statuses
    assert frozenset({301, 302, 303, 307, 308}) == REDIRECT_STATUSES
    for status in (301, 302, 303, 307, 308):
        tally = follow_redirects([(ROOT, status, "/x")], [], lambda u: True, None)
        assert tally.followed == ["https://h.test/x"], status
    for status in (200, 300, 304, 404, None, True, 0, 399):
        tally = follow_redirects([(ROOT, cast(Any, status), "/x")], [], lambda u: True, None)
        assert tally == RedirectTally(), status
    for status in (200, 300, 304, 404):
        run = _rf(tmp_path / f"s{status}",
                  [_hx(ROOT, status_code=status, header={"location": "/x"})])
        assert run.notes() == [] and REDIRECT_STEP_TOOL not in run.tools(), status
        assert run.katana() == [ROOT] and run.hops() == []


# === I724 no 3xx: nothing changes (MANDATORY) ==================================================

def _world(root: Path, monkeypatch: pytest.MonkeyPatch, pipeline: Callable[..., Any]
           ) -> tuple[Scripted, Icons, Any, Memory]:
    """The ``test_recon_orchestration`` world (no 3xx), with a fixed clock and fixed ids."""
    root.mkdir(parents=True)
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(root))
    counter = itertools.count(1)
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=next(counter) << 96))
    scope = _scope(ASSETS, [BLOCKED])
    guard = _guard(scope, hosts_excluded=[BLOCKED])
    runner = _world_runner()
    icons = Icons({
        "https://a.ex.com/favicon.ico": lambda: httpx.Response(200, content=ICON),
        "https://b.ex.com/favicon.ico": lambda: httpx.Response(200, content=ICON),
        "https://cdn.ex.com/favicon.ico": lambda: httpx.Response(200, content=b""),
        "https://ex.org/favicon.ico": _raise_connect,
    })
    memory = Memory(root / "state", clock=lambda: CLOCK)
    report = pipeline(scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner,
                      light_nuclei=True, http=icons.client(guard), views_dir=root / "ws")
    return runner, icons, report, memory


def _world_view(root: Path, runner: Scripted, icons: Icons, report: Any,
                memory: Memory) -> dict[str, Any]:
    r = str(root)
    return {
        "steps": [(s.tool, s.ran, s.note.replace(r, "<ROOT>")) for s in report.steps],
        "launches": [([a.replace(r, "<ROOT>") for a in c.argv], c.stdin) for c in runner.calls],
        "seen": list(icons.seen),
        "endpoints.jsonl": memory.endpoints_path.read_bytes(),
        "assets.json": (root / "ws" / "assets.json").read_bytes(),
        "recon.md": (root / "ws" / "recon.md").read_bytes(),
        "oos_drops": report.oos_drops,
    }


def _without_triage(view: dict[str, Any]) -> dict[str, Any]:
    """BH65 (PLAN §BH65.6): the view minus EXACTLY the ``evidence`` key of each asset and the
    ``## Surface triage`` section."""
    inv = json.loads(view["assets.json"])
    for asset in inv["assets"]:
        del asset["evidence"]
    head, _, rest = view["recon.md"].partition(b"## Surface triage\n")
    return {**view, "recon.md": head + rest[rest.index(b"## Phase 0\n"):],
            "assets.json": (json.dumps(inv, sort_keys=True, indent=2, ensure_ascii=True)
                            + "\n").encode("ascii")}


def test_i724_no_3xx_is_byte_identical_and_sends_nothing_more(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = _world_view(tmp_path / "n", *_world(tmp_path / "n", monkeypatch, run_recon_pipeline))
    assert all(tool != REDIRECT_STEP_TOOL for tool, _, _ in now["steps"])
    assert all('"status_code": 3' not in out for out in _world_runner().httpx)  # no 3xx at all
    base = _base_pipeline(monkeypatch)
    if base is not None:
        old_root = tmp_path / "o"
        old = _world_view(old_root, *_world(old_root, monkeypatch, base.run_recon_pipeline))
        assert _without_triage(now) == old  # BH65: the ONLY delta since 95893e7
        assert _without_triage(now) != now  # never stale
    # --no-crawl WITH a 3xx: no step, no hop request, no followed endpoint
    nc = _itdash(tmp_path / "nc", crawl=False)
    assert nc.notes() == [] and REDIRECT_STEP_TOOL not in nc.tools()
    assert DASH not in nc.icons.seen and DASH not in nc.eps() and nc.katana() == []


# === I725 step and note ========================================================================

def test_i725_step_position_rendering_and_oos_untouched(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert REDIRECT_STEP_TOOL == "redirects"
    assert REDIRECT_NOTE == (
        "{followed} followed, {ignored} ignored (out-of-scope: {out_of_scope}, cross-origin: "
        "{cross_origin}, loop: {loop}, cap: {cap}, known: {known}, unsafe: {unsafe}, unusable: "
        "{unusable}); {requests} hop request(s)")
    records = [_hx(ROOT, status_code=302, header={"location": "/dashboard"}),
               _hx("https://g.test/", status_code=302, header={"location": "/private"}),
               _hx("https://h2.test/", status_code=301, header={"location": "https://evil.test/"})]
    kw: dict[str, Any] = {"assets": ("h.test", "g.test", "h2.test"),
                          "url_exclusions": ("/private",), "answers": {DASH: _ok}}
    run = _rf(tmp_path / "r", records, **kw)
    note = _note(1, requests=1, out_of_scope=1, cross_origin=1)
    assert run.notes() == [note]
    step = next(s for s in run.report.steps if s.tool == REDIRECT_STEP_TOOL)
    assert step.ran is True and "[oos:" not in step.note
    assert (step.hosts, step.urls, step.endpoints, step.raw_ref, step.dropped_out_of_scope,
            step.services) == ([], [], [], "", 0, [])
    tools = run.tools()
    assert tools[tools.index(REDIRECT_STEP_TOOL) + 1] == "katana"
    assert tools.index(REDIRECT_STEP_TOOL) < tools.index("katana")
    assert f"  [ran ] redirects: {note}" in run.report.tool_lines()
    monkeypatch.setattr(rp, "follow_redirects", lambda *a, **k: RedirectTally())
    without = _rf(tmp_path / "w", records, **kw)
    assert REDIRECT_STEP_TOOL not in without.tools()
    assert run.report.oos_drops == without.report.oos_drops
    assert [f.name for f in fields(ReconStep)] == [
        "tool", "ran", "note", "hosts", "urls", "endpoints", "raw_ref", "dropped_out_of_scope",
        "services"]
    # the note is the tally's, field by field
    tally = RedirectTally(followed=["a", "b"], out_of_scope=1, cross_origin=2, loop=3, cap=4,
                          known=5, unsafe=6, unusable=7, requests=8)
    assert tally.ignored == 28
    assert tally.note() == ("2 followed, 28 ignored (out-of-scope: 1, cross-origin: 2, loop: 3, "
                            "cap: 4, known: 5, unsafe: 6, unusable: 7); 8 hop request(s)")


# === I726 crawl cap ============================================================================

def _hosts(n: int) -> list[str]:
    return [f"h{i:02d}.h.test" for i in range(n)]


def _many(root: Path, n: int, pipeline: Callable[..., Any] = run_recon_pipeline) -> Rf:
    hosts = _hosts(n)
    records = [_hx(f"https://{hosts[0]}/", status_code=302, header={"location": "/dash"}),
               *(_hx(f"https://{h}/", status_code=200) for h in hosts[1:])]
    return _rf(root, records, assets=("*.h.test",), subfinder=_subfinder(*hosts),
               with_http=False, pipeline=pipeline)


def test_i726_followed_seeds_are_appended_after_existing_targets(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seed = "https://h00.h.test/dash"
    full = _many(tmp_path / "25", 25)
    existing = [f"https://{h}/" for h in _hosts(25)]
    assert full.katana() == existing and seed not in full.katana()
    caps = [s.note for s in full.report.steps if s.tool == CAP_STEP_TOOL]
    assert "katana: 1 of 26 crawl target(s) dropped by cap 25" in caps
    assert full.notes() == [_note(1)]
    assert seed in full.eps()  # recorded even when the crawl cap drops it
    base = _base_pipeline(monkeypatch)
    if base is not None:
        old = _many(tmp_path / "25o", 25, base.run_recon_pipeline)
        assert full.katana() == old.katana()
        assert [c.argv for c in full.runner.of("katana")] == [
            c.argv for c in old.runner.of("katana")]
    fewer = _many(tmp_path / "24", 24)
    assert fewer.katana() == [*(f"https://{h}/" for h in _hosts(24)), seed]
    assert not any(s.tool == CAP_STEP_TOOL and s.note.startswith("katana:")
                   for s in fewer.report.steps)


# === I727 the hop goes through the guard ======================================================

def test_i727_hop_requests_go_through_the_guard_and_fail_soft(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checked, _ = _spy_guard(monkeypatch)
    run = _itdash(tmp_path / "ok")
    assert run.client is not None and run.client.sent_count == len(run.icons.seen)
    assert checked.count(DASH) == 1 and run.icons.seen.count(DASH) == 1

    def response(url: str) -> HttpResponse:
        return HttpResponse(status=404, reason="", headers={}, body=b"", url=url, location=None,
                            elapsed_ms=0)

    failures: list[BaseException] = [
        ScopeViolation(Decision(False, "RATE_LIMITED", "t")),
        ScopeViolation(Decision(False, "UNSAFE_ACTION", "t")),
        OriginQuarantined("h.test"),
        httpx.ConnectError("refused"),
    ]
    class Failing:
        def __init__(self, exc: BaseException) -> None:
            self.exc = exc
            self.asked: list[str] = []

        def get(self, url: str, category: str, **kw: Any) -> HttpResponse:
            self.asked.append(url)
            if url == DASH:
                raise self.exc
            return response(url)

    for i, exc in enumerate(failures):
        failing = Failing(exc)
        r = _itdash(tmp_path / f"f{i}", http=failing)
        assert failing.asked.count(DASH) == 1, exc
        assert r.notes() == [_note(1, requests=1)], exc   # nothing ignored, chain stopped
        assert r.katana() == [ROOT, DASH] and DASH in r.eps(), exc
    # a REAL guard refusing the hop (RATE_LIMITED): nothing sent for it, recon completes
    scope = _scope(["h.test"])
    guard = _guard(scope)
    real = guard.check_url

    def deny(url: str, category: Any, *, mutating: bool = False) -> Decision:
        if url == DASH:
            return Decision(False, "RATE_LIMITED", "t")
        return real(url, category, mutating=mutating)

    monkeypatch.setattr(guard, "check_url", deny)
    limited = _itdash(tmp_path / "rl", guard=guard)
    assert DASH not in limited.icons.seen
    assert limited.notes() == [_note(1, requests=1)] and limited.katana() == [ROOT, DASH]
    # a Halt raised by the transport propagates
    def halt() -> httpx.Response:
        raise Halt("RATE_CAP", "test")

    with pytest.raises(Halt):
        _itdash(tmp_path / "halt", answers={DASH: halt})
    # _fetch_redirect: ONE http.get(url, "ACTIVE_SCANNING"), nothing else

    class Recorder:
        def __init__(self, result: BaseException | HttpResponse) -> None:
            self.calls: list[tuple[str, str, dict[str, Any]]] = []
            self.result = result

        def get(self, url: str, category: str, **kw: Any) -> HttpResponse:
            self.calls.append((url, category, kw))
            if isinstance(self.result, BaseException):
                raise self.result
            return self.result

    hop = HttpResponse(status=302, reason="", headers={}, body=b"", url=DASH, location="/n?x=1",
                       elapsed_ms=0)
    rec = Recorder(hop)
    assert rp._fetch_redirect(cast(HttpClient, rec), DASH) == (302, "/n?x=1")
    assert rec.calls == [(DASH, "ACTIVE_SCANNING", {})]
    for exc in failures:
        assert rp._fetch_redirect(cast(HttpClient, Recorder(exc)), DASH) is None
    with pytest.raises(Halt):
        rp._fetch_redirect(cast(HttpClient, Recorder(Halt("KILL_SWITCH", "t"))), DASH)
    with pytest.raises(KeyboardInterrupt):
        rp._fetch_redirect(cast(HttpClient, Recorder(KeyboardInterrupt())), DASH)


# === I728 katana keeps -dr, tools untouched ===================================================

def test_i728_katana_keeps_dr_and_tools_are_untouched(tmp_path: Path) -> None:
    assert KATANA_PINS == ("-duc", "-fs", "fqdn", "-dr")
    run = _rf(tmp_path / "r", [_hx(ROOT, status_code=302, header={"location": "/b"})],
              answers={"https://h.test/b": _loc(302, "/c"), "https://h.test/c": _ok})
    assert run.katana() == [ROOT, "https://h.test/b", "https://h.test/c"]
    for call in run.runner.of("katana"):
        assert "-dr" in call.argv, call.argv
    for call in run.runner.of("httpx"):
        assert not {"-fr", "-fhr", "-follow-redirects", "-follow-host-redirects"} & set(call.argv)
    if not _base_available():
        pytest.skip("git history unavailable: 95893e7 is absent")
    # HL1 (PLAN §HL1.6): the delivered RF1 range BASE..RF1_HEAD (immutable), then I743 / I755 /
    # I770 (was the working tree)
    quiet = _git("diff", "--quiet", BASE, RF1_HEAD, "--", "src/bughunter/tools",
                 "src/bughunter/security")
    assert quiet is not None and quiet.returncode == 0


# === I729 perimeter / compensation ============================================================

SRC_REL = "src/bughunter/orchestrator/recon_pipeline.py"
NEW_TEST = "tests/test_recon_follow_redirects.py"
SRC_AMENDED = frozenset({"run_recon_pipeline"})
SRC_ADDED = frozenset({"REDIRECT_STATUSES", "MAX_REDIRECT_HOPS", "MAX_REDIRECT_REQUESTS",
                       "REDIRECT_STEP_TOOL", "REDIRECT_NOTE", "_REDIRECT_UNUSABLE_MARKS",
                       "origin_key", "_redirect_key", "redirect_target", "RedirectTally",
                       "follow_redirects", "_fetch_redirect"})
SRC_IMPORTS_ADDED = ["bughunter.security.is_safe_read_url",
                     "bughunter.tools.recon.external.scrub_header_value"]
TEST_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "tests/test_multihost_fanout.py": (
        frozenset({"test_i715_perimeter_definitions_and_test_touches_are_exact"}),
        frozenset({"MH1_HEAD"})),
    "tests/test_hunter_toolbelt.py": (
        frozenset({"test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}),
        frozenset()),
    "tests/test_recon_signals_e2e.py": (
        frozenset({"test_i275_signals_open_no_new_action_surface"}), frozenset()),
}
ALLOWED = {"PLAN.md", SRC_REL, NEW_TEST, *TEST_TOUCHES}
QUIET_PATHS = ["tests/golden", "tests/fixtures", "tests/conftest.py", "packaging", "README.md",
               ".claude", "models"]


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment
    (the I654 / I688 / I715 helper, copied locally)."""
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
    yield SRC_REL, SRC_AMENDED, SRC_ADDED
    for rel, (amended, added) in TEST_TOUCHES.items():
        yield rel, amended, added


def test_i729_perimeter_definitions_imports_and_test_touches_are_exact() -> None:
    if not _base_available():
        pytest.skip("git history unavailable: 95893e7 is absent")
    # BH24 (PLAN §BH24.9): the RF1 range BASE..RF1_HEAD (immutable); untracked check -> I743
    changed = _names("diff", "--name-only", BASE, RF1_HEAD)
    assert changed <= ALLOWED, changed - ALLOWED
    assert SRC_REL in changed  # never stale
    assert _names("diff", "--name-only", BASE, RF1_HEAD, "--", "src/") == {SRC_REL}
    quiet = _git("diff", "--quiet", BASE, RF1_HEAD, "--", *QUIET_PATHS)
    assert quiet is not None and quiet.returncode == 0
    for rel, amended, added in _touched():
        base_src = _show(rel)
        now_src = _show(rel, RF1_HEAD)
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added, rel
        assert set(base) <= set(now), rel
        assert {k: v for k, v in base.items() if k not in amended} == {
            k: now[k] for k in base if k not in amended}, rel
        assert all(now[k] != base[k] for k in amended), rel  # never stale
        expected = sorted(_imports(base_src) + SRC_IMPORTS_ADDED) if rel == SRC_REL else (
            _imports(base_src))
        assert _imports(now_src) == expected, rel


def _diff_lines(rel: str) -> tuple[list[str], list[str]]:
    diff = _git("diff", "-U0", BASE, RF1_HEAD, "--", rel)  # BH24 (PLAN §BH24.9): RF1 range
    assert diff is not None and diff.returncode == 0, rel
    lines = diff.stdout.decode("utf-8").splitlines()
    added = [ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++")]
    removed = [ln[1:] for ln in lines if ln.startswith("-") and not ln.startswith("---")]
    return added, removed


def test_i729_b_touch_lines_are_exact() -> None:
    if not _base_available():
        pytest.skip("git history unavailable: 95893e7 is absent")
    added, removed = _diff_lines("tests/test_hunter_toolbelt.py")
    assert added == [
        "        # RF1 (PLAN §RF1.8): per-FILE, compensated by I729",
        '        "tests/test_recon_follow_redirects.py", "tests/test_recon_signals_e2e.py",',
    ]
    assert removed == []
    exclude = ":(" + "exclude)"  # split: this file never carries the pathspec literally
    for rel in TEST_TOUCHES:
        plus, _ = _diff_lines(rel)
        assert not any(exclude in ln for ln in plus), rel  # RF1 adds no exclude pathspec
        assert any("RF1 (PLAN §RF1.8)" in ln for ln in plus), rel  # every touch is commented


# === BH36: the mutants that survived RF1 (PLAN §BH36, I986–I993) ==============================

IP = "192.0.2.10"


def _ports(*ports: int) -> str:
    return _nmap_xml({IP: [(p, "http") for p in ports]})


def test_i986_a_relative_location_is_resolved_against_the_hop_that_sent_it() -> None:
    """RFC 3986 §5: the base is the page that answered, at EVERY hop, never the source."""
    answers = {"https://h.test/a/b": (302, "next"), "https://h.test/a/next": (307, "c/d"),
               "https://h.test/a/c/d": (301, "../e"), "https://h.test/a/e": (200, None)}
    asked: list[str] = []

    def fetch(url: str) -> tuple[int, str | None] | None:
        asked.append(url)
        return answers.get(url)

    tally = follow_redirects([(ROOT, 302, "/a/b")], [ROOT], lambda u: True, fetch)
    assert tally.followed == list(answers) == asked
    assert tally.note() == _note(4, requests=4)


def test_i986_b_the_pipeline_crawls_the_page_a_relative_hop_names(tmp_path: Path) -> None:
    first, second = "https://h.test/a/b", "https://h.test/a/next"
    run = _rf(tmp_path / "r", [_hx(ROOT, status_code=302, header={"location": "/a/b"})],
              answers={first: _loc(302, "next"), second: _ok})
    assert run.katana() == [ROOT, first, second]
    assert run.hops() == [first, second]
    assert {first, second} <= set(run.eps())
    assert run.notes() == [_note(2, requests=2)]
    wrong = "https://h.test/next"  # what the source as base would give
    assert wrong not in run.icons.seen and wrong not in run.eps()


def test_i987_a_redirect_seen_only_on_a_port_found_by_nmap_is_followed(tmp_path: Path) -> None:
    root, admin = "https://h.test:8443/", "https://h.test:8443/admin"
    run = _rf(tmp_path / "r", [_hx(ROOT, status_code=200, a=[IP])], assets=("h.test", IP),
              nmap=_ports(8443), answers={admin: _ok},
              pass2=[_hx(root, status_code=302, header={"location": "/admin"})])
    assert len(run.runner.of("httpx")) == 2  # vacuity: the second pass did run
    assert run.katana() == [ROOT, root, admin]
    assert run.hops() == [admin] and admin in run.eps()
    assert run.notes() == [_note(1, requests=1)]


def test_i988_the_first_answer_of_a_url_names_the_target(tmp_path: Path) -> None:
    """A URL asset on a port nmap finds again is probed twice: the first answer counts."""
    app, calm = "http://h.test:8080/", "http://h.test:8081/"
    old, new = f"{app}first", f"{app}second"
    moved: dict[str, object] = {"status_code": 302, "header": {"location": "/second"}}
    run = _rf(tmp_path / "r",
              [_hx(ROOT, status_code=200, a=[IP]), _hx(calm, status_code=200),
               _hx(app, status_code=302, header={"location": "/first"})],
              assets=("h.test", app, calm, IP), nmap=_ports(8080, 8081),
              pass2=[_hx(app, **moved), _hx(calm, **moved)])
    assert len(run.runner.of("httpx")) == 2
    assert run.katana() == [app, calm, ROOT, old]
    assert run.hops() == [old]
    assert old in run.eps() and not {new, f"{calm}second"} & set(run.eps())
    assert run.notes() == [_note(1, requests=1)]


def test_i989_the_redirect_of_a_clone_costs_no_request(tmp_path: Path) -> None:
    """b is a clone of a: only a is explored, on the ports nmap found too."""
    a, b = "https://a.h.test", "https://b.h.test"
    same: dict[str, object] = {"status_code": 200, "title": "Portal", "content_length": 100,
                               "a": [IP]}
    moved: dict[str, object] = {"status_code": 302, "header": {"location": "/admin"}}
    run = _rf(tmp_path / "r", [_hx(f"{a}/", **same), _hx(f"{b}/", **same)],
              assets=("*.h.test", IP), subfinder=_subfinder("a.h.test", "b.h.test"),
              nmap=_ports(8443), pass2=[_hx(f"{a}:8443/", **moved), _hx(f"{b}:8443/", **moved)],
              answers={f"{a}:8443/admin": _ok, f"{b}:8443/admin": _ok})
    assert f"{b}:8443/" in run.eps()  # vacuity: the clone's redirect WAS observed
    assert run.katana() == [f"{a}/", f"{a}:8443/", f"{a}:8443/admin"]
    assert run.hops() == [f"{a}:8443/admin"]
    assert run.notes() == [_note(1, requests=1)]


def test_i990_the_output_order_of_httpx_changes_nothing(tmp_path: Path) -> None:
    hosts = ("a.h.test", "b.h.test", "c.h.test")
    roots = [f"https://{h}/" for h in hosts]
    seeds = [f"{r}in" for r in roots]
    for i, order in enumerate(itertools.permutations(roots)):
        run = _rf(tmp_path / str(i),
                  [_hx(r, status_code=302, header={"location": "/in"}) for r in order],
                  assets=("*.h.test",), subfinder=_subfinder(*hosts),
                  answers={s: _ok for s in seeds})
        assert run.katana() == [*roots, *seeds], order
        assert run.hops() == seeds, order
        assert run.notes() == [_note(3, requests=3)], order


def test_i991_a_redirect_to_a_page_already_crawled_costs_nothing(tmp_path: Path) -> None:
    """The live root comes from httpx, not from the scope; httpx writes it without a slash."""
    app, bare = "https://h.test/app/", "https://h.test"
    run = _rf(tmp_path / "r",
              [_hx(bare, status_code=200), _hx(app, status_code=302, header={"location": "/"})],
              assets=("h.test", app))
    assert run.katana() == [app, bare]
    assert run.hops() == []
    assert run.notes() == [_note(0, known=1)]


@pytest.mark.parametrize("status", [[302], {"code": 302}, "302", 302.0])
def test_i992_a_status_that_is_not_an_integer_is_no_redirect(status: object,
                                                            tmp_path: Path) -> None:
    good, bad = "https://a.h.test/", "https://b.h.test/"
    run = _rf(tmp_path / "r", [_hx(bad, status_code=status, header={"location": "/x"}),
                              _hx(good, status_code=302, header={"location": "/x"})],
              assets=("*.h.test",), subfinder=_subfinder("a.h.test", "b.h.test"),
              answers={f"{good}x": _ok, f"{bad}x": _ok})
    assert run.katana() == [good, bad, f"{good}x"]  # the recon completes, b is still crawled
    assert run.hops() == [f"{good}x"]
    assert run.notes() == [_note(1, requests=1)]


def test_i993_an_ignored_target_is_booked_under_the_first_reason_that_applies() -> None:
    """The two neighbours of the FIXED order that nothing told apart yet."""
    out = "https://h.test/logout"  # unsafe AND the source itself
    tally = follow_redirects([(out, 302, "/logout")], [out], lambda u: True, None)
    assert tally.note() == _note(0, unsafe=1)
    chain = {f"https://h.test/{k}": (302, f"/{k + 1}") for k in range(1, 5)}
    chain["https://h.test/5"] = (302, "/seen")  # past the cap AND already crawled
    tally = follow_redirects([(ROOT, 302, "/1")], [ROOT, "https://h.test/seen"],
                             lambda u: True, chain.__getitem__)
    assert tally.note() == _note(5, requests=5, known=1)


# --- v1.107.1: every rule holds at EVERY hop, not only on the answer httpx saw ----------------

HOP = "https://h.test/x"


@pytest.mark.parametrize(("location", "target", "kw", "why"), [
    ("/private/y", "https://h.test/private/y", {"url_exclusions": ("/private",)},
     {"out_of_scope": 1}),
    ("/logout", "https://h.test/logout", {}, {"unsafe": 1}),
    ("/p" * 400, "https://h.test" + "/p" * 400, {}, {"unusable": 1}),
], ids=["out-of-scope", "unsafe", "unusable"])
def test_i994_a_second_hop_is_refused_like_the_first(
        location: str, target: str, kw: dict[str, Any], why: dict[str, int],
        tmp_path: Path) -> None:
    run = _rf(tmp_path / "r", [_hx(ROOT, status_code=302, header={"location": "/x"})],
              answers={HOP: _loc(302, location), target: _ok}, **kw)
    assert run.katana() == [ROOT, HOP]
    assert run.hops() == [HOP]
    assert target not in run.eps()
    assert run.notes() == [_note(1, requests=1, **why)]


def test_i994_b_the_query_of_a_second_hop_goes_nowhere(tmp_path: Path) -> None:
    clean = "https://h.test/cb"
    run = _rf(tmp_path / "r", [_hx(ROOT, status_code=302, header={"location": "/x"})],
              answers={HOP: _loc(302, "/cb?code=SECRET#f"), clean: _ok})
    assert run.katana() == [ROOT, HOP, clean]
    assert run.hops() == [HOP, clean] and clean in run.eps()
    assert "SECRET" not in repr(run.runner.calls) + repr(run.icons.seen) + repr(run.report)
    files = [p for p in run.root.rglob("*") if p.is_file()]
    assert files and not [p for p in files if b"SECRET" in p.read_bytes()]


ORIGINS = ("https://a.h.test", "https://b.h.test")


def _walk(depth: int, location: str | None, source: str = "/") -> tuple[RedirectTally, list[str]]:
    """On two origins: ``source`` -> /1 -> … -> /<depth-1>, whose ``Location`` is ``location``:
    the target number ``depth`` of each chain. Returns the tally and the URLs fetched."""
    pages = [f"/{k}" for k in range(1, depth)]
    sources: list[tuple[str, int | None, object]] = []
    answers: dict[str, tuple[int, str | None]] = {}
    for origin in ORIGINS:
        last = None if location is None else location.format(
            host=origin.removeprefix("https://"), here=pages[-1] if pages else source)
        nexts = [*pages, last]
        sources.append((origin + source, 302, nexts[0]))
        answers |= {origin + p: (302, n) for p, n in zip(pages, nexts[1:], strict=True)}
    asked: list[str] = []

    def fetch(url: str) -> tuple[int, str | None]:
        asked.append(url)
        return answers.get(url, (200, None))

    known = [*(s for s, _, _ in sources), *(f"{o}/seen" for o in ORIGINS)]
    tally = follow_redirects(sources, known, lambda u: ".h.test" in u and "/private" not in u,
                             fetch)
    return tally, asked


@pytest.mark.parametrize(("location", "source", "why"), [
    (None, "/", "unusable"),
    ("/p" * 400, "/", "unusable"),
    ("https://evil.test/", "/", "cross_origin"),            # out of scope too
    ("http://{host}/new", "/", "cross_origin"),
    ("https://{host}:8443/new", "/", "cross_origin"),
    ("/private/logout", "/", "out_of_scope"),               # unsafe too
    ("/logout", "/logout", "unsafe"),                       # in the chain and known too
    ("/", "/", "loop"),                                     # known too
    ("{here}", "/", "loop"),
    ("/seen", "/", "known"),
], ids=["no-location", "too-long", "other-host", "other-scheme", "other-port", "out-of-scope",
        "unsafe", "back-to-source", "to-itself", "known"])
def test_i995_a_target_is_refused_for_the_same_reason_at_every_depth(
        location: str | None, source: str, why: str) -> None:
    for depth in range(1, MAX_REDIRECT_HOPS + 2):  # the last one is past the cap: same reason
        tally, asked = _walk(depth, location, source)
        before = [f"{o}/{k}" for o in ORIGINS for k in range(1, depth)]
        assert tally.followed == asked == before, depth
        assert tally.note() == _note(len(before), requests=len(before), **{why: 2}), depth


def test_i996_a_target_is_cleaned_at_every_depth_then_capped() -> None:
    raw = "https://u:p@{host}/cb?code=SECRET#f"
    for depth in range(1, MAX_REDIRECT_HOPS + 1):
        tally, asked = _walk(depth, raw)
        assert tally.followed == asked == [
            u for o in ORIGINS for u in (*(f"{o}/{k}" for k in range(1, depth)), f"{o}/cb")], depth
        assert tally.note() == _note(2 * depth, requests=2 * depth), depth
    tally, asked = _walk(MAX_REDIRECT_HOPS + 1, raw)
    assert tally.followed == asked and not [u for u in asked if "/cb" in u]
    assert tally.note() == _note(10, requests=10, cap=2)


def test_i997_a_hop_follows_the_same_statuses_as_a_source() -> None:
    for status in (200, 201, 300, 301, 302, 303, 304, 305, 306, 307, 308, 399, 404, 500):
        answers: dict[str, tuple[int, str | None]] = {HOP: (status, "/y")}
        tally = follow_redirects([(ROOT, 302, "/x")], [ROOT], lambda u: True, answers.get)
        moved = status in (301, 302, 303, 307, 308)
        assert tally.followed == ([HOP, "https://h.test/y"] if moved else [HOP]), status
        assert tally.note() == _note(1 + moved, requests=1 + moved), status


def test_i998_a_page_reached_at_any_hop_is_followed_once() -> None:
    """The second source meets a page the first one reached at hop 2."""
    pages: dict[str, tuple[int, str | None]] = {HOP: (302, "/shared")}
    sources = [(f"https://h.test/{s}", 302, to) for s, to in (("a", "/x"), ("b", "/shared"))]
    tally = follow_redirects(sources, [u for u, _, _ in sources], lambda u: True, pages.get)
    assert tally.followed == [HOP, "https://h.test/shared"]
    assert tally.note() == _note(2, requests=2, known=1)


def test_i999_port_zero_is_not_the_default_port() -> None:
    assert origin_key("https://h.test:0/") == ("https", "h.test", 0)


# --- v1.107.2: no other state of the run turns a rule off -------------------------------------

def test_i1000_a_spent_budget_stops_the_requests_and_no_rule(tmp_path: Path) -> None:
    """30 redirecting hosts: the first 13 use the 25 requests up, the others are still judged."""
    hosts = [f"s{i:02d}.h.test" for i in range(30)]
    seen = f"https://{hosts[25]}/seen"
    to = {hosts[24]: "/", hosts[25]: "/seen", hosts[26]: "/private/y", hosts[27]: "/logout",
          hosts[28]: f"https://{hosts[28]}:8443/n"}
    answers = {f"https://{h}/t": _loc(302, "/u") for h in hosts}
    answers[f"https://{hosts[12]}/t"] = _loc(302, "/cb?code=SECRET")  # the 25th request
    answers |= {f"https://{h}/u": _ok for h in hosts}
    run = _rf(tmp_path / "r", [_hx(f"https://{h}/", status_code=302,
                                   header={"location": to.get(h, "/t")}) for h in hosts],
              assets=("*.h.test", seen), subfinder=_subfinder(*hosts), answers=answers,
              url_exclusions=("/private",))
    asked = [*(f"https://{h}/{p}" for h in hosts[:12] for p in "tu"), f"https://{hosts[12]}/t"]
    assert run.hops() == asked and len(asked) == 25
    unresolved = [f"https://{hosts[12]}/cb", *(f"https://{h}/t" for h in hosts[13:] if h not in to)]
    assert {u for u in run.eps() if not u.endswith(".test/")} == {*asked, *unresolved, seen}
    assert run.notes() == [_note(38, requests=25, loop=1, known=1, out_of_scope=1, unsafe=1,
                                 cross_origin=1)]
    assert "SECRET" not in repr(run.runner.calls) + repr(run.icons.seen) + repr(run.report)
    files = [p for p in run.root.rglob("*") if p.is_file()]
    assert files and not [p for p in files if b"SECRET" in p.read_bytes()]


def test_i1001_the_rules_do_not_depend_on_the_status_the_client_or_the_budget() -> None:
    refused = {"https://h.test:8443/n": "cross_origin", "/private/y": "out_of_scope",
               "/logout": "unsafe", "/": "loop", "/seen": "known", "/p" * 400: "unusable"}
    known = [ROOT, "https://h.test/seen"]
    clean = "https://h.test/cb"
    asked: list[str] = []

    def covers(url: str) -> bool:
        return "/private" not in url

    def spy(url: str) -> None:  # with no budget, it must not be called
        asked.append(url)

    for status in (301, 302, 303, 307, 308):
        for location, why in (*refused.items(), ("/cb?code=SECRET", "")):
            ignored = {why: 1} if why else {}
            last = [] if why else [clean]
            hops: dict[str, tuple[int, str | None]] = {HOP: (status, location),
                                                       clean: (200, None)}
            sources = [(ROOT, status, location)]
            for tally in (follow_redirects(sources, known, covers, None),
                          follow_redirects(sources, known, covers, spy, max_requests=0)):
                assert tally.followed == last, (status, location)
                assert tally.note() == _note(len(last), **ignored), (status, location)
            assert asked == [], (status, location)
            tally = follow_redirects([(ROOT, status, "/x")], known, covers, hops.get)
            assert tally.followed == [HOP, *last], (status, location)
            assert tally.note() == _note(1 + len(last), requests=1 + len(last), **ignored), (
                status, location)


def test_i1002_a_scope_httpx_first_pass_says_nothing_about_is_followed_too(
        tmp_path: Path) -> None:
    """An IP asset is never in the first pass: only nmap's ports bring its answers."""
    one, two = f"https://{IP}:8443/", f"https://{IP}:9443/"
    run = _rf(tmp_path / "r", [], assets=(IP, f"{two}seen"), nmap=_ports(8443, 9443),
              answers={f"{one}admin": _ok},
              pass2=[_hx(one, status_code=302, header={"location": "/admin"}),
                     _hx(two, status_code=302, header={"location": "/seen"})])
    assert len(run.runner.of("httpx")) == 2  # vacuity: a first pass, silent, then a second
    assert run.katana() == [f"{two}seen", one, two, f"{one}admin"]
    assert run.hops() == [f"{one}admin"] and f"{one}admin" in run.eps()
    assert run.notes() == [_note(1, requests=1, known=1)]


@pytest.mark.parametrize("with_http", [True, False], ids=["client", "no-client"])
@pytest.mark.parametrize("silent", [True, False], ids=["no-first-pass", "clones"])
def test_i1003_the_call_is_the_same_with_the_options_of_a_real_run(
        silent: bool, with_http: bool, tmp_path: Path) -> None:
    """What ``bughunter recon`` and ``campaign`` pass (the views above all) relaxes nothing."""
    base = f"https://{IP if silent else 'a.h.test'}"
    same: dict[str, object] = {"status_code": 200, "title": "Portal", "content_length": 100,
                               "a": [IP]}
    endless = range(8450, 8456)  # 6 chains without an end: 5 of them use the 25 requests up
    moved = (301, 302, 303, 307, 308)  # one status per chain: each of the 5 meets the hop cap
    to = {8440: "/private/y", 8441: "/", **dict.fromkeys(endless, "/1"), 8460: "/seen"}
    twins = [_hx(f"https://{h}.h.test/", **same) for h in "ab"]
    found = [_hx(f"{base}:{p}/", status_code=302, header={"location": t}) for p, t in to.items()]
    # an IP alone: httpx runs once, on nmap's ports; /seen is known only where the scope lists it
    run = _rf(tmp_path / "r", found if silent else twins, pass2=() if silent else found,
              assets=(IP,) if silent else ("a.h.test", "b.h.test", IP, f"{base}:8460/seen"),
              nmap=_ports(*to), url_exclusions=("/private",), with_http=with_http,
              answers={f"{base}:{p}/{k}": _loc(moved[p % 5], f"/{k + 1}") for p in endless
                       for k in range(1, 9)},
              pipeline=functools.partial(
                  run_recon_pipeline, views_dir=tmp_path / "ws", merge_views=True, jsluice=True,
                  light_nuclei=True, skip_over_cap=True))
    assert (tmp_path / "ws" / "assets.json").is_file()  # vacuity: the options are on
    assert len(run.runner.of("httpx")) == (1 if silent else 2)
    asked = [f"{base}:{p}/{k}" for p in endless[:5] for k in range(1, 6)] if with_http else []
    assert run.hops() == asked
    assert not [u for u in run.eps() if "/private" in u or u.endswith("/6")]
    ignored = {"out_of_scope": 1, "loop": 1, "known": 0 if silent else 1,
               "cap": 5 if with_http else 0}
    assert run.notes() == [_note((26 if with_http else 6) + silent, requests=len(asked),
                                 **ignored)]
