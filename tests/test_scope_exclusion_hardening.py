"""S6-4 (PLAN §S6-4.2/§S6-4.4, I184–I189): canonical path, case-insensitive path exclusions,
canonical host exclusions, blank/control hosts refused. Strictly a TIGHTENING of 04ee258.

Purely syntactic: no DNS, no network. The guard is the REAL ``ScopeGuard``.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote_to_bytes

import pytest

from bughunter.config import _split_exclusions, build_policy
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy, TestCategory
from bughunter.security.scope import (
    asset_allows_url,
    canonical_path,
    is_excluded,
    load_scope,
)
from bughunter.security.scope_guard import RateLimiter

ACTIVE: TestCategory = "ACTIVE_SCANNING"


def _verdict(guard: ScopeGuard, url: str) -> tuple[bool, str]:
    d = guard.check_url(url, ACTIVE, mutating=True)
    return d.allow, d.reason


def _config_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, assets: list[str],
                  exclusions: list[str]) -> ScopeGuard:
    """A guard built exactly as the CLI builds it: scope.json -> load_scope -> build_policy."""
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "bh-test/1.0")
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"assets": assets, "exclusions": exclusions}), encoding="utf-8")
    scope = load_scope(path)
    return ScopeGuard(scope.assets, build_policy(scope))


# --- I184 canonical_path table ---------------------------------------------------------------

@pytest.mark.parametrize(("path", "expected"), [
    ("/a//b", "/a/b"), ("/%61dmin/", "/admin/"), ("/ADMIN/", "/ADMIN/"), ("/a;x/b", "/a/b"),
    ("/;x/admin", "/admin"), ("/%C3%A9", "/é"), ("/é", "/é"), ("/", "/"), ("", ""),
    ("//admin//", "/admin/"), ("/api;v=1/admin/x", "/api/admin/x"), ("/%41DMIN/x", "/ADMIN/x"),
    ("/a%3bx/b", "/a/b"), ("/x/..%2e", "/x/..."), ("/x/%2e", None), ("/admin.", "/admin."),
    ("/...", "/..."),
])
def test_i184_canonical_path_table(path: str, expected: str | None) -> None:
    assert canonical_path(path) == expected


@pytest.mark.parametrize("path", [
    "%zz", "%4", "%", "%c0%ae%c0%ae", "%ff", "%ed%a0%80", "%e2%82", "..%00", "%00", "%0a",
    "%7f", "%c2%85", "%2f", "%5c", "%2561", "..", ".", "..;", "..%3b", "/\ud800",
    "/a/%zz/b", "/a%2fb", "/a%5cb", "/a\\b", "/a\x00b", "/a\x7fb", "/a\x85b", "/a\x9fb",
    "/a\nb", "/x/..%00/admin/", "/%c0%ae%c0%ae/admin/", "/x/..%3b/admin/", "/x/./y", "/%2e%2e",
    "/a/%E2%82", "/%c3/%a9",
])
def test_i184_canonical_path_refuses(path: str) -> None:
    assert canonical_path(path) is None


def test_i184_step_1_is_subsumed_by_step_3_f8() -> None:
    """(1) removed is an EQUIVALENT mutant (F8): ``unquote_to_bytes`` keeps a malformed
    escape verbatim, so its ``%`` reaches step (3) and is refused there."""
    for raw in ("%zz", "%4", "%", "/a%g1"):
        assert b"%" in unquote_to_bytes(raw)
        assert canonical_path(raw) is None
    with pytest.raises(UnicodeEncodeError):  # the raw lone surrogate of step (2), F8
        unquote_to_bytes("/\ud800")


@pytest.mark.parametrize("path", [
    "/\udfff", "\ud800%41", "/%", "%%", "%%%41", "/;", ";;;", "/" * 50, "/%f0%9f%98%80",
    "/\U0001f600", "/%F0%9F%98", "/%ef%bf%bf", "/\x00", "/%C0%80", "/%e0%80%af", "\x80",
    "/a;b;c/d;e", "/%3b", "/..%3B", "/%2E", "/ ", "/﻿",
])
def test_i184_never_raises(path: str) -> None:
    result = canonical_path(path)
    assert result is None or isinstance(result, str)


def test_i184_case_is_preserved_and_output_is_decoded() -> None:
    assert canonical_path("/Api/%55sers;jsessionid=X") == "/Api/Users"


# --- I185 path-exclusion vectors -------------------------------------------------------------

_EXCLUSIONS = ["https://h.example/admin/*", "https://h.example/api/admin/*",
               "https://h.example/Private/*"]
_EXCLUDED_PATHS = ["/%61dmin/", "//admin/", "/ADMIN/", "/%41DMIN/x", "/api;v=1/admin/x",
                   "/private/x", "/admin/", "/Private/x", "/administrator", "/api//admin/x",
                   "/;x/admin"]
_WITNESS_PATHS = ["/adm/", "/public/admin/", "/", "/api/v1/admin", "/x/admin/"]


@pytest.fixture(params=["h.example", "https://h.example/"], ids=["DOMAIN", "URL"])
def exclusion_guard(request: pytest.FixtureRequest, tmp_path: Path,
                    monkeypatch: pytest.MonkeyPatch) -> ScopeGuard:
    return _config_guard(tmp_path, monkeypatch, [request.param], _EXCLUSIONS)


def test_i185_config_derives_the_expected_rules() -> None:
    assert _split_exclusions(_EXCLUSIONS) == ([], ["/admin/*", "/api/admin/*", "/Private/*"])


@pytest.mark.parametrize("path", _EXCLUDED_PATHS)
def test_i185_vectors_are_excluded(exclusion_guard: ScopeGuard, path: str) -> None:
    url = f"https://h.example{path}"
    assert _verdict(exclusion_guard, url) == (False, "EXCLUDED")
    assert not exclusion_guard.covers_url(url)


@pytest.mark.parametrize("path", _WITNESS_PATHS)
def test_i185_witnesses_stay_admitted(exclusion_guard: ScopeGuard, path: str) -> None:
    url = f"https://h.example{path}"
    assert _verdict(exclusion_guard, url) == (True, "ALLOW")
    assert exclusion_guard.covers_url(url)


def test_i185_malformed_rule_excludes_everything(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    guard = _config_guard(tmp_path, monkeypatch, ["h.example"],
                          ["https://h.example/x/../admin/*"])
    assert guard.policy.url_exclusions == ["/x/../admin/*"]  # accepted by config as is
    for path in ("/public/", "/", "/adm/"):
        assert _verdict(guard, f"https://h.example{path}") == (False, "EXCLUDED"), path
        assert not guard.covers_url(f"https://h.example{path}")


def test_i185_malformed_path_is_excluded_fail_closed(exclusion_guard: ScopeGuard) -> None:
    assert exclusion_guard._url_excluded("/%zz")
    assert exclusion_guard._url_excluded("/%ff/x")
    assert not exclusion_guard._url_excluded("/public/")


def test_i185_malformed_path_excluded_even_without_rules() -> None:
    guard = ScopeGuard([detect_scope_asset("h.example")],
                       ExecutionPolicy(required_user_agent="bh/1.0"))
    assert guard._url_excluded("/%zz")
    assert not guard._url_excluded("/%41")


def test_i185_raw_disjunct_keeps_the_final_sigma_case_f9() -> None:
    """``"/AΣ".lower() == "/aς"`` but ``"/AΣB".lower() == "/aσb"`` (F9): only the legacy raw
    prefix test still excludes ``/AΣB`` under ``/AΣ/*`` — it kills "raw disjunct removed"."""
    guard = ScopeGuard([detect_scope_asset("h.example")], ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=1000, url_exclusions=["/AΣ/*"]))
    assert "/AΣ".lower() == "/aς" and "/AΣB".lower() == "/aσb"
    assert guard._url_excluded("/AΣB")
    assert _verdict(guard, "https://h.example/AΣB") == (False, "EXCLUDED")
    assert not guard._url_excluded("/aσb")  # backlog §S6-4.3 (g): not folded


# --- I186 (b) paths and malformed escapes ----------------------------------------------------

@pytest.mark.parametrize("path", [
    "/x/..%00/admin/", "/%c0%ae%c0%ae/admin/", "/x/..%3b/admin/", "/%zz", "/%ff", "/%e2%82",
    "/%ed%a0%80", "/%c2%85", "/%0a", "/%4",
])
def test_i186_malformed_paths_are_out_of_scope(exclusion_guard: ScopeGuard, path: str) -> None:
    url = f"https://h.example{path}"
    assert _verdict(exclusion_guard, url) == (False, "OUT_OF_SCOPE")
    assert not exclusion_guard.covers_url(url)
    for raw in ("h.example", "*.h.example", "https://h.example/"):
        assert not asset_allows_url(detect_scope_asset(raw), url)


def test_i186_coverage_compares_the_raw_path_f6() -> None:
    """Canonical path is a validity GATE for URL assets, never the prefix basis (F6)."""
    asset = detect_scope_asset("https://h.example/app/")
    for path in ("/app/", "/app", "/app/x", "/app/%61dmin/x"):
        assert asset_allows_url(asset, f"https://h.example{path}"), path
    for path in ("/%61pp/x", "//app/x", "/APP/x", "/app;x/y", "/apps"):
        assert not asset_allows_url(asset, f"https://h.example{path}"), path


# --- I187 canonical host exclusion (F3) ------------------------------------------------------

@pytest.fixture()
def wildcard_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScopeGuard:
    return _config_guard(tmp_path, monkeypatch, ["*.w.example"],
                         ["admin.w.example", "*.x.w.example"])


@pytest.mark.parametrize("host", [
    "admin.w.example.", "admin.w.example..", "ADMIN.w.example.", "a.x.w.example.",
    "admin.w.example", "A.X.W.EXAMPLE", "b.a.x.w.example...",
])
def test_i187_trailing_dot_and_case_cannot_dodge_a_host_exclusion(
        wildcard_guard: ScopeGuard, host: str) -> None:
    d = wildcard_guard.check_host(host)
    assert (d.allow, d.reason) == (False, "EXCLUDED")
    url = f"https://{host}/"
    assert _verdict(wildcard_guard, url) == (False, "EXCLUDED")
    assert not wildcard_guard.covers_url(url)


@pytest.mark.parametrize("host", ["www.w.example.", "www.w.example", "x.w.example."])
def test_i187_witnesses_stay_admitted(wildcard_guard: ScopeGuard, host: str) -> None:
    assert wildcard_guard.check_host(host).allow
    assert _verdict(wildcard_guard, f"https://{host}/") == (True, "ALLOW")
    assert wildcard_guard.covers_url(f"https://{host}/")


@pytest.mark.parametrize(("host", "rules", "expected"), [
    ("ADMIN.w.example.", ["admin.w.example"], True),
    ("ADMIN.W.EXAMPLE", ["admin.w.example"], True),
    ("admin.w.example...", ["admin.w.example"], True),
    ("a.x.w.example.", ["*.x.w.example"], True),
    ("x.w.example.", ["*.x.w.example"], False),
    ("10.0.0.1.", ["10.0.0.0/24"], True),
    ("admin.w.example.", ["admin.w.example."], True),  # legacy raw verdict kept
    (".", ["admin.w.example"], False),
    ("...", [""], False),  # folds to "" => skipped; raw "..." != ""
    ("www.w.example.", ["admin.w.example"], False),
])
def test_i187_is_excluded_direct(host: str, rules: list[str], expected: bool) -> None:
    assert is_excluded(host, rules) is expected


# --- I188 blank or control hosts -------------------------------------------------------------

@pytest.fixture()
def host_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScopeGuard:
    return _config_guard(tmp_path, monkeypatch, ["10.0.0.0/24", "h.example"], [])


@pytest.mark.parametrize("host", [
    "10.0.0.1\n", " 10.0.0.1", "10.0.0.1\t", "h.example ", "h.\x00example", "h .example",
    "h.example\xa0", "h.example　", "h.example ", "\x7fh.example", "h.example\x1f",
    "\x0b10.0.0.1", "10.0.0.1\r", " ", "\n", " ",
])
def test_i188_blank_or_control_host_is_bad_url(host_guard: ScopeGuard, host: str) -> None:
    d = host_guard.check_host(host)
    assert (d.allow, d.reason) == (False, "BAD_URL")


@pytest.mark.parametrize("host", ["H.EXAMPLE", "10.0.0.1", "h.example", "h.example."])
def test_i188_clean_hosts_unchanged(host_guard: ScopeGuard, host: str) -> None:
    assert host_guard.check_host(host).allow


def test_i188_empty_host_still_bad_url(host_guard: ScopeGuard) -> None:
    d = host_guard.check_host("")
    assert (d.allow, d.reason) == (False, "BAD_URL")


# --- I189 tightening proof against 04ee258 ---------------------------------------------------
# Verdicts computed on a throwaway worktree of 04ee258 (same guard construction, same corpus)
# and frozen below. At 04ee258 and now, ``covers_url(u) == check_url(u).allow`` for every
# corpus URL (limiter permissive, no window, no forbidden category), so one admitted set per
# scope stands for both checks.

I189_SCOPES: dict[str, tuple[list[str], list[str]]] = {
    "DOMAIN": (["h.example"], ["https://h.example/admin/*", "https://h.example/api/admin/*",
                               "https://h.example/Private/*"]),
    "URL_APP": (["https://h.example/app/"], ["https://h.example/app/admin/*"]),
    "WILDCARD": (["*.w.example"], ["admin.w.example", "*.x.w.example"]),
    "IPNET": (["intranet", "203.0.113.5", "10.0.0.0/24"], ["10.0.0.7", "10.0.0.128/25"]),
    "MALFORMED": (["h.example"], ["https://h.example/x/../admin/*"]),
}
I189_HOSTS: tuple[str, ...] = (
    "h.example", "H.EXAMPLE", "h.example.", "x.h.example", "evil.example",
    "www.w.example", "www.w.example.", "admin.w.example", "admin.w.example.",
    "admin.w.example..", "ADMIN.w.example.", "a.x.w.example", "a.x.w.example.",
    "w.example", "intranet", "INTRANET", "203.0.113.5", "10.0.0.1", "10.0.0.7",
    "10.0.0.200", "10.0.0.1\n", " 10.0.0.1", "10.0.0.1\t", "h.example ", "h.\x00example",
    "h .example", "h.example\xa0", "",
)
I189_URLS: tuple[str, ...] = tuple("https://h.example" + p for p in (
    "/", "/adm/", "/public/admin/", "/admin/", "/%61dmin/", "//admin/", "/ADMIN/",
    "/%41DMIN/x", "/administrator", "/api/admin/x", "/api;v=1/admin/x", "/Private/x",
    "/private/x", "/app", "/app/", "/app/x", "/%61pp/x", "//app/x", "/APP/x",
    "/app/admin/x", "/app/%61dmin/x", "/app//admin/x", "/app/ADMIN/", "/x/..%00/admin/",
    "/%c0%ae%c0%ae/admin/", "/x/..%3b/admin/", "/%zz", "/%ff", "/a//b", "/%C3%A9", "/é",
    "/a;x/b", "/public/", "/;x/admin", "/%0a", "/%c2%85", "/%e2%82", "/%ed%a0%80", "/%4",
)) + (
    "https://www.w.example/", "https://www.w.example./", "https://admin.w.example/",
    "https://admin.w.example./", "https://admin.w.example../", "https://ADMIN.w.example./",
    "https://a.x.w.example./", "http://intranet/", "http://203.0.113.5/x",
    "http://10.0.0.1/", "http://10.0.0.7/", "http://10.0.0.200/", "https://evil.example/",
)

OLD_ADMITTED_HOSTS: dict[str, tuple[str, ...]] = {
    "DOMAIN": (
        "h.example", "H.EXAMPLE", "h.example.", "h.example ", "h.example\xa0",
    ),
    "URL_APP": (
        "h.example", "H.EXAMPLE", "h.example ", "h.example\xa0",
    ),
    "WILDCARD": (
        "www.w.example", "www.w.example.", "admin.w.example.", "admin.w.example..",
        "ADMIN.w.example.", "a.x.w.example.",
    ),
    "IPNET": (
        "intranet", "INTRANET", "203.0.113.5", "10.0.0.1", "10.0.0.1\n", " 10.0.0.1", "10.0.0.1\t",
    ),
    "MALFORMED": (
        "h.example", "H.EXAMPLE", "h.example.", "h.example ", "h.example\xa0",
    ),
}


OLD_ADMITTED_URLS: dict[str, tuple[str, ...]] = {
    "DOMAIN": (
        "https://h.example/", "https://h.example/adm/", "https://h.example/public/admin/",
        "https://h.example/%61dmin/", "https://h.example//admin/", "https://h.example/ADMIN/",
        "https://h.example/%41DMIN/x", "https://h.example/api;v=1/admin/x",
        "https://h.example/private/x", "https://h.example/app", "https://h.example/app/",
        "https://h.example/app/x", "https://h.example/%61pp/x", "https://h.example//app/x",
        "https://h.example/APP/x", "https://h.example/app/admin/x",
        "https://h.example/app/%61dmin/x", "https://h.example/app//admin/x",
        "https://h.example/app/ADMIN/", "https://h.example/x/..%00/admin/",
        "https://h.example/%c0%ae%c0%ae/admin/", "https://h.example/%zz", "https://h.example/%ff",
        "https://h.example/a//b", "https://h.example/%C3%A9", "https://h.example/é",
        "https://h.example/a;x/b", "https://h.example/public/", "https://h.example/;x/admin",
        "https://h.example/%0a", "https://h.example/%c2%85", "https://h.example/%e2%82",
        "https://h.example/%ed%a0%80", "https://h.example/%4",
    ),
    "URL_APP": (
        "https://h.example/app", "https://h.example/app/", "https://h.example/app/x",
        "https://h.example/app/%61dmin/x", "https://h.example/app//admin/x",
        "https://h.example/app/ADMIN/",
    ),
    "WILDCARD": (
        "https://www.w.example/", "https://www.w.example./", "https://admin.w.example./",
        "https://admin.w.example../", "https://ADMIN.w.example./", "https://a.x.w.example./",
    ),
    "IPNET": (
        "http://intranet/", "http://203.0.113.5/x", "http://10.0.0.1/",
    ),
    "MALFORMED": (
        "https://h.example/", "https://h.example/adm/", "https://h.example/public/admin/",
        "https://h.example/admin/", "https://h.example/%61dmin/", "https://h.example//admin/",
        "https://h.example/ADMIN/", "https://h.example/%41DMIN/x",
        "https://h.example/administrator", "https://h.example/api/admin/x",
        "https://h.example/api;v=1/admin/x", "https://h.example/Private/x",
        "https://h.example/private/x", "https://h.example/app", "https://h.example/app/",
        "https://h.example/app/x", "https://h.example/%61pp/x", "https://h.example//app/x",
        "https://h.example/APP/x", "https://h.example/app/admin/x",
        "https://h.example/app/%61dmin/x", "https://h.example/app//admin/x",
        "https://h.example/app/ADMIN/", "https://h.example/x/..%00/admin/",
        "https://h.example/%c0%ae%c0%ae/admin/", "https://h.example/%zz", "https://h.example/%ff",
        "https://h.example/a//b", "https://h.example/%C3%A9", "https://h.example/é",
        "https://h.example/a;x/b", "https://h.example/public/", "https://h.example/;x/admin",
        "https://h.example/%0a", "https://h.example/%c2%85", "https://h.example/%e2%82",
        "https://h.example/%ed%a0%80", "https://h.example/%4",
    ),
}


FLIPPED_HOSTS: dict[str, tuple[str, ...]] = {
    "DOMAIN": (
        "h.example ", "h.example\xa0",
    ),
    "URL_APP": (
        "h.example ", "h.example\xa0",
    ),
    "WILDCARD": (
        "admin.w.example.", "admin.w.example..", "ADMIN.w.example.", "a.x.w.example.",
    ),
    "IPNET": (
        "10.0.0.1\n", " 10.0.0.1", "10.0.0.1\t",
    ),
    "MALFORMED": (
        "h.example ", "h.example\xa0",
    ),
}


FLIPPED_URLS: dict[str, tuple[str, ...]] = {
    "DOMAIN": (
        "https://h.example/%61dmin/", "https://h.example//admin/", "https://h.example/ADMIN/",
        "https://h.example/%41DMIN/x", "https://h.example/api;v=1/admin/x",
        "https://h.example/private/x", "https://h.example/x/..%00/admin/",
        "https://h.example/%c0%ae%c0%ae/admin/", "https://h.example/%zz", "https://h.example/%ff",
        "https://h.example/;x/admin", "https://h.example/%0a", "https://h.example/%c2%85",
        "https://h.example/%e2%82", "https://h.example/%ed%a0%80", "https://h.example/%4",
    ),
    "URL_APP": (
        "https://h.example/app/%61dmin/x", "https://h.example/app//admin/x",
        "https://h.example/app/ADMIN/",
    ),
    "WILDCARD": (
        "https://admin.w.example./", "https://admin.w.example../", "https://ADMIN.w.example./",
        "https://a.x.w.example./",
    ),
    "IPNET": (),
    "MALFORMED": (
        "https://h.example/", "https://h.example/adm/", "https://h.example/public/admin/",
        "https://h.example/admin/", "https://h.example/%61dmin/", "https://h.example//admin/",
        "https://h.example/ADMIN/", "https://h.example/%41DMIN/x",
        "https://h.example/administrator", "https://h.example/api/admin/x",
        "https://h.example/api;v=1/admin/x", "https://h.example/Private/x",
        "https://h.example/private/x", "https://h.example/app", "https://h.example/app/",
        "https://h.example/app/x", "https://h.example/%61pp/x", "https://h.example//app/x",
        "https://h.example/APP/x", "https://h.example/app/admin/x",
        "https://h.example/app/%61dmin/x", "https://h.example/app//admin/x",
        "https://h.example/app/ADMIN/", "https://h.example/x/..%00/admin/",
        "https://h.example/%c0%ae%c0%ae/admin/", "https://h.example/%zz", "https://h.example/%ff",
        "https://h.example/a//b", "https://h.example/%C3%A9", "https://h.example/é",
        "https://h.example/a;x/b", "https://h.example/public/", "https://h.example/;x/admin",
        "https://h.example/%0a", "https://h.example/%c2%85", "https://h.example/%e2%82",
        "https://h.example/%ed%a0%80", "https://h.example/%4",
    ),
}


def _i189_guard(assets: list[str], exclusions: list[str]) -> ScopeGuard:
    host_rules, url_rules = _split_exclusions(exclusions)
    return ScopeGuard([detect_scope_asset(a) for a in assets], ExecutionPolicy(
        required_user_agent="bh/1.0", host_exclusions=host_rules, url_exclusions=url_rules),
        limiter=RateLimiter(max_events=10**9))


def test_i189_corpus_is_frozen() -> None:
    assert (len(I189_SCOPES), len(I189_HOSTS), len(I189_URLS)) == (5, 28, 52)
    assert len(set(I189_HOSTS)) == len(I189_HOSTS) and len(set(I189_URLS)) == len(I189_URLS)
    for scope, frozen in (*OLD_ADMITTED_HOSTS.items(), *FLIPPED_HOSTS.items()):
        assert set(frozen) <= set(I189_HOSTS), scope
    for scope, frozen in (*OLD_ADMITTED_URLS.items(), *FLIPPED_URLS.items()):
        assert set(frozen) <= set(I189_URLS), scope
    assert sum(map(len, FLIPPED_HOSTS.values())) == 13
    assert sum(map(len, FLIPPED_URLS.values())) == 61


@pytest.mark.parametrize("scope", list(I189_SCOPES))
def test_i189_strictly_tightening_vs_04ee258(scope: str) -> None:
    guard = _i189_guard(*I189_SCOPES[scope])
    admitted_hosts = {h for h in I189_HOSTS if guard.check_host(h).allow}
    admitted_urls: set[str] = set()
    for url in I189_URLS:
        allowed = guard.check_url(url, ACTIVE, mutating=True).allow
        assert guard.covers_url(url) is allowed, url
        if allowed:
            admitted_urls.add(url)
    old_hosts, old_urls = set(OLD_ADMITTED_HOSTS[scope]), set(OLD_ADMITTED_URLS[scope])
    assert admitted_hosts - old_hosts == set()  # no refused -> admitted
    assert admitted_urls - old_urls == set()
    assert sorted(old_hosts - admitted_hosts) == sorted(FLIPPED_HOSTS[scope])
    assert sorted(old_urls - admitted_urls) == sorted(FLIPPED_URLS[scope])
