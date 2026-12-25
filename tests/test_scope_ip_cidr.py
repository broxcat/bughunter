"""S6-3 (PLAN §S6-3.2/§S6-3.4, I177–I182): guard membership of IP/CIDR assets, IP/CIDR
exclusions deny-first, dot-segment rejection. I183 (pipeline) is in test_recon_orchestration.py.

Everything is purely syntactic: no DNS, no network. The guard is the REAL ``ScopeGuard``.
"""

from __future__ import annotations

import ipaddress

import pytest

from bughunter.config import _split_exclusions, build_policy
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy, TestCategory
from bughunter.security.scope import (
    ScopeAsset,
    _has_dot_segment,
    _ip_literal,
    asset_allows_host,
    asset_allows_url,
    is_excluded,
)

ACTIVE: TestCategory = "ACTIVE_SCANNING"


def _a(value: str) -> ScopeAsset:
    return detect_scope_asset(value)


def _guard(assets: list[str], host_exclusions: list[str] | None = None,
           url_exclusions: list[str] | None = None) -> ScopeGuard:
    return ScopeGuard([_a(v) for v in assets], ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=1000,
        host_exclusions=host_exclusions or [], url_exclusions=url_exclusions or []))


def _verdict(guard: ScopeGuard, url: str) -> tuple[bool, str]:
    d = guard.check_url(url, ACTIVE)
    return d.allow, d.reason


# --- I177 canonical IP equality ---------------------------------------------------------------

def test_i177_ipv4_asset_admits_exactly_its_address() -> None:
    asset = _a("203.0.113.5")
    assert (asset.fmt, asset.normalized) == ("IP", "203.0.113.5")
    assert asset_allows_host(asset, "203.0.113.5")
    for host in ("203.0.113.6", "203.0.113.4", "203.0.113.50", "3.0.113.5"):
        assert not asset_allows_host(asset, host), host


@pytest.mark.parametrize("raw", ["2001:db8::1", "2001:DB8:0:0::1", "[2001:db8::1]"])
def test_i177_ipv6_asset_canonical_equality(raw: str) -> None:
    asset = _a(raw)
    assert (asset.fmt, asset.normalized) == ("IP", "2001:db8::1")
    for host in ("2001:db8::1", "2001:DB8::1", "2001:0db8:0:0:0:0:0:1", "2001:0db8:0:0::1"):
        assert asset_allows_host(asset, host), host
    for host in ("2001:db8::2", "2001:db8::", "2001:db8::1:0"):
        assert not asset_allows_host(asset, host), host


def test_i177_a_zoned_ip_asset_never_matches() -> None:
    asset = _a("fe80::1%eth0")
    assert asset.fmt == "IP" and "%" in asset.normalized
    for host in ("fe80::1", "FE80::1", "fe80::1%eth0", "fe80::1%25eth0", "fe80::2"):
        assert not asset_allows_host(asset, host), host


def test_i177_real_guard_allows_in_scope_ip_literals() -> None:
    guard = _guard(["203.0.113.5", "2001:db8::1"])
    assert guard.check_host("203.0.113.5").allow
    d = guard.check_host("203.0.113.6")
    assert (d.allow, d.reason) == (False, "OUT_OF_SCOPE")
    assert guard.check_host("2001:DB8::1").allow
    assert _verdict(guard, "http://[2001:db8::1]/") == (True, "ALLOW")
    assert _verdict(guard, "http://203.0.113.5:8080/x") == (True, "ALLOW")
    assert _verdict(guard, "https://[2001:0db8::1]:8443/a") == (True, "ALLOW")
    assert _verdict(guard, "http://203.0.113.6/") == (False, "OUT_OF_SCOPE")
    assert guard.covers_url("https://203.0.113.5/x") and not guard.covers_url("https://[::1]/")


# --- I178 CIDR membership ---------------------------------------------------------------------

@pytest.mark.parametrize(("cidr", "host", "expected"), [
    ("10.0.0.0/24", "10.0.0.0", True),
    ("10.0.0.0/24", "10.0.0.1", True),
    ("10.0.0.0/24", "10.0.0.255", True),
    ("10.0.0.0/24", "10.0.1.0", False),            # just above the upper bound
    ("10.0.0.0/24", "9.255.255.255", False),       # just below the lower bound
    ("10.0.0.5/24", "10.0.0.77", True),            # host bits set: strict=False
    ("10.0.0.5/24", "10.0.1.77", False),
    ("203.0.113.0/24", "203.0.113.0", True),
    ("203.0.113.0/24", "203.0.113.1", True),
    ("203.0.113.0/24", "203.0.113.255", True),
    ("203.0.113.0/24", "203.0.112.255", False),
    ("203.0.113.0/24", "203.0.114.0", False),
    ("2001:db8::/32", "2001:db8:ffff::1", True),
    ("2001:db8::/32", "2001:DB8::1", True),
    ("2001:db8::/32", "2001:db9::", False),
    ("2001:db8::/64", "2001:db8::ffff:ffff:ffff:ffff", True),
    ("2001:db8::/64", "2001:db8:0:1::", False),
    ("2001:db8::1/64", "2001:db8::99", True),      # host bits set: strict=False
    ("10.0.0.7/32", "10.0.0.7", True),             # /32 = equality
    ("10.0.0.7/32", "10.0.0.8", False),
    ("10.0.0.7/32", "10.0.0.6", False),
    ("2001:db8::7/128", "2001:db8::7", True),      # /128 = equality
    ("2001:db8::7/128", "2001:db8::8", False),
    ("10.0.0.0/8", "2001:db8::1", False),          # versions differ
    ("10.0.0.0/8", "::ffff:10.0.0.1", False),      # IPv4-mapped is IPv6: fail closed
    ("0.0.0.0/0", "::1", False),
    ("::/0", "10.0.0.1", False),
    ("fe80::/64", "fe80::1", True),
    ("fe80::%eth0/64", "fe80::1", False),          # R1: a zoned CIDR never matches
    ("fe80::%eth0/64", "fe80::1%eth0", False),
])
def test_i178_cidr_membership(cidr: str, host: str, expected: bool) -> None:
    asset = _a(cidr)
    assert asset.fmt == "CIDR"
    assert asset_allows_host(asset, host) is expected


def test_i178_zoned_cidr_is_parsed_by_ipaddress_so_r1_is_load_bearing() -> None:
    # F6: without the R1 guard ipaddress itself would admit fe80::1 under fe80::%eth0/64.
    assert _a("fe80::%eth0/64").normalized == "fe80::%eth0/64"
    assert ipaddress.IPv6Address("fe80::1") in ipaddress.ip_network("fe80::%eth0/64",
                                                                    strict=False)


def test_i178_real_guard_cidr() -> None:
    guard = _guard(["203.0.113.0/24", "2001:db8::/64"])
    assert guard.check_host("203.0.113.255").allow and guard.check_host("2001:db8::abc").allow
    assert guard.check_host("203.0.114.0").reason == "OUT_OF_SCOPE"
    assert guard.check_host("2001:db8:0:1::").reason == "OUT_OF_SCOPE"
    assert _verdict(guard, "https://203.0.113.77/x") == (True, "ALLOW")
    assert _verdict(guard, "https://[2001:db8::abc]/") == (True, "ALLOW")


# --- I179 disjunction and strict additivity -----------------------------------------------------

IP_ASSETS = ["203.0.113.5", "127.0.0.1", "2001:db8::1", "10.0.0.0/8", "0.0.0.0/0", "::/0"]
NAME_HOSTS = ["example.com", "acme.com", "localhost", "a.10.0.0.1.example",
              "203.0.113.5.nip.io", "intranet"]


@pytest.mark.parametrize("raw", IP_ASSETS)
def test_i179_ip_assets_never_admit_a_dns_name(raw: str) -> None:
    asset = _a(raw)
    assert asset.fmt in ("IP", "CIDR")
    for host in NAME_HOSTS:
        assert not asset_allows_host(asset, host), host
        assert not asset_allows_url(asset, f"https://{host}/"), host


@pytest.mark.parametrize("raw", ["example.com", "acme.com", "a.example.com", "localhost",
                                 "intranet", "*.example.com", "https://acme.com/",
                                 "https://example.com/"])
def test_i179_name_assets_never_admit_an_ip_literal(raw: str) -> None:
    asset = _a(raw)
    for host in ("127.0.0.1", "::1", "203.0.113.5", "2001:db8::1"):
        assert not asset_allows_host(asset, host), host


# Frozen corpus over NON-IP/CIDR assets. The expectation tables below were GENERATED ONCE by
# running the corpus through the OLD guard (`git show 1470b0e:src/bughunter/security/scope.py`
# loaded as a throwaway module, S6-3 base) and are hard-coded literals: they must never be
# regenerated from the code under test. Host verdicts must be IDENTICAL to the old ones; the
# only URL change allowed is True -> False on a dot-segment URL (S6-3.2 (4) and (6)).
CORPUS_ASSETS = {
    "example.com": "DOMAIN",
    "a.example.com": "SUBDOMAIN",
    "localhost": "HOSTNAME",
    "*.example.com": "WILDCARD_DOMAIN",
    "https://203.0.113.5/app/": "URL",
    "https://example.com/": "URL",
    "https://[2001:db8::1]/": "URL",
}
CORPUS_HOSTS = [
    "example.com", "a.example.com", "b.a.example.com", "EXAMPLE.COM", "localhost",
    "203.0.113.5", "127.0.0.1", "::1", "2001:db8::1", "2001:DB8::1", "2001:0db8:0:0::1",
    "0x7f.0.0.1", "2130706433", "127.1", "203.0.113.5.", "203.0.113.5\n", "[::1]",
    "[2001:db8::1]", "fe80::1%eth0", "203.0.113.5.nip.io", "a.10.0.0.1.example", "",
]
OLD_HOST_ADMITS: dict[str, tuple[str, ...]] = {
    "example.com": ("example.com", "EXAMPLE.COM"),
    "a.example.com": ("a.example.com",),
    "localhost": ("localhost",),
    "*.example.com": ("a.example.com", "b.a.example.com"),
    "https://203.0.113.5/app/": ("203.0.113.5",),
    "https://example.com/": ("example.com", "EXAMPLE.COM"),
    "https://[2001:db8::1]/": (),  # normalised to https://2001:db8::1/: covers nothing (as old)
}
CORPUS_URLS = [
    "https://example.com/", "https://example.com/x/../y", "https://example.com/./x",
    "https://example.com/a/..;jsessionid=1/b", "https://example.com/app/.well-known",
    "https://example.com/app/x..y", "https://example.com/app/...",
    "https://example.com/?q=../x", "https://a.example.com/", "https://a.example.com/..;/admin",
    "https://localhost/", "https://localhost/.", "https://203.0.113.5/app/x",
    "https://203.0.113.5/app/../admin", "https://203.0.113.5/app/..%3b/admin",
    "https://203.0.113.5/app/.;/x", "https://203.0.113.5/other", "https://203.0.113.5/app",
    "https://[2001:db8::1]/", "https://[2001:db8::1]/x/..", "http://127.0.0.1/",
    "https://203.0.113.5.nip.io/app/",
]
OLD_URL_ADMITS: dict[str, tuple[str, ...]] = {
    "example.com": (
        "https://example.com/", "https://example.com/x/../y", "https://example.com/./x",
        "https://example.com/a/..;jsessionid=1/b", "https://example.com/app/.well-known",
        "https://example.com/app/x..y", "https://example.com/app/...",
        "https://example.com/?q=../x"),
    "a.example.com": ("https://a.example.com/", "https://a.example.com/..;/admin"),
    "localhost": ("https://localhost/", "https://localhost/."),
    "*.example.com": ("https://a.example.com/", "https://a.example.com/..;/admin"),
    "https://203.0.113.5/app/": (
        "https://203.0.113.5/app/x", "https://203.0.113.5/app/../admin",
        "https://203.0.113.5/app/..%3b/admin", "https://203.0.113.5/app/.;/x",
        "https://203.0.113.5/app"),
    "https://example.com/": (
        "https://example.com/", "https://example.com/x/../y", "https://example.com/./x",
        "https://example.com/a/..;jsessionid=1/b", "https://example.com/app/.well-known",
        "https://example.com/app/x..y", "https://example.com/app/...",
        "https://example.com/?q=../x"),
    "https://[2001:db8::1]/": (),
}
# The corpus URLs carrying a dot segment (hand-listed, NOT computed by _has_dot_segment).
DOT_SEGMENT_CORPUS_URLS = frozenset({
    "https://example.com/x/../y", "https://example.com/./x",
    "https://example.com/a/..;jsessionid=1/b", "https://a.example.com/..;/admin",
    "https://localhost/.", "https://203.0.113.5/app/../admin",
    "https://203.0.113.5/app/..%3b/admin", "https://203.0.113.5/app/.;/x",
    "https://[2001:db8::1]/x/..",
})
# BH67 (PLAN §BH67.6): what an IPv6 literal URL asset gains over 1470b0e, written by hand; the
# OLD_* tables stay as recorded.
BH67_HOST_GAINS: dict[str, tuple[str, ...]] = {
    "https://[2001:db8::1]/": ("2001:db8::1", "2001:DB8::1", "2001:0db8:0:0::1")}
BH67_URL_GAINS: dict[str, tuple[str, ...]] = {
    "https://[2001:db8::1]/": ("https://[2001:db8::1]/",)}


@pytest.mark.parametrize("raw", list(CORPUS_ASSETS))
def test_i179_host_verdicts_identical_to_1470b0e(raw: str) -> None:
    asset = _a(raw)
    assert asset.fmt == CORPUS_ASSETS[raw]
    got = tuple(h for h in CORPUS_HOSTS if asset_allows_host(asset, h))
    assert got == OLD_HOST_ADMITS[raw] + BH67_HOST_GAINS.get(raw, ())


@pytest.mark.parametrize("raw", list(CORPUS_ASSETS))
def test_i179_url_verdicts_only_lose_dot_segments_vs_1470b0e(raw: str) -> None:
    asset = _a(raw)
    got = tuple(u for u in CORPUS_URLS if asset_allows_url(asset, u))
    kept = tuple(u for u in OLD_URL_ADMITS[raw] if u not in DOT_SEGMENT_CORPUS_URLS)
    assert got == kept + BH67_URL_GAINS.get(raw, ())


# --- I180 alternate forms refused, never an exception -----------------------------------------

NOT_IP_LITERALS = [
    "0x7f.0.0.1", "2130706433", "127.1", "127.000.000.001", "127.0.0.1.", "127.0.0.1\n",
    " 127.0.0.1", "127.0.0.1 ", "[127.0.0.1]", "203.000.113.005", "203.0.113.5.",
    "203.0.113.5\n", "1١.0.0.1", "fe80::1%eth0", "fe80::1%25eth0", "fe80::1%", "[fe80::1]",
    "[2001:db8::1]", "::1\n", "::ffff:010.0.0.1", "", ":", ":::", "::::", "1.2.3", "256.0.0.1",
    "1.2.3.4/24", "a" * 300, "example.com", "1.2.3.4.5", "1.2.3.-4", "1:2:3:4:5:6:7:8:9",
]


@pytest.mark.parametrize("value", NOT_IP_LITERALS)
def test_i180_ip_literal_refuses_alternate_forms_without_raising(value: str) -> None:
    assert _ip_literal(value) is None


@pytest.mark.parametrize(("value", "expected"), [
    ("203.0.113.5", ipaddress.IPv4Address("203.0.113.5")),
    ("0.0.0.0", ipaddress.IPv4Address("0.0.0.0")),
    ("255.255.255.255", ipaddress.IPv4Address("255.255.255.255")),
    ("2001:DB8::1", ipaddress.IPv6Address("2001:db8::1")),
    ("::ffff:203.0.113.5", ipaddress.IPv6Address("::ffff:203.0.113.5")),
])
def test_i180_ip_literal_accepts_strict_literals(
        value: str, expected: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    got = _ip_literal(value)
    assert got == expected and type(got) is type(expected)


# The ":" and "[" / "]" guards of _ip_literal are EQUIVALENT mutants (IPv6Address already
# rejects bracketed or colon-less values); the "%" guard is load-bearing (F4: ipaddress parses
# a zone and ignores it for membership).
@pytest.mark.parametrize("value", NOT_IP_LITERALS + ["::ffff:127.0.0.1", "::ffff:7f00:1"])
@pytest.mark.parametrize("raw", ["127.0.0.1", "127.0.0.0/8", "fe80::/64", "fe80::1",
                                 "203.0.113.5"])
def test_i180_alternate_forms_never_admitted(raw: str, value: str) -> None:
    assert asset_allows_host(_a(raw), value) is False


def test_i180_zone_ids_refused_under_a_link_local_cidr() -> None:
    asset = _a("fe80::/64")
    assert asset_allows_host(asset, "fe80::1")
    for host in ("fe80::1%eth0", "fe80::1%25eth0", "[fe80::1]"):
        assert not asset_allows_host(asset, host), host
    guard = _guard(["fe80::/64"])
    assert not guard.check_url("http://[fe80::1%25eth0]/", ACTIVE).allow
    assert not guard.check_url("http://[fe80::1%eth0]/", ACTIVE).allow
    assert not guard.check_host("fe80::1%eth0").allow
    assert not guard.covers_url("http://[fe80::1%25eth0]/")


@pytest.mark.parametrize("value", NOT_IP_LITERALS)
def test_i180_garbage_never_raises_in_the_guard(value: str) -> None:
    guard = _guard(["127.0.0.0/8", "fe80::/64", "203.0.113.5"], ["10.0.0.0/8", "bad/99"])
    # S6-4.2(5) (strengthened, was: a padded strict literal admitted after strip): check_host
    # refuses any blank/control char before anything else; nothing here is admitted.
    assert guard.check_host(value).allow is False
    assert is_excluded(value, ["10.0.0.0/8", "garbage", "1.2.3.4/33", "::/129"]) is False


# --- I181 IP/CIDR exclusions deny-first --------------------------------------------------------

def test_i181_cidr_and_bare_ip_exclusions_win_over_a_covering_asset() -> None:
    guard = _guard(["10.0.0.0/24"], ["10.0.0.128/25", "10.0.0.7"])
    assert guard.check_host("10.0.0.129").reason == "EXCLUDED"
    assert guard.check_host("10.0.0.255").reason == "EXCLUDED"
    assert guard.check_host("10.0.0.127").allow
    assert guard.check_host("10.0.0.7").reason == "EXCLUDED"
    assert guard.check_host("10.0.0.6").allow and guard.check_host("10.0.0.8").allow
    assert _verdict(guard, "https://10.0.0.129/") == (False, "EXCLUDED")


@pytest.mark.parametrize(("host", "rules", "expected"), [
    ("10.0.0.129", ["10.0.0.128/25"], True),
    ("10.0.0.127", ["10.0.0.128/25"], False),
    ("10.0.0.7", ["10.0.0.7"], True),              # bare IP rule = /32
    ("10.0.0.8", ["10.0.0.7"], False),
    ("10.0.0.77", ["10.0.0.5/24"], True),          # host bits kept by _split_exclusions
    ("2001:db8::77", ["2001:db8::5/32"], True),
    ("::ffff:10.0.0.9", ["10.0.0.0/24"], True),    # IPv4-mapped host, IPv4 rule
    ("::ffff:10.0.1.9", ["10.0.0.0/24"], False),
    ("::ffff:10.0.0.9", ["10.0.0.9"], True),
    ("2001:db8::5", ["2001:db8::/64"], True),
    ("2001:DB8::5", ["2001:db8::/64"], True),
    ("2001:0db8::1", ["2001:db8::1"], True),       # canonical, not string, equality
    ("2001:db8:0:1::", ["2001:db8::/64"], False),
    ("10.0.0.9", ["*.example.com"], False),        # non-network rule skipped, no exception
    ("10.0.0.9", ["*.example.com", "garbage", "10.0.0.0/24"], True),
    ("10.0.0.9", ["2001:db8::/32"], False),        # versions differ
    ("0x0a.0.0.9", ["10.0.0.0/8"], False),         # not a literal (never admitted either)
    ("a.example.com", ["10.0.0.0/8"], False),
])
def test_i181_is_excluded_ip_branch(host: str, rules: list[str], expected: bool) -> None:
    assert is_excluded(host, rules) is expected


# Name/wildcard results of is_excluded, generated once on 1470b0e (same procedure as I179).
EXCLUSION_HOSTS = CORPUS_HOSTS + ["*.example.com", "*.b.example.com"]
OLD_EXCLUDED_BY_RULE: dict[str, tuple[str, ...]] = {
    "example.com": ("example.com", "EXAMPLE.COM"),  # S6-4.2(4): case-folded host form too
    "*.example.com": ("a.example.com", "b.a.example.com", "*.example.com", "*.b.example.com"),
    "localhost": ("localhost",),
    "a.example.com": ("a.example.com", "*.example.com"),
    "*.a.example.com": ("b.a.example.com", "*.example.com"),
}


@pytest.mark.parametrize("rule", list(OLD_EXCLUDED_BY_RULE))
def test_i181_name_and_wildcard_exclusions_unchanged(rule: str) -> None:
    got = tuple(h for h in EXCLUSION_HOSTS if is_excluded(h, [rule]))
    assert got == OLD_EXCLUDED_BY_RULE[rule]


def test_i181_real_guard_loaded_through_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "bh-test/1.0")
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")
    raw = ["203.0.113.5", "203.0.113.200", "203.0.113.0/28", "2001:DB8::/120",
           "2001:db8::abcd", "*.example.com"]
    scope = Scope(assets=[_a("203.0.113.0/24"), _a("2001:db8::/64"), _a("*.example.com")],
                  exclusions=raw)
    expected_rules = ["203.0.113.5", "203.0.113.200", "203.0.113.0/28", "2001:db8::/120",
                      "2001:db8::abcd", "*.example.com"]
    assert _split_exclusions(raw) == (expected_rules, [])
    policy = build_policy(scope)
    assert policy.host_exclusions == expected_rules
    guard = ScopeGuard(scope.assets, policy)
    for host in ("203.0.113.5", "203.0.113.9", "203.0.113.15", "203.0.113.200",
                 "::ffff:203.0.113.5", "2001:db8::ff", "2001:db8::abcd"):
        assert guard.check_host(host).reason == "EXCLUDED", host
    assert _verdict(guard, "https://203.0.113.5/") == (False, "EXCLUDED")
    assert _verdict(guard, "http://[2001:db8::7]/") == (False, "EXCLUDED")
    assert not guard.covers_url("https://203.0.113.5/")
    for host in ("203.0.113.16", "203.0.113.199", "2001:db8::100"):
        assert guard.check_host(host).allow, host
    assert _verdict(guard, "https://203.0.113.16/") == (True, "ALLOW")
    assert guard.check_host("::ffff:203.0.113.16").reason == "OUT_OF_SCOPE"  # fail closed
    # A rule with host bits (config keeps "10.0.0.5/24" as is) still excludes: strict=False.
    bits = Scope(assets=[_a("10.0.0.0/16")], exclusions=["10.0.0.5/24"])
    bits_policy = build_policy(bits)
    assert bits_policy.host_exclusions == ["10.0.0.5/24"]
    bits_guard = ScopeGuard(bits.assets, bits_policy)
    assert bits_guard.check_host("10.0.0.77").reason == "EXCLUDED"
    assert _verdict(bits_guard, "http://10.0.0.77/") == (False, "EXCLUDED")
    assert bits_guard.check_host("10.0.1.77").allow


# --- I182 dot segments rejected --------------------------------------------------------------

@pytest.mark.parametrize(("path", "expected"), [
    ("/.", True), ("/..", True), ("/a/./b", True), ("/a/../b", True), ("/a/..;/b", True),
    ("/a/.;x/b", True), ("/a/..%3b/b", True), ("/a/..%3B/b", True), ("/a/..;jsessionid=1/b", True),
    ("/a/%2e%2e/b", True), ("/a/.%3bx", True),
    ("/", False), ("", False), ("/.well-known", False), ("/x..y", False), ("/...", False),
    ("/..x", False), ("/a.", False), ("/;", False), ("/.x;y", False), ("/a;../b", False),
])
def test_i182_has_dot_segment(path: str, expected: bool) -> None:
    assert _has_dot_segment(path) is expected


DOT_URLS = [
    "https://h.example/app/../admin/", "https://h.example/app/./x", "https://h.example/app/..",
    "https://h.example/app/..;/admin/", "https://h.example/app/.;/x",
    "https://h.example/app/..%3b/admin/", "https://h.example/app/..;jsessionid=x/admin/",
    "https://h.example/app/..%3B/admin/", "https://h.example/./app/",
]
STILL_COVERED = [
    "https://h.example/app/.well-known", "https://h.example/app/x..y", "https://h.example/app/...",
    "https://h.example/app/?q=../x", "https://h.example/app/", "https://h.example/app/..x",
]


def _dot_guards() -> list[ScopeGuard]:
    # (a) path-restricted URL asset; (b) DOMAIN asset, where a dot segment would otherwise
    # bypass the /admin/* URL exclusion.
    return [_guard(["https://h.example/app/"], url_exclusions=["/admin/*"]),
            _guard(["h.example"], url_exclusions=["/admin/*"])]


@pytest.mark.parametrize("url", DOT_URLS)
def test_i182_dot_segment_urls_are_out_of_scope(url: str) -> None:
    for guard in _dot_guards():
        assert _verdict(guard, url) == (False, "OUT_OF_SCOPE")
        assert not guard.covers_url(url)
        d = guard.check_redirect(url, "https://h.example/app/", ACTIVE)
        assert (d.allow, d.reason) == (False, "REDIRECT_OUT_OF_SCOPE")
    scope = Scope(assets=[_a("h.example"), _a("https://h.example/app/")], exclusions=[])
    assert not scope.allows_url(url)


@pytest.mark.parametrize("url", STILL_COVERED)
def test_i182_look_alike_paths_stay_covered(url: str) -> None:
    for guard in _dot_guards():
        assert _verdict(guard, url) == (True, "ALLOW")
        assert guard.covers_url(url)


def test_i182_exclusion_still_applies_and_every_asset_format_rejects_dot_segments() -> None:
    _, domain = _dot_guards()
    assert _verdict(domain, "https://h.example/admin/") == (False, "EXCLUDED")
    for raw, url in (("203.0.113.5", "https://203.0.113.5/a/../b"),
                     ("203.0.113.0/24", "https://203.0.113.9/./b"),
                     ("*.example.com", "https://a.example.com/..;/b"),
                     ("intranet", "https://intranet/x/.."),
                     ("a.example.com", "https://a.example.com/..%3b/b")):
        asset = _a(raw)
        assert not asset_allows_url(asset, url), url
        assert asset_allows_url(asset, url.replace("/..", "/x").replace("/.", "/y")), url
