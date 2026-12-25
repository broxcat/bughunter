"""BH68 — an exclusion with an explicit port (``h:44514``, ``http://h:44514/``) withdraws that
host:port, and only that one, from ``ScopeGuard`` AND from the notebook (PLAN « Incrément
BH68 », §BH68.8 I931–I944). No network, no model: only ``.example`` hosts and reserved IPs.
"""

from __future__ import annotations

import ast
import itertools
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bughunter import cli
from bughunter.config import _split_exclusions, build_policy
from bughunter.memory import Endpoint
from bughunter.notebook import write_notebook
from bughunter.notebook.leads import (
    LeadsReport,
    _host_in_scope,
    _host_ports_excluded,
    _url_in_scope,
    load_table,
    route_leads,
)
from bughunter.notebook.writer import NOT_MATCHED, _asset_in_scope
from bughunter.orchestrator.recon_pipeline import phase0
from bughunter.security.scope import Scope, host_port_rule, is_port_excluded, parse_scope
from bughunter.security.scope_guard import RateLimiter, ScopeGuard

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
VULN = SRC / "skills" / "vuln"
HUNT_ROOT = SRC / "skills" / "hunt"
FIXTURE = REPO / "tests" / "fixtures" / "notebook_ws" / "demo.example"
DRAFT = "findings/fd_1a2b3c4d5e6f708192a3b4c5.md"
BH68_BASE = "1fb6a16"
BH68_HEAD = "e756378"  # BH67 (PLAN §BH67.6): I943 is bound to the committed BH68 delta

H = "h.example"
PORT = 44514  # any non-standard port: nothing in src/ knows it
OTHER = "other.example"
BARE, URL = f"{H}:{PORT}", f"http://{H}:{PORT}/"
FORMS = [BARE, URL]
HOST_SIGNALS = {"cors-acao", "nosqli-tech", "sto-cname"}


# --- helpers -----------------------------------------------------------------------------------

def scope(*assets: str, exclusions: tuple[str, ...] = ()) -> Scope:
    return parse_scope(json.dumps({"assets": list(assets), "exclusions": list(exclusions)}))


def guard_of(sc: Scope) -> ScopeGuard:
    """The guard as the CLI builds it (``build_policy``), with a limiter that never refuses."""
    return ScopeGuard(sc.assets, build_policy(sc), limiter=RateLimiter(max_events=10**6))


def ep(url: str, *, eid: str = "ep_x") -> Endpoint:
    split = urlsplit(url)
    return Endpoint(id=eid, ts="", method="GET", url=url, host=split.hostname or "",
                    path=split.path or "/", params=[], content_type="")


def host_entry(urls: object, *, host: str = H) -> dict[str, Any]:
    """An ``assets.json`` entry whose three signals all route a HOST lead."""
    return {"host": host, "tech": ["MongoDB"], "cname": ["x.github.io"],
            "headers": {"access-control-allow-origin": "*"}, "urls": urls}


def assets_doc(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"schema": "bughunter/assets@2", "assets": list(entries)}


def route(sc: Scope, eps: list[Endpoint], *entries: dict[str, Any]) -> LeadsReport:
    return route_leads(load_table(VULN), sc, assets_doc(*entries), eps)


def host_kept(report: LeadsReport, host: str = H) -> bool:
    """Whether the host leads of ``host`` are kept: all or none, never a part."""
    signals = {x.signal for x in report.leads if x.host == host and x.path is None}
    assert signals in (HOST_SIGNALS, set())
    return bool(signals)


# --- I931: the one analyser --------------------------------------------------------------------

RULES: dict[str, tuple[str, int] | None] = {
    # host:port, bare
    "h.example:44514": (H, PORT), "H.EXAMPLE.:44514": (H, PORT), " h.example:44514 ": (H, PORT),
    "h:44514": ("h", PORT), "H.:44514": ("h", PORT), "h.example:44514\n": (H, PORT),
    "h.example:80": (H, 80), "h.example:443": (H, 443),
    "h.example:1": (H, 1), "h.example:65535": (H, 65535),
    "h.example:08443": (H, 8443), "h.example:00080": (H, 80),  # at most 5 digits, zeros included
    "*.x.example:8443": ("*.x.example", 8443), "\\*.x\\.example:8443": ("*.x.example", 8443),
    "192.0.2.7:8080": ("192.0.2.7", 8080),
    "[::1]:8443": ("::1", 8443), "[2001:DB8::1]:8443": ("2001:db8::1", 8443),
    # host:port, as a URL
    "http://h.example:44514": (H, PORT), "http://h.example:44514/": (H, PORT),
    "http://h.example:44514/*": (H, PORT), "http://h.example:44514/\\*": (H, PORT),
    "HTTP://H.EXAMPLE.:44514/": (H, PORT), " https://h.example:44514/ ": (H, PORT),
    "http://h:44514/": ("h", PORT), "http://h.example:0044514/": (H, PORT),
    "http://h.example:443/": (H, 443), "https://h.example:80/": (H, 80),
    "http://*.x.example:8443/": ("*.x.example", 8443),
    "http://192.0.2.7:8080/": ("192.0.2.7", 8080), "http://[::1]:8443/": ("::1", 8443),
    # an IPv4-mapped IPv6 is its IPv4, zone dropped (v1.101.1)
    "[::ffff:192.0.2.7]:8080": ("192.0.2.7", 8080), "[::ffff:c000:207]:8080": ("192.0.2.7", 8080),
    "[0:0:0:0:0:ffff:c000:207]:8080": ("192.0.2.7", 8080),
    "http://[::ffff:192.0.2.7]:8080/": ("192.0.2.7", 8080),
    "http://[::ffff:c000:207]:8080/": ("192.0.2.7", 8080),
    "http://[::ffff:192.0.2.7%eth0]:8080/": ("192.0.2.7", 8080),
    # ... and only that embedding (hyp. 1179)
    "[::192.0.2.7]:8080": ("::192.0.2.7", 8080),
    "[64:ff9b::192.0.2.7]:8080": ("64:ff9b::192.0.2.7", 8080),
    # a number that is not a strict IPv4: never a rule as a URL, this very spelling when bare
    "http://3221225991:8080/": None, "http://0xc0000207:8080/": None,
    "http://192.0.519:8080/": None, "http://0XC0000207.:8080/": None,
    "http://192.0.2.007:8080/": None, "3221225991:8080": ("3221225991", 8080),
    "http://0xc0000207.example:8080/": ("0xc0000207.example", 8080),
    # a whole host, unchanged
    "::1": None, "2001:db8::1:8443": None, "[::1]": None, "h": None, "h.example": None,
    "*.x.example": None, "192.0.2.7": None, "10.0.0.0/8": None, "2001:db8::/32": None,
    # a URL without a port, on its default port, or with a real path
    "https://h.example": None, "https://h.example/": None, "https://h.example:443/": None,
    "http://h.example:80/": None, "http://h.example:080/": None, "http://h.example:/": None,
    "https://h.example/admin/*": None, "http://h.example:44514/admin": None,
    "http://h.example:44514//": None, "http://h.example:44514/**": None,
    # malformed
    "h.example:99999": None, "h.example:65536": None, "h.example:0": None,
    "h.example:abc": None, "h.example:": None, ":8080": None, ".:8080": None,
    "h.example:44514/": None, "h.example:44000-45000": None,
    "h.example:8443/admin": None, "h.example:8443x": None, "h.example:445140": None,
    "h.example:008443": None, "10.0.0.0/8:80": None, "h.example:-80": None,
    "h.example:80:90": None, "h.example: 80": None, "h .example:80": None,
    "u@h.example:80": None, "h.example?:80": None, "h.example#:80": None,
    "h\\x.example:80": None, "[::1]8443": None, "[::1:8443": None, "[h.example]:8443": None,
    "[abc]:8443": None, "[::1]:": None, "": None, " ": None, ":": None,
    "http://h.example:0/": None, "http://h.example:44514/?q=1": None,
    "http://h.example:44514/#x": None, "http://u:p@h.example:44514/": None,
    "ftp://h.example:8443/": None, "http://h.example:99999/": None,
    "http://h.example:abc/": None, "http://[::1/": None, "http://:8080/": None,
    "http://h.example:44514/\\": None, "http://": None,
    # non-ASCII digits (Arabic-Indic, fullwidth)
    "h.example:\u0664\u0664\u0665\u0661\u0664": None, "h.example:\uff18\uff10": None,
    "http://h.example:\u0668\u0660\u0668\u0660/": None, "http://h.example:\uff18\uff11/": None,
}


@pytest.mark.parametrize("rule", list(RULES))
def test_i931_host_port_rule_table(rule: str) -> None:
    assert host_port_rule(rule) == RULES[rule]


# --- I932: the effective port ------------------------------------------------------------------

@pytest.mark.parametrize(("rule", "url", "expected"), [
    # explicit port, both schemes, both forms of the rule
    *((rule, f"{scheme}://{H}:{PORT}{path}", True) for rule in FORMS
      for scheme in ("http", "https") for path in ("", "/", "/a/b?x=1#f", "/a%2fb", "/%zz")),
    *((rule, url, False) for rule in FORMS for url in (
        f"http://{H}/", f"https://{H}/", f"http://{H}:9000/", f"http://{OTHER}:{PORT}/",
        f"http://sub.{H}:{PORT}/", f"http://{H}.evil.example:{PORT}/",
        f"http://{H}:9000/?u={URL}", f"http://{H}:4451/", f"http://{H}:9000/:{PORT}")),
    # implicit port
    (f"{H}:80", f"http://{H}/", True), (f"{H}:80", f"http://{H}:/", True),
    (f"{H}:80", f"http://{H}:80/", True), (f"{H}:80", f"https://{H}:80/", True),
    (f"{H}:80", f"https://{H}/", False), (f"{H}:80", f"http://{H}:443/", False),
    (f"{H}:443", f"https://{H}/", True), (f"{H}:443", f"http://{H}:443/", True),
    (f"{H}:443", f"http://{H}/", False), (f"{H}:443", f"HTTPS://{H}/", True),
    # case and trailing dot, on either side
    (BARE, f"http://H.Example.:{PORT}/", True), (f"H.EXAMPLE.:{PORT}", URL, True),
    # wildcard: subdomains, never the apex
    ("*.x.example:8443", "https://a.x.example:8443/", True),
    ("*.x.example:8443", "https://a.b.x.example:8443/", True),
    ("*.x.example:8443", "https://x.example:8443/", False),
    ("*.x.example:8443", "https://a.x.example/", False),
    ("http://*.x.example:8443/", "https://a.x.example:8443/", True),
    # IP literals, equivalent spellings included
    ("192.0.2.7:8080", "http://192.0.2.7:8080/", True),
    ("192.0.2.7:8080", "http://192.0.2.8:8080/", False),
    ("192.0.2.7:8080", "http://[::ffff:192.0.2.7]:8080/", True),
    ("[2001:db8::1]:8443", "https://[2001:0DB8:0:0::0001]:8443/", True),
    ("http://[2001:db8:0::1]:8443/", "https://[2001:db8::1]:8443/", True),
    ("[2001:db8::1]:8443", "https://[2001:db8::1]/", False),
    ("[2001:db8::1]:8443", "https://[2001:db8::2]:8443/", False),
    # an unreadable authority, or none
    (BARE, f"http://[{H}:{PORT}/", False), (BARE, f"http://{H}:99999/", False),
    (BARE, f"http://{H}:{PORT}x/", False), (BARE, "", False), (BARE, "/x", False),
    (f"{H}:80", f"//{H}/", False),
])
def test_i932_is_port_excluded_effective_port(rule: str, url: str, expected: bool) -> None:
    assert is_port_excluded(url, [rule]) is expected
    assert is_port_excluded(url, ["nope.example:1", "h.example:abc", rule]) is expected
    assert is_port_excluded(url, []) is False


# --- I933 / I934: the guard --------------------------------------------------------------------

PORT_FORMS = [BARE, f"H.EXAMPLE.:{PORT}", f" {BARE} ", f"http://{H}:{PORT}", URL, f"{URL}*",
              f"https://{H}:{PORT}/"]


@pytest.mark.parametrize("rule", PORT_FORMS)
@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("path", ["", "/", "/a/b?x=1"])
def test_i933_guard_honours_the_port_exclusion(rule: str, scheme: str, path: str) -> None:
    sc = scope(H, URL, f"https://{H}:{PORT}/", exclusions=(rule,))
    guard, url = guard_of(sc), f"{scheme}://{H}:{PORT}{path}"
    assert guard.check_url(url, "PASSIVE_RECON").reason == "EXCLUDED"
    assert guard.check_redirect(url, f"http://{H}/", "PASSIVE_RECON").reason == "EXCLUDED"
    # a relative Location resolved on the excluded port
    relative = guard.check_redirect("/next", f"{scheme}://{H}:{PORT}/", "PASSIVE_RECON")
    assert relative.reason == "EXCLUDED"
    # before the category, after the asset coverage: the rank of a host exclusion
    assert guard.check_url(url, "DENIAL_OF_SERVICE").reason == "EXCLUDED"
    assert not guard.check_url(url, "PASSIVE_RECON", mutating=True).allow
    assert guard.covers_url(url) is False
    assert guard.limiter._events == []  # no rate-limit token consumed


def test_i933_an_uncovered_url_stays_out_of_scope() -> None:
    guard = guard_of(scope(OTHER, exclusions=(BARE,)))
    assert guard.check_url(URL, "PASSIVE_RECON").reason == "OUT_OF_SCOPE"
    redirected = guard.check_redirect(URL, f"http://{OTHER}/", "PASSIVE_RECON")
    assert redirected.reason == "REDIRECT_OUT_OF_SCOPE"


@pytest.mark.parametrize("rule", PORT_FORMS)
@pytest.mark.parametrize("url", [
    f"http://{H}:9000/", f"https://{H}:9000/a?b=1", f"http://{H}/", f"https://{H}/a",
    f"http://{H}:80/", f"https://{H}:443/", f"http://{OTHER}:{PORT}/", f"https://{OTHER}/",
    f"http://sub.{H}:{PORT}/",
])
def test_i934_guard_does_not_over_exclude(rule: str, url: str) -> None:
    guard = guard_of(scope(H, f"*.{H}", OTHER, exclusions=(rule,)))
    assert guard.check_url(url, "PASSIVE_RECON").reason == "ALLOW"
    assert guard.check_redirect(url, f"http://{H}/", "PASSIVE_RECON").reason == "ALLOW"
    assert guard.covers_url(url) is True
    assert guard.check_host(H).reason == "ALLOW"
    assert guard.check_host(OTHER).reason == "ALLOW"


# --- I935: every other form, against a LITERAL table recorded on 1fb6a16 -------------------------

I935_ASSETS = (H, f"*.{H}", OTHER, "192.0.2.0/24", "2001:db8::/32")
I935_URLS = (
    f"http://{H}/", f"https://{H}/", f"http://{H}:44514/", f"https://{H}/admin/x",
    f"https://{H}/public", f"https://sub.{H}/", f"http://{OTHER}:44514/admin",
    "http://192.0.2.7/", "http://192.0.2.9:8080/", "http://[2001:db8::1]:8443/")
I935_HOSTS = (H, f"sub.{H}", OTHER, "192.0.2.7", "192.0.2.9", "2001:db8::1")
# exclusion -> (_split_exclusions, guard per URL, check_host per host, notebook per URL,
# notebook per host); A = admitted, X = excluded. Produced by the code of 1fb6a16.
I935_BASE: dict[str | None, tuple[list[str], list[str], str, str, str, str]] = {
    None: ([], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "h.example": (["h.example"], [], "XXXXXAAAAA", "XAAAAA", "XXXXXAAAAA", "XAAAAA"),
    "H.EXAMPLE": (["h.example"], [], "XXXXXAAAAA", "XAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "h.example.": (["h.example"], [], "XXXXXAAAAA", "XAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "*.h.example": (["*.h.example"], [], "AAAAAXAAAA", "AXAAAA", "AAAAAXAAAA", "AXAAAA"),
    "sub.h.example": (["sub.h.example"], [], "AAAAAXAAAA", "AXAAAA", "AAAAAXAAAA", "AXAAAA"),
    "192.0.2.7": (["192.0.2.7"], [], "AAAAAAAXAA", "AAAXAA", "AAAAAAAXAA", "AAAXAA"),
    "192.0.2.0/29": (["192.0.2.0/29"], [], "AAAAAAAXAA", "AAAXAA", "AAAAAAAXAA", "AAAXAA"),
    "2001:db8::1": (["2001:db8::1"], [], "AAAAAAAAAX", "AAAAAX", "AAAAAAAAAX", "AAAAAX"),
    "2001:db8::1:8443": (["2001:db8::1:8443"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "2001:db8::/64": (["2001:db8::/64"], [], "AAAAAAAAAX", "AAAAAX", "AAAAAAAAAX", "AAAAAX"),
    "https://h.example": ([], ["/"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "https://h.example/": ([], ["/"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "http://h.example/": ([], ["/"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "http://h.example:80/": ([], ["/"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "https://h.example:443/": ([], ["/"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "https://h.example/*": ([], ["/*"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "https://h.example:443/*": ([], ["/*"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "https://h.example/admin/*": ([], ["/admin/*"], "AAAXAAXAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "https://h.example/admin": ([], ["/admin"], "AAAXAAXAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "http://h.example:44514/admin":
        ([], ["/admin"], "AAAXAAXAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "http://h.example:44514//": ([], ["//"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "http://h.example:0/": ([], ["/"], "XXXXXXXXXX", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "http://h.example:44514/?q=1":
        (["http://h.example:44514/?q=1"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "http://u:p@h.example:44514/":
        (["http://u:p@h.example:44514/"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "ftp://h.example:8443/":
        (["ftp://h.example:8443/"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "h.example:99999": (["h.example:99999"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "h.example:0": (["h.example:0"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "h.example:abc": (["h.example:abc"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "h.example:": (["h.example:"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    ":8080": ([":8080"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "h.example:8443/admin":
        (["h.example:8443/admin"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
    "10.0.0.0/8:80": (["10.0.0.0/8:80"], [], "AAAAAAAAAA", "AAAAAA", "AAAAAAAAAA", "AAAAAA"),
}


def _marks(verdicts: list[bool]) -> str:
    return "".join("A" if v else "X" for v in verdicts)


@pytest.mark.parametrize("rule", list(I935_BASE))
def test_i935_other_exclusion_forms_unchanged(rule: str | None) -> None:
    hosts, prefixes, on_url, on_host, nb_url, nb_host = I935_BASE[rule]
    exclusions = () if rule is None else (rule,)
    assert _split_exclusions(list(exclusions)) == (hosts, prefixes)
    sc = scope(*I935_ASSETS, exclusions=exclusions)
    guard = guard_of(sc)
    reasons = [guard.check_url(u, "PASSIVE_RECON").reason for u in I935_URLS]
    assert set(reasons) <= {"ALLOW", "EXCLUDED"}
    assert _marks([r == "ALLOW" for r in reasons]) == on_url
    assert reasons == [guard.check_redirect(u, f"http://{H}/", "PASSIVE_RECON").reason
                       for u in I935_URLS]
    assert _marks([guard.covers_url(u) for u in I935_URLS]) == on_url
    assert _marks([guard.check_host(h).allow for h in I935_HOSTS]) == on_host
    assert _marks([_url_in_scope(sc, u) for u in I935_URLS]) == nb_url
    assert _marks([_asset_in_scope(sc, u) != NOT_MATCHED for u in I935_URLS]) == nb_url
    for urls in ((), I935_URLS):
        assert _marks([_host_in_scope(sc, h, urls) for h in I935_HOSTS]) == nb_host


# --- I936: h:80 / h:443, and their effect on the recon seeds -------------------------------------

@pytest.mark.parametrize(("port", "refused", "admitted"), [(80, "http", "https"),
                                                          (443, "https", "http")])
def test_i936_bare_80_443_are_honoured_and_withdraw_the_bare_host_from_pass1(
        port: int, refused: str, admitted: str) -> None:
    rule = f"{H}:{port}"
    sc = scope(H, exclusions=(rule,))
    guard = guard_of(sc)
    assert guard.check_url(f"{refused}://{H}/", "PASSIVE_RECON").reason == "EXCLUDED"
    assert guard.check_url(f"{admitted}://{H}/", "PASSIVE_RECON").reason == "ALLOW"
    assert not _url_in_scope(sc, f"{refused}://{H}/") and _url_in_scope(sc, f"{admitted}://{H}/")
    seeds = phase0(sc, guard)
    assert (seeds.httpx_hosts, seeds.httpx_urls, seeds.dropped) == ([], [], 1)
    # the documented workaround: the other root as a URL asset
    sc = scope(H, f"{admitted}://{H}/", exclusions=(rule,))
    seeds = phase0(sc, guard_of(sc))
    assert (seeds.httpx_hosts, seeds.httpx_urls, seeds.dropped) == (
        [], [f"{admitted}://{H}/"], 1)


@pytest.mark.parametrize("rule", FORMS)
def test_i936_a_non_standard_port_leaves_the_bare_host_in_pass1(rule: str) -> None:
    sc = scope(H, exclusions=(rule,))
    seeds = phase0(sc, guard_of(sc))
    assert (seeds.httpx_hosts, seeds.httpx_urls, seeds.dropped) == ([H], [], 0)


# --- I937 / I938: the notebook -------------------------------------------------------------------

@pytest.mark.parametrize("rule", PORT_FORMS)
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_i937_notebook_endpoint_leads(rule: str, scheme: str) -> None:
    excluded = ep(f"{scheme}://{H}:{PORT}/api/v1/users/1?id=1", eid="ep_out")
    other = ep(f"{scheme}://{H}:9000/api/v1/orders/2?id=1", eid="ep_in")
    sc = scope(H, exclusions=(rule,))
    assert route(sc, [excluded]).leads == ()
    report = route(sc, [excluded, other])
    assert report.leads
    assert {(x.path, x.endpoint_ids) for x in report.leads} == {
        ("/api/v1/orders/2", ("ep_in",))}
    # not vacuous: without the exclusion the first endpoint routes leads
    assert route(scope(H), [excluded]).leads


def _on(*ports: int | None) -> list[str]:
    return [f"http://{H}/x" if p is None else f"http://{H}:{p}/x" for p in ports]


I938_CASES: dict[str, tuple[list[str], bool]] = {
    "excluded-http": ([URL], False), "excluded-https": ([f"https://{H}:{PORT}/a"], False),
    "excluded-both-schemes": ([URL, f"https://{H}:{PORT}/"], False),
    "excluded-and-other-port": (_on(PORT, 9000), True),
    "excluded-and-default-port": (_on(PORT, None), True),
    "excluded-twice-and-others": (_on(PORT, PORT, 9000, None), True),
    "other-port": (_on(9000), True), "nothing": ([], True),
    "unreadable": (["http://[::1", f"http://{H}:99999/", ""], True),
    "another-host": ([f"http://{OTHER}:{PORT}/"], True),
    "excluded-and-unreadable": ([URL, "http://[::1", f"http://{H}:abc/"], False),
    "excluded-and-another-host": ([URL, f"http://{OTHER}:9000/"], False),
}


@pytest.mark.parametrize("rule", PORT_FORMS)
@pytest.mark.parametrize("case", list(I938_CASES))
def test_i938_notebook_host_leads(rule: str, case: str) -> None:
    urls, kept = I938_CASES[case]
    sc = scope(H, exclusions=(rule,))
    for order in itertools.permutations(urls):
        assert host_kept(route(sc, [], host_entry(list(order)))) is kept, order
        assert _host_ports_excluded(sc, H, order) is not kept, order
        assert host_kept(route(scope(H), [], host_entry(list(order))))  # not vacuous


def test_i938_default_ports_without_any_observation() -> None:
    both = scope(H, exclusions=(f"{H}:80", f"{H}:443"))
    assert not host_kept(route(both, [], host_entry([])))
    assert host_kept(route(both, [], host_entry(_on(9000))))  # seen on a port not excluded
    for port in (80, 443):
        assert host_kept(route(scope(H, exclusions=(f"{H}:{port}",)), [], host_entry([])))


def test_i938_ipv6_host() -> None:
    v6 = "2001:db8::7"
    sc = scope(v6, exclusions=(f"[{v6}]:{PORT}",))
    seen, other = f"http://[{v6}]:{PORT}/", f"http://[{v6}]:9000/"
    assert not host_kept(route(sc, [], host_entry([seen], host=v6)), v6)
    assert host_kept(route(sc, [], host_entry([seen, other], host=v6)), v6)
    assert host_kept(route(sc, [], host_entry([], host=v6)), v6)


# --- I939: an explained drop is never ambiguous --------------------------------------------------

@pytest.mark.parametrize("rule", PORT_FORMS)
def test_i939_port_exclusion_is_never_ambiguous(rule: str) -> None:
    sc = scope(H, exclusions=(rule,))
    by_endpoint = route(sc, [ep(f"http://{H}:{PORT}/api/v1/users/1?id=1")])
    by_host = route(sc, [], host_entry([URL]))
    for report in (by_endpoint, by_host):
        assert report.leads == () and report.ambiguous_hosts == ()
        assert report.dropped_out_of_scope > 0
        assert report.notes == (f"leads: {report.dropped_out_of_scope} candidate lead(s) "
                                "dropped: target out of scope",)
    assert by_host.dropped_out_of_scope == len(HOST_SIGNALS)


@pytest.mark.parametrize("rule", FORMS)
@pytest.mark.parametrize("swap", [False, True])
def test_i939_a_mixed_loss_stays_ambiguous(rule: str, swap: bool) -> None:
    sc = scope(URL, exclusions=(rule,))  # port 9000 is covered by no asset
    ports = (9000, PORT) if swap else (PORT, 9000)
    eps = [ep(f"http://{H}:{p}/api/v1/users/1?id=1", eid=f"ep_{p}") for p in ports]
    report = route(sc, eps)
    assert report.leads == () and report.ambiguous_hosts == (H,)
    report = route(sc, [], host_entry(_on(*ports)))
    assert report.leads == () and report.ambiguous_hosts == (H,)
    # the excluded port alone is explained, a plain out-of-scope host is not
    assert route(sc, [], host_entry([URL])).ambiguous_hosts == ()
    assert route(sc, [], host_entry([], host=OTHER)).ambiguous_hosts == (OTHER,)


# --- I940: the draft's "asset in scope" ----------------------------------------------------------

@pytest.mark.parametrize("rule", PORT_FORMS)
def test_i940_writer_asset_in_scope(rule: str) -> None:
    sc = scope(H, exclusions=(rule,))
    for scheme in ("http", "https"):
        assert _asset_in_scope(sc, f"{scheme}://{H}:{PORT}/a") == NOT_MATCHED
        assert _asset_in_scope(sc, f"{scheme}://{H}:9000/a") == f"{H} (DOMAIN)"
        assert _asset_in_scope(sc, f"{scheme}://{H}/a") == f"{H} (DOMAIN)"


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    tdir = tmp_path / "workspaces" / "bughunter_demo.example"
    shutil.copytree(FIXTURE, tdir)
    return tdir


def write_scope(tdir: Path, assets: list[str], exclusions: list[str]) -> None:
    (tdir / "scope.json").write_text(
        json.dumps({"assets": assets, "exclusions": exclusions}), encoding="utf-8")


@pytest.mark.parametrize(("port", "matched"), [(PORT, False), (9000, True)])
def test_i940_rendered_draft(ws: Path, port: int, matched: bool) -> None:
    host = "api.demo.example"
    ledger = ws / "endpoints.jsonl"
    text = ledger.read_text(encoding="utf-8")
    old = f"https://{host}/api/v1/users/123"
    assert old in text
    ledger.write_text(text.replace(old, f"https://{host}:{port}/api/v1/users/123"),
                      encoding="utf-8")
    write_scope(ws, ["*.demo.example"], [f"http://{host}:{PORT}/"])
    write_notebook(ws, hunt_root=HUNT_ROOT, vuln_root=VULN)
    draft = (ws / DRAFT).read_text(encoding="utf-8")
    shown = "*.demo.example (WILDCARD_DOMAIN)"
    row = next(x for x in draft.splitlines() if x.startswith("| Asset in scope"))
    assert (NOT_MATCHED in row, shown.replace("*", "") in row.replace("\\", "").replace("*", "")
            ) == (not matched, matched)


# --- I941: `bughunter notebook`, end to end ------------------------------------------------------

def _notebook(tdir: Path, exclusions: list[str], *, foreign: bool = False
              ) -> tuple[dict[str, Any], list[str]]:
    """(leads.json, hosts of the SCOPE_AMBIGUOUS_ASSET escalations) of a fresh CLI run."""
    for name in ("leads.json", "escalations.jsonl"):
        (tdir / name).unlink(missing_ok=True)
    write_scope(tdir, [H, f"*.{H}"], exclusions)
    entries = [host_entry([f"http://a.{H}:{PORT}/"], host=f"a.{H}"),
               host_entry([f"http://b.{H}:{PORT}/", f"http://b.{H}:9000/"], host=f"b.{H}")]
    if foreign:
        entries.append(host_entry([f"http://{OTHER}:{PORT}/"], host=OTHER))
    (tdir / "assets.json").write_text(json.dumps(assets_doc(*entries)), encoding="utf-8")
    records: list[dict[str, Any]] = [
        {"id": eid, "ts": "2026-12-01T10:00:00.000Z", "method": "GET", "url": url,
         "host": urlsplit(url).hostname, "path": urlsplit(url).path, "params": [], "auth": False,
         "source": "recon", "status": 200, "content_type": "", "tested_for": [], "notes": ""}
        for eid, url in (("ep_out", f"http://{H}:{PORT}/api/v1/users/1"),
                         ("ep_in", f"http://{H}:9000/api/v1/orders/2"))]
    (tdir / "endpoints.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    assert cli.main(["notebook", "demo.example"]) == 0
    path = tdir / "escalations.jsonl"
    rows = ([json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]
            if path.exists() else [])
    return (json.loads((tdir / "leads.json").read_text(encoding="utf-8")),
            [r["subject"]["host"] for r in rows if r["reason_code"] == "SCOPE_AMBIGUOUS_ASSET"])


@pytest.mark.parametrize("prefix", ["", "http://"])
def test_i941_notebook_end_to_end(ws: Path, prefix: str) -> None:
    tail = "/" if prefix else ""
    rules = [f"{prefix}{h}:{PORT}{tail}" for h in (H, f"*.{H}")]

    def targets(doc: dict[str, Any]) -> set[tuple[str, str | None]]:
        return {(x["target"]["host"], x["target"]["path"]) for x in doc["leads"]}

    everything = {(H, "/api/v1/users/1"), (H, "/api/v1/orders/2"), (f"a.{H}", None),
                  (f"b.{H}", None)}
    before, ambiguous = _notebook(ws, [])  # not vacuous
    assert targets(before) == everything and ambiguous == []
    after, ambiguous = _notebook(ws, rules)
    assert targets(after) == {(H, "/api/v1/orders/2"), (f"b.{H}", None)}
    assert "ep_out" not in json.dumps(after)
    assert after["dropped_out_of_scope"] == len(before["leads"]) - len(after["leads"]) > 0
    assert ambiguous == []
    # control: a host out of scope for another reason is still escalated
    _, ambiguous = _notebook(ws, rules, foreign=True)
    assert ambiguous == [OTHER]


# --- I942: malformed rules -----------------------------------------------------------------------

ALREADY_RAISING = {"http://h.example:99999/", "http://h.example:abc/", "http://[::1/"}


@pytest.mark.parametrize("rule", list(RULES))
def test_i942_malformed_rules_never_raise_more_than_the_base(rule: str) -> None:
    host_port_rule(rule)
    sc = scope(H, "2001:db8::/32", exclusions=(rule,))
    for url in (URL, f"http://{H}/", "http://[2001:db8::1]:8443/", "http://[::1", "", rule):
        assert is_port_excluded(url, [rule]) in (True, False)
        _asset_in_scope(sc, url)
        route(sc, [Endpoint(id="ep_x", ts="", method="GET", url=url, host=H, path="/api/x")],
              host_entry([url]))
    if rule in ALREADY_RAISING:
        with pytest.raises(ValueError):
            _split_exclusions([rule])
    else:
        _split_exclusions([rule])


# --- I944: the equivalent spellings of an IPv4 (v1.101.1) ----------------------------------------

@pytest.mark.parametrize("rule", [
    "[::ffff:192.0.2.7]:8080", "[::ffff:c000:207]:8080", "[0:0:0:0:0:ffff:c000:207]:8080",
    "http://[::ffff:192.0.2.7]:8080/", "http://[::ffff:c000:207]:8080/",
    "http://[::ffff:192.0.2.7%eth0]:8080/", "192.0.2.7:8080"])
def test_i944_an_equivalent_ipv4_spelling_opens_no_hole(rule: str) -> None:
    # an IPv4 asset does not cover the mapped spelling: both are needed
    assets = ("192.0.2.0/24", "::ffff:192.0.2.7")
    open_guard = guard_of(scope(*assets))
    guard = guard_of(scope(*assets, exclusions=(rule,)))
    for host in ("192.0.2.7", "[::ffff:192.0.2.7]", "[::ffff:c000:207]"):
        url = f"http://{host}:8080/"
        assert open_guard.check_url(url, "PASSIVE_RECON").reason == "ALLOW"  # not vacuous
        assert is_port_excluded(url, [rule])
        assert guard.check_url(url, "PASSIVE_RECON").reason == "EXCLUDED"
        assert guard.covers_url(url) is False
    for url in ("http://192.0.2.7/", "http://192.0.2.7:80/", "http://[::ffff:192.0.2.7]/",
                "http://192.0.2.8:8080/"):
        assert not is_port_excluded(url, [rule])
        assert guard.check_url(url, "PASSIVE_RECON").reason == "ALLOW"
        assert guard.covers_url(url) is True


def test_i944_a_plain_ipv6_rule_is_unchanged() -> None:
    assert host_port_rule("[2001:DB8::1]:8443") == ("2001:db8::1", 8443)


@pytest.mark.parametrize("rule", ["http://3221225991:8080/", "http://0xc0000207:8080/",
                                  "http://192.0.519:8080/"])
def test_i944_a_numeric_url_host_keeps_its_former_treatment(rule: str) -> None:
    assert _split_exclusions([rule]) == ([], ["/"])
    sc = scope("192.0.2.0/24", exclusions=(rule,))
    assert guard_of(sc).covers_url("http://192.0.2.7:8080/") is False
    assert guard_of(sc).covers_url("http://192.0.2.8/") is False  # everything, as before BH68
    assert _url_in_scope(sc, "http://192.0.2.7:8080/")  # the notebook ignores it, as before


# --- I943: perimeter -----------------------------------------------------------------------------

# file -> (modified definitions, added definitions, added imports)
I943_TABLE: dict[str, tuple[set[str], set[str], list[str]]] = {
    "security/scope.py": (set(), {"_HOST_PORT_RE", "_DEFAULT_PORTS", "host_port_rule",
                                  "is_port_excluded"}, []),
    "security/scope_guard.py": ({"ScopeGuard"}, set(), [".scope.is_port_excluded"]),
    "config.py": ({"_split_exclusions"}, set(), ["bughunter.security.scope.host_port_rule"]),
    "notebook/leads.py": ({"_url_in_scope", "_host_in_scope", "route_leads"},
                          {"_host_ports_excluded"}, ["bughunter.security.scope.is_port_excluded"]),
    "notebook/writer.py": ({"_asset_in_scope"}, set(),
                           ["bughunter.security.scope.is_port_excluded"]),
}


def _base_source(rel: str, rev: str = BH68_BASE) -> str:
    try:
        shown = subprocess.run(["git", "show", f"{rev}:{rel}"], cwd=REPO,
                               capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        pytest.skip("git unavailable")
    if shown.returncode != 0:
        pytest.skip(f"git history unavailable: {rev} is absent")
    return shown.stdout.decode("utf-8")


def _definitions(body: list[ast.stmt]) -> dict[str, str]:
    """name -> AST dump of each definition of ``body``; any other statement is kept too, keyed
    by its rank among its kind; imports are left to :func:`_imports`."""
    out: dict[str, str] = {}
    for node in body:
        if isinstance(node, ast.Import | ast.ImportFrom):
            continue
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            name = node.name
        elif isinstance(node, ast.AnnAssign):
            name = ast.unparse(node.target)
        elif isinstance(node, ast.Assign):
            name = ", ".join(map(ast.unparse, node.targets))
        else:
            kind = f"<{type(node).__name__}"
            name = f"{kind}-{sum(k.startswith(kind) for k in out)}>"
        assert name not in out, name
        out[name] = ast.dump(node)
    return out


def _imports(tree: ast.Module) -> list[str]:
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [f"{a.name} as {a.asname}" if a.asname else a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = f"{'.' * node.level}{node.module or ''}"
            out += [f"{module}.{a.name}" + (f" as {a.asname}" if a.asname else "")
                    for a in node.names]
    return sorted(out)


def _changed(old: dict[str, str], new: dict[str, str]) -> set[str]:
    return {name for name in old if new[name] != old[name]}


@pytest.mark.parametrize("name", list(I943_TABLE))
def test_i943_perimeter(name: str) -> None:
    # BH67 (PLAN §BH67.6): BH68_BASE..BH68_HEAD, both by `git show`, never the working tree.
    modified, added, imports = I943_TABLE[name]
    old = ast.parse(_base_source(f"src/bughunter/{name}"))
    new = ast.parse(_base_source(f"src/bughunter/{name}", BH68_HEAD))
    was, now = _definitions(old.body), _definitions(new.body)
    assert set(now) - set(was) == added
    assert [k for k in now if k not in added] == list(was)  # nothing removed nor reordered
    assert _changed(was, now) == modified
    assert _imports(new) == sorted(_imports(old) + imports)
    if "ScopeGuard" in modified:
        classes = [next(n for n in tree.body if isinstance(n, ast.ClassDef)
                        and n.name == "ScopeGuard") for tree in (old, new)]
        before, after = (_definitions(c.body) for c in classes)
        assert list(before) == list(after)
        assert _changed(before, after) == {"_check_url", "covers_url"}
