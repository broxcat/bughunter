"""BH67 gate: a ``URL`` asset on an IPv6 literal (``http://[2001:db8::1]:8443/``) authorises its
exact origin, and nothing else (PLAN « Incrément BH67 », I965–I975).

I970 is the critical one: old and new verdicts over a large product, judged by an oracle written
here that knows nothing of ``bughunter``. Documentation addresses only: no network, no model.
"""

from __future__ import annotations

import ast
import ipaddress
import itertools
import json
import re
import sys
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bughunter import cli
from bughunter.campaign.admission import _url_asset_key
from bughunter.config import seed_urls
from bughunter.orchestrator.recon_pipeline import phase0
from bughunter.security.scope import (
    ScopeError,
    asset_allows_host,
    asset_allows_url,
    detect_scope_asset,
    is_excluded,
)
from test_recon_ffuf_accept import _hermetic, _show
from test_recon_js_pipeline import _bundle_site, _js_run
from test_recon_katana_accept import _git, _names, _untracked
from test_recon_orchestration import Scripted
from test_recon_param_discovery import HOST, _scope
from test_scope_port_exclusion import (
    _changed,
    _definitions,
    _imports,
    assets_doc,
    ep,
    guard_of,
    host_entry,
    host_kept,
    route,
    scope,
    write_scope,
)

__all__ = ["_hermetic"]  # autouse here too: no BUGHUNTER_* variable, no socket

REPO = Path(__file__).resolve().parents[1]
BASE = "6560384"  # the BH67 base (PLAN v1.104)
SCOPE_PY = "src/bughunter/security/scope.py"
NEW_TEST = "tests/test_scope_ipv6.py"

A = "2001:db8::1"
PLAIN, PORTED = f"http://[{A}]/", f"http://[{A}]:8443/"
APP = f"http://[{A}]:8443/app"
LEAD_PATH = "api/v1/users/1?id=1"  # routes endpoint leads
IPV4 = "192.0.2.7"
MAPPED = ("::ffff:192.0.2.7", "::ffff:c000:207")
# the other embeddings of 192.0.2.7: IPv4-compatible, NAT64, 6to4
EMBEDDED = ("::192.0.2.7", "64:ff9b::192.0.2.7", "2002:c000:207::")
ELSEWHERE = {
    "same-64": "[2001:db8::2]", "other-64": "[2001:db8:0:1::1]", "other-prefix": "[2001:db9::1]",
    "port-in-the-address": "[2001:db8::1:8443]", "name": "h.example", "ipv4": IPV4}


# --- helpers -----------------------------------------------------------------------------------

def admitted(asset: str, url: str, *, redirect: bool = True) -> bool:
    """The verdict on ``url``, on which the predicate and the guard entries must agree."""
    guard = guard_of(scope(asset))
    answers = [asset_allows_url(detect_scope_asset(asset), url), guard.covers_url(url),
               guard.check_url(url, "PASSIVE_RECON").allow]
    if redirect:
        answers.append(guard.check_redirect(url, "http://h.example/", "PASSIVE_RECON").allow)
    assert len(set(answers)) == 1, (asset, url, answers)
    return answers[0]


def notebook_verdict(asset: str, url: str, host: str = A,
                     exclusions: tuple[str, ...] = ()) -> tuple[int, bool, tuple[str, ...]]:
    """(endpoint leads, host leads kept, ambiguous hosts), ``host`` being seen on ``url`` alone."""
    report = route(scope(asset, exclusions=exclusions), [ep(f"{url}{LEAD_PATH}")],
                   host_entry([url], host=host))
    return sum(x.path is not None for x in report.leads), host_kept(report, host), \
        report.ambiguous_hosts


def _need() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


@pytest.fixture(scope="module")
def old() -> Iterator[Any]:
    """``scope.py`` of 6560384 executed in a THROWAWAY module (the T2 pattern)."""
    _need()
    name = "bughunter.security._scope_6560384"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.security"
    sys.modules[name] = module
    try:
        exec(compile(_show(SCOPE_PY, BASE), name, "exec"), module.__dict__)
        yield module
    finally:
        sys.modules.pop(name, None)


# === I965 `bughunter notebook`, end to end ====================================================

@pytest.mark.parametrize("asset", [PLAIN, PORTED])
def test_i965_notebook_keeps_the_leads_and_escalates_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, asset: str) -> None:
    monkeypatch.chdir(tmp_path)
    tdir = tmp_path / "workspaces" / "bughunter_demo.example"
    tdir.mkdir(parents=True)
    (tdir / "assets.json").write_text(json.dumps(assets_doc(host_entry([asset], host=A))), "utf-8")
    (tdir / "endpoints.jsonl").write_text(json.dumps({
        "id": "ep_in", "ts": "2026-12-01T10:00:00.000Z", "method": "GET",
        "url": f"{asset}api/v1/users/1", "host": A, "path": "/api/v1/users/1", "params": [],
        "auth": False, "source": "recon", "status": 200, "content_type": "", "tested_for": [],
        "notes": ""}) + "\n", "utf-8")

    def run(declared: str) -> tuple[set[str | None], list[str]]:
        write_scope(tdir, [declared], [])
        assert cli.main(["notebook", "demo.example"]) == 0
        path = tdir / "escalations.jsonl"
        rows = map(json.loads, path.read_text("utf-8").splitlines()) if path.exists() else []
        doc = json.loads((tdir / "leads.json").read_text("utf-8"))
        return ({x["target"]["path"] for x in doc["leads"]},
                [r["subject"]["host"] for r in rows if r["reason_code"] == "SCOPE_AMBIGUOUS_ASSET"])

    assert run(asset) == ({None, "/api/v1/users/1"}, [])
    assert run("http://[2001:db8::2]/") == (set(), [A])  # CONTROL: the escalation still exists


# === I966 the declared origin is accepted =====================================================

@pytest.mark.parametrize(("asset", "urls"), [
    (PLAIN, [PLAIN, f"http://[{A}]", f"http://[{A}]:80/", f"HTTP://[{A}]/a/b?x=1#f"]),
    (f"http://[{A}]:80/", [PLAIN, f"http://[{A}]:80/x"]),
    (f"https://[{A}]/", [f"https://[{A}]/", f"https://[{A}]:443/x"]),
    (f"https://[{A}]:443/", [f"https://[{A}]/"]),
    (PORTED, [PORTED, f"http://[{A}]:8443", f"http://[{A}]:8443/x"]),
    (APP, [APP, f"{APP}/", f"{APP}/x", f"{APP}?q=1"]),
    (f"{APP}/", [APP, f"{APP}/x"]),
    # equivalent spellings of the address, on either side
    (PORTED, ["http://[2001:DB8:0:0::1]:8443/", "http://[2001:0db8:0:0:0:0:0:0001]:8443/"]),
    ("http://[2001:DB8:0::1]:8443/", [PORTED, "http://[2001:db8:0:0::1]:8443/"]),
])
def test_i966_the_declared_origin_is_accepted(asset: str, urls: list[str]) -> None:
    for url in urls:
        assert admitted(asset, url), url
    for host in (A, A.upper(), "2001:db8:0:0::1"):
        assert asset_allows_host(detect_scope_asset(asset), host), host
        assert guard_of(scope(asset)).check_host(host).allow, host


# === I967 another host ========================================================================

@pytest.mark.parametrize("shown", ELSEWHERE.values(), ids=ELSEWHERE)
def test_i967_another_host_is_refused_and_stays_ambiguous(shown: str) -> None:
    host = shown.strip("[]")
    for asset in (PLAIN, PORTED):
        assert not guard_of(scope(asset)).check_host(host).allow
        for url in (f"http://{shown}/", f"http://{shown}:8443/"):
            assert not admitted(asset, url)
            assert notebook_verdict(asset, url, host) == (0, False, (host,))


def test_i967_no_neighbour_one_bit_away_is_the_same_host() -> None:
    declared = detect_scope_asset(PORTED)
    for bit in range(128):
        near = ipaddress.IPv6Address(int(ipaddress.IPv6Address(A)) ^ (1 << bit))
        assert not asset_allows_host(declared, str(near)), near
        assert not asset_allows_url(declared, f"http://[{near}]:8443/"), near


# === I968 port, scheme, path ==================================================================

@pytest.mark.parametrize(("asset", "url"), [
    (PLAIN, PORTED), (PLAIN, f"http://[{A}]:443/"), (PLAIN, f"https://[{A}]/"),
    (PLAIN, f"https://[{A}]:80/"), (PORTED, PLAIN), (PORTED, f"http://[{A}]:9000/"),
    (PORTED, f"https://[{A}]:8443/"), (f"https://[{A}]/", PLAIN),
])
def test_i968_an_undeclared_port_or_scheme_is_refused_and_ambiguous(asset: str, url: str) -> None:
    assert not admitted(asset, url)
    assert notebook_verdict(asset, url)[0] == 0
    # as in I922, a host is refused when seen on undeclared origins alone. The notebook also
    # tries the two default roots: an asset on one of them keeps the host, as in IPv4.
    if asset == PORTED:
        assert notebook_verdict(asset, url) == (0, False, (A,))


@pytest.mark.parametrize("path", ["", "/", "/application", "/ap", "/app/../x", "/app/./x",
                                  "/app/..;/x", "/app/%2e%2e/x", "/APP"])
def test_i968_the_path_prefix_holds(path: str) -> None:
    assert not admitted(APP, f"http://[{A}]:8443{path}")
    assert admitted(APP, f"{APP}/x")  # CONTROL


# === I969 deceptive forms =====================================================================

@pytest.mark.parametrize("v6", [*MAPPED, *EMBEDDED])
def test_i969_an_ipv6_is_never_the_ipv4_it_embeds(v6: str) -> None:
    for one, two in itertools.permutations((IPV4, f"[{v6}]")):
        assert not admitted(f"http://{one}/", f"http://{two}/")
        assert not asset_allows_host(detect_scope_asset(f"http://{one}/"), two.strip("[]"))


def test_i969_two_spellings_of_a_mapped_address_are_one_host() -> None:  # CONTROL
    for one, two in itertools.product(MAPPED, repeat=2):
        assert admitted(f"http://[{one}]/", f"http://[{two}]/")


DECEPTIVE_URLS = (
    f"http://[{A}%eth0]:8443/", f"http://[{A}%25eth0]:8443/", f"http://[{A}].evil.example/",
    f"http://[{A}].evil.example:8443/", f"http://[{A}]:8443.evil.example/",
    f"http://[{A}]:8443@evil.example/", f"http://[{A}]@evil.example:8443/",
    f"http://evil.example[{A}]:8443/", f"http://x[{A}]:8443/", f"http://[{A}]x:8443/",
    f"http://u:p@[{A}]:8443/", f"http://u@[{A}]:8443/", f"http://{A}:8443/", f"http://{A}/",
    f"http://[[{A}]]:8443/", f"http://[{A}:8443/", f"http://{A}]:8443/", f"http://[{A}]:/x:8443",
    f"http://[{A}]:99999/", f"http://[{A}]:8443\\@evil.example/", f"//[{A}]:8443/",
    f"ftp://[{A}]:8443/")


@pytest.mark.parametrize("url", DECEPTIVE_URLS)
def test_i969_a_deceptive_url_is_refused(url: str) -> None:
    # not as a Location: resolving an unreadable one raises in urljoin, before any scope check
    # (scope_guard.py, unchanged), and ``//host`` is a legitimate relative one
    assert not admitted(PORTED, url, redirect=False)


def test_i969_a_zone_authorises_nothing() -> None:
    zoned = f"http://[{A}%eth0]:8443/"
    for url in (zoned, PORTED, f"http://[{A}%25eth0]:8443/"):
        assert not admitted(zoned, url)
    for host in (A, f"{A}%eth0"):
        assert not asset_allows_host(detect_scope_asset(zoned), host)
    for host in (f"{A}%eth0", f"[{A}]", f"{A}]", f"{A}\n", f"{A}:8443", ""):
        assert not asset_allows_host(detect_scope_asset(PORTED), host)
    with pytest.raises(ScopeError):
        detect_scope_asset(f"http://[{A}%25eth0]:8443/")


# === I970 / I971 old against new, over a product ==============================================

# ``2001:db8::`` differs from A by its last bit alone: not even a /127 is one host
V6 = (A, "2001:DB8:0::1", "2001:db8::", "2001:db8::2", "2001:db8:0:1::1", "2001:db9::1",
      "2001:db8::1:8443", *MAPPED, *EMBEDDED, f"{A}%eth0")
SCHEMES, PORTS = ("http", "https"), ("", ":80", ":443", ":8443", ":9000")
V6_ASSETS = (
    *(f"{s}://[{v6}]{p}/" for s in SCHEMES for v6 in V6 for p in PORTS),
    *(f"{s}://[{A}]{p}/app{tail}" for s, tail in zip(SCHEMES, ("", "/"), strict=True)
      for p in PORTS))
OTHER_ASSETS = (
    "http://192.0.2.7/", "https://192.0.2.7:8443/app", "http://h.example/", "http://h.example:80/",
    "https://h.example:8443/app/", "http://intranet:9000/", "h.example", "sub.h.example",
    "*.h.example", "intranet", IPV4, A, MAPPED[0], f"{A}%eth0", "192.0.2.0/24", "2001:db8::/64",
    "::/0")
ASSETS = V6_ASSETS + OTHER_ASSETS
SHOWN = (*(f"[{v6}]" for v6 in V6), IPV4, "192.0.2.8", "h.example", "sub.h.example", "intranet")
URLS = (
    *(f"{s}://{h}{p}{path}" for s in SCHEMES for h in SHOWN for p in PORTS
      for path in ("/", "/app", "/app/x?u=/y", "/application", "/app/../x")),
    *DECEPTIVE_URLS)
HOSTS = (*V6, *SHOWN, f"{A}]", f"{A}\n", f"{A}.", "::1", "h.example.", "")

# RFC 3986: an empty port (``http://[::1]:/``) is the default one
_ORACLE_URL = re.compile(r"(https?)://\[([^\[\]]*)\](?::([0-9]{0,5}))?(/[^?#]*)?(?:[?#].*)?",
                         re.IGNORECASE)


def oracle_address(text: str) -> int | None:
    """The 128 bits ``text`` denotes; a zone, brackets, an IPv4 or a name denote none."""
    try:
        return None if "%" in text else int(ipaddress.IPv6Address(text))
    except ValueError:
        return None


def oracle_parts(url: str) -> tuple[str, int, int, str] | None:
    """(scheme, address, effective port, path) of a well-formed URL on an IPv6 literal."""
    match = _ORACLE_URL.fullmatch(url)
    address = oracle_address(match[2]) if match else None
    if match is None or address is None:
        return None
    scheme = match[1].lower()
    port = int(match[3]) if match[3] else {"http": 80, "https": 443}[scheme]
    return scheme, address, port, match[4] or "/"


def oracle(asset: str, url: str) -> bool:
    declared, asked = oracle_parts(asset), oracle_parts(url)
    if declared is None or asked is None or declared[:3] != asked[:3]:
        return False
    prefix, path = declared[3].rstrip("/"), asked[3]
    return ".." not in path.split("/") and (path == prefix or path.startswith(prefix + "/"))


Verdicts = dict[tuple[str, str], tuple[bool, bool]]


@pytest.fixture(scope="module")
def verdicts(old: Any) -> tuple[Verdicts, Verdicts]:
    """(asset, URL) and (asset, host) -> (old verdict, new verdict)."""
    on_url: Verdicts = {}
    on_host: Verdicts = {}
    for raw in ASSETS:
        was, now = old.detect_scope_asset(raw), detect_scope_asset(raw)
        for url in URLS:
            on_url[raw, url] = old.asset_allows_url(was, url), asset_allows_url(now, url)
        for host in HOSTS:
            on_host[raw, host] = old.asset_allows_host(was, host), asset_allows_host(now, host)
    return on_url, on_host


def test_i970_an_ipv6_url_asset_gains_what_the_oracle_says_and_no_more(
        verdicts: tuple[Verdicts, Verdicts]) -> None:
    on_url, on_host = verdicts
    assert len(on_url) >= 50_000
    declared = set(V6_ASSETS)
    wrong = [(pair, new) for pair, (_, new) in on_url.items()
             if pair[0] in declared and new is not oracle(*pair)]
    assert wrong == []
    address = {raw: parts[1] for raw in V6_ASSETS if (parts := oracle_parts(raw))}
    wrong = [((raw, host), new) for (raw, host), (_, new) in on_host.items() if raw in declared
             and new is not (raw in address and address[raw] == oracle_address(host))]
    assert wrong == []
    for table in verdicts:
        assert [pair for pair, (was, now) in table.items() if was and not now] == []
        assert sum(now and not was for was, now in table.values()) > 100  # CONTROL


def test_i971_every_other_asset_keeps_its_verdicts(verdicts: tuple[Verdicts, Verdicts]) -> None:
    for table in verdicts:
        others = {pair: v for pair, v in table.items() if pair[0] in OTHER_ASSETS}
        assert {pair for pair, (was, now) in others.items() if was is not now} == set()
        assert {now for _, now in others.values()} == {True, False}  # CONTROL
        assert {raw for (raw, _), (was, _) in others.items() if was} == {
            raw for raw in OTHER_ASSETS if not raw.endswith("%eth0")}


# === I972 nothing new to scan =================================================================

def test_i972_the_parsed_assets_are_the_base_ones(old: Any) -> None:
    for raw in ASSETS:
        was, now = old.detect_scope_asset(raw), detect_scope_asset(raw)
        for name in ("original", "normalized", "fmt", "hostname", "executable"):
            assert getattr(now, name) == getattr(was, name), (raw, name)


def test_i972_the_seeds_and_the_campaign_key_are_unchanged() -> None:
    sc = scope(PLAIN, PORTED)
    bare = ["http://2001:db8::1/", "http://2001:db8::1:8443/"]
    assert [a.normalized for a in sc.assets] == bare == seed_urls(sc)
    seeds = phase0(sc, guard_of(sc))
    assert (seeds.subfinder, seeds.httpx_hosts, seeds.httpx_urls, seeds.nmap_ips,
            seeds.dropped) == ([], [], [], [], 2)
    for url in (PLAIN, PORTED):
        assert _url_asset_key(url) == (None, "BAD_URL")


# === I973 an exclusion always wins ============================================================

BRACKETED = ("[2001:db8::1]", "[2001:DB8:0::1]", "[2001:db8::]/64", "[2001:db8::1]/128")
RULES = (A, "2001:DB8::1", "2001:db8:0:0::1", "2001:db8::/64", *BRACKETED, f"[{A}]:8443", PORTED)
IDLE_RULES = ("2001:db8::2", "[2001:db8::2]", "2001:db9::/64", "[2001:db9::]/64",
              "[2001:db8::2]/128", f"[{A}]:9000", f"http://[{A}]:9000/", f"[{IPV4}]", f"[{A}]x")


@pytest.mark.parametrize(("asset", "url", "host", "rules"), [
    (PORTED, PORTED, A, RULES), (A, PORTED, A, RULES),
    *((f"http://[{v6}]/", f"http://[{v6}]/", v6, (IPV4, "192.0.2.0/24", f"[{MAPPED[0]}]"))
      for v6 in MAPPED),
])
def test_i973_an_exclusion_withdraws_the_origin(asset: str, url: str, host: str,
                                                rules: tuple[str, ...]) -> None:
    assert admitted(asset, url) and notebook_verdict(asset, url, host)[1:] == (True, ())  # CONTROL
    for rule in rules:
        guard = guard_of(scope(asset, exclusions=(rule,)))
        assert guard.check_url(url, "PASSIVE_RECON").reason == "EXCLUDED", rule
        assert not guard.covers_url(url), rule
        assert notebook_verdict(asset, url, host, (rule,)) == (0, False, ()), rule


@pytest.mark.parametrize("asset", [PORTED, A])
@pytest.mark.parametrize("rule", IDLE_RULES)
def test_i973_another_address_network_or_port_excludes_nothing(asset: str, rule: str) -> None:
    guard = guard_of(scope(asset, exclusions=(rule,)))
    assert guard.check_url(PORTED, "PASSIVE_RECON").reason == "ALLOW"
    count, kept, ambiguous = notebook_verdict(asset, PORTED, exclusions=(rule,))
    assert count > 0 and kept and ambiguous == ()


def test_i973_is_excluded_only_tightens(old: Any) -> None:
    rules = (*RULES, *IDLE_RULES, f"[{A}", f"{A}]", f"[{A}]/", f"[{A}]/999", f"[{A}%eth0]", "[:]",
             f"[{MAPPED[0]}]", IPV4, "192.0.2.0/24", "*.h.example", "h.example", "[h.example]", "")
    hosts = (*V6, IPV4, "h.example", "sub.h.example", "*.h.example", "")
    gained = set()
    for rule, host in itertools.product(rules, hosts):
        was, now = old.is_excluded(host, [rule]), is_excluded(host, [rule])
        assert now or not was, (rule, host)
        if now and not was:
            gained.add(rule)
    assert gained == {*BRACKETED, "[2001:db8::2]", "[2001:db8::2]/128", "[2001:db9::]/64",
                      f"[{A}%eth0]", f"[{MAPPED[0]}]"}  # each already read so by the guard
    assert not is_excluded(IPV4, [f"[{IPV4}]"])


# === I974 recon ===============================================================================

def test_i974_a_lone_ipv6_url_asset_is_still_not_scanned(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _js_run(tmp_path, monkeypatch, scope=_scope(PORTED), runner=Scripted())
    assert run.runner.calls == [] and run.site.seen == []
    assert run.memory.endpoints() == []


def test_i974_a_js_link_to_the_declared_origin_enters_the_ledger_unrequested(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    links = (f"{PORTED}api/data", f"http://[{A}]:9000/api/data", "http://[2001:db8::2]:8443/api")
    bundle = "".join(f"fetch('{link}');\n" for link in links).encode()
    run = _js_run(tmp_path, monkeypatch, scope=_scope(HOST, PORTED), site=_bundle_site(bundle))
    assert {e.url for e in run.memory.endpoints() if "[" in e.url} == {links[0]}
    assert run.site.seen and not [u for _, u in run.site.seen if "db8" in u]
    assert run.runner.calls and not [c for c in run.runner.calls
                                     if "db8" in f"{c.argv} {c.stdin}"]


# === I975 perimeter, bound to the COMMITTED delta (git; skipped without 6560384) ==============

# per touched test file: (AMENDED definitions, ADDED definitions) — the PLAN §BH67.6 table
TEST_TOUCHES: dict[str, tuple[set[str], set[str]]] = {
    "tests/test_scope_port_exclusion.py": (
        {"_base_source", "test_i943_perimeter"}, {"BH68_HEAD"}),
    "tests/test_notebook_leads.py": ({"test_i927_case_trailing_dot_and_ipv6"}, set()),
    "tests/test_scope_ip_cidr.py": (
        {"test_i179_host_verdicts_identical_to_1470b0e",
         "test_i179_url_verdicts_only_lose_dot_segments_vs_1470b0e"},
        {"BH67_HOST_GAINS", "BH67_URL_GAINS"}),
    "tests/test_hunter_toolbelt.py": (
        {"test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}, set()),
}
MARK = "BH67 (PLAN §BH67.6)"


def _head() -> str | None:
    """The commit that ADDED this file; None before it (the working tree is then read)."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", NEW_TEST)
    assert out is not None and out.returncode == 0
    commits = out.stdout.decode("ascii").split()
    return commits[-1] if commits else None


def _trees(rel: str) -> tuple[ast.Module, ast.Module]:
    """``rel`` at the base, and at the end of the tranche."""
    head = _head()
    now = (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)
    return ast.parse(_show(rel, BASE)), ast.parse(now)


def _assert_touch(rel: str, amended: set[str], added: set[str]) -> None:
    was, now = (_definitions(tree.body) for tree in _trees(rel))
    assert set(now) - set(was) == added, rel
    assert [k for k in now if k not in added] == list(was), rel  # none removed nor reordered
    assert _changed(was, now) == amended, rel


def test_i975_the_changed_files_are_the_declared_set() -> None:
    _need()
    head = _head()
    changed = _names("diff", "--name-only", "--no-renames", BASE, *([head] if head else []))
    if head is None:
        changed |= _untracked("src", "tests")
    assert changed - {"PLAN.md"} == {SCOPE_PY, NEW_TEST, *TEST_TOUCHES}


def test_i975_scope_py_changes_by_the_declared_definitions() -> None:
    _need()
    _assert_touch(SCOPE_PY, {"_is_excluded_as_is", "asset_allows_host", "asset_allows_url"},
                  {"_BRACKETED_NET_RE", "_asset_url", "_same_host"})
    old_tree, new_tree = _trees(SCOPE_PY)
    assert _imports(new_tree) == _imports(old_tree)


def test_i975_every_test_touch_is_declared_and_marked() -> None:
    _need()
    head = _head()
    exclude = ":(" + "exclude)"
    for rel, (amended, added) in TEST_TOUCHES.items():
        _assert_touch(rel, amended, added)
        diff = _git("diff", "-U0", BASE, *([head] if head else []), "--", rel)
        assert diff is not None and diff.returncode == 0, rel
        lines = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in lines), rel
        assert not any(exclude in ln for ln in lines), rel


def test_i975_i943_is_bound_to_the_committed_bh68_delta() -> None:
    _need()
    was, now = (_definitions(tree.body) for tree in _trees("tests/test_scope_port_exclusion.py"))
    assert now["I943_TABLE"] == was["I943_TABLE"]
    assert now["BH68_HEAD"] == ast.dump(ast.parse('BH68_HEAD = "e756378"').body[0])
