"""S1.5-2 — host-aware ``Lead.key`` (PLAN §S1.5.2, §S1.5.5 I24).

``lead_origin`` / ``lead_key`` table-driven (canonical origin, never raises), then
``Vertical.leads(key_version=…)`` for the five REAL verticals built by ``build_verticals``
(minimal configs, endpoints written straight into a tmp ledger — no seed URL, no HTTP, no
provider). v1 stays byte-for-byte the S1 key. Placeholder hosts under ``*.example`` only.
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import pytest

from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.pipeline import Family
from bughunter.orchestrator.verticals import (
    CURRENT_LEAD_KEY_VERSION,
    LEAD_KEY_VERSIONS,
    Vertical,
    build_verticals,
    lead_key,
    lead_origin,
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a lead-key test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# --- lead_origin -----------------------------------------------------------------------------

@pytest.mark.parametrize(("url", "origin"), [
    ("https://app.example/p", "https://app.example"),
    # case, explicit default port and ONE trailing dot all fold to the same origin (I24)
    ("HTTPS://App.Example.:443/p", "https://app.example"),
    ("https://APP.example/p", "https://app.example"),
    ("https://app.example:443/p", "https://app.example"),
    ("https://app.example./p", "https://app.example"),
    ("http://app.example:80/p", "http://app.example"),
    # only ONE trailing dot is removed
    ("https://app.example../p", "https://app.example."),
    # a non-default port is kept — including the OTHER scheme's default
    ("https://app.example:8443/p", "https://app.example:8443"),
    ("https://app.example:80/p", "https://app.example:80"),
    ("http://app.example:443/p", "http://app.example:443"),
    ("http://10.0.0.5:8080/c", "http://10.0.0.5:8080"),
    # the scheme is part of the origin (http != https)
    ("http://app.example/p", "http://app.example"),
    # IPv6 literals are bracketed (and lower-cased)
    ("http://[::1]:8080/p", "http://[::1]:8080"),
    ("https://[2001:DB8::1]/p", "https://[2001:db8::1]"),
    ("https://[2001:db8::1]:443/p", "https://[2001:db8::1]"),
    # query / fragment / userinfo never leak into the origin
    ("https://app.example/p?id=1#frag", "https://app.example"),
    ("https://u@app.example/p", "https://app.example"),
])
def test_lead_origin_canonical(url: str, origin: str) -> None:
    assert lead_origin(url) == origin


@pytest.mark.parametrize("url", [
    "",
    "/rest/basket/{id}",                 # relative template (no seed URL at seeding time)
    "app.example/p",
    "ftp://app.example/p",
    "javascript:alert",
    "file:///etc/hosts",
    "https:///p",                        # empty host
    "https://./p",                       # host is only the trailing dot
    "https://app.example:99999/p",       # port out of range (ValueError in .port)
    "https://app.example:abc/p",         # non-numeric port
    "http://[::1/p",                     # unbalanced IPv6 bracket (ValueError in urlsplit)
    "http://[zz]/p",
])
def test_lead_origin_unusable_url_is_dash(url: str) -> None:
    assert lead_origin(url) == "-"


@pytest.mark.parametrize("value", [None, 42, b"https://app.example/", ["https://app.example/"]])
def test_lead_origin_never_raises_on_non_str(value: Any) -> None:
    assert lead_origin(value) == "-"


def test_lead_origin_never_raises_on_adversarial_strings() -> None:
    samples = ["http://", "https://:443", "http://[", "http://]", "https://a b/", "\x00",
               "https://app.example:-1/", "http://%zz/", "http://app.example:44 3/",
               "HTTP://[::FFFF:10.0.0.1]:80/", "https://" + "a" * 5000 + "/", "\ud800"]
    for value in samples:
        out = lead_origin(value)
        assert out == "-" or out.startswith(("http://", "https://")), (value, out)
        assert "/" not in out.split("://", 1)[-1]                   # never a path fragment


# --- lead_key --------------------------------------------------------------------------------

def _ep(url: str, *, path: str = "/c", method: str = "GET", ep_id: str = "ep_1") -> Endpoint:
    return Endpoint(id=ep_id, ts="", method=method, url=url, host="", path=path,
                    params=[{"name": "p", "in": "query"}], auth=True, source="test",
                    tested_for=[])


def test_contract_constants() -> None:
    assert LEAD_KEY_VERSIONS == (1, 2)
    assert CURRENT_LEAD_KEY_VERSION == 2


def test_lead_key_v1_is_the_s1_key_byte_for_byte() -> None:
    ep = _ep("https://app.example/rest/basket/{id}", path="/rest/basket/{id}", method="get")
    assert lead_key("idor", ep, "id", version=1) == "idor:get:/rest/basket/{id}:id"
    ep2 = _ep("not a url", path="/c", method="POST")
    assert lead_key("cmdi", ep2, "p", version=1) == "cmdi:POST:/c:p"


def test_lead_key_v2_plan_examples() -> None:
    idor = _ep("https://app.example/rest/basket/{id}", path="/rest/basket/{id}")
    assert lead_key("idor", idor, "id", version=2) == "idor:GET:https://app.example/rest/basket/{id}:id"
    cmdi = _ep("http://10.0.0.5:8080/c", method="post")
    assert lead_key("cmdi", cmdi, "p", version=2) == "cmdi:POST:http://10.0.0.5:8080/c:p"


def test_lead_key_v2_host_scheme_and_variants() -> None:
    a = lead_key("xss", _ep("https://a.app.example/c"), "p", version=2)
    b = lead_key("xss", _ep("https://b.app.example/c"), "p", version=2)
    plain = lead_key("xss", _ep("http://a.app.example/c"), "p", version=2)
    assert len({a, b, plain}) == 3                     # two hosts, and http != https
    for variant in ("HTTPS://A.App.Example.:443/c", "https://a.app.example:443/c",
                    "https://a.app.example./c"):
        assert lead_key("xss", _ep(variant), "p", version=2) == a
    assert lead_key("xss", _ep("https://a.app.example:8443/c"), "p", version=2) != a
    # v1 collides by design (the S1 bug this unit fixes for NEW campaigns only)
    assert lead_key("xss", _ep("https://a.app.example/c"), "p", version=1) == \
        lead_key("xss", _ep("https://b.app.example/c"), "p", version=1)


def test_lead_key_v2_unusable_origin_is_dash() -> None:
    assert lead_key("sqli", _ep("/c"), "p", version=2) == "sqli:GET:-/c:p"


@pytest.mark.parametrize("version", [0, 3, -1, True, False, 2.0, "2", None])
def test_lead_key_rejects_unknown_versions(version: Any) -> None:
    with pytest.raises(ValueError):
        lead_key("idor", _ep("https://app.example/c"), "p", version=version)


# --- the five real verticals -----------------------------------------------------------------

_ACCOUNTS: dict[str, object] = {
    "attacker": "A", "victim": "B", "id_map": {"/c": [1, 2]},
    "cmdi": {"points": [{"endpoint": "/c", "param": "p"}]},
    "xss": {"points": [{"endpoint": "/c", "param": "p"}]},
    "sqli": {"points": [{"endpoint": "/c", "param": "p"}]},
    "csrf": {"points": [{"endpoint": "/c", "method": "GET", "fields": {"f": "x"},
                         "success": "ok", "restore": {"f": "y"}}]},
}
_FAMILIES: tuple[Family, ...] = ("idor", "cmdi", "xss", "sqli", "csrf")
_URLS = ("https://a.app.example/c", "https://b.app.example/c", "http://a.app.example/c",
         "HTTPS://A.App.Example.:443/c")


def _verticals() -> dict[str, Vertical]:
    verts = build_verticals(_ACCOUNTS, enable_mutation=True, enable_timing=False,
                            enable_second_order=False)
    assert [v.family for v in verts] == list(_FAMILIES)
    return {v.family: v for v in verts}


def _memory(tmp_path: Path) -> Memory:
    memory = Memory(tmp_path / "state")
    for n, url in enumerate(_URLS, start=1):
        params = [{"name": "p", "in": "query"}]
        memory.add_endpoint(Endpoint(id=f"ep_{n}", ts="", method="GET", url=url, host="",
                                     path="/c", params=params, auth=True, source="test",
                                     tested_for=[]))
    return memory


@pytest.mark.parametrize("family", _FAMILIES)
def test_real_vertical_leads_v2_carry_the_origin(tmp_path: Path, family: Family) -> None:
    memory = _memory(tmp_path)
    leads = _verticals()[family].leads(memory, key_version=2)
    assert [lead.endpoint.id for lead in leads] == ["ep_1", "ep_2", "ep_3", "ep_4"]
    keys = [lead.key for lead in leads]
    assert keys[0] == f"{family}:GET:https://a.app.example/c:p"
    assert keys[1] == f"{family}:GET:https://b.app.example/c:p"
    assert keys[2] == f"{family}:GET:http://a.app.example/c:p"
    assert keys[3] == keys[0]                          # case / :443 / trailing dot => same lead
    assert len(set(keys)) == 3


@pytest.mark.parametrize("family", _FAMILIES)
def test_real_vertical_leads_v1_unchanged_and_default(tmp_path: Path, family: Family) -> None:
    memory = _memory(tmp_path)
    vertical = _verticals()[family]
    default = vertical.leads(memory)
    explicit = vertical.leads(memory, key_version=1)
    assert default == explicit
    assert {lead.key for lead in default} == {f"{family}:GET:/c:p"}     # S1 key, host-blind
    v2 = vertical.leads(memory, key_version=2)
    # Only the key differs between versions: same endpoints, same targets.
    assert [(x.endpoint, x.targets) for x in v2] == [(x.endpoint, x.targets) for x in default]
