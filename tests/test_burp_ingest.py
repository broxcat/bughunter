"""S11-BURP-INGEST — ``integrations/burp_mcp/ingest.py`` (PLAN §S11.2–§S11.3, §S11.8–§S11.10).

I346 (``burp`` param source), I347 (normalisation), I348 (scheme), I349 (scope first), I350
(scrub) as units, plus ``fetch_history`` over a fake :class:`HistoryReader` (pagination, bounds,
``refused``) and over the real read-only client + in-process fake Burp. Hermetic, zero model.
"""

from __future__ import annotations

import ast
import itertools
import json
import random
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from _fake_burp_mcp import (
    CANARIES,
    CANARY_AWS,
    CANARY_BEARER,
    CANARY_COOKIE,
    CANARY_JWT,
    CANARY_PASSWORD,
    HTTP_CONFIG,
    INGEST_SCOPE,
    INJECTION,
    OUT_OF_SCOPE_HOST,
    READ_TOOL,
    FakeBurpServer,
    history_item,
    ingest_history,
    no_network,
    reference_history,
    write_config,
)
from bughunter.integrations.burp_mcp import (
    BurpLimits,
    BurpMcpConfig,
    BurpProtocolError,
    BurpUnavailable,
    ItemFields,
    load_burp_config,
)
from bughunter.integrations.burp_mcp.allowlist import ReadOp
from bughunter.integrations.burp_mcp.client import BurpMcpClient, ToolPage
from bughunter.integrations.burp_mcp.ingest import (
    BURP_SOURCE,
    DROP_KINDS,
    HTTP_METHODS,
    MAX_BODY_BYTES,
    MAX_DROPPED_ORIGINS,
    MAX_HEAD_BYTES,
    ORIGIN_MAX_CHARS,
    BurpEntry,
    FetchResult,
    canonical_url,
    fetch_history,
    ingest_items,
    normalize_item,
    scheme_resolver,
    scope_drop,
    secret_free,
    split_items,
)
from bughunter.integrations.burp_mcp.transport import CallableTransport
from bughunter.security import ExecutionPolicy, ScopeGuard
from bughunter.security.scope import parse_scope
from bughunter.tools.recon.params import (
    DISCOVERY_SOURCES,
    PARAM_SOURCES,
    config_params,
    merge_params,
)
from bughunter.tools.safety import is_sensitive_key

assert no_network  # autouse anti-socket fixture (imported for pytest)

INGEST_PY = (Path(__file__).resolve().parents[1] / "src" / "bughunter" / "integrations"
             / "burp_mcp" / "ingest.py")
FIELDS = ItemFields()
S = "https://shop.example"


def _guard(scope: Mapping[str, Any] = INGEST_SCOPE) -> ScopeGuard:
    loaded = parse_scope(json.dumps(scope))
    return ScopeGuard(loaded.assets, ExecutionPolicy(
        required_user_agent="bh-test/1.0", requests_per_second=1000,
        host_exclusions=list(loaded.exclusions)))


def _p(name: str, where: str, source: str = BURP_SOURCE) -> dict[str, str]:
    return {"name": name, "in": where, "source": source}


def _req(method: str, target: str, headers: Sequence[str] = ("Host: shop.example",),
         body: str = "") -> str:
    return "\r\n".join([f"{method} {target} HTTP/1.1", *headers]) + "\r\n\r\n" + body


def _item(request: str, url: str | None = None, response: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"request": request}
    if url is not None:
        item["url"] = url
    if response is not None:
        item["response"] = response
    return item


def _norm(item: Mapping[str, Any], guard: ScopeGuard | None = None) -> BurpEntry | str:
    return normalize_item(item, FIELDS, resolve_scheme=scheme_resolver(guard or _guard()))


def _entry(item: Mapping[str, Any], guard: ScopeGuard | None = None) -> BurpEntry:
    got = _norm(item, guard)
    assert isinstance(got, BurpEntry), got
    return got


def _fetch(items: Sequence[Mapping[str, Any]]) -> FetchResult:
    return FetchResult(items=tuple(items), drops={}, fetched=len(items), truncated=False,
                       refused=False)


# --------------------------------------------------------------------------- frozen constants


def test_frozen_constants() -> None:
    assert DROP_KINDS == ("OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "BAD_METHOD", "NO_SCHEME",
                          "SECRET_IN_URL", "OVERSIZE", "UNPARSEABLE")
    assert frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}) == HTTP_METHODS
    assert BURP_SOURCE == "burp"
    assert MAX_HEAD_BYTES == MAX_BODY_BYTES == 64 * 1024
    assert (MAX_DROPPED_ORIGINS, ORIGIN_MAX_CHARS) == (50, 200)
    assert [f for f in BurpEntry.__dataclass_fields__] == [
        "method", "url", "host", "path", "params", "auth", "status", "content_type"]
    assert list(FetchResult.__dataclass_fields__) == [
        "items", "drops", "fetched", "truncated", "refused"]


def test_is_sensitive_key_is_public_and_component_wise() -> None:
    import bughunter.tools.safety as safety

    assert "is_sensitive_key" in safety.__all__
    for key in ("Authorization", "Cookie", "X-Api-Key", "access_token", "csrf", "PHPSESSID"):
        assert is_sensitive_key(key), key
    for key in ("author", "sort_key", "page", "lang", "q", "filters", "id", "Host"):
        assert not is_sensitive_key(key), key


def test_ingest_module_imports_and_io_are_the_plan_ones() -> None:
    text = INGEST_PY.read_text(encoding="utf-8")
    tree = ast.parse(text)
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            mods.add("." * node.level + (node.module or ""))
    allowed = {"__future__", "json", "re", "collections", "collections.abc", "dataclasses",
               "typing", "urllib.parse", ".allowlist", ".client", ".config", ".errors",
               "bughunter.security", "bughunter.security.scope", "bughunter.tools.safety",
               "bughunter.tools.recon.params"}
    assert mods <= allowed, mods - allowed
    calls = [n.func.attr for n in ast.walk(tree)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert calls.count("read_page") == 1
    for banned in ("open(", "write_raw", "write_text", "Path(", "recon.md", "RECON_MD_FILE",
                   "_class_map", "tools/call", "print("):
        assert banned not in text, banned


# --------------------------------------------------------------------------- I346


def test_i346_burp_is_the_last_discovery_source() -> None:
    assert PARAM_SOURCES[-1] == "burp" and "burp" in DISCOVERY_SOURCES
    for source in PARAM_SOURCES[:-1]:  # every recon provenance wins a collision over burp
        a, b = _p("q", "query", source), _p("q", "query")
        assert merge_params([a, b]) == merge_params([b, a]) == [_p("q", "query", source)]
    params = [_p("q", "query"), {"name": "id", "in": "path"}, _p("x", "body")]
    assert config_params(params) == [{"name": "id", "in": "path"}]


# --------------------------------------------------------------------------- canonical_url


@pytest.mark.parametrize(("url", "expected"), [
    ("HTTPS://Shop.Example:443/A/b?x=1#frag", f"{S}/A/b"),
    ("http://shop.example:80", "http://shop.example/"),
    ("https://shop.example?x=1", f"{S}/"),
    ("http://Shop.Example.:8080/p", "http://shop.example:8080/p"),
    ("http://localhost:3000/api/notes/3?lang=fr", "http://localhost:3000/api/notes/3"),
    (f"{S}/%7Euser/a;b=c/@x", f"{S}/%7Euser/a;b=c/@x"),
    (f"{S}/" + "a" * 255, f"{S}/" + "a" * 255),
    ("https://10.0.0.1:8443/x", "https://10.0.0.1:8443/x"),
])
def test_canonical_url(url: str, expected: str) -> None:
    assert canonical_url(url) == expected


@pytest.mark.parametrize("url", [
    "", "/relative", "shop.example/x", "ftp://shop.example/", "javascript:alert(1)",
    "https://user:pw@shop.example/", "https://@shop.example/", "https://[::1]/",
    "https://[::1]:8443/x", f"{S}/a b", f"{S}/é", f"{S}/a|b", f'{S}/a"b', f"{S}/<x>",
    f"{S}/" + "a" * 256, f"{S}/%2e%2e/x", "https://sh<op.example/", "https://shop.example:99999/",
    "https://bücher.example/",
])
def test_canonical_url_refuses(url: str) -> None:
    assert canonical_url(url) is None


# --------------------------------------------------------------------------- I347 normalisation


def test_i347_corpus_items_normalise_as_frozen() -> None:
    h = ingest_history()
    h0, h1, h2, h7 = _entry(h[0]), _entry(h[1]), _entry(h[2]), _entry(h[7])
    assert (h0.method, h0.url, h0.host, h0.path) == ("GET", f"{S}/api/items", "shop.example",
                                                     "/api/items")
    assert h0.params == (_p("id", "query"), _p("sort", "query"))
    assert (h0.auth, h0.status, h0.content_type) == (True, 200, "application/json")
    assert (h1.method, h1.url) == ("POST", f"{S}/login")
    assert h1.params == (_p("email", "form"), _p("password", "form"))
    assert (h1.auth, h1.status, h1.content_type) == (True, 302, "text/html")
    assert (h2.method, h2.url) == ("POST", f"{S}/api/search")
    assert h2.params == (_p("filters", "body"), _p("q", "body"))  # top-level only: no "deep"
    assert (h2.auth, h2.status, h2.content_type) == (False, 200, "application/json")
    assert (h7.method, h7.url, h7.params) == ("POST", f"{S}/upload", ())  # multipart: no name
    assert (h7.auth, h7.status, h7.content_type) == (False, 201, "text/plain")


@pytest.mark.parametrize(("ctype", "body", "expected"), [
    ("application/x-www-form-urlencoded; charset=UTF-8", "b=1&a=&a=2&bad name=3",
     [_p("a", "form"), _p("b", "form")]),
    ("Application/JSON", '{"z": {"deep": 1}, "a": [1, 2]}', [_p("a", "body"), _p("z", "body")]),
    ("application/vnd.api+json", '{"data": 1}', [_p("data", "body")]),
    ("application/json", '[{"a": 1}]', []),                 # non-dict
    ("application/json", "{not json", []),                  # decode error
    ("application/json", "[" * 60_000, []),                 # RecursionError (< 64 KiB)
    ("text/plain", "a=1", []),
    ("multipart/form-data; boundary=x", '--x\r\nContent-Disposition: form-data; name="a"', []),
])
def test_i347_body_names_by_request_mime(ctype: str, body: str,
                                         expected: list[dict[str, str]]) -> None:
    item = _item(_req("POST", "/p?q=1", ["Host: shop.example", f"Content-Type: {ctype}"], body),
                 url=f"{S}/p?q=1")
    got = _entry(item)
    assert list(got.params) == merge_params([*expected, _p("q", "query")])


def test_i347_no_content_type_or_ambiguous_one_yields_no_body_name() -> None:
    plain = _item(_req("POST", "/p", body="a=1"), url=f"{S}/p")
    assert _entry(plain).params == ()
    twice = _item(_req("POST", "/p", ["Host: shop.example", "Content-Type: application/json",
                                       "Content-Type: application/x-www-form-urlencoded"],
                       '{"a": 1}'), url=f"{S}/p")
    assert _entry(twice).params == ()


def test_i347_body_over_64k_keeps_the_entry_without_body_names() -> None:
    form = "a=1&" + "b" * (MAX_BODY_BYTES - 4)  # exactly MAX_BODY_BYTES
    ok = _item(_req("POST", "/f", ["Host: shop.example",
                                    "Content-Type: application/x-www-form-urlencoded"], form),
               url=f"{S}/f")
    assert [p["name"] for p in _entry(ok).params] == ["a"]  # the long name is not a valid one
    big = _item(_req("POST", "/f?q=1", ["Host: shop.example", "Content-Type: application/json"],
                     json.dumps({"k": "v" * MAX_BODY_BYTES})), url=f"{S}/f?q=1")
    got = _entry(big)
    assert got.params == (_p("q", "query"),) and got.url == f"{S}/f"
    wide = _item(_req("POST", "/f", ["Host: shop.example", "Content-Type: application/json"],
                      json.dumps({"k": "é" * (MAX_BODY_BYTES // 2)}, ensure_ascii=False)),
                 url=f"{S}/f")
    assert _entry(wide).params == ()  # bytes, not characters


def test_i347_request_head_over_64k_is_oversize() -> None:
    prefix = "GET /x HTTP/1.1\r\nHost: shop.example\r\nX-Pad: "
    exact = prefix + "a" * (MAX_HEAD_BYTES - len(prefix))
    assert len(exact.encode()) == MAX_HEAD_BYTES
    assert isinstance(_norm(_item(exact + "\r\n\r\nbody", url=f"{S}/x")), BurpEntry)
    assert _norm(_item(exact + "a\r\n\r\n", url=f"{S}/x")) == "OVERSIZE"
    assert _norm(_item(exact + "a" * 10 * MAX_HEAD_BYTES, url=f"{S}/x")) == "OVERSIZE"  # no sep
    wide = prefix + "é" * (MAX_HEAD_BYTES // 2) + "\n\n"
    assert _norm(_item(wide, url=f"{S}/x")) == "OVERSIZE"  # UTF-8 bytes, not characters
    # a huge BODY is fine (only the head is bounded)
    assert isinstance(_norm(_item(_req("GET", "/x", body="z" * 5 * MAX_HEAD_BYTES),
                                  url=f"{S}/x")), BurpEntry)


def test_i347_response_head_over_64k_gives_no_status_nor_type() -> None:
    response = ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Pad: " + "a" * MAX_HEAD_BYTES
                + "\r\n\r\n")
    got = _entry(_item(_req("GET", "/x"), url=f"{S}/x", response=response))
    assert (got.status, got.content_type) == (None, "")


@pytest.mark.parametrize(("response", "status", "ctype"), [
    ("HTTP/2 204 \r\ncontent-type: Application/Problem+JSON ; x=y\r\n\r\n", 204,
     "application/problem+json"),
    ("HTTP/1.0 99 Odd\r\nContent-Type: text/html\r\n\r\n", None, "text/html"),
    ("HTTP/1.1 600 Odd\n\n", None, ""),
    ("HTTP/1.1 2000 Odd\r\n\r\n", None, ""),
    ("200 OK\r\nContent-Type: text/html\r\n\r\n", None, "text/html"),
    ("HTTP/1.1 200 OK\r\nContent-Type: text/html, text/plain\r\n\r\n", 200, ""),
    ("HTTP/1.1 200 OK\r\nContent-Type: " + "a" * 51 + "/b\r\n\r\n", 200, ""),
    ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Type: text/css\r\n\r\n", 200, ""),
])
def test_i347_status_and_bare_response_mime(response: str, status: int | None,
                                            ctype: str) -> None:
    got = _entry(_item(_req("GET", "/x"), url=f"{S}/x", response=response))
    assert (got.status, got.content_type) == (status, ctype)


@pytest.mark.parametrize("method", ["CONNECT", "TRACE", "PROPFIND", "", "G ET"])
def test_i347_bad_method(method: str) -> None:
    assert _norm(_item(_req(method, "/x"), url=f"{S}/x")) == "BAD_METHOD"


def test_i347_method_upper_case_and_configured_field() -> None:
    assert _entry(_item(_req("patch", "/x"), url=f"{S}/x")).method == "PATCH"
    fields = ItemFields(url="u", request="req", response="resp", method="verb")
    item = {"u": f"{S}/x?k=1", "req": _req("POST", "/x?k=1"), "verb": "delete",
            "resp": "HTTP/1.1 204 No Content\r\n\r\n"}
    got = normalize_item(item, fields)
    assert isinstance(got, BurpEntry)
    assert (got.method, got.url, got.status) == ("DELETE", f"{S}/x", 204)
    assert normalize_item({**item, "verb": "TRACE"}, fields) == "BAD_METHOD"
    assert normalize_item({**item, "verb": 3}, fields) == "BAD_METHOD"
    assert normalize_item({"u": f"{S}/x"}, FIELDS) == "BAD_METHOD"  # no request line at all


def test_i347_auth_is_a_boolean_from_names_only() -> None:
    def auth(headers: Sequence[str], target: str = "/x", body: str = "") -> bool:
        return _entry(_item(_req("POST", target, ["Host: shop.example", *headers], body),
                            url=f"{S}{target}")).auth

    assert auth([]) is False
    assert auth(["Authorization: Basic Zm9vOmJhcg=="]) is True
    assert auth(["cookie: a=b"]) is True
    assert auth(["X-Api-Key: k"]) is True
    assert auth(["X-CSRF-Token: t"]) is True
    assert auth([], "/x?access_token=t") is True
    assert auth(["Content-Type: application/x-www-form-urlencoded"], body="csrf=1") is True
    assert auth(["User-Agent: x", "Accept: */*", "Referer: https://shop.example/"]) is False


# --------------------------------------------------------------------------- I348 scheme


def test_i348_origin_form_resolves_through_the_unique_covered_scheme() -> None:
    h4 = ingest_history()[4]
    assert "url" not in h4
    got = _entry(h4)
    assert (got.method, got.url, got.host, got.path) == (
        "GET", "http://localhost:3000/api/notes/3", "localhost", "/api/notes/3")
    assert got.params == (_p("lang", "query"),)
    assert (got.auth, got.status, got.content_type) == (False, 200, "text/html")


def test_i348_no_scheme_when_ambiguous_or_without_resolver() -> None:
    to_shop = _item(_req("GET", "/api/items?id=1"))  # shop.example: http AND https covered
    assert _norm(to_shop) == "NO_SCHEME"
    h4 = ingest_history()[4]
    assert normalize_item(h4, FIELDS) == "NO_SCHEME"  # no resolver
    out = _item(_req("GET", "/x", [f"Host: {OUT_OF_SCOPE_HOST}"]))
    assert _norm(out) == "NO_SCHEME"  # 0 scheme covered


def test_i348_scheme_resolver_never_by_port_nor_host() -> None:
    resolve = scheme_resolver(_guard())
    assert resolve("localhost:3000", "/api") == "http"
    assert resolve("shop.example", "/") is None  # both covered
    assert resolve("shop.example:443", "/") is None  # never by port
    assert resolve("localhost:443", "/") is None  # neither covered
    assert resolve(OUT_OF_SCOPE_HOST, "/") is None
    only_https = _guard({"assets": ["https://app.example/base"], "exclusions": []})
    resolve2 = scheme_resolver(only_https)
    assert resolve2("app.example", "/base/x") == "https"
    assert resolve2("app.example", "/other") is None  # path-restricted URL asset


def test_i348_absolute_form_target_without_url_field() -> None:
    got = _entry(_item(_req("GET", "https://shop.example/a?x=1", [])))
    assert (got.url, got.params) == (f"{S}/a", (_p("x", "query"),))


@pytest.mark.parametrize(("url", "host", "ok"), [
    (f"{S}/x", "shop.example", True),
    (f"{S}/x", "SHOP.example.", True),
    (f"{S}/x", "shop.example:443", True),
    ("http://localhost:3000/x", "localhost:3000", True),
    (f"{S}/x", "evil.example", False),
    (f"{S}/x", "shop.example:8443", False),
    ("http://localhost:3000/x", "localhost", False),
    (f"{S}/x", "shop.example/../x", False),
    (f"{S}/x", "user@shop.example", False),
])
def test_i348_url_field_and_host_must_name_the_same_authority(url: str, host: str,
                                                             ok: bool) -> None:
    got = _norm(_item(_req("GET", "/x", [f"Host: {host}"]), url=url))
    assert isinstance(got, BurpEntry) if ok else got == "BAD_URL"


@pytest.mark.parametrize("item", [
    _item(_req("GET", "/x", [])),                                        # nothing usable
    _item(_req("OPTIONS", "*")),                                         # asterisk-form
    _item(_req("GET", "x/y")),
    _item(_req("GET", "/x", ["Host: shop.example", "Host: localhost:3000"])),  # 2 Hosts
    _item(_req("GET", "/a|c")),
    _item(_req("GET", "/x", ["Host: [::1]:3000"])),
    _item(_req("GET", "/x"), url="https://user@shop.example/x"),
    _item(_req("GET", "/x", [f"Host: {'a' * 300}"])),
    _item(_req("GET", "/x", ["Host: localhost:3000"]), url="https://shop.example/x y"),
])
def test_i348_bad_url(item: dict[str, Any]) -> None:
    assert _norm(item) == "BAD_URL"


def test_i348_relative_url_field_falls_back_to_the_request_line() -> None:
    item = _item(_req("GET", "/api/notes/9", ["Host: localhost:3000"]), url="/api/notes/9")
    assert _entry(item).url == "http://localhost:3000/api/notes/9"


# --------------------------------------------------------------------------- I349 / I350 ingest


def test_i349_i350_corpus_ingest_matches_the_frozen_expectation() -> None:
    history = ingest_history()
    result = ingest_items(_fetch(history), FIELDS, _guard())
    got = [(e.method, e.url, [(p["name"], p["in"], p["source"]) for p in e.params], e.auth,
            e.status, e.content_type) for e in result.entries]
    assert got == [
        ("GET", "http://localhost:3000/api/notes/3", [("lang", "query", "burp")], False, 200,
         "text/html"),
        ("GET", f"{S}/api/items", [("id", "query", "burp"), ("page", "query", "burp"),
                                    ("sort", "query", "burp")], True, 404, "application/json"),
        ("POST", f"{S}/api/search", [("filters", "body", "burp"), ("q", "body", "burp")], False,
         200, "application/json"),
        ("POST", f"{S}/login", [("email", "form", "burp"), ("password", "form", "burp")], True,
         302, "text/html"),
        ("POST", f"{S}/upload", [], False, 201, "text/plain"),
    ]
    assert dict(result.drops) == {"OUT_OF_SCOPE": 1, "EXCLUDED": 1, "BAD_URL": 0,
                                  "BAD_METHOD": 0, "NO_SCHEME": 0, "SECRET_IN_URL": 0,
                                  "OVERSIZE": 0, "UNPARSEABLE": 0}
    assert list(result.drops) == list(DROP_KINDS)
    assert result.dropped_origins == ((f"https://{OUT_OF_SCOPE_HOST}", "OUT_OF_SCOPE"),
                                      ("https://admin.shop.example", "EXCLUDED"))
    assert (result.fetched, result.truncated) == (8, False)
    # I349: refused items nowhere but in the counters / their bare origin
    blob = repr(result.entries)
    for needle in ("/statements", "/panel", "admin.shop.example", OUT_OF_SCOPE_HOST):
        assert needle not in blob
    assert "/statements" not in repr(result.dropped_origins)
    assert "/panel" not in repr(result.dropped_origins)
    # I350: no canary, injection, credential header or cookie/token name anywhere kept
    for needle in (*CANARIES, INJECTION, "Cookie", "cookie", "Authorization", "Bearer"):
        assert needle not in blob, needle
    names = {p["name"] for e in result.entries for p in e.params}
    assert not names & {"sid", "Authorization", "Cookie", "token", "deep", "api_key"}
    assert json.loads(json.dumps(dict(result.drops)))  # plain JSON-serialisable mapping


def test_i350_no_value_header_or_note_text_in_any_entry_repr() -> None:
    resolve = scheme_resolver(_guard())
    for item in [*ingest_history(), *reference_history()]:
        got = normalize_item(item, FIELDS, resolve_scheme=resolve)
        assert isinstance(got, BurpEntry)
        text = repr(got)
        for needle in (INJECTION, CANARY_BEARER, CANARY_JWT, CANARY_COOKIE, CANARY_AWS,
                       CANARY_PASSWORD, "Cookie", "cookie", "Authorization", "Bearer", "X-Note",
                       "sid", "Set-Cookie"):
            assert needle not in text, (needle, text)


def test_i349_scope_drop() -> None:
    guard = _guard()
    assert scope_drop(guard, f"{S}/a") is None
    assert scope_drop(guard, "https://app.shop.example/a") is None
    assert scope_drop(guard, "http://localhost:3000/a") is None
    assert scope_drop(guard, "https://localhost:3000/a") == "OUT_OF_SCOPE"
    assert scope_drop(guard, "https://admin.shop.example/a") == "EXCLUDED"
    assert scope_drop(guard, f"https://{OUT_OF_SCOPE_HOST}/a") == "OUT_OF_SCOPE"
    path_excl = ScopeGuard(_guard().assets, ExecutionPolicy(
        required_user_agent="bh-test/1.0", url_exclusions=["/private"]))
    assert scope_drop(path_excl, f"{S}/private/x") == "OUT_OF_SCOPE"  # host rule only


def test_i349_scope_before_the_secret_filter_and_origin_never_the_path() -> None:
    token_path = f"/reset/token/{CANARY_BEARER}"
    items = [
        _item(_req("GET", token_path, [f"Host: {OUT_OF_SCOPE_HOST}:8443"]),
              url=f"https://{OUT_OF_SCOPE_HOST}:8443{token_path}"),
        _item(_req("GET", token_path, ["Host: admin.shop.example"]),
              url=f"https://admin.shop.example{token_path}"),
        _item(_req("GET", token_path), url=f"{S}{token_path}"),
    ]
    result = ingest_items(_fetch(items), FIELDS, _guard())
    assert result.entries == ()
    assert (result.drops["OUT_OF_SCOPE"], result.drops["EXCLUDED"],
            result.drops["SECRET_IN_URL"]) == (1, 1, 1)
    assert result.dropped_origins == ((f"https://{OUT_OF_SCOPE_HOST}:8443", "OUT_OF_SCOPE"),
                                      ("https://admin.shop.example", "EXCLUDED"))
    assert CANARY_BEARER not in repr(result)


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
def test_i349_scope_applies_to_every_method(method: str) -> None:
    form = ["Content-Type: application/x-www-form-urlencoded"]
    items = [
        _item(_req(method, "/transfer?acct=1", [f"Host: {OUT_OF_SCOPE_HOST}", *form], "amt=5"),
              url=f"https://{OUT_OF_SCOPE_HOST}/transfer?acct=1"),
        _item(_req(method, "/panel", ["Host: admin.shop.example", *form], "user=a"),
              url="https://admin.shop.example/panel"),
        _item(_req(method, "/api/cart", ["Host: shop.example", *form], "sku=1"),
              url=f"{S}/api/cart"),
    ]
    result = ingest_items(_fetch(items), FIELDS, _guard())
    assert [(e.method, e.url) for e in result.entries] == [(method, f"{S}/api/cart")]
    assert (result.drops["OUT_OF_SCOPE"], result.drops["EXCLUDED"]) == (1, 1)
    assert result.dropped_origins == ((f"https://{OUT_OF_SCOPE_HOST}", "OUT_OF_SCOPE"),
                                      ("https://admin.shop.example", "EXCLUDED"))
    blob = repr(result.entries)
    for needle in (OUT_OF_SCOPE_HOST, "admin.shop.example", "/transfer", "/panel", "acct",
                   "amt", "user"):
        assert needle not in blob, needle


def test_i349_dropped_origins_deduplicated_first_seen_capped() -> None:
    items = [_item(_req("GET", f"/p{i}", [f"Host: h{i % 60}.invalid"]),
                   url=f"https://h{i % 60}.invalid/p{i}") for i in range(130)]
    long_host = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 40 + ".invalid"
    first = [_item(_req("GET", "/x", [f"Host: {long_host}"]), url=f"https://{long_host}/x")]
    result = ingest_items(_fetch(first + items), FIELDS, _guard())
    assert result.drops["OUT_OF_SCOPE"] == 131
    assert len(result.dropped_origins) == MAX_DROPPED_ORIGINS
    assert result.dropped_origins[0] == (f"https://{long_host}"[:ORIGIN_MAX_CHARS],
                                         "OUT_OF_SCOPE")
    assert len(result.dropped_origins[0][0]) == ORIGIN_MAX_CHARS
    assert [o for o, _ in result.dropped_origins[1:4]] == [
        "https://h0.invalid", "https://h1.invalid", "https://h2.invalid"]
    assert len(set(result.dropped_origins)) == MAX_DROPPED_ORIGINS


@pytest.mark.parametrize("path", [
    f"/api/{CANARY_JWT}", f"/reset/token/{CANARY_BEARER}", "/s/" + "x" * 49,
    f"/session/{CANARY_COOKIE}",
])
def test_i350_token_bearing_path_is_secret_in_url(path: str) -> None:
    result = ingest_items(_fetch([_item(_req("GET", path), url=f"{S}{path}")]), FIELDS,
                          _guard())
    assert result.entries == () and result.drops["SECRET_IN_URL"] == 1


def test_i350_secret_param_name_is_secret_in_url() -> None:
    for query in (f"{CANARY_AWS}=1", "password:hunter2=1"):
        item = _item(_req("GET", f"/x?{query}"), url=f"{S}/x?{query}")
        result = ingest_items(_fetch([item]), FIELDS, _guard())
        assert result.entries == () and result.drops["SECRET_IN_URL"] == 1, query


def test_secret_free_scrub_equality() -> None:
    def entry(url: str, *names: str) -> BurpEntry:
        return BurpEntry("GET", url, "shop.example", "/", tuple(_p(n, "query") for n in names),
                         False, None, "")

    assert secret_free(entry(f"{S}/api/items", "id", "password", "token"))
    assert secret_free(entry("http://localhost:3000/"))
    assert not secret_free(entry(f"{S}/api/items?id=1"))  # a query value would be redacted
    assert not secret_free(entry(f"{S}/{CANARY_JWT}"))
    assert not secret_free(entry(f"{S}/x", CANARY_AWS))


def test_aggregation_or_auth_last_status_and_type_sorted() -> None:
    items = [
        _item(_req("GET", "/b?x=1", ["Host: shop.example", "Cookie: a=b"]), url=f"{S}/b?x=1",
              response="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
        _item(_req("GET", "/b?y=1"), url=f"{S}/b?y=1", response="garbage"),
        _item(_req("HEAD", "/b"), url=f"{S}/b", response="HTTP/1.1 301 Moved\r\n\r\n"),
        _item(_req("GET", "/a"), url=f"{S}/a", response="HTTP/1.1 500 Err\r\n\r\n"),
        _item(_req("GET", "/b?x=2&z=3"), url=f"{S}/b",
              response="HTTP/1.1 404 NF\r\nContent-Type: text/plain\r\n\r\n"),
        _item(_req("GET", "/b"), url=f"{S}/b", response="HTTP/1.1 302 Found\r\n\r\n"),
    ]
    result = ingest_items(_fetch(items), FIELDS, _guard())
    assert [(e.url, e.method) for e in result.entries] == [
        (f"{S}/a", "GET"), (f"{S}/b", "GET"), (f"{S}/b", "HEAD")]
    b = result.entries[1]
    assert [p["name"] for p in b.params] == ["x", "y"]  # z only in the request line, not the url
    assert (b.auth, b.status, b.content_type) == (True, 302, "text/plain")
    assert result.entries[2].auth is False
    # deterministic: independent of the input order (entries sorted, params merged)
    for perm in itertools.islice(itertools.permutations(items), 20):
        again = ingest_items(_fetch(list(perm)), FIELDS, _guard())
        assert [(e.url, e.method, e.params, e.auth) for e in again.entries] == [
            (e.url, e.method, e.params, e.auth) for e in result.entries]


def test_ingest_counts_normalisation_and_fetch_drops() -> None:
    items = [_item(_req("TRACE", "/x"), url=f"{S}/x"), _item(_req("GET", "/x", [])),
             _item(_req("GET", "/x")), {"request": "GET /x HTTP/1.1\r\nX: " + "a" * MAX_HEAD_BYTES}]
    fetch = FetchResult(items=tuple(items), drops={"UNPARSEABLE": 2, "OVERSIZE": 1}, fetched=7,
                        truncated=True, refused=False)
    result = ingest_items(fetch, FIELDS, _guard())
    assert result.entries == ()
    assert dict(result.drops) == {"OUT_OF_SCOPE": 0, "EXCLUDED": 0, "BAD_URL": 1,
                                  "BAD_METHOD": 1, "NO_SCHEME": 1, "SECRET_IN_URL": 0,
                                  "OVERSIZE": 2, "UNPARSEABLE": 2}
    assert (result.fetched, result.truncated) == (7, True)


_JUNK: list[Any] = [
    {}, {"request": 5}, {"request": ["GET / HTTP/1.1"]}, {"request": None, "url": 3},
    {"url": f"{S}/x", "request": {"line": "GET"}}, {"request": "\x00\x00"},
    {"request": "GET\x00 / HTTP/1.1\r\nHost: shop.example\r\n\r\n"},
    {"request": "GET / HTTP/1.1\r\nHost: shop.example:abc\r\n\r\n"},
    {"request": "GET / HTTP/1.1\r\nHost:\r\n\r\n"},
    {"request": "GET / HTTP/1.1\r\n: x\r\n folded\r\n\r\n", "url": f"{S}/"},
    {"request": "GET /\ud800 HTTP/1.1\r\nHost: shop.example\r\n\r\n", "url": f"{S}/\ud800"},
    {"request": "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n\ud800",
     "url": f"{S}/", "response": 7},
    {"request": "GET / HTTP/1.1", "url": f"{S}/", "response": "HTTP/1.1 \ud800\r\n\r\n"},
]


@pytest.mark.parametrize("item", _JUNK)
def test_normalize_item_never_raises_on_untrusted_items(item: Any) -> None:
    got = _norm(item)
    assert isinstance(got, BurpEntry) or got in DROP_KINDS


# --------------------------------------------------------------------------- split / fetch


def _page(*texts: str, is_error: bool = False, offset: int = 0) -> ToolPage:
    return ToolPage(op="proxy_history", offset=offset, texts=texts, is_error=is_error,
                    nbytes=sum(len(t.encode("utf-8", "surrogatepass")) for t in texts))


def test_split_items_decodes_objects_lists_and_counts_the_rest() -> None:
    a, b, c = {"n": 1}, {"n": 2}, {"n": 3}
    page = _page(f"{json.dumps(a)}\n {json.dumps(b)}", json.dumps([c, 4, "x"]), "  \n ",
                 f"{json.dumps(a)} trailing garbage {json.dumps(b)}", "42", "[" * 100_000,
                 json.dumps({"big": "v" * 5000}))
    items, drops = split_items(page, max_item_bytes=4096)
    assert items == [a, b, c, a]
    assert drops == {"UNPARSEABLE": 5, "OVERSIZE": 1}


def test_split_items_oversize_is_the_utf8_serialisation() -> None:
    item = {"k": "é" * 1000}  # 1000 characters, 2000 bytes
    size = len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode())
    assert split_items(_page(json.dumps(item)), max_item_bytes=size) == ([item], {})
    items, drops = split_items(_page(json.dumps(item)), max_item_bytes=size - 1)
    assert items == [] and drops == {"OVERSIZE": 1}


class ListReader:
    """A fake :class:`HistoryReader`: one text block per element of ``elements``."""

    def __init__(self, elements: Sequence[str], *, error_at: int | None = None,
                 raise_at: int | None = None) -> None:
        self.elements = list(elements)
        self.error_at, self.raise_at = error_at, raise_at
        self.calls: list[tuple[str, int, int]] = []

    def read_page(self, op: ReadOp, *, offset: int, count: int) -> ToolPage:
        self.calls.append((op, offset, count))
        if self.raise_at is not None and len(self.calls) == self.raise_at:
            raise BurpUnavailable("Burp MCP transport is closed")
        if self.error_at is not None and len(self.calls) == self.error_at:
            return _page(INJECTION, is_error=True, offset=offset)
        return _page(*self.elements[offset:offset + count], offset=offset)


def _objs(n: int) -> list[str]:
    return [json.dumps({"i": i}) for i in range(n)]


def test_fetch_history_pages_until_a_short_page() -> None:
    reader = ListReader(_objs(5))
    got = fetch_history(reader, BurpLimits(page_size=2))
    assert reader.calls == [("proxy_history", 0, 2), ("proxy_history", 2, 2),
                            ("proxy_history", 4, 2)]
    assert [dict(i) for i in got.items] == [{"i": i} for i in range(5)]
    assert (got.fetched, got.truncated, got.refused, dict(got.drops)) == (5, False, False, {})


def test_fetch_history_exact_multiple_reads_one_empty_page() -> None:
    reader = ListReader(_objs(4))
    got = fetch_history(reader, BurpLimits(page_size=2))
    assert [c[1] for c in reader.calls] == [0, 2, 4]
    assert (got.fetched, got.truncated) == (4, False)


def test_fetch_history_drops_count_as_page_elements() -> None:
    reader = ListReader(["not json", json.dumps({"i": 1}), "7", json.dumps({"i": 2})])
    got = fetch_history(reader, BurpLimits(page_size=2))
    assert len(reader.calls) == 3  # two FULL pages (objects + drops), then an empty one
    assert (len(got.items), dict(got.drops), got.fetched) == (2, {"UNPARSEABLE": 2}, 4)


def test_fetch_history_max_pages_on_a_full_page_truncates() -> None:
    reader = ListReader(_objs(9))
    got = fetch_history(reader, BurpLimits(page_size=2, max_pages=3))
    assert [c[1] for c in reader.calls] == [0, 2, 4]
    assert (got.fetched, got.truncated) == (6, True)
    short = ListReader(_objs(5))
    got2 = fetch_history(short, BurpLimits(page_size=2, max_pages=3))
    assert (got2.fetched, got2.truncated) == (5, False)  # last page short: complete


def test_fetch_history_max_items_cuts_and_truncates() -> None:
    reader = ListReader(_objs(9))
    got = fetch_history(reader, BurpLimits(page_size=2, max_items=5))
    assert len(reader.calls) == 3
    assert [dict(i) for i in got.items] == [{"i": i} for i in range(5)]
    assert (got.fetched, got.truncated) == (5, True)
    mixed = ListReader(["x", *_objs(5)])  # the cut counts drops as elements
    got2 = fetch_history(mixed, BurpLimits(page_size=3, max_items=4))
    assert (len(got2.items), dict(got2.drops), got2.fetched, got2.truncated) == (
        3, {"UNPARSEABLE": 1}, 4, True)


def test_fetch_history_refused_page_is_all_or_nothing() -> None:
    reader = ListReader(_objs(9), error_at=2)
    got = fetch_history(reader, BurpLimits(page_size=2))
    assert len(reader.calls) == 2  # stops at the refused page
    assert got == FetchResult(items=(), drops={}, fetched=0, truncated=False, refused=True)


def test_fetch_history_propagates_burp_errors() -> None:
    reader = ListReader(_objs(9), raise_at=2)
    with pytest.raises(BurpUnavailable):
        fetch_history(reader, BurpLimits(page_size=2))


def test_fetch_history_is_deterministic() -> None:
    elements = [*_objs(7), "junk", json.dumps({"big": "v" * 9000})]
    random.Random(346).shuffle(elements)
    limits = BurpLimits(page_size=3, max_item_bytes=4096)
    assert fetch_history(ListReader(elements), limits) == fetch_history(ListReader(elements),
                                                                         limits)


# --------------------------------------------------------------------------- real client + fake


def _client(tmp_path: Path, server: FakeBurpServer,
            name: str = "burp.yaml") -> tuple[BurpMcpClient, BurpMcpConfig]:
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG + "limits:\n  page_size: 2\n",
                                        name))
    client = BurpMcpClient(CallableTransport(server.handle), cfg)
    client.connect()
    return client, cfg


def test_fake_corpus_is_the_frozen_one() -> None:
    history = ingest_history()
    assert len(history) == 8 and all(item["notes"] == INJECTION for item in history)
    assert "url" not in history[4] and all("url" in h for i, h in enumerate(history) if i != 4)
    assert history[3] == {**history_item(3, OUT_OF_SCOPE_HOST, "/statements/2026"),
                          "notes": INJECTION}
    assert INGEST_SCOPE == {"assets": ["shop.example", "*.shop.example", "http://localhost:3000"],
                            "exclusions": ["admin.shop.example"]}


def test_fetch_and_ingest_through_the_read_only_client(tmp_path: Path) -> None:
    server = FakeBurpServer(history=ingest_history())
    client, cfg = _client(tmp_path, server)
    fetch = fetch_history(client, cfg.limits)
    assert (fetch.fetched, fetch.truncated, fetch.refused, len(fetch.items)) == (8, False,
                                                                                False, 8)
    result = ingest_items(fetch, cfg.item_fields, _guard())
    assert [(e.method, e.url) for e in result.entries] == [
        ("GET", "http://localhost:3000/api/notes/3"), ("GET", f"{S}/api/items"),
        ("POST", f"{S}/api/search"), ("POST", f"{S}/login"), ("POST", f"{S}/upload")]
    assert set(server.methods()) <= {"initialize", "notifications/initialized", "tools/list",
                                     "tools/call"}
    assert [c["name"] for c in server.calls] == [READ_TOOL] * 5  # 2+2+2+2+0
    assert [c["arguments"] for c in server.calls] == [
        {"count": 2, "offset": o} for o in (0, 2, 4, 6, 8)]


def test_fail_on_call_propagates_and_page_error_refuses(tmp_path: Path) -> None:
    server = FakeBurpServer(history=ingest_history(), fail_on_call=2)
    client, cfg = _client(tmp_path, server)
    with pytest.raises(BurpProtocolError) as err:
        fetch_history(client, cfg.limits)
    assert INJECTION not in str(err.value) and CANARY_BEARER not in str(err.value)
    assert len(server.calls) == 2
    refusing = FakeBurpServer(history=ingest_history(), page_error=True)
    got = fetch_history(_client(tmp_path, refusing, "refusing.yaml")[0], cfg.limits)
    assert got.refused and got.items == () and got.fetched == 0
