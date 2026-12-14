"""S17-JS-EXTRACT — pure extraction of endpoints + parameter NAMES from JS text (I583-I588).

``tools/recon/jsextract.py`` is pure and deterministic: K1-K6 call sites and the FormData rule
of PLAN §S17.3, dynamic URLs never resolved (§S17.4), NAMES only, bounded/linear scanning.
Fixtures are SYNTHETIC inline JS with benign paths and names.
"""

from __future__ import annotations

import ast
import dataclasses
import random
import time
from pathlib import Path

import pytest

from bughunter.tools.recon import jsextract as jsx
from bughunter.tools.recon.jsextract import (
    JS_API_PREFIX_RE,
    JS_FILE_SUFFIXES,
    JS_METHODS,
    JS_PARAM_SOURCE,
    MAX_CALL_WINDOW,
    MAX_FORMDATA_SPAN,
    MAX_JS_BYTES,
    MAX_JS_ENDPOINTS_PER_FILE,
    MAX_JS_FILES,
    MAX_JS_LITERAL,
    JsEndpoint,
    JsExtract,
    extract_js,
    is_js_url,
    resolve_js_url,
)

VALUE = "zq9SECRETVALUEzq"  # a distinctive value that must never reach the output


def _p(name: str, where: str) -> dict[str, str]:
    return {"name": name, "in": where, "source": JS_PARAM_SOURCE}


def _eps(text: str) -> list[tuple[str, str, list[tuple[str, str]]]]:
    return [(ep.method, ep.url, [(p["name"], p["in"]) for p in ep.params])
            for ep in extract_js(text).endpoints]


# -- I583 frozen literals (module part) ---------------------------------------------------------

def test_constants_frozen() -> None:
    assert JS_PARAM_SOURCE == "js-extract"
    assert JS_METHODS == ("DELETE", "GET", "PATCH", "POST", "PUT")
    assert JS_FILE_SUFFIXES == (".js", ".mjs")
    assert JS_API_PREFIX_RE.pattern == r"/(?:api|rest|graphql|v[1-9])(?=[/?]|$)"
    assert (MAX_JS_FILES, MAX_JS_BYTES, MAX_JS_ENDPOINTS_PER_FILE) == (20, 4_194_304, 200)
    assert (MAX_JS_LITERAL, MAX_CALL_WINDOW, MAX_FORMDATA_SPAN) == (512, 2048, 4096)


def test_dataclasses_frozen() -> None:
    ep = JsEndpoint("GET", "/api/x", ())
    with pytest.raises(dataclasses.FrozenInstanceError):
        ep.url = "/other"  # type: ignore[misc]
    result = extract_js("fetch('/api/x')")
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.call_sites = 9  # type: ignore[misc]


def test_module_imports_are_pure() -> None:
    tree = ast.parse(Path(jsx.__file__).read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add("." * node.level + (node.module or ""))
    assert modules <= {"__future__", "re", "dataclasses", "typing", "urllib.parse", ".params"}


# -- I585 sites & methods -----------------------------------------------------------------------

def test_fetch_literal_query_names() -> None:
    result = extract_js("fetch('/api/data?id=1')")
    assert result.endpoints == (JsEndpoint("GET", "/api/data", (_p("id", "query"),)),)
    assert (result.call_sites, result.dynamic_skipped, result.relative_skipped) == (1, 0, 0)


def test_fetch_post_json_stringify_body_names() -> None:
    text = "fetch('/x',{method:'POST',body:JSON.stringify({name:a,email:b})})"
    assert _eps(text) == [("POST", "/x", [("email", "body"), ("name", "body")])]
    assert _eps("fetch('/x',{method:'post',body:JSON.stringify({name:a})})") == [
        ("POST", "/x", [("name", "body")])]


def test_fetch_options_without_method_or_body_is_get() -> None:
    text = "window.fetch('/api/me', {headers: {Accept: 'application/json'}, credentials: c})"
    assert _eps(text) == [("GET", "/api/me", [])]


def test_formdata_bound_var_is_form_for_fetch_and_axios() -> None:
    fetch_text = ("const fd = new FormData(form); fd.append('email', v); fd.set('avatar', f);"
                  "fetch('/account', {method: 'PUT', body: fd})")
    assert _eps(fetch_text) == [("PUT", "/account", [("avatar", "form"), ("email", "form")])]
    axios_text = "let up = new FormData(); up.append('doc', d); axios.post('/api/files', up)"
    assert _eps(axios_text) == [("POST", "/api/files", [("doc", "form")])]


def test_formdata_not_bound_keeps_endpoint_without_names() -> None:
    twice = ("const fd = new FormData(a); fd.append('x', 1);"
             "function g(){ const fd = new FormData(b); }"
             "fetch('/f', {method: 'POST', body: fd})")
    assert _eps(twice) == [("POST", "/f", [])]
    reassigned = ("let fd = new FormData(a); fd.append('x', 1); fd = other;"
                  "fetch('/f', {method: 'POST', body: fd})")
    assert _eps(reassigned) == [("POST", "/f", [])]
    after_site = ("const fd = new FormData(a); fetch('/f', {method: 'POST', body: fd});"
                  "fd.append('late', 1)")
    assert _eps(after_site) == [("POST", "/f", [])]


def test_formdata_span_capped() -> None:
    filler = "x();" * (MAX_FORMDATA_SPAN // 4)
    text = (f"const fd = new FormData(a);{filler}fd.append('near', 1);"
            "fetch('/f', {method: 'POST', body: fd})")
    assert _eps(text) == [("POST", "/f", [])]


@pytest.mark.parametrize("text", [
    "fetch('/api/u/'+id)",
    "fetch(base+'/api/u')",
    "fetch(`/api/u/${id}`)",
    "fetch(url)",
    "fetch(this.base + '/api/x', {method: 'POST'})",
    "fetch('/api/u/:id')",
    "fetch('/api/items/{id}')",
])
def test_dynamic_url_never_resolved(text: str) -> None:
    result = extract_js(text)
    assert result.endpoints == ()
    assert result.dynamic_skipped == 1
    assert result.call_sites == 1


@pytest.mark.parametrize("text", [
    "fetch(u, {body: b})",
    "fetch('/api/x', {body: b})",
    "fetch('/api/x', opts)",
    "fetch('/api/x', {...opts, method: 'POST'})",
    "fetch('/api/x', {[k]: 'POST'})",
    "fetch('/api/x', {method: m, body: b})",
    "fetch('/api/x', {method, body})",
    "fetch('/api/x', {method: 'POST', body: b, get h() { return 1 }})",
])
def test_fetch_ambiguous_options_skipped(text: str) -> None:
    result = extract_js(text)
    assert result.endpoints == ()
    assert result.dynamic_skipped == 1


def test_value_concatenation_exception() -> None:
    assert _eps("fetch('/api/search?q=' + encodeURIComponent(t))") == [
        ("GET", "/api/search", [("q", "query")])]
    assert _eps("fetch('/api/search?q=' + t, {method: 'POST', body: JSON.stringify({p: 1})})"
                ) == [("POST", "/api/search", [("p", "body"), ("q", "query")])]
    assert _eps("var u = '/api/find?page=2&term=' + t;") == [
        ("GET", "/api/find", [("page", "query"), ("term", "query")])]
    # a "?" without the trailing "=" is not a value concatenation
    assert extract_js("fetch('/api/s?' + qs)").dynamic_skipped == 1


def test_xhr_open_yes_window_open_no() -> None:
    result = extract_js("var x = new XMLHttpRequest(); x.open('post', '/api/x?a=1', true);")
    assert result.endpoints == (JsEndpoint("POST", "/api/x", (_p("a", "query"),)),)
    assert result.call_sites == 1
    none = extract_js("window.open('/api/x'); w.open('/api/report?id=3', '_blank');"
                      "xhr.open(method, '/api/y')")
    assert none.endpoints == ()
    assert none.call_sites == 0


def test_jquery_variants() -> None:
    text = ("$.ajax({url: '/api/a', type: 'POST', data: {user: u, pin: p}});"
            "jQuery.ajax({url: '/api/b', data: {q: s}});"
            "$.ajax({url: '/api/c', method: 'PUT', data: JSON.stringify({k: v})});"
            "$.get('/api/g', {page: 1}); $.getJSON('/api/j'); $.post('/p', {z: 1}, cb);")
    assert _eps(text) == [
        ("POST", "/api/a", [("pin", "form"), ("user", "form")]),
        ("GET", "/api/b", [("q", "query")]),
        ("PUT", "/api/c", [("k", "body")]),
        ("GET", "/api/g", [("page", "query")]),
        ("GET", "/api/j", []),
        ("POST", "/p", [("z", "form")]),
    ]
    assert extract_js(text).call_sites == 6


def test_jquery_ajax_needs_literal_url_and_method() -> None:
    for text in ("$.ajax(opts)", "$.ajax({url: u})", "$.ajax({type: 'POST'})",
                 "$.ajax({url: '/api/a', type: t})", "$.ajax({...o, url: '/api/a'})"):
        result = extract_js(text)
        assert result.endpoints == (), text
        assert result.dynamic_skipped == 1, text


def test_axios_variants() -> None:
    text = ("axios.get('/api/a1', {params: {x: 1}}); axios.delete('/api/a2');"
            "axios.put('/api/a3', {b: 1}); axios.patch('/api/a4', {c: 1});"
            "axios({url: '/api/a5', method: 'post', data: {d: 1}}); axios({url: '/api/a6'});"
            "axios.post('/api/a7', payload)")
    assert _eps(text) == [
        ("GET", "/api/a1", []),
        ("DELETE", "/api/a2", []),
        ("PUT", "/api/a3", [("b", "body")]),
        ("PATCH", "/api/a4", [("c", "body")]),
        ("POST", "/api/a5", [("d", "body")]),
        ("GET", "/api/a6", []),
        ("POST", "/api/a7", []),
    ]


def test_generic_member_needs_api_prefix() -> None:
    text = ("this.http.get('/api/users'); this.http.post('/rest/login', {user: u, code: c});"
            "map.get('key'); cache.delete('/static/x'); this.http.get('/users');"
            "client.put('/v2/items/7', body)")
    assert _eps(text) == [
        ("GET", "/api/users", []),
        ("POST", "/rest/login", [("code", "body"), ("user", "body")]),
        ("PUT", "/v2/items/7", []),
    ]
    assert extract_js(text).call_sites == 3


def test_generic_member_excludes_jquery_and_axios_receivers() -> None:
    result = extract_js("$.get('/api/x'); axios.delete('/api/y')")
    assert _eps("$.get('/api/x'); axios.delete('/api/y')") == [
        ("GET", "/api/x", []), ("DELETE", "/api/y", [])]
    assert result.call_sites == 2


def test_bare_api_literal_is_get() -> None:
    text = "const ROUTES = {list: '/api/list?page=1', gql: \"/graphql\", v: `/v1/ping`};"
    assert _eps(text) == [
        ("GET", "/api/list", [("page", "query")]),
        ("GET", "/graphql", []),
        ("GET", "/v1/ping", []),
    ]
    assert extract_js(text).call_sites == 0


def test_bare_api_literal_concatenated_is_dynamic() -> None:
    result = extract_js("var a = '/api/u/' + id; var b = host + '/api/v';")
    assert result.endpoints == ()
    assert result.dynamic_skipped == 2
    assert _eps("var c = '/apiary/x' + y; var d = '/api' ;") == [("GET", "/api", [])]


def test_site_url_literal_not_reused_as_bare_get() -> None:
    assert _eps("$.ajax({url: '/api/x', type: 'POST'})") == [("POST", "/api/x", [])]
    assert _eps("axios({url: '/api/y', method: 'delete'})") == [("DELETE", "/api/y", [])]
    assert _eps("fetch(cond ? '/api/a' : '/api/b')") == []


def test_relative_literal_counted_never_resolved() -> None:
    result = extract_js("fetch('api/rel'); fetch('./x'); fetch('//cdn.example/x.json')")
    assert result.endpoints == ()
    assert result.relative_skipped == 3


def test_absolute_url_query_and_fragment_stripped() -> None:
    assert _eps("fetch('https://api.example.test/v2/u?id=1#frag')") == [
        ("GET", "https://api.example.test/v2/u", [("id", "query")])]


def test_unsupported_method_dropped_silently() -> None:
    result = extract_js("fetch('/api/x', {method: 'HEAD'})")
    assert result.endpoints == ()
    assert (result.call_sites, result.dynamic_skipped, result.relative_skipped) == (1, 0, 0)


def test_invalid_names_dropped_and_merged_per_key() -> None:
    text = ("fetch('/api/m?ok=1&bad%20name=2');"
            "fetch('/api/m', {method: 'GET'}); fetch('/api/m?ok=3&other=4')")
    assert _eps(text) == [("GET", "/api/m", [("ok", "query"), ("other", "query")])]


# -- I587 names only -----------------------------------------------------------------------------

def test_values_never_in_output() -> None:
    text = (f"fetch('/api/data?token={VALUE}&id=1');"
            f"fetch('/x', {{method: 'POST', body: JSON.stringify({{name: '{VALUE}'}})}});"
            f"const fd = new FormData(); fd.append('email', '{VALUE}');"
            f"axios.post('/api/f', fd); $.post('/p', {{pw: '{VALUE}'}});"
            f"this.http.put('/api/q', {{note: \"{VALUE}\"}}); var s = '/api/s?k={VALUE}';")
    result = extract_js(text)
    assert len(result.endpoints) == 6
    assert VALUE not in repr(result)
    assert all("?" not in ep.url and "#" not in ep.url for ep in result.endpoints)


# -- I584 purity & determinism ------------------------------------------------------------------

_STATEMENTS = [
    "fetch('/api/data?id=1');",
    "fetch('/x',{method:'POST',body:JSON.stringify({name:a,email:b})});",
    "$.post('/p', {z: 1});",
    "axios.put('/api/a3', {b: 1});",
    "this.http.get('/api/users');",
    "var r = '/rest/items?sort=asc';",
    "fetch('/api/u/' + id);",
    "fetch('rel/x');",
    "x.open('DELETE', '/api/x/1');",
]


def test_deterministic_and_order_independent() -> None:
    reference = extract_js("".join(_STATEMENTS))
    assert extract_js("".join(_STATEMENTS)) == reference
    keys = [(ep.url, ep.method) for ep in reference.endpoints]
    assert keys == sorted(keys) and len(set(keys)) == len(keys)
    for seed in range(20):
        shuffled = list(_STATEMENTS)
        random.Random(seed).shuffle(shuffled)
        assert extract_js("\n".join(shuffled)) == reference


def test_endpoint_cap_applied_after_sort() -> None:
    urls = [f"/api/e{i:03d}" for i in range(MAX_JS_ENDPOINTS_PER_FILE + 50)]
    shuffled = list(urls)
    random.Random(1).shuffle(shuffled)
    result = extract_js(";".join(f"fetch('{u}')" for u in shuffled))
    assert [ep.url for ep in result.endpoints] == sorted(urls)[:MAX_JS_ENDPOINTS_PER_FILE]
    assert result.call_sites == len(urls)


def test_literal_longer_than_cap_ignored() -> None:
    long_path = "/api/" + "a" * MAX_JS_LITERAL
    result = extract_js(f"fetch('{long_path}'); var k = '{long_path}';")
    assert result.endpoints == ()
    ok_path = "/api/" + "a" * (MAX_JS_LITERAL - 5)
    assert _eps(f"fetch('{ok_path}')") == [("GET", ok_path, [])]


def test_call_window_bounds_the_options_scan() -> None:
    big = ",".join(f"k{i}: {i}" for i in range(MAX_CALL_WINDOW // 4))
    result = extract_js(f"fetch('/api/x', {{{big}, method: 'POST'}})")
    assert result.endpoints == ()
    assert result.dynamic_skipped == 1


@pytest.mark.parametrize("text", [
    "", " ", "fetch(", "fetch('", "fetch('/api/x", "fetch('/api/x',", "fetch('/api/x',{",
    "$.ajax({", "axios(", "x.open('GET',", "'/api/", "`/api/${", "/*", "//", "{" * 300,
    ")" * 50, "fetch(" + "(" * 600, "fetch('/a', {a: /[/]'/, method: 'POST'})", "\x00\ufffd",
])
def test_malformed_input_never_raises(text: str) -> None:
    assert isinstance(extract_js(text), JsExtract)


def test_garbage_and_token_soup_never_raise() -> None:
    rnd = random.Random(1234)
    assert isinstance(extract_js(bytes(range(256)).decode("utf-8", errors="replace")), JsExtract)
    for _ in range(20):
        blob = rnd.randbytes(4096).decode("utf-8", errors="replace")
        assert isinstance(extract_js(blob), JsExtract)
    tokens = ["fetch(", "$.ajax(", "axios.post(", ".open(", ".get(", "'/api/x'", '"/v1/y?a=1"',
              "`/rest/${", "{", "}", "(", ")", "[", "]", ",", ":", "+", "method:", "'POST'",
              "body:", "JSON.stringify(", "new FormData(", "const f=", "f.append('n',", "/*",
              "*/", "//", "\n", "/re[/]x/", "\\", "'", '"', "`", "...", "url:", "data:"]
    for _ in range(300):
        soup = "".join(rnd.choice(tokens) for _ in range(rnd.randint(1, 80)))
        result = extract_js(soup)
        assert all(ep.method in JS_METHODS for ep in result.endpoints)


# -- I588 bounded / linear ----------------------------------------------------------------------

_ADVERSARIAL = [
    "fetch('", "fetch(", "fetch('/a',{a:", "$.ajax({url:'/api/x',data:{", "x.open('GET','",
    "'/api/", "fetch('/a',{a:'fetch('", "this.http.post('/api/x',{a:", "fetch('\\",
    "fetch('/a',{a:/['\"(]/,", "fetch(`/api/${", "(", "{",
]


def test_adversarial_four_mib_one_line_is_linear() -> None:
    block = MAX_JS_BYTES // len(_ADVERSARIAL)
    text = "".join((pat * (block // len(pat) + 1))[:block] for pat in _ADVERSARIAL)
    assert len(text) <= MAX_JS_BYTES and "\n" not in text
    started = time.perf_counter()
    result = extract_js(text)
    elapsed = time.perf_counter() - started
    assert isinstance(result, JsExtract)
    assert elapsed < 10.0, f"4 MiB adversarial input took {elapsed:.2f}s"


# -- helpers: is_js_url / resolve_js_url --------------------------------------------------------

@pytest.mark.parametrize(("url", "expected"), [
    ("https://shop.example.com/main.js", True),
    ("https://shop.example.com/static/app.MJS?v=3", True),
    ("https://shop.example.com/data.json", False),
    ("https://shop.example.com/js/", False),
    ("http://[::1/app.js", False),
])
def test_is_js_url(url: str, expected: bool) -> None:
    assert is_js_url(url) is expected


@pytest.mark.parametrize(("raw", "expected"), [
    ("/api/x", "https://shop.example.com:8443/api/x"),
    ("https://api.example.com/v1/u", "https://api.example.com/v1/u"),
    ("//cdn.example.com/x", None),
    ("api/x", None),
    ("/api/{id}", None),
    ("http://[::1/x", None),
    ("ftp://files.example.com/x", None),
])
def test_resolve_js_url(raw: str, expected: str | None) -> None:
    assert resolve_js_url("https://shop.example.com:8443/static/main.js", raw) == expected


def test_resolve_js_url_needs_an_origin() -> None:
    assert resolve_js_url("main.js", "/api/x") is None
