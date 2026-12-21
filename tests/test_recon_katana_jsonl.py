"""S10-PD.3 — katana jsonl: JS endpoints, forms, legacy plain lines (I331, I332).

``parse_katana_output`` turns katana stdout into in-scope URLs + endpoints with parameter NAMES:
a JS-tagged request carries its query names (``katana-js``), every ``-fx`` form is a candidate
of its own (POST => ``form``, GET => ``query``), every candidate URL — request, JS endpoint,
form action, plain line — is re-filtered by the guard's NON-consuming ``covers_url`` (refused =>
dropped and counted), and jsonl URLs with template markers are skipped and counted apart. A
legacy plain-URL output parses exactly as before. katana itself is never run (FakeRunner).
"""

from __future__ import annotations

import json
import random
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.recon import external
from bughunter.tools.recon.external import (
    KATANA_JS_TAGS,
    KATANA_JSLUICE_FLAG,
    KATANA_METHODS,
    KATANA_PARAM_FLAGS,
    KATANA_PINS,
    CommandResult,
    KatanaParse,
    ReconIdentity,
    parse_katana_output,
    run_katana,
)
from bughunter.tools.recon.params import merge_params, query_params
from test_recon_external import FakeRunner

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "recon_pd"
HOST = "shop.example.com"
CRAWL = f"https://{HOST}/"
S = f"https://{HOST}"
EVIL = "https://evil.example.net"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a katana parser test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    yield


def _guard(asset: str = HOST) -> ScopeGuard:
    guard = ScopeGuard([detect_scope_asset(asset)],
                       ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=7))

    def no_check_url(*_a: object, **_k: object) -> None:  # consumes a token: never in recon
        raise AssertionError("check_url used to re-filter katana output")

    guard.check_url = no_check_url  # type: ignore[method-assign]
    return guard


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _line(endpoint: object, *, tag: object = "a", source: object = CRAWL, method: object = "GET",
          forms: object = None, **extra: Any) -> str:
    request: dict[str, Any] = {"method": method, "endpoint": endpoint, "tag": tag,
                               "attribute": "href", "source": source}
    record: dict[str, Any] = {"timestamp": "2026-12-12T00:00:00Z", "request": request,
                              "response": {"status_code": 200}, **extra}
    if forms is not None:
        record["response"]["forms"] = forms
    return json.dumps(record)


def _q(name: str, source: str, where: str = "query") -> dict[str, str]:
    return {"name": name, "in": where, "source": source}


def _parse(*lines: str, guard: ScopeGuard | None = None) -> KatanaParse:
    return parse_katana_output("\n".join(lines) + "\n", guard or _guard(), CRAWL)


# --- I331 literals / argv -----------------------------------------------------------------------


def test_frozen_literals() -> None:
    assert KATANA_PINS == ("-duc", "-fs", "fqdn", "-dr")
    assert KATANA_PARAM_FLAGS == ("-jc", "-fx", "-j", "-or", "-ob")
    assert KATANA_JSLUICE_FLAG == "-jsl"
    assert frozenset({"js", "jsluice"}) == KATANA_JS_TAGS
    assert KATANA_METHODS == ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _argv(tmp_path: Path, **kw: Any) -> list[str]:
    runner = FakeRunner({"katana": ""})
    guard = _guard()
    run_katana(runner, guard, _ctx(tmp_path), CRAWL, ReconIdentity.from_guard(guard), env={},
               **kw)
    (argv,) = runner.calls
    return argv


HEADERS = ["-H", "User-Agent: bh/1.0"]


def test_argv_default_has_param_flags_and_no_jsluice(tmp_path: Path) -> None:
    assert _argv(tmp_path) == ["katana", "-duc", "-fs", "fqdn", "-dr", "-silent",
                               "-jc", "-fx", "-j", "-or", "-ob", "-u", CRAWL, "-depth", "2",
                               "-rate-limit", "7", *HEADERS,
                               "-H", "Accept: */*"]  # BH52 (PLAN §BH52.6): katana Accept, last


def test_argv_jsluice_opt_in(tmp_path: Path) -> None:
    argv = _argv(tmp_path, jsluice=True)
    assert argv.count("-jsl") == 1 and argv[argv.index("-ob") + 1] == "-jsl"
    assert argv == ["katana", "-duc", "-fs", "fqdn", "-dr", "-silent",
                    "-jc", "-fx", "-j", "-or", "-ob", "-jsl", "-u", CRAWL, "-depth", "2",
                    "-rate-limit", "7", *HEADERS,
                    "-H", "Accept: */*"]  # BH52 (PLAN §BH52.6): katana Accept, last
    assert "-jsl" not in _argv(tmp_path, jsluice=False)


@pytest.mark.parametrize("jsluice", [False, True])
def test_argv_never_headless_nor_form_fill(tmp_path: Path, jsluice: bool) -> None:
    never = {"-xhr", "-xhr-extraction", "-hl", "-headless", "-aff", "-automatic-form-fill",
             "-o", "-output", "-sr", "-srd", "-ns", "-no-scope", "-cs", "-crawl-scope"}
    assert not never & set(_argv(tmp_path, jsluice=jsluice))


# --- I332 legacy plain lines ---------------------------------------------------------------------


LEGACY = (f"{S}/a\n{EVIL}/x\n\n  {S}/b?x=1  \n{S}/a\nhttps://other.example.com/\n"
          f"{S}/tpl/{{id}}\nnot a url\n")


def test_plain_lines_identical_to_legacy(tmp_path: Path) -> None:
    guard = _guard()
    legacy = external._urls_step("katana", CommandResult(True, 0, LEGACY, ""), guard,
                                 _ctx(tmp_path / "legacy"), "txt")
    runner = FakeRunner({"katana": LEGACY})
    step = run_katana(runner, guard, _ctx(tmp_path), CRAWL, ReconIdentity.from_guard(guard),
                      env={})
    assert (step.urls, step.dropped_out_of_scope, step.note) == (
        legacy.urls, legacy.dropped_out_of_scope, legacy.note)
    assert step.urls == [f"{S}/a", f"{S}/b?x=1", f"{S}/tpl/{{id}}"]  # no template filter
    assert step.note == "3 in-scope URL(s), 3 dropped out of scope"
    assert step.endpoints == [{"url": u, "method": "GET", "params": []} for u in step.urls]


# --- I332 jsonl -----------------------------------------------------------------------------------


def test_js_endpoint_query_names_are_katana_js() -> None:
    p = _parse(_line("/api/x?q=1&page=2", tag="js", source=f"{S}/main.js"))
    assert p.urls == [f"{S}/api/x?q=1&page=2"]
    assert p.endpoints == [{"url": f"{S}/api/x?q=1&page=2", "method": "GET",
                            "params": [_q("page", "katana-js"), _q("q", "katana-js")]}]
    assert (p.dropped, p.js, p.forms, p.templated) == (0, 1, 0, 0)


def test_jsluice_tag_counts_as_js() -> None:
    p = _parse(_line(f"{S}/api/y?id=3", tag="jsluice"))
    assert p.endpoints[0]["params"] == [_q("id", "katana-js")] and p.js == 1


def test_non_js_request_has_no_params() -> None:
    p = _parse(_line(f"{S}/search?q=1", tag="a"))
    assert p.endpoints == [{"url": f"{S}/search?q=1", "method": "GET", "params": []}]
    assert p.js == 0


def test_post_form_is_form_params() -> None:
    p = _parse(_line(CRAWL, forms=[{"method": "POST", "action": "/login",
                                    "parameters": ["email", "password"]}]))
    assert p.endpoints == [
        {"url": CRAWL, "method": "GET", "params": []},
        {"url": f"{S}/login", "method": "POST",
         "params": [_q("email", "form", "form"), _q("password", "form", "form")]},
    ]
    assert p.urls == [CRAWL, f"{S}/login"] and p.forms == 1


@pytest.mark.parametrize("method", ["get", "GET", None, "PUT", 5, ""])
def test_non_post_form_is_get_query(method: object) -> None:
    form = {"action": "search", "parameters": ["q", "lang", 7, "bad name", None]}
    if method is not None:
        form["method"] = method
    p = _parse(_line(f"{S}/shop/", forms=[form]))
    assert p.endpoints[1] == {"url": f"{S}/shop/search", "method": "GET",
                              "params": [_q("lang", "form"), _q("q", "form")]}


def test_form_without_action_posts_to_the_page() -> None:
    p = _parse(_line(f"{S}/contact", forms=[{"method": "post", "parameters": ["msg"]},
                                            {"method": "post", "action": 12,
                                             "parameters": ["n"]},
                                            {"method": "post", "action": "",
                                             "parameters": "msg"}]))
    assert p.endpoints[1] == {"url": f"{S}/contact", "method": "POST",
                              "params": [_q("msg", "form", "form"), _q("n", "form", "form")]}
    assert p.forms == 1  # one distinct (POST, /contact)


def test_out_of_scope_js_url_and_form_action_dropped_and_counted() -> None:
    p = _parse(
        _line(f"{EVIL}/track?uid=1", tag="js"),
        _line(CRAWL, forms=[{"method": "POST", "action": f"{EVIL}/collect",
                             "parameters": ["msg"]}]),
        _line(f"{EVIL}/track?uid=1", tag="js"),  # same refused string: counted once
        _line("//evil.example.net/proto-relative", tag="js"),
    )
    assert p.urls == [CRAWL]
    assert [e["url"] for e in p.endpoints] == [CRAWL]
    assert (p.dropped, p.js, p.forms, p.templated) == (3, 0, 0, 0)


def test_path_restricted_scope_refilters_every_candidate() -> None:
    guard = _guard(f"https://{HOST}/app/")
    p = _parse(_line(f"{S}/app/x?a=1", tag="js"), _line(f"{S}/other?b=1", tag="js"),
               _line(f"{S}/app/", forms=[{"method": "POST", "action": "/login",
                                          "parameters": ["u"]},
                                         {"method": "POST", "action": "in",
                                          "parameters": ["v"]}]),
               guard=guard)
    assert p.urls == [f"{S}/app/x?a=1", f"{S}/app/", f"{S}/app/in"]
    assert (p.dropped, p.js, p.forms) == (2, 1, 1)


def test_templated_jsonl_urls_skipped_and_counted() -> None:
    p = _parse(_line("/api/Users/${id}", tag="js"), _line("/api/Users/${id}", tag="js"),
               _line("/p?q=`x`", tag="js"), _line(f"{EVIL}/a/${{x}}", tag="js"),
               _line(CRAWL, forms=[{"method": "POST", "action": "/f/{{id}}",
                                    "parameters": ["a"]}]))
    assert p.urls == [CRAWL]
    assert (p.dropped, p.js, p.forms, p.templated) == (1, 0, 0, 3)


def test_base_is_request_source_when_http_else_crawl_url() -> None:
    p = _parse(_line("rel", source=f"{S}/deep/page.html"), _line("rel2", source="/relative"),
               _line("rel3", source="javascript:void(0)"), _line("rel4", source=7),
               _line("rel5", source="https://"))
    assert p.urls == [f"{S}/deep/rel", f"{S}/rel2", f"{S}/rel3", f"{S}/rel4", f"{S}/rel5"]


@pytest.mark.parametrize(("method", "expected"), [
    ("post", "POST"), ("PUT", "PUT"), ("patch", "PATCH"), ("delete", "DELETE"),
    ("head", "HEAD"), ("Options", "OPTIONS"), ("TRACE", "GET"), ("CONNECT", "GET"),
    (None, "GET"), (5, "GET"), ("", "GET"),
])
def test_request_method(method: object, expected: str) -> None:
    assert _parse(_line(f"{S}/m", method=method)).endpoints[0]["method"] == expected


def test_endpoints_one_per_method_url_params_merged() -> None:
    p = _parse(_line(f"{S}/api/x?q=1", tag="js"), _line(f"{S}/api/x?q=1", tag="a"),
               _line(f"{S}/api/x?q=1", tag="js", method="POST"),
               _line(f"{S}/api/x?r=2", tag="js"), f"{S}/api/x?q=1")
    assert p.endpoints == [
        {"url": f"{S}/api/x?q=1", "method": "GET", "params": [_q("q", "katana-js")]},
        {"url": f"{S}/api/x?q=1", "method": "POST", "params": [_q("q", "katana-js")]},
        {"url": f"{S}/api/x?r=2", "method": "GET", "params": [_q("r", "katana-js")]},
    ]
    assert p.urls == [f"{S}/api/x?q=1", f"{S}/api/x?r=2"] and p.js == 2


def test_form_and_js_on_same_url_merge_by_priority() -> None:
    p = _parse(_line(f"{S}/s?q=1", tag="js"),
               _line(f"{S}/p", forms=[{"method": "GET", "action": "/s?q=1",
                                       "parameters": ["q", "lang"]}]))
    assert p.endpoints[0] == {"url": f"{S}/s?q=1", "method": "GET",
                              "params": [_q("lang", "form"), _q("q", "katana-js")]}


@pytest.mark.parametrize("bad", [
    "{not json", '{"request": "x"}', '{"request": null}', '{"request": []}', '{}',
    '{"request": {"endpoint": ""}}', '{"request": {"endpoint": 5}}', '{"request": {}}',
    '{"response": {"forms": [{"action": "/f", "parameters": ["a"]}]}}',
])
def test_malformed_records_ignored_or_legacy(bad: str) -> None:
    p = _parse(bad, _line(f"{S}/ok"))
    if bad.startswith("{not"):  # invalid JSON => a legacy plain line, refused by the guard
        assert p.dropped == 1
    else:  # a JSON object without a usable request: ignored, not counted
        assert p.dropped == 0
    assert p.urls == [f"{S}/ok"]


@pytest.mark.parametrize("forms", ["x", 5, {"action": "/f"}, None, [None, "f", 3, []]])
def test_forms_not_a_list_of_objects_ignored(forms: object) -> None:
    p = _parse(_line(f"{S}/ok", forms=forms))
    assert p.urls == [f"{S}/ok"] and p.forms == 0


def test_response_not_an_object_ignored() -> None:
    record = json.loads(_line(f"{S}/ok"))
    record["response"] = ["forms"]
    assert _parse(json.dumps(record)).urls == [f"{S}/ok"]


def test_json_non_objects_are_legacy_lines() -> None:
    p = _parse("123", '"https://shop.example.com/x"', "[1, 2]", "null", "[" * 50_000)
    assert p.urls == [] and p.dropped == 5


def test_invalid_ipv6_never_raises() -> None:
    p = _parse(_line("http://[::1/x", tag="js"),
               _line(CRAWL, forms=[{"method": "POST", "action": "http://[zz/f"}]),
               _line("/ok", source="http://[::1"))
    # an unjoinable endpoint / action is skipped (uncounted); a broken source => crawl URL base
    assert p.urls == [CRAWL, f"{S}/ok"]
    assert (p.dropped, p.forms, p.templated) == (0, 0, 0)


def test_mixed_plain_and_jsonl() -> None:
    p = _parse(f"{S}/plain?x=1", _line(f"{S}/api/z?k=v", tag="js"), f"{EVIL}/p",
               _line(f"{S}/plain?x=1", tag="js"))
    assert p.urls == [f"{S}/plain?x=1", f"{S}/api/z?k=v"]
    assert p.endpoints == [
        {"url": f"{S}/plain?x=1", "method": "GET", "params": [_q("x", "katana-js")]},
        {"url": f"{S}/api/z?k=v", "method": "GET", "params": [_q("k", "katana-js")]},
    ]
    assert (p.dropped, p.js) == (1, 2)


def test_fuzz_never_raises() -> None:
    rng = random.Random(332)
    pieces = ["{", "}", '"request"', '"endpoint"', '"forms"', ":", ",", "[", "]", '"/x"',
              "null", "1", '"js"', "http://", "[::", "${a}", "\\u0000", " "]
    for _ in range(500):
        line = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 20)))
        assert isinstance(_parse(line), KatanaParse)


def test_values_never_in_params() -> None:
    p = _parse(_line(f"{S}/s?q=pdsentinel-js&x=pdsentinel-js", tag="js"),
               _line(CRAWL, forms=[{"method": "POST", "action": "/f",
                                    "parameters": ["pdsentinel-js-name"],
                                    "values": ["pdsentinel-js"]}]))
    params = [item for e in p.endpoints for item in e["params"]]
    assert all(v != "pdsentinel-js" for item in params for v in item.values())
    assert {item["name"] for item in params} == {"q", "x", "pdsentinel-js-name"}
    assert all(set(item) == {"name", "in", "source"} for item in params)


def test_persistence_composition_url_query_yields_to_katana_js() -> None:
    """§.5(4) as core composes it: ``merge_params(found + query_params(url, "url-query"))``. A
    plain link's query names become ``url-query``; a JS endpoint's stay ``katana-js``."""
    p = _parse(_line(f"{S}/search?q=1&page=2", tag="a"), _line(f"{S}/api/x?q=1", tag="js"))
    persisted = {e["url"]: merge_params([*e["params"], *query_params(e["url"], "url-query")])
                 for e in p.endpoints}
    assert persisted == {
        f"{S}/search?q=1&page=2": [_q("page", "url-query"), _q("q", "url-query")],
        f"{S}/api/x?q=1": [_q("q", "katana-js")],
    }


# --- the SPA fixture, end to end through run_katana -----------------------------------------------

FIXTURE_URLS = [
    CRAWL, f"{S}/rest/user/login", f"{S}/search", f"{S}/main.js",
    f"{S}/rest/products/search?q=pdsentinel-js", f"{S}/api/Products/1",
    f"{S}/redirect?to=https%3A%2F%2Fgithub.com&ref=home", f"{S}/robots.txt",
]


def test_fixture_parse() -> None:
    stdout = (FIXTURES / "katana_spa.jsonl").read_text(encoding="utf-8")
    p = parse_katana_output(stdout, _guard(), CRAWL)
    assert p.urls == FIXTURE_URLS
    assert p.endpoints == [
        {"url": CRAWL, "method": "GET", "params": []},
        {"url": f"{S}/rest/user/login", "method": "POST",
         "params": [_q("email", "form", "form"), _q("password", "form", "form")]},
        {"url": f"{S}/search", "method": "GET", "params": [_q("lang", "form"), _q("q", "form")]},
        {"url": f"{S}/main.js", "method": "GET", "params": []},
        {"url": f"{S}/rest/products/search?q=pdsentinel-js", "method": "GET",
         "params": [_q("q", "katana-js")]},
        {"url": f"{S}/api/Products/1", "method": "GET", "params": []},
        {"url": f"{S}/redirect?to=https%3A%2F%2Fgithub.com&ref=home", "method": "GET",
         "params": []},
        {"url": f"{S}/robots.txt", "method": "GET", "params": []},
    ]
    assert (p.dropped, p.js, p.forms, p.templated) == (2, 1, 2, 1)


def test_fixture_parse_is_order_independent_up_to_first_seen() -> None:
    lines = (FIXTURES / "katana_spa.jsonl").read_text(encoding="utf-8").splitlines()
    forward = parse_katana_output("\n".join(lines), _guard(), CRAWL)
    backward = parse_katana_output("\n".join(reversed(lines)), _guard(), CRAWL)
    assert sorted(forward.urls) == sorted(backward.urls)
    key = lambda e: (e["url"], e["method"])  # noqa: E731
    assert sorted(forward.endpoints, key=key) == sorted(backward.endpoints, key=key)
    assert (forward.dropped, forward.js, forward.forms, forward.templated) == (
        backward.dropped, backward.js, backward.forms, backward.templated)


def test_run_katana_on_fixture(tmp_path: Path) -> None:
    stdout = (FIXTURES / "katana_spa.jsonl").read_text(encoding="utf-8")
    guard = _guard()
    runner = FakeRunner({"katana": stdout})
    step = run_katana(runner, guard, _ctx(tmp_path), CRAWL, ReconIdentity.from_guard(guard),
                      env={})
    assert step.ran is True and step.tool == "katana"
    assert step.urls == FIXTURE_URLS and step.dropped_out_of_scope == 2
    assert step.note == ("8 in-scope URL(s), 2 dropped out of scope "
                         "(1 from JS, 2 form(s), 1 templated skipped)")
    expected = parse_katana_output(stdout, guard, CRAWL).endpoints
    assert step.endpoints == [dict(e) for e in expected]
    assert all(type(e) is dict for e in step.endpoints)
    raw = Path(step.raw_ref)
    assert raw.suffix == ".txt" and raw.read_text(encoding="utf-8") == stdout


def test_run_katana_absent_is_skipped(tmp_path: Path) -> None:
    guard = _guard()
    step = run_katana(FakeRunner({}, present=set()), guard, _ctx(tmp_path), CRAWL,
                      ReconIdentity.from_guard(guard), env={}, jsluice=True)
    assert (step.ran, step.note) == (False, "skipped: katana not installed")
