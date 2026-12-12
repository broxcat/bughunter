"""S10-PD.4 — OpenAPI / Swagger parsing (I333, I334, I340).

``tools/recon/openapi.py`` is pure: bytes in, a ``SpecResult`` out. JSON and the SAME document in
YAML give equal results; v2 and v3 parameter locations; local ``$ref`` only (bounded, cycle
safe); a spec never moves the operations onto another host. The YAML loader refuses aliases,
anchors, explicit tags and directives BEFORE any construction (the "laughs" document is built
here, never committed), bounds events and nesting, and nothing ever raises.
"""

from __future__ import annotations

import json
import random
import re
import socket
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from bughunter.tools.recon import openapi
from bughunter.tools.recon.openapi import (
    MAX_REF_DEPTH,
    MAX_SPEC_BYTES,
    MAX_SPEC_NESTING,
    MAX_SPEC_OPERATIONS,
    MAX_SPEC_ORIGINS,
    MAX_YAML_EVENTS,
    SPEC_CANDIDATE_PATHS,
    SPEC_METHODS,
    SPEC_REJECT_REASONS,
    SpecOperation,
    SpecResult,
    load_spec_document,
    parse_openapi,
    template_matches,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "recon_pd"
ORIGIN = "https://shop.example.com"
SENTINEL = "pdsentinel"


@pytest.fixture(autouse=True)
def _no_io(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A remote ``$ref`` (or anything else) must never reach the network."""
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access while parsing a spec")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    yield


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _op(method: str, path: str, *params: tuple[str, str]) -> SpecOperation:
    return SpecOperation(method=method, path=path, templated="{" in path,
                         params=tuple({"name": n, "in": w, "source": "openapi"}
                                      for n, w in params))


def _ops(result: SpecResult) -> list[tuple[str, str, list[tuple[str, str]]]]:
    return [(o.method, o.path, [(p["name"], p["in"]) for p in o.params])
            for o in result.operations]


def _spec(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc).encode()


def _v3(paths: dict[str, Any], **extra: Any) -> bytes:
    return _spec({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths,
                  **extra})


# --- frozen literals ---------------------------------------------------------------------------


def test_frozen_literals() -> None:
    assert SPEC_CANDIDATE_PATHS == ("/openapi.json", "/swagger.json", "/openapi.yaml",
                                    "/swagger.yaml", "/api-docs", "/v2/api-docs", "/v3/api-docs")
    assert MAX_SPEC_ORIGINS == 5
    assert MAX_SPEC_BYTES == 1_048_576  # 1 MiB (user decision)
    assert MAX_YAML_EVENTS == 400_000
    assert MAX_SPEC_NESTING == 64
    assert MAX_SPEC_OPERATIONS == 500
    assert MAX_REF_DEPTH == 3
    assert SPEC_METHODS == ("get", "put", "post", "delete", "options", "head", "patch")
    assert SPEC_REJECT_REASONS == ("too-large", "undecodable", "markup", "unparseable",
                                   "unsafe-yaml", "too-complex", "not-a-mapping", "not-openapi")


# --- I333: v3 JSON == v3 YAML -------------------------------------------------------------------

V3_EXPECTED = SpecResult(
    ok=True, reason="", version="3", base_path="/api", truncated=False,
    operations=(
        _op("GET", "/api/Feedbacks", ("limit", "query")),
        _op("POST", "/api/Feedbacks", ("comment", "form"), ("rating", "form")),
        # header X-Trace-Id / cookie session ignored, "bad name" invalid
        _op("GET", "/api/Products/search", ("q", "query")),
        _op("GET", "/api/Products/{id}", ("id", "path")),  # path-level $ref parameter
        # requestBody json (charset) -> $ref Product -> allOf [$ref Base, inline]
        _op("PUT", "/api/Products/{id}", ("createdAt", "body"), ("name", "body"),
            ("price", "body"), ("id", "path")),
        # multipart -> form; text/plain ignored
        _op("POST", "/api/files", ("description", "form"), ("file", "form")),
        _op("GET", "/api/remote"),  # remote / relative-file $ref ignored
        # +json media, cyclic schema (self $ref property + self allOf) terminates
        _op("POST", "/api/tree", ("child", "body"), ("label", "body")),
        # requestBody $ref -> requestBodies/Login -> $ref Credentials
        _op("POST", "/api/user/login", ("email", "body"), ("password", "body")),
    ),
)


def test_v3_json_fixture() -> None:
    assert parse_openapi(_fixture("openapi_v3.json"), origin=ORIGIN) == V3_EXPECTED


def test_v3_yaml_fixture_is_identical() -> None:
    doc, reason = load_spec_document(_fixture("openapi_v3.yaml"))
    assert reason == "" and doc is not None
    codes = doc["paths"]["/Feedbacks"]["post"]["responses"]
    assert list(codes) == [201]  # YAML int keys: tolerated, never read
    assert parse_openapi(_fixture("openapi_v3.yaml"), origin=ORIGIN) == V3_EXPECTED
    assert (parse_openapi(_fixture("openapi_v3.yaml"), origin=ORIGIN)
            == parse_openapi(_fixture("openapi_v3.json"), origin=ORIGIN))


def test_v3_all_sources_openapi_and_ops_sorted() -> None:
    result = parse_openapi(_fixture("openapi_v3.json"), origin=ORIGIN)
    keys = [(o.path, o.method) for o in result.operations]
    assert keys == sorted(keys)
    assert {p["source"] for o in result.operations for p in o.params} == {"openapi"}
    assert all(o.templated == ("{" in o.path) for o in result.operations)


# --- I333: v2 -----------------------------------------------------------------------------------

V2_OPS = [
    ("POST", "/pet", [("id", "body"), ("name", "body"), ("photoUrls", "body")]),
    ("GET", "/pet/findByStatus", [("status", "query")]),
    ("DELETE", "/pet/{petId}", [("petId", "path")]),  # header api_key ignored
    ("GET", "/pet/{petId}", [("petId", "path")]),
    ("POST", "/pet/{petId}", [("name", "form"), ("status", "form"), ("petId", "path")]),
    ("POST", "/store/order", [("petId", "body"), ("quantity", "body"), ("status", "body")]),
    ("GET", "/user/login", [("password", "query"), ("username", "query")]),
]


def test_v2_fixture_base_formdata_body() -> None:
    result = parse_openapi(_fixture("swagger_v2.json"), origin=ORIGIN)
    assert (result.ok, result.reason, result.version, result.base_path, result.truncated) == (
        True, "", "2", "/v2", False)
    assert _ops(result) == [(m, "/v2" + p, ps) for m, p, ps in V2_OPS]


def test_v2_host_of_another_host_drops_base() -> None:
    result = parse_openapi(_fixture("swagger_v2.json"), origin="https://other.example.com")
    assert result.ok and result.base_path == ""
    assert _ops(result) == V2_OPS  # operations stay on the fetched origin, unprefixed


def test_v2_host_with_port_and_case_is_same_host() -> None:
    doc = json.loads(_fixture("swagger_v2.json"))
    doc["host"] = "SHOP.example.com:8443"
    assert parse_openapi(_spec(doc), origin=ORIGIN).base_path == "/v2"
    del doc["host"]
    assert parse_openapi(_spec(doc), origin=ORIGIN).base_path == "/v2"
    doc["host"] = 12  # non-str host: ignored
    assert parse_openapi(_spec(doc), origin=ORIGIN).base_path == "/v2"


def test_v2_body_in_v3_and_formdata_in_v3_are_ignored() -> None:
    body = _v3({"/x": {"post": {"parameters": [
        {"name": "a", "in": "formData"},
        {"name": "b", "in": "body", "schema": {"properties": {"c": {}}}}]}}})
    assert _ops(parse_openapi(body, origin=ORIGIN)) == [("POST", "/x", [])]


# --- I335: one host only -------------------------------------------------------------------------


@pytest.mark.parametrize(("servers", "base"), [
    ([{"url": "https://evil.example.net/v1"}], ""),
    ([{"url": "//evil.example.net/v1"}], ""),
    ([{"url": "https://evil.example.net/v1"}, {"url": "/v1"}], ""),  # 1st entry only
    ([{"url": "https://shop.example.com/v1/"}], "/v1"),
    ([{"url": "https://SHOP.example.com:8443/v1/x"}], "/v1/x"),
    ([{"url": "/v1/"}], "/v1"),
    ([{"url": "/"}], ""),
    ([{"url": "v1"}], ""),
    ([{"url": "https://{tenant}.example.com/v1"}], ""),
    ([{"url": "/{version}"}], ""),
    ([{"url": "/a b"}], ""),
    ([{"url": "/a//b"}], ""),
    ([{"url": 5}], ""),
    (["/v1"], ""),
    ([], ""),
    ("/v1", ""),
])
def test_v3_base_from_first_server_same_host_only(servers: object, base: str) -> None:
    result = parse_openapi(_v3({"/u": {"get": {}}}, servers=servers), origin=ORIGIN)
    assert result.ok and result.base_path == base
    assert _ops(result) == [("GET", base + "/u", [])]


@pytest.mark.parametrize(("base_path", "base"), [
    ("/v2", "/v2"), ("/v2/", "/v2"), ("/", ""), ("v2", ""), ("/a?b", ""), ("/a#b", ""),
    ("/{x}", ""), ("/a b", ""), (7, ""),
])
def test_v2_base_normalisation(base_path: object, base: str) -> None:
    doc = {"swagger": "2.0", "basePath": base_path, "paths": {"/u": {"get": {}}}}
    assert parse_openapi(_spec(doc), origin=ORIGIN).base_path == base


# --- $ref ----------------------------------------------------------------------------------------


def _ref_chain(hops: int) -> bytes:
    """requestBody json schema -> S1 -> … -> S<hops> (the last holds the property)."""
    schemas: dict[str, Any] = {f"S{i}": {"$ref": f"#/components/schemas/S{i + 1}"}
                               for i in range(1, hops)}
    schemas[f"S{hops}"] = {"properties": {"deep": {}}}
    return _v3({"/x": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/S1"}}}}}}}, components={"schemas": schemas})


def test_ref_depth_is_bounded() -> None:
    assert _ops(parse_openapi(_ref_chain(MAX_REF_DEPTH), origin=ORIGIN)) == [
        ("POST", "/x", [("deep", "body")])]
    assert _ops(parse_openapi(_ref_chain(MAX_REF_DEPTH + 1), origin=ORIGIN)) == [
        ("POST", "/x", [])]


def test_ref_depth_counts_allof() -> None:
    # $ref A (1) -> allOf member (2) -> $ref B (3): reached; one more $ref (4): not.
    schemas = {"A": {"allOf": [{"$ref": "#/components/schemas/B"}]},
               "B": {"properties": {"b": {}}},
               "C": {"allOf": [{"$ref": "#/components/schemas/D"}]},
               "D": {"$ref": "#/components/schemas/B"}}
    body = _v3({"/a": {"post": {"requestBody": {"content": {"application/json": {
                   "schema": {"$ref": "#/components/schemas/A"}}}}}},
                "/c": {"post": {"requestBody": {"content": {"application/json": {
                   "schema": {"$ref": "#/components/schemas/C"}}}}}}},
               components={"schemas": schemas})
    assert _ops(parse_openapi(body, origin=ORIGIN)) == [
        ("POST", "/a", [("b", "body")]), ("POST", "/c", [])]


def test_allof_is_one_level_no_oneof_anyof() -> None:
    schema = {"properties": {"top": {}},
              "allOf": [{"properties": {"m": {}}, "allOf": [{"properties": {"nested": {}}}]}],
              "oneOf": [{"properties": {"one": {}}}], "anyOf": [{"properties": {"any": {}}}]}
    body = _v3({"/x": {"post": {"requestBody": {"content": {"application/json": {
        "schema": schema}}}}}})
    assert _ops(parse_openapi(body, origin=ORIGIN)) == [
        ("POST", "/x", [("m", "body"), ("top", "body")])]


@pytest.mark.parametrize("ref", [
    "#/components/schemas/Missing", "#/components/responses/R", "#/definitions",
    "#/components/schemas/A/properties", "other.yaml#/components/schemas/A",
    "https://evil.example.net/s.json", "#components/schemas/A", 42,
])
def test_unsupported_refs_are_ignored(ref: object) -> None:
    body = _v3({"/x": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": ref}}}}}}},
        components={"schemas": {"A": {"properties": {"a": {}}}},
                    "responses": {"R": {"properties": {"r": {}}}}})
    assert _ops(parse_openapi(body, origin=ORIGIN)) == [("POST", "/x", [])]


def test_ref_pointer_escapes() -> None:
    body = _v3({"/x": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/a~1b~0c"}}}}}}},
        components={"schemas": {"a/b~c": {"properties": {"esc": {}}}}})
    assert _ops(parse_openapi(body, origin=ORIGIN)) == [("POST", "/x", [("esc", "body")])]


def test_parameter_ref_cycle_terminates() -> None:
    body = _v3({"/x": {"get": {"parameters": [{"$ref": "#/components/parameters/P"}]}}},
               components={"parameters": {"P": {"$ref": "#/components/parameters/Q"},
                                          "Q": {"$ref": "#/components/parameters/P"}}})
    assert _ops(parse_openapi(body, origin=ORIGIN)) == [("GET", "/x", [])]


# --- operations ----------------------------------------------------------------------------------


def test_path_keys_and_methods_filtered() -> None:
    body = _v3({
        "/ok": {"get": {}, "GET": {}, "trace": {}, "x-ext": {}, "parameters": [], "post": "no"},
        "noslash": {"get": {}}, "/q?x=1": {"get": {}}, "/h#f": {"get": {}},
        "/sp ace": {"get": {}}, "/ctl\u0001": {"get": {}}, "/" + "a" * 1024: {"get": {}},
        "/" + "b" * 1023: {"get": {}}, "/list": [], "/str": "x",
    })
    result = parse_openapi(body, origin=ORIGIN)
    assert [(o.method, o.path) for o in result.operations] == [
        ("GET", "/" + "b" * 1023), ("GET", "/ok")]


def test_params_path_and_operation_level_merged() -> None:
    body = _v3({"/x/{id}": {
        "parameters": [{"name": "id", "in": "path"}, {"name": "q", "in": "query"}],
        "get": {"parameters": [{"name": "q", "in": "query"}, {"name": "z", "in": "query"},
                               {"name": 7, "in": "query"}, {"in": "query"}, "junk",
                               {"name": "h", "in": "header"}, {"name": "c", "in": "cookie"}]},
    }})
    result = parse_openapi(body, origin=ORIGIN)
    assert _ops(result) == [("GET", "/x/{id}", [("id", "path"), ("q", "query"), ("z", "query")])]
    assert result.operations[0].templated is True


@pytest.mark.parametrize(("media", "where"), [
    ("application/json", "body"), ("Application/JSON; charset=utf-8", "body"),
    ("application/problem+json", "body"), ("application/x-www-form-urlencoded", "form"),
    ("multipart/form-data; boundary=x", "form"), ("text/plain", None),
    ("application/xml", None), ("application/jsonx", None),
])
def test_request_body_media(media: str, where: str | None) -> None:
    body = _v3({"/x": {"post": {"requestBody": {"content": {media: {
        "schema": {"properties": {"f": {}, "bad name": {}, "7": {}}}}}}}}})
    expected = [("7", where), ("f", where)] if where else []
    assert _ops(parse_openapi(body, origin=ORIGIN)) == [("POST", "/x", expected)]


def test_operation_cap_after_sort() -> None:
    paths = {f"/p{i:04d}": {"get": {}} for i in range(MAX_SPEC_OPERATIONS + 1)}
    result = parse_openapi(_v3(dict(reversed(list(paths.items())))), origin=ORIGIN)
    assert len(result.operations) == MAX_SPEC_OPERATIONS and result.truncated is True
    assert result.operations[0].path == "/p0000" and result.operations[-1].path == "/p0499"
    exact = {f"/p{i:04d}": {"get": {}} for i in range(MAX_SPEC_OPERATIONS)}
    result = parse_openapi(_v3(exact), origin=ORIGIN)
    assert len(result.operations) == MAX_SPEC_OPERATIONS and result.truncated is False


def test_param_cap_per_operation() -> None:
    props = {f"f{i:03d}": {} for i in range(120)}
    body = _v3({"/x": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"properties": props}}}}}}})
    (op,) = parse_openapi(body, origin=ORIGIN).operations
    assert [p["name"] for p in op.params] == [f"f{i:03d}" for i in range(50)]


def test_shared_huge_schema_is_cheap() -> None:
    """500 operations x one schema of 5000 properties under a 50-member allOf: memoised."""
    props = {f"p{i:05d}": {} for i in range(5000)}
    paths = {f"/p{i:03d}": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/Big"}}}}}} for i in range(500)}
    big = {"properties": props, "allOf": [{"$ref": "#/components/schemas/Big"}] * 50}
    body = _v3(paths, components={"schemas": {"Big": big}})
    started = time.monotonic()
    result = parse_openapi(body, origin=ORIGIN)
    assert time.monotonic() - started < 10
    assert len(result.operations) == 500
    assert [p["name"] for p in result.operations[0].params] == [f"p{i:05d}" for i in range(50)]


# --- I330: values never read ----------------------------------------------------------------------


class _Spy(dict):  # type: ignore[type-arg]
    """A mapping that records every key looked up by ``get`` / ``[]``."""

    seen: set[object] = set()

    def get(self, key: object, default: object = None) -> object:
        _Spy.seen.add(key)
        return super().get(key, default)

    def __getitem__(self, key: object) -> object:
        _Spy.seen.add(key)
        return super().__getitem__(key)


def _spy(value: object) -> object:
    if isinstance(value, dict):
        return _Spy({k: _spy(v) for k, v in value.items()})
    if isinstance(value, list):
        return [_spy(v) for v in value]
    return value


@pytest.mark.parametrize("name", ["openapi_v3.json", "openapi_v3.yaml", "swagger_v2.json"])
def test_example_default_enum_never_read(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    real = openapi.load_spec_document
    _Spy.seen = set()

    def spying(body: bytes) -> tuple[dict[Any, Any] | None, str]:
        doc, reason = real(body)
        return (_spy(doc) if doc is not None else None), reason  # type: ignore[return-value]

    monkeypatch.setattr(openapi, "load_spec_document", spying)
    result = parse_openapi(_fixture(name), origin=ORIGIN)
    assert result.ok and result.operations
    assert {"paths", "parameters"} <= _Spy.seen
    assert not {"example", "examples", "default", "enum"} & _Spy.seen
    assert SENTINEL not in repr(result)


# --- I334: YAML safety and non-specs --------------------------------------------------------------


def _laughs(levels: int = 4, width: int = 9) -> bytes:
    lines = ['openapi: "3.0.0"', "paths: {}", 'l0: &l0 ["lol"]']
    for i in range(1, levels + 1):
        lines.append(f"l{i}: &l{i} [" + ", ".join([f"*l{i - 1}"] * width) + "]")
    return ("\n".join(lines) + "\n").encode()


@pytest.mark.parametrize(("body", "reason"), [
    (b"a: &x 1\nb: *x\n", "unsafe-yaml"),  # minimal alias
    (_laughs(), "unsafe-yaml"),  # "billion laughs", 4 levels, built here
    (b"openapi: 3.0.0\npaths: &p {}\n", "unsafe-yaml"),  # anchor alone
    (b"openapi: 3.0.0\nx: !!python/object:os.system ls\n", "unsafe-yaml"),
    (b"openapi: 3.0.0\nx: !!python/object/apply:os.system [ls]\n", "unsafe-yaml"),
    (b"openapi: 3.0.0\nx: !x 1\n", "unsafe-yaml"),
    (b"openapi: 3.0.0\nx: !!str 1\n", "unsafe-yaml"),
    (b"openapi: 3.0.0\nx: ! 1\n", "unsafe-yaml"),
    (b"openapi: 3.0.0\nx: !!map {a: 1}\n", "unsafe-yaml"),
    (b"%YAML 1.1\n---\nopenapi: 3.0.0\n", "unsafe-yaml"),
    (b"%TAG !e! tag:example.com,2000:\n---\nopenapi: 3.0.0\n", "unsafe-yaml"),
])
def test_unsafe_yaml_refused_without_construction(body: bytes, reason: str,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    def no_load(*_a: object, **_k: object) -> None:
        raise AssertionError("yaml.load reached on an unsafe document")

    monkeypatch.setattr(openapi.yaml, "load", no_load)
    assert load_spec_document(body) == (None, reason)
    assert parse_openapi(body, origin=ORIGIN) == SpecResult(
        ok=False, reason=reason, version="", base_path="", operations=(), truncated=False)


def _nested_yaml(levels: int) -> bytes:
    """``levels`` nested block mappings (the root counts as level 1)."""
    lines = [("  " * i) + f"k{i}:" for i in range(levels - 1)]
    lines.append(("  " * (levels - 1)) + f"k{levels - 1}: v")
    return ("\n".join(lines) + "\n").encode()


def test_yaml_nesting_bound() -> None:
    assert load_spec_document(_nested_yaml(MAX_SPEC_NESTING + 1)) == (None, "too-complex")
    doc, reason = load_spec_document(_nested_yaml(MAX_SPEC_NESTING))
    assert reason == "" and isinstance(doc, dict)
    assert parse_openapi(_nested_yaml(MAX_SPEC_NESTING), origin=ORIGIN).reason == "not-openapi"
    flow = b"a: " + b"[" * 65 + b"]" * 65 + b"\n"
    assert load_spec_document(flow) == (None, "too-complex")


def test_yaml_event_bound_stops_early(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(openapi, "MAX_YAML_EVENTS", 50)
    consumed: list[object] = []
    real_parse = yaml.parse

    def counting(*a: Any, **k: Any) -> Iterator[object]:
        for event in real_parse(*a, **k):
            consumed.append(event)
            yield event

    monkeypatch.setattr(openapi.yaml, "parse", counting)
    body = ("openapi: 3.0.0\nk: [" + ", ".join(["a"] * 1000) + "]\n").encode()
    assert load_spec_document(body) == (None, "too-complex")
    assert len(consumed) == 51


def _sized_json(size: int) -> bytes:
    head = b'{"openapi": "3.0.0", "paths": {}, "pad": "'
    body = head + b"x" * (size - len(head) - 2) + b'"}'
    assert len(body) == size
    return body


def _sized_yaml(size: int) -> bytes:
    head = b"openapi: 3.0.0\npaths: {}\npad: "
    body = head + b"x" * (size - len(head) - 1) + b"\n"
    assert len(body) == size
    return body


class _ParseSpy:
    """Stands in for json.loads / yaml.parse: records calls, or refuses to be called."""

    def __init__(self, real: Any, *, refuse: bool) -> None:
        self.real, self.refuse, self.calls = real, refuse, 0

    def __call__(self, *a: Any, **k: Any) -> Any:
        if self.refuse:
            raise AssertionError("parsed an oversized body")
        self.calls += 1
        return self.real(*a, **k)


def _spies(monkeypatch: pytest.MonkeyPatch, *, refuse: bool) -> tuple[_ParseSpy, _ParseSpy]:
    loads = _ParseSpy(json.loads, refuse=refuse)
    parse = _ParseSpy(yaml.parse, refuse=refuse)
    monkeypatch.setattr(openapi.json, "loads", loads)
    monkeypatch.setattr(openapi.yaml, "parse", parse)
    return loads, parse


@pytest.mark.parametrize("build", [_sized_json, _sized_yaml], ids=["json", "yaml"])
def test_size_cap_refuses_one_byte_over_before_any_parse(
        build: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    body = build(1_048_577)
    assert len(body) == MAX_SPEC_BYTES + 1
    _spies(monkeypatch, refuse=True)  # json.loads / yaml.parse raise if ever called
    assert load_spec_document(body) == (None, "too-large")
    assert parse_openapi(body, origin=ORIGIN) == SpecResult(
        ok=False, reason="too-large", version="", base_path="", operations=(), truncated=False)
    huge = build(4 * MAX_SPEC_BYTES)
    assert parse_openapi(huge, origin=ORIGIN).reason == "too-large"


def test_size_cap_exact_json_is_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    body = _sized_json(1_048_576)
    loads, parse = _spies(monkeypatch, refuse=False)
    result = parse_openapi(body, origin=ORIGIN)
    assert (result.ok, result.reason, result.version) == (True, "", "3")
    assert loads.calls == 1 and parse.calls == 0


def test_size_cap_exact_yaml_is_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    body = _sized_yaml(1_048_576)
    loads, parse = _spies(monkeypatch, refuse=False)
    result = parse_openapi(body, origin=ORIGIN)
    assert (result.ok, result.reason, result.version) == (True, "", "3")
    assert loads.calls == 1 and parse.calls == 1  # JSON attempted, then the YAML pre-scan


@pytest.mark.parametrize(("body", "reason"), [
    (b"\n  <!DOCTYPE html><html></html>", "markup"),
    (b"\xef\xbb\xbf<html>", "markup"),  # BOM then markup
    (b"<?xml version='1.0'?><a/>", "markup"),
    (b"\xff\xfe\x00o", "undecodable"),
    (b"openapi: 3.0.0\n\x80\n", "undecodable"),
    (b"- 1\n- 2\n", "not-a-mapping"),
    (b"[1, 2]", "not-a-mapping"),
    (b'"openapi"', "not-a-mapping"),
    (b"3", "not-a-mapping"),
    (b"null", "not-a-mapping"),
    (b"", "not-a-mapping"),
    (b"   \n", "not-a-mapping"),
    (b"a: 1\n---\nb: 2\n", "unparseable"),
    (b"a: [1, 2\n", "unparseable"),
    (b"a: b: c\n", "unparseable"),
    (b"x: 2024-13-45\n", "unparseable"),  # SafeLoader constructor ValueError
    (b"\x01\x02", "unparseable"),
])
def test_rejects(body: bytes, reason: str) -> None:
    assert load_spec_document(body) == (None, reason)
    assert parse_openapi(body, origin=ORIGIN).reason == reason


def test_spa_index_fixture_is_markup() -> None:
    assert parse_openapi(_fixture("spa_index.html"), origin=ORIGIN) == SpecResult(
        ok=False, reason="markup", version="", base_path="", operations=(), truncated=False)


def test_deep_json_is_too_complex() -> None:
    body = b'{"openapi": "3.0.0", "x": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    assert load_spec_document(body) == (None, "too-complex")


@pytest.mark.parametrize(("doc", "version"), [
    ({"openapi": "3.0.3"}, "3"), ({"openapi": "3.1.0"}, "3"), ({"openapi": 3.1}, "3"),
    ({"swagger": "2.0"}, "2"), ({"swagger": 2.0}, "2"), ({"swagger": 2}, "2"),
    ({"openapi": "3.0.3", "swagger": "2.0"}, "3"), ({"openapi": "2.0", "swagger": "2.0"}, "2"),
    ({"openapi": 3}, ""), ({"openapi": True}, ""), ({"swagger": True}, ""),
    ({"openapi": "4.0"}, ""), ({"swagger": "1.2"}, ""), ({"openapi": ["3.0"]}, ""),
    ({"info": {"title": "x"}}, ""), ({}, ""),
])
def test_version_detection(doc: dict[str, Any], version: str) -> None:
    result = parse_openapi(_spec(doc), origin=ORIGIN)
    if version:
        assert (result.ok, result.reason, result.version) == (True, "", version)
    else:
        assert (result.ok, result.reason, result.version) == (False, "not-openapi", "")


def test_yaml_version_coercions() -> None:
    assert parse_openapi(b"swagger: 2.0\npaths: {}\n", origin=ORIGIN).version == "2"
    assert parse_openapi(b"openapi: 3.1\npaths: {}\n", origin=ORIGIN).version == "3"
    assert parse_openapi(b"openapi: yes\npaths: {}\n", origin=ORIGIN).reason == "not-openapi"


def test_no_paths_is_an_accepted_empty_spec() -> None:
    assert parse_openapi(_spec({"openapi": "3.0.0"}), origin=ORIGIN) == SpecResult(
        ok=True, reason="", version="3", base_path="", operations=(), truncated=False)
    result = parse_openapi(_spec({"openapi": "3.0.0", "paths": ["/x"]}), origin=ORIGIN)
    assert result.ok and result.operations == ()


def test_parse_openapi_never_raises_on_fuzz() -> None:
    rng = random.Random(334)
    atoms: list[Any] = [None, True, 1, 2.5, "", "/x", "{", "$ref", "#/components/schemas/A",
                        "query", "body", "formData", "application/json", [], {}]

    def gen(depth: int) -> Any:
        if depth > 4 or rng.random() < 0.3:
            return rng.choice(atoms)
        if rng.random() < 0.5:
            return [gen(depth + 1) for _ in range(rng.randint(0, 4))]
        keys = ["paths", "parameters", "requestBody", "content", "schema", "properties",
                "allOf", "$ref", "in", "name", "servers", "url", "basePath", "host",
                "components", "schemas", "definitions", "get", "post", "/x", "/y/{id}"]
        return {rng.choice(keys): gen(depth + 1) for _ in range(rng.randint(0, 5))}

    for i in range(400):
        doc = gen(0)
        if isinstance(doc, dict):
            doc[rng.choice(["openapi", "swagger"])] = rng.choice(["3.0.0", "2.0", 3, None])
        result = parse_openapi(json.dumps(doc).encode(), origin=ORIGIN)
        assert isinstance(result, SpecResult)
        assert result.ok or result.reason in SPEC_REJECT_REASONS
        raw = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        assert isinstance(parse_openapi(raw, origin=f"https://h{i}.example"), SpecResult)
    assert isinstance(parse_openapi(b"{}", origin="not a url [::"), SpecResult)


# --- template_matches ---------------------------------------------------------------------------


@pytest.mark.parametrize(("template", "path", "expected"), [
    ("/api/Products/{id}", "/api/Products/1", True),
    ("/api/Products/{id}", "/api/Products/abc-1", True),
    ("/api/Products/{id}", "/api/Products/", False),
    ("/api/Products/{id}", "/api/Products/1/reviews", False),
    ("/api/Products/{id}", "/api/products/1", False),
    ("/api/Products/{id}/reviews", "/api/Products/1/reviews", True),
    ("/files/{name}.{ext}", "/files/report.pdf", True),
    ("/files/{name}.{ext}", "/files/report", False),
    ("/files/{name}.{ext}", "/files/.pdf", False),
    ("/v{major}/x", "/v2/x", True),
    ("/v{major}/x", "/v/x", False),
    ("/{a}{b}", "/xy", True),
    ("/{a}{b}", "/x", False),
    ("/a.b/{id}", "/axb/1", False),  # literals escaped
    ("/static", "/static", True),
    ("/static", "/static/", False),
    ("/a/{id}", "/a/{id}", False),  # a path with "{" never matches
    ("/a/{id", "/a/1", False),
    ("/a/id}", "/a/id}", False),
    ("/a/{}", "/a/1", False),
    ("/a/{{id}}", "/a/1", False),
    ("/a/{i/d}", "/a/1", False),
])
def test_template_matches(template: str, path: str, expected: bool) -> None:
    assert template_matches(template, path) is expected


def _reference(template: str, path: str) -> bool:
    """The PLAN's regex construction, literally (small inputs only)."""
    if "{" in path:
        return False
    t_segs, p_segs = template.split("/"), path.split("/")
    if len(t_segs) != len(p_segs):
        return False
    for t, p in zip(t_segs, p_segs, strict=True):
        if "{" in t or "}" in t:
            if not re.fullmatch(r"(?:[^{}]|\{[^{}]+\})+", t):
                return False
            parts = re.split(r"(\{[^{}]+\})", t)
            rx = "".join("[^/]+" if i % 2 else re.escape(s) for i, s in enumerate(parts))
            if not re.fullmatch(rx, p):
                return False
        elif t != p:
            return False
    return True


def test_template_matches_agrees_with_regex_reference() -> None:
    rng = random.Random(581)
    alphabet = "ab.-{}x/"
    for _ in range(5000):
        template = "/" + "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 8)))
        path = "/" + "".join(rng.choice("ab.-x/") for _ in range(rng.randint(0, 8)))
        assert template_matches(template, path) is _reference(template, path), (template, path)


def test_template_matches_has_no_backtracking_blowup() -> None:
    template = "/" + "-".join(f"{{p{i}}}" for i in range(300)) + "-end"
    path = "/" + "x-" * 200 + "end"  # right prefix/suffix, too few separators: the hard case
    started = time.monotonic()
    assert template_matches(template, path) is False
    assert template_matches(template, "/" + "x-" * 300 + "end") is True
    assert template_matches("/" + "a" * 5000 + "{", "/" + "a" * 5000) is False
    assert time.monotonic() - started < 1.0
