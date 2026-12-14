"""S10-PD.2 — parameter-name items of discovered endpoints (I328, I340).

``tools/recon/params.py`` is pure: names only (never a value), one fusion rule whose output does
not depend on its input order, discovery items distinguishable from configured ones.
"""

from __future__ import annotations

import ast
import itertools
import random
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import pytest

from bughunter.tools.recon import params as params_mod
from bughunter.tools.recon.params import (
    DISCOVERY_SOURCES,
    MAX_PARAMS_PER_ENDPOINT,
    PARAM_LOCATIONS,
    PARAM_NAME_RE,
    PARAM_SOURCES,
    config_params,
    has_template_markers,
    make_param,
    merge_params,
    path_id_param,
    query_params,
    valid_param_name,
)

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
RECON = SRC / "tools" / "recon"
ALLOWED_IMPORTS = {"__future__", "re", "json", "typing", "collections.abc", "dataclasses",
                   "urllib.parse", "yaml", "yaml.events", ".params"}


# --- I328 literals ------------------------------------------------------------------------------


def test_frozen_literals() -> None:
    assert PARAM_LOCATIONS == ("body", "form", "path", "query")
    assert PARAM_SOURCES == ("katana-js", "form", "url-query", "path-id", "openapi",
                             "js-extract", "burp")
    assert frozenset({"katana-js", "form", "url-query", "openapi", "burp",
                      "js-extract"}) == DISCOVERY_SOURCES
    assert PARAM_NAME_RE.pattern == r"[A-Za-z0-9_.:$\[\]-]{1,64}"
    assert MAX_PARAMS_PER_ENDPOINT == 50
    assert params_mod.ParamItem.__annotations__.keys() == {"name", "in", "source"}
    assert list(params_mod.DiscoveredEndpoint.__annotations__) == ["url", "method", "params"]


@pytest.mark.parametrize("name", ["q", "filter[x]", "page.size", "$filter", "kebab-case",
                                  "a:b", "snake_case", "X" * 64, "0"])
def test_valid_names(name: str) -> None:
    assert valid_param_name(name) is True


@pytest.mark.parametrize("name", ["", "a b", "a|b", "é", "naïve", "x" * 65, "q\n", "a/b",
                                  "a=b", "a&b", "<x>", "a\tb", 5, None, b"q", ["q"]])
def test_invalid_names(name: object) -> None:
    assert valid_param_name(name) is False
    assert make_param(name, "query", "url-query") is None


def test_make_param_exact_new_dict() -> None:
    first = make_param("q", "query", "katana-js")
    assert first == {"name": "q", "in": "query", "source": "katana-js"}
    assert first is not None and list(first) == ["name", "in", "source"]
    second = make_param("q", "query", "katana-js")
    assert second == first and second is not first
    for where in PARAM_LOCATIONS:
        assert make_param("x", where, "openapi") == {"name": "x", "in": where, "source": "openapi"}


@pytest.mark.parametrize(("where", "source"), [("header", "openapi"), ("cookie", "openapi"),
                                               ("QUERY", "openapi"), ("query", "js"),
                                               ("query", "recon"), ("query", "")])
def test_make_param_refuses_unknown_location_or_source(where: str, source: str) -> None:
    assert make_param("q", where, source) is None


def test_path_id_param_is_new_each_call() -> None:
    item = path_id_param()
    assert item == {"name": "id", "in": "path", "source": "path-id"}
    assert list(item) == ["name", "in", "source"]
    item["name"] = "mutated"
    assert path_id_param() == {"name": "id", "in": "path", "source": "path-id"}


# --- query strings -------------------------------------------------------------------------------


def test_query_params_names_only_sorted() -> None:
    url = "https://h.example/p?q=secret-value&page=2&q=other&flag&filter%5Bx%5D=1"
    got = query_params(url, "url-query")
    assert got == [
        {"name": "filter[x]", "in": "query", "source": "url-query"},
        {"name": "flag", "in": "query", "source": "url-query"},
        {"name": "page", "in": "query", "source": "url-query"},
        {"name": "q", "in": "query", "source": "url-query"},
    ]
    assert "secret-value" not in repr(got) and "other" not in repr(got)


def test_query_params_same_decoding_as_router() -> None:
    url = "https://h.example/p?a%2Eb=1&c+d=2&e=3&%24top=4&=5"
    router_names = {k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
    got = {p["name"] for p in query_params(url, "katana-js")}
    assert got == {n for n in router_names if valid_param_name(n)} == {"a.b", "e", "$top"}


def test_query_params_value_error_is_empty() -> None:
    assert query_params("http://[::1/x?q=1", "url-query") == []  # urlsplit: invalid IPv6
    assert query_params("https://h.example/no-query", "url-query") == []
    assert query_params("https://h.example/?q=1", "not-a-source") == []


# --- merge ---------------------------------------------------------------------------------------


def _p(name: str, where: str, source: str) -> dict[str, object]:
    return {"name": name, "in": where, "source": source}


def test_merge_priority_js_beats_url_query_in_any_order() -> None:
    a, b = _p("q", "query", "katana-js"), _p("q", "query", "url-query")
    assert merge_params([a, b]) == merge_params([b, a]) == [_p("q", "query", "katana-js")]


def test_merge_priority_path_id_beats_openapi_in_any_order() -> None:
    a, b = _p("id", "path", "openapi"), _p("id", "path", "path-id")
    assert merge_params([a, b]) == merge_params([b, a]) == [_p("id", "path", "path-id")]


def test_merge_full_priority_chain() -> None:
    for i, winner in enumerate(PARAM_SOURCES):
        items = [_p("x", "query", s) for s in PARAM_SOURCES[i:]]
        for perm in itertools.permutations(items):
            assert merge_params(perm) == [_p("x", "query", winner)]


def test_merge_same_name_different_location_kept_apart_and_sorted() -> None:
    got = merge_params([_p("q", "query", "openapi"), _p("q", "body", "openapi"),
                        _p("a", "query", "form"), _p("z", "body", "form"),
                        _p("id", "path", "path-id"), _p("n", "form", "form")])
    assert [(p["in"], p["name"]) for p in got] == [
        ("body", "q"), ("body", "z"), ("form", "n"), ("path", "id"), ("query", "a"),
        ("query", "q")]


def test_merge_caps_after_sort() -> None:
    names = [f"p{i:02d}" for i in range(60)]
    items = [_p(n, "query", "openapi") for n in reversed(names)]
    got = merge_params(items)
    assert len(got) == MAX_PARAMS_PER_ENDPOINT
    assert [p["name"] for p in got] == names[:50]
    # a "body" item sorts before every "query" one: it survives, the last query name goes
    got2 = merge_params([*items, _p("zz", "body", "openapi")])
    assert got2[0] == _p("zz", "body", "openapi") and got2[-1]["name"] == "p48"


def test_merge_is_order_independent() -> None:
    items = [_p("q", "query", "url-query"), _p("q", "query", "katana-js"),
             _p("id", "path", "openapi"), _p("id", "path", "path-id"),
             _p("email", "form", "form"), _p("email", "body", "openapi"),
             _p("bad name", "query", "form"), _p("page", "query", "url-query"),
             {"name": "q", "in": "query"}, {"name": "x", "in": "header", "source": "openapi"}]
    reference = merge_params(items)
    rng = random.Random(1328)
    for _ in range(200):
        shuffled = items[:]
        rng.shuffle(shuffled)
        assert merge_params(shuffled) == reference
    assert reference == [
        _p("email", "body", "openapi"), _p("email", "form", "form"), _p("id", "path", "path-id"),
        _p("page", "query", "url-query"), _p("q", "query", "katana-js")]


def test_merge_drops_invalid_ignores_extra_keys_new_dicts() -> None:
    src = {"name": "q", "in": "query", "source": "form", "value": "secret", "extra": 1}
    junk: list[Any] = ["not-a-mapping", None, 42, {"name": 1, "in": "query", "source": "form"},
                       {"name": "q", "in": ["query"], "source": "form"},
                       {"name": "q", "in": "query", "source": ["form"]}]
    got = merge_params([src, *junk])
    assert got == [_p("q", "query", "form")]
    assert list(got[0]) == ["name", "in", "source"] and got[0] is not src
    got[0]["name"] = "mutated"
    assert src["name"] == "q"
    assert merge_params([]) == []


# --- config_params (§.7) --------------------------------------------------------------------------


def test_config_params_keeps_configuration_items_only() -> None:
    legacy = {"name": "id", "in": "path"}
    path_id = {"name": "id", "in": "path", "source": "path-id"}
    unknown = {"name": "x", "in": "query", "source": "manual"}
    weird = {"name": "w", "in": "query", "source": ["katana-js"]}  # unhashable: kept, no crash
    discovered = [{"name": "q", "in": "query", "source": s} for s in sorted(DISCOVERY_SOURCES)]
    params = [discovered[0], legacy, "junk", discovered[1], path_id, unknown, weird,
              *discovered[2:]]
    got = config_params(params)
    assert got == [legacy, path_id, unknown, weird]
    assert all(a is b for a, b in zip(got, [legacy, path_id, unknown, weird], strict=True))


@pytest.mark.parametrize("value", [None, {}, "params", ({"name": "id"},), 3])
def test_config_params_non_list_is_empty(value: object) -> None:
    assert config_params(value) == []


def test_config_params_first_item_is_the_configured_key() -> None:
    """The verticals read the 1st configured item: path-id stays first whatever discovery adds."""
    record = merge_params([_p("id", "path", "openapi"), _p("id", "path", "path-id"),
                           _p("a", "query", "url-query"), _p("cmd", "query", "url-query")])
    assert config_params(record) == [_p("id", "path", "path-id")]


# --- template markers ----------------------------------------------------------------------------


@pytest.mark.parametrize("ch", list("{}`<>\"'"))
def test_template_markers(ch: str) -> None:
    assert has_template_markers(f"https://h.example/a{ch}b") is True


def test_no_template_markers() -> None:
    assert has_template_markers("https://h.example/api/x?q=1&b=%7B") is False
    assert has_template_markers("") is False


# --- I340 purity ---------------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add("." * node.level + (node.module or ""))
    return found


@pytest.mark.parametrize("name", ["params.py", "openapi.py"])
def test_pure_module_imports(name: str) -> None:
    found = _imports(RECON / name)
    assert found <= ALLOWED_IMPORTS, found - ALLOWED_IMPORTS
    for mod in found:
        assert not mod.startswith(("bughunter", "anthropic", "openai", ".llm", ".agents")), mod


def test_params_module_imports_exactly() -> None:
    assert _imports(RECON / "params.py") == {"__future__", "re", "collections.abc", "typing",
                                              "urllib.parse"}


@pytest.mark.parametrize("name", ["params.py", "openapi.py"])
def test_gate_literals_absent(name: str) -> None:
    text = (RECON / name).read_text(encoding="utf-8")
    for literal in ("recon" + ".md", "RECON_MD_FILE", "_class" + "_map"):
        assert literal not in text
