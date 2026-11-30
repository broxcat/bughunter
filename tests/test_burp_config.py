"""S3-1 — Burp MCP config schema (PLAN §S3.2): unknown keys at every level, duplicates,
bounds, LITERAL loopback, argv, denylist in ``tools``, ops outside ``ENABLED_OPS``, path
resolution ``--burp-config`` > env > error. No network, nothing built."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from _fake_burp_mcp import (
    B6_ACTIVE_TOOLS,
    BYPASS_NAMES,
    HTTP_CONFIG,
    SHAPE_BYPASS_NAMES,
    STDIO_CONFIG,
    no_network,
    write_config,
)
from bughunter.integrations.burp_mcp import (
    BURP_CONFIG_ENV,
    BurpConfigError,
    BurpLimits,
    ItemFields,
    Paging,
    load_burp_config,
    resolve_burp_config_path,
)
from bughunter.integrations.burp_mcp.config import (
    LIMIT_RANGES,
    PAGING_ARG_NAMES,
    check_loopback_url,
    key_hint,
)

assert no_network  # autouse anti-socket fixture (imported for pytest)

_REPO = Path(__file__).resolve().parent.parent
_EXAMPLE = _REPO / "configs" / "burp_mcp.example.yaml"


def _load(tmp_path: Path, body: str) -> object:
    return load_burp_config(write_config(tmp_path, body))


def _bad(tmp_path: Path, body: str, match: str) -> str:
    with pytest.raises(BurpConfigError, match=match) as info:
        _load(tmp_path, body)
    return str(info.value)


# --------------------------------------------------------------------------- example


def test_example_file_is_the_plan_text_and_loads() -> None:
    plan = (_REPO / "PLAN.md").read_text(encoding="utf-8").splitlines()
    start = plan.index("kind: burp_mcp                # OBLIGATOIRE — discriminant")
    block = plan[start:start + 24]
    assert block[-1].startswith("  call_timeout_s: 60")
    assert _EXAMPLE.read_text(encoding="utf-8").splitlines() == block
    cfg = load_burp_config(_EXAMPLE)
    assert cfg.transport == "http"
    assert cfg.http_url == "http://127.0.0.1:9876/mcp"
    assert cfg.stdio_argv == ("java", "-jar", "/opt/burp/mcp-proxy-all.jar", "--sse-url",
                              "http://127.0.0.1:9876")
    assert dict(cfg.tools) == {"proxy_history": "get_proxy_http_history"}
    assert cfg.paging == Paging() and cfg.item_fields == ItemFields()
    assert cfg.limits == BurpLimits()


def test_minimal_http_and_stdio_configs(tmp_path: Path) -> None:
    http = load_burp_config(write_config(tmp_path, HTTP_CONFIG, "h.yaml"))
    assert (http.transport, http.http_url, http.stdio_argv) == (
        "http", "http://127.0.0.1:9876/mcp", None)
    assert dict(http.tools) == {} and http.limits == BurpLimits()
    stdio = load_burp_config(write_config(tmp_path, STDIO_CONFIG, "s.yaml"))
    assert stdio.transport == "stdio" and stdio.http_url is None
    assert stdio.stdio_argv is not None and stdio.stdio_argv[0] == "java"


def test_no_field_can_hold_a_secret() -> None:
    names: set[str] = set()
    for cls in (BurpLimits, Paging, ItemFields):
        names |= {f.name for f in dataclasses.fields(cls)}
    from bughunter.integrations.burp_mcp import BurpMcpConfig

    names |= {f.name for f in dataclasses.fields(BurpMcpConfig)}
    for word in ("header", "token", "env", "secret", "password", "auth", "cookie", "key"):
        assert not [n for n in names if word in n], word


# --------------------------------------------------------------------------- schema


@pytest.mark.parametrize("extra", [
    "headers: {Authorization: x}\n", "token: abc\n", "env: {A: b}\n", "sse: {}\n",
    "proxy: http://127.0.0.1:8080\n",
])
def test_unknown_top_level_keys_refused(tmp_path: Path, extra: str) -> None:
    _bad(tmp_path, HTTP_CONFIG + extra, "unknown key")


@pytest.mark.parametrize("body", [
    HTTP_CONFIG.replace("  url:", "  headers: {X: y}\n  url:"),
    HTTP_CONFIG + "stdio:\n  argv: [java]\n  env: {JAVA_HOME: /x}\n",
    HTTP_CONFIG + "paging:\n  count_arg: count\n  token: x\n",
    HTTP_CONFIG + "item_fields:\n  url: url\n  body: body\n",
    HTTP_CONFIG + "limits:\n  page_size: 10\n  retries: 3\n",
])
def test_unknown_nested_keys_refused(tmp_path: Path, body: str) -> None:
    _bad(tmp_path, body, "unknown key")


@pytest.mark.parametrize("body", [
    HTTP_CONFIG + "transport: stdio\n",
    HTTP_CONFIG.replace("  url: http://127.0.0.1:9876/mcp\n",
                        "  url: http://127.0.0.1:9876/mcp\n  url: http://127.0.0.1:1/mcp\n"),
    HTTP_CONFIG + "limits:\n  page_size: 10\n  page_size: 20\n",
])
def test_duplicate_keys_refused(tmp_path: Path, body: str) -> None:
    _bad(tmp_path, body, "duplicate key")


@pytest.mark.parametrize(("body", "match"), [
    (HTTP_CONFIG.replace("kind: burp_mcp", "kind: routing"), "'kind'"),
    (HTTP_CONFIG.replace("kind: burp_mcp\n", ""), "'kind'"),
    (HTTP_CONFIG.replace("version: 1", "version: 2"), "'version'"),
    (HTTP_CONFIG.replace("version: 1", "version: '1'"), "'version'"),
    (HTTP_CONFIG.replace("version: 1", "version: true"), "'version'"),
    (HTTP_CONFIG.replace("version: 1", "version: 1.0"), "'version'"),
    (HTTP_CONFIG.replace("transport: http", "transport: sse"), "legacy SSE"),
    (HTTP_CONFIG.replace("transport: http", "transport: stdio"), "requires a 'stdio'"),
    (STDIO_CONFIG.replace("transport: stdio", "transport: http"), "requires an 'http'"),
    ("kind: burp_mcp\nversion: 1\ntransport: http\nhttp: {}\n", "'url' is required"),
    ("kind: burp_mcp\nversion: 1\ntransport: http\nhttp: x\n", "must be a mapping"),
    ("kind: burp_mcp\nversion: 1\ntransport: stdio\nstdio: {}\n", "'argv' is required"),
    ("- a\n- b\n", "must be a YAML mapping"),
    ("", "must be a YAML mapping"),
    ("kind: [unclosed\n", "not valid YAML"),
    (HTTP_CONFIG + "x: !!python/object/apply:os.system ['true']\n", "unsupported YAML"),
])
def test_header_and_sections(tmp_path: Path, body: str, match: str) -> None:
    _bad(tmp_path, body, match)


def test_both_sections_validated_even_if_unused(tmp_path: Path) -> None:
    # The example carries http AND stdio; a present section is always validated.
    _bad(tmp_path, HTTP_CONFIG + "stdio:\n  argv: []\n", "stdio.argv")
    _bad(tmp_path, STDIO_CONFIG + "http:\n  url: http://localhost/mcp\n", "LITERAL loopback")


def test_unreadable_oversized_and_non_utf8_files(tmp_path: Path) -> None:
    with pytest.raises(BurpConfigError, match="cannot read"):
        load_burp_config(tmp_path / "missing.yaml")
    big = tmp_path / "big.yaml"
    big.write_text(HTTP_CONFIG + "#" * (70 * 1024), encoding="utf-8")
    with pytest.raises(BurpConfigError, match="larger than"):
        load_burp_config(big)
    raw = tmp_path / "latin1.yaml"
    raw.write_bytes(HTTP_CONFIG.encode() + b"# \xff\xfe\n")
    with pytest.raises(BurpConfigError, match="not UTF-8"):
        load_burp_config(raw)
    deep = tmp_path / "deep.yaml"
    deep.write_text(HTTP_CONFIG + "tools: " + "[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
    with pytest.raises(BurpConfigError):
        load_burp_config(deep)


# --------------------------------------------------------------------------- limits


@pytest.mark.parametrize("key", sorted(LIMIT_RANGES))
def test_limit_bounds(tmp_path: Path, key: str) -> None:
    lo, hi = LIMIT_RANGES[key]
    for ok in (lo, hi):
        cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG + f"limits:\n  {key}: {ok}\n"))
        assert getattr(cfg.limits, key) == ok
    for bad in (lo - 1, hi + 1, "true", "1.5", "'10'", "null"):
        _bad(tmp_path, HTTP_CONFIG + f"limits:\n  {key}: {bad}\n", f"limits.{key}")


def test_default_limits_are_the_plan_values() -> None:
    assert dataclasses.asdict(BurpLimits()) == {
        "page_size": 50, "max_pages": 100, "max_items": 5000,
        "max_response_bytes": 8388608, "max_item_bytes": 1048576,
        "connect_timeout_s": 5, "call_timeout_s": 60,
    }
    assert dict(LIMIT_RANGES) == {
        "page_size": (1, 200), "max_pages": (1, 1000), "max_items": (1, 50000),
        "max_response_bytes": (65536, 67108864), "max_item_bytes": (4096, 8388608),
        "connect_timeout_s": (1, 60), "call_timeout_s": (5, 600),
    }


# --------------------------------------------------------------------------- loopback URL


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:9876/mcp", "http://127.10.20.30/mcp", "https://127.0.0.1/mcp",
    "http://[::1]:9876/mcp", "http://127.255.255.254:1/", "http://127.0.0.1:9876",
])
def test_literal_loopback_accepted(url: str) -> None:
    assert check_loopback_url(url) == url


@pytest.mark.parametrize("url", [
    "http://localhost:9876/mcp", "http://LOCALHOST/mcp", "http://localhost./mcp",
    "http://127.0.0.1.nip.io/mcp", "http://burp.internal/mcp", "http://10.0.0.1/mcp",
    "http://0.0.0.0:9876/mcp", "http://2130706433/mcp", "http://127.1/mcp",
    "http://0x7f.0.0.1/mcp", "http://127.000.000.001/mcp", "http://[::ffff:127.0.0.1]/mcp",
    "http://[fe80::1%25eth0]/mcp", "http://[::2]/mcp", "http://192.168.1.10:9876/mcp",
    "http://user@127.0.0.1/mcp", "http://u:p@127.0.0.1/mcp", "http://127.0.0.1/mcp?x=1",
    "http://127.0.0.1/mcp#frag", "http://127.0.0.1/mcp?", "ftp://127.0.0.1/mcp",
    "ws://127.0.0.1/mcp", "127.0.0.1:9876/mcp", "http://127.0.0.1:99999/mcp",
    "http://127.0.0.1:0/mcp", "http://127.0.0.1/m cp", "http://127.0.0.1\\@evil/mcp",
    "http://127.0.0.1/%2e%2e/mcp\n", "http://127.0.0.1/é", "", "http:///mcp",
])
def test_non_loopback_or_dns_refused(tmp_path: Path, url: str) -> None:
    with pytest.raises(BurpConfigError):
        check_loopback_url(url)
    body = HTTP_CONFIG.replace("http://127.0.0.1:9876/mcp", json_str(url))
    with pytest.raises(BurpConfigError):
        _load(tmp_path, body)


def json_str(value: str) -> str:
    import json

    return json.dumps(value)


def test_url_error_never_echoes_the_value(tmp_path: Path) -> None:
    secret = "CANARYQUERYSECRET42"
    for url in (f"http://127.0.0.1/mcp?token={secret}",
                f"http://{secret}@127.0.0.1/mcp", f"http://{secret}.example/mcp"):
        msg = _bad(tmp_path, HTTP_CONFIG.replace("http://127.0.0.1:9876/mcp", url), "http.url")
        assert secret not in msg


def test_non_string_url_refused(tmp_path: Path) -> None:
    _bad(tmp_path, HTTP_CONFIG.replace("http://127.0.0.1:9876/mcp", "9876"), "http.url")


# --------------------------------------------------------------------------- argv


@pytest.mark.parametrize(("argv", "match"), [
    ("[]", "non-empty list"),
    ("'java -jar x.jar'", "non-empty list"),
    ("[1, 2]", r"argv\[0\] must be a string"),
    ('["java", "a\\0b"]', "NUL"),
    ('[""]', "must not be empty"),
    ('["  "]', "must not be empty"),
    ("[" + ", ".join(['"a"'] * 65) + "]", "at most 64"),
    ('["' + "a" * 4097 + '"]', "longer than"),
])
def test_argv_rules(tmp_path: Path, argv: str, match: str) -> None:
    body = f"kind: burp_mcp\nversion: 1\ntransport: stdio\nstdio:\n  argv: {argv}\n"
    _bad(tmp_path, body, match)


# --------------------------------------------------------------------------- tools


@pytest.mark.parametrize("name", [*B6_ACTIVE_TOOLS, "output_project_options",
                                  "get_active_editor_contents", "start_scan", "active_scan",
                                  "run_crawl", "delete_item", "import_config"])
def test_denylisted_name_mapped_on_a_read_op_refused(tmp_path: Path, name: str) -> None:
    _bad(tmp_path, HTTP_CONFIG + f"tools:\n  proxy_history: {name}\n", "denylist")


@pytest.mark.parametrize("op", ["scanner_issues", "organizer_items"])
def test_read_op_outside_enabled_ops_refused(tmp_path: Path, op: str) -> None:
    _bad(tmp_path, HTTP_CONFIG + f"tools:\n  {op}: get_{op}\n", "not enabled")


@pytest.mark.parametrize(("entry", "match"), [
    ("sitemap: get_site_map", "unknown operation"),
    ("send: send_http1_request", "unknown operation"),
    ("proxy_history: Get-Proxy", "must match"),
    ("proxy_history: 'get proxy'", "must match"),
    ("proxy_history: 12", "must match"),
    ("proxy_history: " + "a" * 65, "must match"),
])
def test_tool_entries(tmp_path: Path, entry: str, match: str) -> None:
    _bad(tmp_path, HTTP_CONFIG + f"tools:\n  {entry}\n", match)


def test_configured_read_name_kept(tmp_path: Path) -> None:
    cfg = _load(tmp_path, HTTP_CONFIG + "tools:\n  proxy_history: list_proxy_history\n")
    assert dict(cfg.tools) == {"proxy_history": "list_proxy_history"}  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- paging / fields


def test_paging_and_item_fields(tmp_path: Path) -> None:
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG + (
        "paging:\n  count_arg: limit\n  offset_arg: start\n"
        "item_fields:\n  url: target_url\n  method: verb\n")))
    assert cfg.paging == Paging("limit", "start")
    assert cfg.item_fields == ItemFields(url="target_url", request="request",
                                         response="response", method="verb")
    _bad(tmp_path, HTTP_CONFIG + "paging:\n  count_arg: limit\n  offset_arg: limit\n",
         "must differ")
    _bad(tmp_path, HTTP_CONFIG + "paging:\n  count_arg: 'a b'\n", "paging.count_arg")
    _bad(tmp_path, HTTP_CONFIG + "item_fields:\n  url: null\n", "item_fields.url")
    _bad(tmp_path, HTTP_CONFIG + "item_fields:\n  url: request\n", "same item key")
    _bad(tmp_path, HTTP_CONFIG + "item_fields: [url]\n", "must be a mapping")


@pytest.mark.parametrize("name", sorted(PAGING_ARG_NAMES))
def test_paging_names_from_the_frozen_set(tmp_path: Path, name: str) -> None:
    other = "offset" if name != "offset" else "count"
    cfg = _load(tmp_path, HTTP_CONFIG + f"paging:\n  count_arg: {name}\n  offset_arg: {other}\n")
    assert cfg.paging.count_arg == name  # type: ignore[attr-defined]


@pytest.mark.parametrize("name", ["running", "regex", "url", "Count", "count_", "query",
                                  "n", "12", "null", "path", "COUNT"])
def test_paging_names_outside_the_frozen_set_refused(tmp_path: Path, name: str) -> None:
    for key in ("count_arg", "offset_arg"):
        msg = _bad(tmp_path, HTTP_CONFIG + f"paging:\n  {key}: {name}\n", f"paging.{key}")
        assert "must be one of" in msg


def test_paging_frozen_set_is_pinned() -> None:
    assert frozenset(
        {"count", "offset", "limit", "page_size", "page", "start", "cursor"}) == PAGING_ARG_NAMES


# --------------------------------------------------------------------------- positive shape


@pytest.mark.parametrize("name", BYPASS_NAMES)
def test_reviewer_bypass_names_refused_at_config_load(tmp_path: Path, name: str) -> None:
    _bad(tmp_path, HTTP_CONFIG + f"tools:\n  proxy_history: {name}\n", "tools.proxy_history")


@pytest.mark.parametrize("name", ["list_items", "get_items", "get_proxy_items", "history",
                                  "proxy_history", "get_scanner_issues", "get_organizer_items",
                                  "describe_history", "gethistory", "get_history_items",
                                  "fetch_proxy_history_items", "get_proxy_http_history_regex",
                                  "get_history_fuzz", "get_history_and_replay",
                                  "get_proxy_history_history_clear", "get__history",
                                  "get_http_proxy_x_history"])
def test_name_off_the_read_shape_refused_even_if_not_denied(tmp_path: Path, name: str) -> None:
    _bad(tmp_path, HTTP_CONFIG + f"tools:\n  proxy_history: {name}\n", "read-only shape")


@pytest.mark.parametrize("name", ["get_proxy_http_history", "get_history",
                                  "list_proxy_history", "read_http_history", "fetch_web_history",
                                  "get_all_https_history"])
def test_names_of_the_read_shape_accepted(tmp_path: Path, name: str) -> None:
    cfg = _load(tmp_path, HTTP_CONFIG + f"tools:\n  proxy_history: {name}\n")
    assert dict(cfg.tools) == {"proxy_history": name}  # type: ignore[attr-defined]


@pytest.mark.parametrize("name", SHAPE_BYPASS_NAMES)
def test_action_synonyms_refused_at_config_load(tmp_path: Path, name: str) -> None:
    _bad(tmp_path, HTTP_CONFIG + f"tools:\n  proxy_history: {name}\n", "tools.proxy_history")


# --------------------------------------------------------------------------- no echo


SECRET_KEY = "AKIACANARYKEY0123456"


@pytest.mark.parametrize("body", [
    HTTP_CONFIG + f"{SECRET_KEY}: 1\n",
    HTTP_CONFIG + f"limits:\n  {SECRET_KEY}: 1\n",
    HTTP_CONFIG + f"tools:\n  {SECRET_KEY}: get_proxy_http_history\n",
    HTTP_CONFIG + f"x_{SECRET_KEY.lower()}: 1\n",
    HTTP_CONFIG + f"{SECRET_KEY}: 1\n{SECRET_KEY}: 2\n",
    HTTP_CONFIG + "'Bearer abc.def': 1\n",
    HTTP_CONFIG + "1234: 1\n",
])
def test_unknown_or_duplicate_keys_never_echoed(tmp_path: Path, body: str) -> None:
    msg = _bad(tmp_path, body, "<hidden>")
    assert SECRET_KEY not in msg and SECRET_KEY.lower() not in msg and "Bearer" not in msg


def test_unknown_keys_counted_and_plain_words_hinted(tmp_path: Path) -> None:
    msg = _bad(tmp_path, HTTP_CONFIG + "headers: {}\ntoken: x\n", "2 unknown key")
    assert "first: 'headers'" in msg and "allowed:" in msg
    assert key_hint("headers") == "'headers'"
    for hidden in ("Headers", "x" * 25, "tok3n", "a-b", "", 3, None, "sk-live"):
        assert key_hint(hidden) == "<hidden>"


def test_denied_tool_name_not_echoed(tmp_path: Path) -> None:
    msg = _bad(tmp_path, HTTP_CONFIG + "tools:\n  proxy_history: send_http1_request\n",
               "denylist")
    assert "send_http1_request" not in msg


# --------------------------------------------------------------------------- path resolution


def test_path_resolution_order(tmp_path: Path) -> None:
    env = {BURP_CONFIG_ENV: str(tmp_path / "env.yaml")}
    assert resolve_burp_config_path("flag.yaml", env) == Path("flag.yaml")
    assert resolve_burp_config_path(None, env) == tmp_path / "env.yaml"
    for empty_env in ({}, {BURP_CONFIG_ENV: ""}, {BURP_CONFIG_ENV: "  "}):
        with pytest.raises(BurpConfigError, match="no Burp MCP config"):
            resolve_burp_config_path(None, empty_env)
    with pytest.raises(BurpConfigError, match="empty"):
        resolve_burp_config_path("", env)


def test_path_resolution_reads_the_process_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(BURP_CONFIG_ENV, "/somewhere/burp.yaml")
    assert resolve_burp_config_path(None) == Path("/somewhere/burp.yaml")
    monkeypatch.delenv(BURP_CONFIG_ENV)
    with pytest.raises(BurpConfigError, match="no Burp MCP config"):
        resolve_burp_config_path(None)


def test_no_implicit_default_even_if_example_exists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(BURP_CONFIG_ENV, raising=False)
    monkeypatch.chdir(_REPO)  # configs/burp_mcp.example.yaml exists here
    with pytest.raises(BurpConfigError, match="no Burp MCP config"):
        resolve_burp_config_path(None)
