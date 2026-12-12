"""S11-BURP-INGEST — ``bughunter burp import <target> [--burp-config <f>]`` (PLAN §S11.5).

End to end through ``cli.main`` on the frozen fake history (``ingest_history()`` H0–H7), the
Burp client built ONLY through ``cli._burp_client_factory`` (spied), ``chdir(tmp_path)``:

* I347/I349 in -> GET query, POST form, POST JSON body; H3 (out of scope) and H5 (excluded)
  counted, absent from ``endpoints.jsonl``, the human view and stdout;
* I350 no value, canary, Cookie/Authorization name or value anywhere; ``imports.jsonl``
  carries the out-of-scope ORIGIN only (never its path);
* I351/I352 merge with a recon record, idempotent re-import, two fresh runs identical;
* I353 Burp unavailable / refused / unresolved / config invalid => exit 2, nothing in
  ``endpoints.jsonl``, a ``ran:false`` record; scope.json absent => exit 2, NOTHING written;
* I354 the ``## Parameters`` section spliced, an absent view never created;
* I355 read-only, zero model: scope files intact, no card / provider / ``HttpClient``, only
  ``proxy_history`` tools/calls.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from _fake_burp_mcp import (
    ALL_TOOLS,
    CANARIES,
    CANARY_BEARER,
    CANARY_COOKIE,
    CANARY_PASSWORD,
    HTTP_CONFIG,
    INGEST_SCOPE,
    INJECTION,
    OUT_OF_SCOPE_HOST,
    READ_TOOL,
    FakeBurpServer,
    ingest_history,
    no_network,
    write_config,
)
from bughunter import cli, config
from bughunter.integrations.burp_mcp import BURP_CONFIG_ENV, BurpMcpConfig
from bughunter.integrations.burp_mcp.client import BurpMcpClient
from bughunter.integrations.burp_mcp.report import (
    NOTE_CONFIG,
    NOTE_NOT_RESOLVED,
    NOTE_REFUSED,
    NOTE_UNAVAILABLE,
)
from bughunter.integrations.burp_mcp.transport import CallableTransport
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.recon_pipeline import render_recon_md

assert no_network  # autouse anti-socket fixture (imported for pytest)

TARGET = "shop"
SHOP = "https://shop.example"
ITEMS = f"{SHOP}/api/items"
NOTES = "http://localhost:3000/api/notes/3"
DROP_ZERO = {"OUT_OF_SCOPE": 0, "EXCLUDED": 0, "BAD_URL": 0, "BAD_METHOD": 0, "NO_SCHEME": 0,
             "SECRET_IN_URL": 0, "OVERSIZE": 0, "UNPARSEABLE": 0}
FIRST_RUN_STDOUT = (
    "burp import: fetched=8 imported=5 updated=0 duplicates=0 truncated=no\n"
    "dropped: OUT_OF_SCOPE=1, EXCLUDED=1\n"
    f"next: bughunter notebook {TARGET}\n"
)
ORIGINS = [{"origin": f"https://{OUT_OF_SCOPE_HOST}", "reason": "OUT_OF_SCOPE"},
           {"origin": "https://admin.shop.example", "reason": "EXCLUDED"}]
# Values and header names of the corpus that must never be persisted nor printed.
NEVER = (*CANARIES, "Cookie", "cookie", "Authorization", "authorization", "Bearer", "sid=",
         "a%40b.example", "a@b.example", "sort=asc", "lang=fr", "id=7", "id=8", "page=2",
         "/statements", "/panel", "token", "<p>", "multipart", "hello", "stored")


def _p(name: str, where: str, source: str) -> dict[str, str]:
    return {"name": name, "in": where, "source": source}


EXPECTED = [  # PLAN §S11.8, (url, method) order: (method, url, params, auth, status, ctype)
    ("GET", NOTES, [_p("id", "path", "path-id"), _p("lang", "query", "burp")], False, 200,
     "text/html"),
    ("GET", ITEMS, [_p("id", "query", "burp"), _p("page", "query", "burp"),
                    _p("sort", "query", "burp")], True, 404, "application/json"),
    ("POST", f"{SHOP}/api/search", [_p("filters", "body", "burp"), _p("q", "body", "burp")],
     False, 200, "application/json"),
    ("POST", f"{SHOP}/login", [_p("email", "form", "burp"), _p("password", "form", "burp")],
     True, 302, "text/html"),
    ("POST", f"{SHOP}/upload", [], False, 201, "text/plain"),
]


class World:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                 name: str = "w") -> None:
        self.tmp = tmp_path / name
        self.tmp.mkdir()
        self.monkeypatch = monkeypatch
        self.state = self.tmp / "state"
        monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(self.state))
        monkeypatch.delenv(BURP_CONFIG_ENV, raising=False)
        monkeypatch.chdir(self.tmp)  # no .env of the checkout
        self.config = write_config(self.tmp, HTTP_CONFIG)
        self.server = FakeBurpServer(history=ingest_history())
        self.built: list[BurpMcpConfig] = []
        self.user_agents: list[str] = []
        self.spy(lambda cfg: BurpMcpClient(CallableTransport(self.server.handle), cfg))
        self._no_model_no_http()

    def spy(self, make: Callable[[BurpMcpConfig], BurpMcpClient]) -> None:
        def factory(cfg: BurpMcpConfig, *, user_agent: str) -> BurpMcpClient:
            self.built.append(cfg)
            self.user_agents.append(user_agent)
            return make(cfg)

        self.monkeypatch.setattr(cli, "_burp_client_factory", factory)

    def _no_model_no_http(self) -> None:
        def boom(*_a: object, **_k: object) -> None:
            raise AssertionError("burp import built a model card, provider or HttpClient")

        for name in ("HttpClient", "load_model_card", "_require_model", "_optional_model",
                     "_build_deps", "_command_card"):
            self.monkeypatch.setattr(cli, name, boom)

    @property
    def ws(self) -> Path:
        return config.target_dir(TARGET)

    def scope(self, data: dict[str, Any] | None = None) -> None:
        self.ws.mkdir(parents=True, exist_ok=True)
        config.scope_path(TARGET).write_text(json.dumps(data or INGEST_SCOPE),
                                             encoding="utf-8")

    def config_text(self, body: str) -> None:
        self.config.write_text(body, encoding="utf-8")

    def endpoints(self) -> list[dict[str, Any]]:
        path = self.ws / "endpoints.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def imports(self) -> list[dict[str, Any]]:
        path = self.ws / "burp" / "imports.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def files(self) -> dict[str, bytes]:
        return {p.relative_to(self.tmp).as_posix(): p.read_bytes()
                for p in sorted(self.tmp.rglob("*")) if p.is_file()}


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    w = World(tmp_path, monkeypatch)
    w.scope()
    return w


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def _import(world: World, capsys: pytest.CaptureFixture[str],
            *extra: str) -> tuple[int, str, str]:
    return _run(["burp", "import", TARGET, "--burp-config", str(world.config), *extra], capsys)


def _clean(*texts: str, allow_oos_host: bool = False) -> None:
    for text in texts:
        for needle in NEVER:
            if allow_oos_host and needle == OUT_OF_SCOPE_HOST:
                continue
            assert needle not in text, needle


def _norm(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in r.items() if k not in ("id", "ts")} for r in records]


# --------------------------------------------------------------------------- happy path


def test_import_the_frozen_corpus(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    scope_before = world.files()
    code, out, err = _import(world, capsys)
    assert code == 0, err
    assert err == ""
    assert out == FIRST_RUN_STDOUT
    recs = world.endpoints()
    assert [(r["method"], r["url"], r["params"], r["auth"], r["status"], r["content_type"])
            for r in recs] == EXPECTED
    by_url = {(r["method"], r["url"]): r for r in recs}
    # the three locations of the gate: GET query, POST form, POST JSON body (first level)
    assert {p["in"] for p in by_url[("GET", ITEMS)]["params"]} == {"query"}
    assert {p["in"] for p in by_url[("POST", f"{SHOP}/login")]["params"]} == {"form"}
    assert by_url[("POST", f"{SHOP}/api/search")]["params"] == [
        _p("filters", "body", "burp"), _p("q", "body", "burp")]  # never the nested "deep"
    for rec in recs:
        assert rec["source"] == "burp" and rec["notes"] == "" and rec["tested_for"] == []
        assert "?" not in rec["url"] and rec["host"] in ("shop.example", "localhost")
        names = {p["name"].lower() for p in rec["params"]}
        assert not names & {"sid", "authorization", "cookie", "token"}
    (record,) = world.imports()
    assert record["ts"]
    assert {k: v for k, v in record.items() if k != "ts"} == {
        "type": "burp_import", "ran": True, "note": "", "op": "proxy_history", "fetched": 8,
        "imported": 5, "updated": 0, "duplicates": 0,
        "dropped": {**DROP_ZERO, "OUT_OF_SCOPE": 1, "EXCLUDED": 1}, "truncated": False,
        "dropped_origins": ORIGINS,
    }
    # I355: scope.json untouched, nothing but the ledger and the import record written
    after = world.files()
    assert {k: v for k, v in after.items() if k in scope_before} == scope_before
    ws = world.ws.relative_to(world.tmp).as_posix()
    assert sorted(set(after) - set(scope_before)) == [
        f"{ws}/.ledger.lock", f"{ws}/burp/.ledger.lock", f"{ws}/burp/imports.jsonl",
        f"{ws}/endpoints.jsonl"]
    assert not (world.ws / "leads.json").exists()  # hyp. 609: notebook regenerates it
    assert not (world.ws / "raw").exists()  # no write_raw
    # I350: no value, canary, header name/value — the out-of-scope host in the record only
    _clean(out, err, (world.ws / "endpoints.jsonl").read_text(encoding="utf-8"))
    imports_text = (world.ws / "burp" / "imports.jsonl").read_text(encoding="utf-8")
    _clean(imports_text, allow_oos_host=True)
    assert OUT_OF_SCOPE_HOST not in out + err
    # I355: read-only protocol, every tools/call is the proxy-history read
    assert set(world.server.methods()) <= {"initialize", "notifications/initialized",
                                           "tools/list", "tools/call"}
    assert world.server.calls and all(c["name"] == READ_TOOL for c in world.server.calls)
    assert len(world.built) == 1 and world.built[0].source == world.config


def test_scope_user_agent_reaches_the_factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    world = World(tmp_path, monkeypatch)
    world.scope({**INGEST_SCOPE, "user_agent": "acme-bbp/1.0 (researcher)"})
    assert _import(world, capsys)[0] == 0
    assert world.user_agents == ["acme-bbp/1.0 (researcher)"]


def test_env_config_is_used(world: World, capsys: pytest.CaptureFixture[str],
                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(BURP_CONFIG_ENV, str(world.config))
    code, out, _ = _run(["burp", "import", TARGET], capsys)
    assert code == 0 and out == FIRST_RUN_STDOUT


# --------------------------------------------------------------------------- determinism


def test_reimport_appends_nothing(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.ws.joinpath("recon.md").write_text(render_recon_md({}, [], []), encoding="utf-8")
    assert _import(world, capsys)[0] == 0
    ledger = (world.ws / "endpoints.jsonl").read_bytes()
    view = (world.ws / "recon.md").read_bytes()
    code, out, err = _import(world, capsys)
    assert code == 0, err
    assert out == ("burp import: fetched=8 imported=0 updated=0 duplicates=5 truncated=no\n"
                   "dropped: OUT_OF_SCOPE=1, EXCLUDED=1\n"
                   f"next: bughunter notebook {TARGET}\n")
    assert (world.ws / "endpoints.jsonl").read_bytes() == ledger
    assert (world.ws / "recon.md").read_bytes() == view
    first, second = world.imports()
    assert (second["imported"], second["updated"], second["duplicates"]) == (0, 0, 5)
    assert _norm([first])[0] | {"imported": 0, "duplicates": 5} == _norm([second])[0]


def test_two_fresh_workspaces_are_identical(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    runs: list[tuple[list[dict[str, Any]], list[dict[str, Any]], str, bytes]] = []
    for name in ("a", "b"):
        world = World(tmp_path, monkeypatch, name)
        world.scope()
        world.ws.joinpath("recon.md").write_text(render_recon_md({}, [], []), encoding="utf-8")
        code, out, _ = _import(world, capsys)
        assert code == 0
        runs.append((world.endpoints(), world.imports(), out,
                     (world.ws / "recon.md").read_bytes()))
    (ep_a, imp_a, out_a, md_a), (ep_b, imp_b, out_b, md_b) = runs
    assert _norm(ep_a) == _norm(ep_b) and _norm(imp_a) == _norm(imp_b)
    assert out_a == out_b and md_a == md_b
    assert [r["id"] for r in ep_a] != [r["id"] for r in ep_b]  # ids differ, nothing else


# --------------------------------------------------------------------------- merge (I351)


def test_merge_with_an_existing_recon_record(world: World,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    memory = Memory(world.ws)

    def add(method: str, url: str, path: str, params: list[dict[str, Any]],
            source: str) -> Endpoint:
        return memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method=method, url=url, host="shop.example",
            path=path, params=params, auth=False, source=source, status=200,
            content_type="text/html", tested_for=["sqli"], notes="seed"))

    recon = add("GET", f"{ITEMS}?id=1", "/api/items", [_p("id", "query", "url-query")], "recon")
    auto = add("GET", ITEMS, "/api/items", [_p("id", "query", "url-query")], "sqli_autohunt")
    idmap = add("GET", ITEMS, "/api/items", [], "id_map")
    before = world.endpoints()
    code, out, err = _import(world, capsys)
    assert code == 0, err
    assert out.splitlines()[0] == (
        "burp import: fetched=8 imported=4 updated=1 duplicates=0 truncated=no")
    after = world.endpoints()
    assert after[:3] == before  # append-only
    new_version = [r for r in after[3:] if r["id"] == recon.id]
    assert len(new_version) == 1
    assert new_version[0] == {**before[0], "params": [
        _p("id", "query", "url-query"), _p("page", "query", "burp"), _p("sort", "query", "burp")]}
    assert [r["id"] for r in after].count(auto.id) == 1  # never a candidate, never touched
    assert [r["id"] for r in after].count(idmap.id) == 1
    folded = {ep.id: ep for ep in memory.endpoints()}
    assert folded[auto.id] == auto and folded[idmap.id] == idmap
    assert world.imports()[0]["updated"] == 1


# --------------------------------------------------------------------------- the human view


def test_parameters_section_is_spliced(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    view = world.ws / "recon.md"
    view.write_text(render_recon_md({}, [], []), encoding="utf-8")
    assert _import(world, capsys)[0] == 0
    text = view.read_text(encoding="utf-8")
    eps = [ep for ep in Memory(world.ws).endpoints() if ep.source in ("recon", "burp")]
    assert text == render_recon_md({}, [], eps)
    section = text.split("## Parameters\n", 1)[1].split("\n\n", 1)[0].splitlines()
    assert section == [
        "- by source: katana-js 0, form 0, url-query 0, path-id 1, openapi 0, burp 8",
        "- GET localhost/api/notes/3: id (path, path-id); lang (query, burp)",
        "- GET shop.example/api/items: id (query, burp); page (query, burp); sort (query, burp)",
        "- POST shop.example/api/search: filters (body, burp); q (body, burp)",
        "- POST shop.example/login: email (form, burp); password (form, burp)",
    ]
    _clean(text)
    assert OUT_OF_SCOPE_HOST not in text and "admin.shop.example" not in text


def test_absent_view_is_never_created(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    assert _import(world, capsys)[0] == 0
    assert not (world.ws / "recon.md").exists()
    assert not (world.ws / "assets.json").exists()


def test_view_refresh_failure_is_a_note(world: World, capsys: pytest.CaptureFixture[str],
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_a: object, **_k: object) -> bool:
        raise PermissionError("read-only")

    monkeypatch.setattr(cli, "refresh_parameters_view", broken)
    code, out, err = _import(world, capsys)
    assert code == 0 and out == FIRST_RUN_STDOUT
    assert err == "note: parameters view not refreshed (PermissionError)\n"


# --------------------------------------------------------------------------- failures (I353)


def _assert_not_run(world: World, code: int, out: str, err: str, note: str,
                    ledger: bytes | None = None) -> None:
    assert code == 2
    assert out == ""
    assert err.startswith(f"error: burp import: {note}") and err.count("\n") == 1
    assert "Traceback" not in err
    _clean(err)
    path = world.ws / "endpoints.jsonl"
    assert (path.read_bytes() if path.exists() else None) == ledger
    (record,) = world.imports()
    assert {k: v for k, v in record.items() if k != "ts"} == {
        "type": "burp_import", "ran": False, "note": note, "op": "proxy_history", "fetched": 0,
        "imported": 0, "updated": 0, "duplicates": 0, "dropped": DROP_ZERO, "truncated": False,
        "dropped_origins": []}


def test_burp_failure_mid_history_writes_nothing(world: World,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    world.config_text(HTTP_CONFIG + "limits:\n  page_size: 2\n")
    world.server.fail_on_call = 2
    memory = Memory(world.ws)
    memory.add_endpoint(Endpoint(id=memory.new_id("ep"), ts="", method="GET",
                                 url=f"{ITEMS}?id=1", host="shop.example", path="/api/items",
                                 params=[_p("id", "query", "url-query")], source="recon"))
    ledger = (world.ws / "endpoints.jsonl").read_bytes()
    code, out, err = _import(world, capsys)
    _assert_not_run(world, code, out, err, NOTE_UNAVAILABLE, ledger)
    assert len(world.server.calls) == 2


def test_unreachable_burp(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.server.error_for.add("initialize")
    code, out, err = _import(world, capsys)
    _assert_not_run(world, code, out, err, NOTE_UNAVAILABLE)
    assert world.server.calls == []


def test_refused_read(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.server.page_error = True
    code, out, err = _import(world, capsys)
    _assert_not_run(world, code, out, err, NOTE_REFUSED)


def test_proxy_history_not_resolved(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.server.tools = [n for n in ALL_TOOLS if n != READ_TOOL]
    code, out, err = _import(world, capsys)
    _assert_not_run(world, code, out, err, NOTE_NOT_RESOLVED)
    assert world.server.calls == []  # never a tools/call


@pytest.mark.parametrize("body", [None, "kind: burp_mcp\nversion: 1\ntransport: carrier\n",
                                  "kind: burp_mcp\nversion: 1\ntransport: http\nheaders: x\n"])
def test_config_absent_or_invalid(world: World, capsys: pytest.CaptureFixture[str],
                                  body: str | None) -> None:
    if body is None:
        code, out, err = _run(["burp", "import", TARGET], capsys)  # no flag, no env
    else:
        world.config_text(body)
        code, out, err = _import(world, capsys)
    _assert_not_run(world, code, out, err, NOTE_CONFIG)
    assert world.built == []


def test_scope_absent_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    world = World(tmp_path, monkeypatch)
    before = world.files()
    code, out, err = _import(world, capsys)
    assert code == 2 and out == ""
    assert err == (f"error: burp import: no scope.json for '{TARGET}'; create it first "
                   f"(e.g. bughunter recon {TARGET})\n")
    assert world.files() == before and not world.state.exists()
    assert world.built == []


@pytest.mark.parametrize("content", ["{not json", json.dumps({"assets": ["*"]}),
                                     json.dumps({"assets": [], "user_agent": 3})])
def test_scope_invalid_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str], content: str) -> None:
    world = World(tmp_path, monkeypatch)
    world.ws.mkdir(parents=True)
    config.scope_path(TARGET).write_text(content, encoding="utf-8")
    before = world.files()
    code, out, err = _import(world, capsys)
    assert code == 2 and out == "" and err.startswith("error: burp import: invalid scope.json")
    assert world.files() == before and world.built == []


def test_scope_symlink_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                  capsys: pytest.CaptureFixture[str]) -> None:
    world = World(tmp_path, monkeypatch)
    real = world.tmp / "elsewhere.json"
    real.write_text(json.dumps(INGEST_SCOPE), encoding="utf-8")
    world.ws.mkdir(parents=True)
    config.scope_path(TARGET).symlink_to(real)
    code, _, err = _import(world, capsys)
    assert code == 2 and "no scope.json" in err
    assert world.imports() == [] and world.built == []


# --------------------------------------------------------------------------- counters


def test_truncated_and_no_scheme_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    world = World(tmp_path, monkeypatch)
    # no URL asset for localhost: H4 (origin-form) cannot get a scheme => NO_SCHEME
    world.scope({"assets": ["shop.example", "*.shop.example", "localhost"],
                 "exclusions": ["admin.shop.example"]})
    world.config_text(HTTP_CONFIG + "limits:\n  page_size: 2\n  max_pages: 3\n")
    code, out, err = _import(world, capsys)
    assert code == 0, err
    assert out == (
        "burp import: fetched=6 imported=3 updated=0 duplicates=0 truncated=yes\n"
        "dropped: OUT_OF_SCOPE=1, EXCLUDED=1, NO_SCHEME=1\n"
        "hint: add a URL asset scheme://host[:port] to scope.json so origin-form items "
        "resolve\n"
        f"next: bughunter notebook {TARGET}\n")
    (record,) = world.imports()
    assert record["truncated"] is True and record["fetched"] == 6
    assert record["dropped"]["NO_SCHEME"] == 1
    _clean(out, err)


def test_zero_imported_is_still_exit_0(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.server.history = []
    code, out, err = _import(world, capsys)
    assert code == 0, err
    assert out == ("burp import: fetched=0 imported=0 updated=0 duplicates=0 truncated=no\n"
                   "dropped: none\n"
                   f"next: bughunter notebook {TARGET}\n")
    assert world.endpoints() == [] and world.imports()[0]["ran"] is True


# --------------------------------------------------------------------------- argparse


@pytest.mark.parametrize("argv", [
    ["recon", "t.example", "--burp"],
    ["hunt", "t.example", "--burp"],
    ["burp", "import"],  # the target is required
    ["burp", "import", TARGET, "--item-shape"],
    ["--burp-config", "f.yaml", "burp", "import", TARGET],  # never a global flag
])
def test_argparse_refusals(world: World, argv: list[str],
                           capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(argv)
    assert info.value.code == 2
    assert world.built == [] and world.imports() == []


def test_help_mentions_no_view_file_name() -> None:
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if a.dest == "command")
    burp = sub.choices["burp"]  # type: ignore[attr-defined]
    burp_sub = next(a for a in burp._actions if a.dest == "burp_command")
    text = burp_sub.choices["import"].format_help()  # type: ignore[attr-defined]
    assert "--burp-config" in text and re.search(r"recon\.md", text) is None


def test_no_secret_header_value_from_the_corpus_reaches_anything(
        world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.ws.joinpath("recon.md").write_text(render_recon_md({}, [], []), encoding="utf-8")
    code, out, err = _import(world, capsys)
    assert code == 0
    blob = "\n".join(p.read_text(encoding="utf-8") for p in sorted(world.ws.rglob("*"))
                     if p.is_file() and p.name not in ("scope.json", ".ledger.lock"))
    for value in (CANARY_COOKIE, CANARY_BEARER, CANARY_PASSWORD, INJECTION):
        assert value not in blob + out + err
