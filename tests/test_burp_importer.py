"""S11-BURP-INGEST core — ledger merge, report record, human-view splice (PLAN §S11.4–§S11.6).

* I351 fusion: a matching ``recon`` record gets a NEW VERSION (same id, same ts, other fields
  intact) with the Burp names merged; ``*_autohunt`` / other sources are never touched; a
  legacy item ``make_param`` refuses is kept verbatim, in front; the LAST match of the fold;
* I352 idempotence: a second import appends nothing (``duplicates``);
* I353 all-or-nothing: a Burp error propagates with nothing persisted, ``isError`` =>
  ``ran=False`` (``NOTE_REFUSED``);
* I354 view: ``splice(render(a, c, P), Q) == render(a, c, Q)``, an absent / irregular /
  section-less view is never created nor written, ``burp n`` only when ``n > 0``.

Hermetic: the shared fake corpus (``tests/_fake_burp_mcp.py``), in-process transport.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from _fake_burp_mcp import (
    CANARIES,
    INGEST_SCOPE,
    READ_TOOL,
    FakeBurpServer,
    ingest_history,
    no_network,
)
from bughunter import config
from bughunter.integrations.burp_mcp import BurpError, BurpMcpConfig
from bughunter.integrations.burp_mcp.client import BurpMcpClient
from bughunter.integrations.burp_mcp.config import BurpLimits
from bughunter.integrations.burp_mcp.importer import (
    MERGE_SOURCES,
    LedgerMerge,
    burp_params,
    merge_entries,
    run_import,
)
from bughunter.integrations.burp_mcp.ingest import DROP_KINDS, BurpEntry
from bughunter.integrations.burp_mcp.report import (
    IMPORTS_FILE,
    NOTE_CONFIG,
    NOTE_NOT_RESOLVED,
    NOTE_REFUSED,
    NOTE_UNAVAILABLE,
    BurpImportReport,
    append_import_record,
)
from bughunter.integrations.burp_mcp.transport import CallableTransport
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator import recon_pipeline as rp
from bughunter.orchestrator.recon_pipeline import (
    refresh_parameters_view,
    render_recon_md,
    splice_parameters_section,
    templated_path,
)
from bughunter.security import ScopeGuard
from bughunter.security.scope import parse_scope

assert no_network  # autouse anti-socket fixture (imported for pytest)

SHOP = "https://shop.example"
ITEMS = f"{SHOP}/api/items"
NOTES = "http://localhost:3000/api/notes/3"


def _p(name: str, where: str, source: str) -> dict[str, str]:
    return {"name": name, "in": where, "source": source}


# --------------------------------------------------------------------------- rig


def _guard(scope: Mapping[str, Any] = INGEST_SCOPE) -> ScopeGuard:
    parsed = parse_scope(json.dumps(scope))
    return ScopeGuard(parsed.assets, config.build_policy(parsed))


def _config(tmp_path: Path, **limits: int) -> BurpMcpConfig:
    return BurpMcpConfig(source=tmp_path / "burp.yaml", transport="http",
                         http_url="http://127.0.0.1:9876/mcp", limits=BurpLimits(**limits))


def _reader(server: FakeBurpServer, cfg: BurpMcpConfig) -> BurpMcpClient:
    client = BurpMcpClient(CallableTransport(server.handle), cfg)
    client.connect()
    return client


def _import(memory: Memory, tmp_path: Path, server: FakeBurpServer | None = None,
            **limits: int) -> BurpImportReport:
    cfg = _config(tmp_path, **limits)
    server = server or FakeBurpServer(history=ingest_history())
    return run_import(_reader(server, cfg), _guard(), memory, config=cfg)


def _entry(method: str, url: str, path: str, params: tuple[Any, ...] = (), *,
           host: str = "shop.example", auth: bool = False, status: int | None = 200,
           content_type: str = "application/json") -> BurpEntry:
    return BurpEntry(method=method, url=url, host=host, path=path, params=params, auth=auth,
                     status=status, content_type=content_type)


def _recon(memory: Memory, method: str, url: str, path: str, params: list[dict[str, Any]],
           *, source: str = "recon", host: str = "shop.example", status: int | None = 200,
           content_type: str = "text/html", notes: str = "") -> Endpoint:
    return memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method=method, url=url, host=host, path=path,
        params=params, auth=False, source=source, status=status, tested_for=["xss"],
        notes=notes, content_type=content_type))


def _lines(memory: Memory) -> list[dict[str, Any]]:
    path = memory.endpoints_path
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _by_key(memory: Memory) -> dict[tuple[str, str], Endpoint]:
    return {(ep.method, ep.url): ep for ep in memory.endpoints()}


EXPECTED = {  # PLAN §S11.8, empty ledger, (url, method) order
    ("GET", NOTES): ([_p("id", "path", "path-id"), _p("lang", "query", "burp")],
                     False, 200, "text/html"),
    ("GET", ITEMS): ([_p("id", "query", "burp"), _p("page", "query", "burp"),
                      _p("sort", "query", "burp")], True, 404, "application/json"),
    ("POST", f"{SHOP}/api/search"): ([_p("filters", "body", "burp"), _p("q", "body", "burp")],
                                     False, 200, "application/json"),
    ("POST", f"{SHOP}/login"): ([_p("email", "form", "burp"), _p("password", "form", "burp")],
                                True, 302, "text/html"),
    ("POST", f"{SHOP}/upload"): ([], False, 201, "text/plain"),
}


# --------------------------------------------------------------------------- burp_params


def test_merge_sources_and_templated_path_alias() -> None:
    assert frozenset({"recon", "burp"}) == MERGE_SOURCES
    for path in ("/api/notes/3", "/a/b", "/", "/x/3f2504e0-4f89-11d3-9a0c-0305e82c3301/y"):
        assert templated_path(path) == rp._templated(path)
    assert templated_path("/api/notes/3") == ("/api/notes/{id}", True)


def test_burp_params_adds_the_recon_path_id_rule() -> None:
    lang = _p("lang", "query", "burp")
    assert burp_params(_entry("GET", NOTES, "/api/notes/3", (lang,))) == [
        _p("id", "path", "path-id"), lang]
    assert burp_params(_entry("GET", f"{SHOP}/api/notes", "/api/notes", (lang,))) == [lang]
    # merged: invalid items dropped, sorted (in, name), deduplicated
    noisy = (_p("b", "query", "burp"), _p("a", "query", "burp"), _p("a", "query", "burp"),
             _p("bad name", "query", "burp"), _p("x", "header", "burp"))
    assert burp_params(_entry("GET", f"{SHOP}/s", "/s", noisy)) == [
        _p("a", "query", "burp"), _p("b", "query", "burp")]


# --------------------------------------------------------------------------- run_import


def test_empty_ledger_imports_the_frozen_corpus(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    report = _import(memory, tmp_path)
    assert report.ran and report.note == ""
    assert (report.fetched, report.imported, report.updated, report.duplicates) == (8, 5, 0, 0)
    assert dict(report.dropped) == {k: {"OUT_OF_SCOPE": 1, "EXCLUDED": 1}.get(k, 0)
                                    for k in DROP_KINDS}
    assert report.truncated is False
    assert report.dropped_origins == (("https://personal-banking.invalid", "OUT_OF_SCOPE"),
                                      ("https://admin.shop.example", "EXCLUDED"))
    lines = _lines(memory)
    assert [(r["method"], r["url"]) for r in lines] == list(EXPECTED)  # (url, method) order
    for rec in lines:
        params, auth, status, ctype = EXPECTED[(rec["method"], rec["url"])]
        assert rec["params"] == params
        assert (rec["auth"], rec["status"], rec["content_type"]) == (auth, status, ctype)
        assert rec["source"] == "burp" and rec["notes"] == "" and rec["tested_for"] == []
        assert rec["ts"] and rec["id"].startswith("ep_")
        assert rec["path"] == urlsplit(rec["url"]).path
    text = memory.endpoints_path.read_text(encoding="utf-8")
    for canary in CANARIES:
        assert canary not in text
    for gone in ("/statements", "/panel", "?", "Cookie", "Authorization", "sid", "token"):
        assert gone not in text


def test_reimport_appends_nothing(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    _import(memory, tmp_path)
    before = memory.endpoints_path.read_bytes()
    again = _import(memory, tmp_path)
    assert again.ran and (again.imported, again.updated, again.duplicates) == (0, 0, 5)
    assert memory.endpoints_path.read_bytes() == before


def test_refused_page_is_not_run_and_persists_nothing(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    server = FakeBurpServer(history=ingest_history(), page_error=True)
    report = _import(memory, tmp_path, server)
    assert report == BurpImportReport.not_run(NOTE_REFUSED)
    assert not memory.endpoints_path.exists()


def test_burp_error_mid_history_propagates_and_persists_nothing(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    seeded = _recon(memory, "GET", f"{ITEMS}?id=1", "/api/items", [_p("id", "query", "url-query")])
    before = memory.endpoints_path.read_bytes()
    server = FakeBurpServer(history=ingest_history(), fail_on_call=2)
    with pytest.raises(BurpError):
        _import(memory, tmp_path, server, page_size=2)
    assert memory.endpoints_path.read_bytes() == before
    assert memory.endpoints() == [seeded]
    assert [c["name"] for c in server.calls] == [READ_TOOL, READ_TOOL]


# --------------------------------------------------------------------------- merge (I351)


def test_i351_recon_record_gets_a_new_version_others_untouched(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    recon = _recon(memory, "GET", f"{ITEMS}?id=1", "/api/items",
                   [_p("id", "query", "url-query")], status=200, content_type="text/html",
                   notes="nuclei:tech(info)")
    auto = _recon(memory, "GET", ITEMS, "/api/items", [_p("id", "query", "url-query")],
                  source="sqli_autohunt")
    other = _recon(memory, "POST", f"{SHOP}/login", "/login", [], source="id_map")
    before = _lines(memory)
    report = _import(memory, tmp_path)
    assert (report.imported, report.updated, report.duplicates) == (4, 1, 0)
    lines = _lines(memory)
    assert lines[:3] == before  # append-only: the old versions stay
    eps = {ep.id: ep for ep in memory.endpoints()}
    new = eps[recon.id]
    assert new.params == [_p("id", "query", "url-query"), _p("page", "query", "burp"),
                          _p("sort", "query", "burp")]
    assert new == replace(recon, params=new.params)  # same id, same ts, other fields intact
    assert eps[auto.id] == auto and eps[other.id] == other  # never candidates
    assert [r["id"] for r in lines].count(auto.id) == 1
    assert [r["id"] for r in lines].count(other.id) == 1
    # the id_map POST /login did not absorb the Burp entry: a separate burp record exists
    burp_login = [ep for ep in eps.values() if ep.source == "burp" and ep.url == f"{SHOP}/login"]
    assert len(burp_login) == 1
    # idempotent on the merged state too
    again = _import(memory, tmp_path)
    assert (again.imported, again.updated, again.duplicates) == (0, 0, 5)


def test_legacy_item_kept_verbatim_in_front(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    legacy = {"name": "id", "in": "path"}
    odd = {"name": "x y", "in": "query", "source": "recon"}  # refused name: kept as is
    seeded = _recon(memory, "GET", NOTES, "/api/notes/3", [legacy, odd],
                    host="localhost")
    report = _import(memory, tmp_path)
    assert (report.imported, report.updated) == (4, 1)
    ep = {e.id: e for e in memory.endpoints()}[seeded.id]
    # the burp path-id item of the same (name, in) as the legacy one is ignored
    assert ep.params == [legacy, odd, _p("lang", "query", "burp")]


def test_recon_source_wins_a_collision_and_equal_params_are_duplicates(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    _recon(memory, "POST", f"{SHOP}/login", "/login",
           [_p("email", "form", "form"), _p("password", "form", "form")])
    _recon(memory, "POST", f"{SHOP}/upload", "/upload", [])
    report = _import(memory, tmp_path)
    assert (report.imported, report.updated, report.duplicates) == (3, 0, 2)
    login = _by_key(memory)[("POST", f"{SHOP}/login")]
    assert login.params == [_p("email", "form", "form"), _p("password", "form", "form")]


def test_last_match_of_the_fold_only(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    first = _recon(memory, "GET", ITEMS, "/api/items", [])
    last = _recon(memory, "get", f"{ITEMS}?zz=1", "/api/items", [])  # same canonical key
    entry = _entry("GET", ITEMS, "/api/items", (_p("id", "query", "burp"),))
    assert merge_entries(memory, [entry]) == LedgerMerge(imported=0, updated=1, duplicates=0)
    eps = {ep.id: ep for ep in memory.endpoints()}
    assert eps[first.id] == first
    assert eps[last.id].params == [_p("id", "query", "burp")]
    assert merge_entries(memory, [entry]) == LedgerMerge(imported=0, updated=0, duplicates=1)


def test_merge_index_is_kept_up_to_date_within_one_call(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ws")
    a = _entry("GET", ITEMS, "/api/items", (_p("a", "query", "burp"),))
    b = _entry("GET", ITEMS, "/api/items", (_p("b", "query", "burp"),))
    assert merge_entries(memory, [a, b]) == LedgerMerge(imported=1, updated=1, duplicates=0)
    (ep,) = memory.endpoints()
    assert ep.source == "burp" and ep.params == [_p("a", "query", "burp"),
                                                 _p("b", "query", "burp")]
    assert merge_entries(memory, []) == LedgerMerge(0, 0, 0)


# --------------------------------------------------------------------------- report


def test_not_run_and_record_shape(tmp_path: Path) -> None:
    for note in (NOTE_CONFIG, NOTE_UNAVAILABLE, NOTE_NOT_RESOLVED, NOTE_REFUSED):
        report = BurpImportReport.not_run(note)
        assert (report.ran, report.note, report.fetched, report.imported, report.updated,
                report.duplicates, report.truncated, report.dropped_origins) == (
            False, note, 0, 0, 0, 0, False, ())
        assert dict(report.dropped) == dict.fromkeys(DROP_KINDS, 0)
    assert IMPORTS_FILE == "imports.jsonl"
    report = BurpImportReport(
        ran=True, note="", fetched=8, imported=5, updated=0, duplicates=0,
        dropped={"EXCLUDED": 1, "OUT_OF_SCOPE": 1}, truncated=True,
        dropped_origins=(("https://personal-banking.invalid", "OUT_OF_SCOPE"),))
    rec = report.to_record("2026-12-12T00:00:00.000Z")
    assert rec == {
        "type": "burp_import", "ts": "2026-12-12T00:00:00.000Z", "ran": True, "note": "",
        "op": "proxy_history", "fetched": 8, "imported": 5, "updated": 0, "duplicates": 0,
        "dropped": {k: 1 if k in ("OUT_OF_SCOPE", "EXCLUDED") else 0 for k in DROP_KINDS},
        "truncated": True,
        "dropped_origins": [{"origin": "https://personal-banking.invalid",
                             "reason": "OUT_OF_SCOPE"}],
    }
    assert list(rec["dropped"]) == list(DROP_KINDS)
    path = tmp_path / "ws" / "burp" / IMPORTS_FILE
    append_import_record(path, report, ts="t1")
    append_import_record(path, BurpImportReport.not_run(NOTE_CONFIG), ts="t2")
    raw = path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in raw] == [
        report.to_record("t1"), BurpImportReport.not_run(NOTE_CONFIG).to_record("t2")]
    assert raw[0] == json.dumps(report.to_record("t1"), ensure_ascii=False, sort_keys=True)


# --------------------------------------------------------------------------- view (I354)

ASSETS: dict[str, object] = {
    "phase0": {"subfinder": ["shop.example"], "httpx": [], "nmap": []},
    "assets": [{"host": "shop.example", "status": 200, "title": "Shop", "tech": ["nginx"],
                "cdn": False, "cluster_id": None, "ports": [443]}],
    "oos_drops": {"katana": 2}, "exclusions": ["admin.shop.example"],
}


def _ep(method: str, url: str, path: str, params: list[dict[str, Any]], *,
        host: str = "shop.example", source: str = "recon") -> Endpoint:
    return Endpoint(id=f"ep_{method}{path}", ts="t", method=method, url=url, host=host,
                    path=path, params=params, source=source)


P_SETS: list[list[Endpoint]] = [
    [],
    [_ep("GET", f"{ITEMS}?id=1", "/api/items", [_p("id", "query", "url-query")])],
    [_ep("GET", ITEMS, "/api/items", [_p("id", "query", "burp"), _p("page", "query", "burp")],
         source="burp"),
     _ep("GET", NOTES, "/api/notes/3", [_p("id", "path", "path-id"), _p("lang", "query", "burp")],
         host="localhost", source="burp")],
    [_ep("GET", f"{SHOP}/p{i}", f"/p{i}", [_p(f"q{i}", "query", "url-query")])
     for i in range(60)],  # > 50 rows: the cap line
]


@pytest.mark.parametrize("candidates", [[], ["shop.example/api/notes/{id}"]])
@pytest.mark.parametrize("p_index", range(len(P_SETS)))
@pytest.mark.parametrize("q_index", range(len(P_SETS)))
def test_splice_property(candidates: list[str], p_index: int, q_index: int) -> None:
    for assets in (ASSETS, {}):
        before = render_recon_md(assets, candidates, P_SETS[p_index])
        after = render_recon_md(assets, candidates, P_SETS[q_index])
        assert splice_parameters_section(before, P_SETS[q_index]) == after


def test_splice_without_section_and_as_last_section() -> None:
    assert splice_parameters_section("# Recon\n\n## Candidates\n- none\n", []) is None
    assert splice_parameters_section("", []) is None
    assert splice_parameters_section("x ## Parameters\n", []) is None  # a whole line only
    text = "# Recon\n\n## Parameters\n- old\n- older\n"  # last section: up to the end
    out = splice_parameters_section(text, P_SETS[1])
    assert out == ("# Recon\n\n## Parameters\n"
                   "- by source: katana-js 0, form 0, url-query 1, path-id 0, openapi 0\n"
                   "- GET shop.example/api/items: id (query, url-query)\n")
    keep = "head\n\n## Parameters\n- old\n\n## Next\n- kept | as is\n\ntail"
    assert splice_parameters_section(keep, []) == (
        "head\n\n## Parameters\n"
        "- by source: katana-js 0, form 0, url-query 0, path-id 0, openapi 0\n\n"
        "## Next\n- kept | as is\n\ntail")


def test_by_source_lists_burp_only_when_counted() -> None:
    def by_source(eps: list[Endpoint]) -> str:
        return next(line for line in render_recon_md({}, [], eps).splitlines()
                    if line.startswith("- by source:"))

    assert by_source([]) == "- by source: katana-js 0, form 0, url-query 0, path-id 0, openapi 0"
    assert by_source(P_SETS[1]) == (
        "- by source: katana-js 0, form 0, url-query 1, path-id 0, openapi 0")
    assert by_source(P_SETS[2]) == (
        "- by source: katana-js 0, form 0, url-query 0, path-id 1, openapi 0, burp 3")
    # a recon provenance wins a (name, in) collision over burp, per (host, path, method)
    both = [*P_SETS[1], _ep("GET", ITEMS, "/api/items", [_p("id", "query", "burp")],
                            source="burp")]
    assert by_source(both).endswith("url-query 1, path-id 0, openapi 0")
    assert "_MD_OPTIONAL_SOURCES" in vars(rp) and frozenset(
        {"burp", "js-extract"}) == rp._MD_OPTIONAL_SOURCES


def test_refresh_parameters_view(tmp_path: Path) -> None:
    views = tmp_path / "ws"
    views.mkdir()
    view = views / rp.RECON_MD_FILE
    # absent => False, nothing created
    assert refresh_parameters_view(views, P_SETS[2]) is False
    assert sorted(views.iterdir()) == []
    assert refresh_parameters_view(tmp_path / "missing", P_SETS[2]) is False
    assert not (tmp_path / "missing").exists()
    # a regular view: spliced, atomically, and True
    view.write_text(render_recon_md(ASSETS, ["c"], P_SETS[1]), encoding="utf-8")
    assert refresh_parameters_view(views, P_SETS[2]) is True
    assert view.read_text(encoding="utf-8") == render_recon_md(ASSETS, ["c"], P_SETS[2])
    assert sorted(p.name for p in views.iterdir()) == [rp.RECON_MD_FILE]  # no temp left
    # already current => True, the bytes unchanged
    stamp = view.stat().st_mtime_ns
    assert refresh_parameters_view(views, P_SETS[2]) is True
    assert view.stat().st_mtime_ns == stamp
    # no section / not UTF-8 => False, untouched
    view.write_text("# hand-written\n", encoding="utf-8")
    assert refresh_parameters_view(views, P_SETS[2]) is False
    assert view.read_text(encoding="utf-8") == "# hand-written\n"
    view.write_bytes(b"## Parameters\n\xff\n")
    assert refresh_parameters_view(views, P_SETS[2]) is False
    assert view.read_bytes() == b"## Parameters\n\xff\n"


def test_refresh_never_follows_a_symlink(tmp_path: Path) -> None:
    views = tmp_path / "ws"
    views.mkdir()
    outside = tmp_path / "outside.md"
    original = render_recon_md({}, [], [])
    outside.write_text(original, encoding="utf-8")
    os.symlink(outside, views / rp.RECON_MD_FILE)
    assert refresh_parameters_view(views, P_SETS[2]) is False
    assert outside.read_text(encoding="utf-8") == original
    (views / rp.RECON_MD_FILE).unlink()
    (views / rp.RECON_MD_FILE).mkdir()  # a directory is not a regular file either
    assert refresh_parameters_view(views, P_SETS[2]) is False
