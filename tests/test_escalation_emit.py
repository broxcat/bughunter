"""S18-ESCALATION-REGISTRY — the ONE emitter and its wiring (PLAN §S18.5–§S18.6; I599 scope
emitter, I600 additive emission, I601 no detector).

The hosts of the candidate leads ``route_leads`` drops as out of scope (minus the explicit
exclusions of ``scope.json``) become ``SCOPE_AMBIGUOUS_ASSET`` records, emitted by
``bughunter notebook`` (``cmd_notebook``) only; the leads stay dropped exactly as before and
every existing output / exit code is unchanged. Hermetic: the demo notebook fixture is copied
per test under ``tmp_path`` (``chdir`` + isolated HOME / XDG, as ``test_notebook_leads.py``);
synthetic ``*.example`` data, no network.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import math
import os
import shutil
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bughunter import cli
from bughunter.escalation import emit as emit_mod
from bughunter.escalation import store as store_mod
from bughunter.escalation.emit import (
    MAX_SCOPE_RECORDS,
    ScopeEmit,
    emit_notebook_escalations,
    emit_scope_ambiguous,
    scope_ambiguous_records,
)
from bughunter.escalation.record import (
    PendingBehavior,
    ReasonCode,
    State,
    Subject,
    Trigger,
    TriggerSource,
    to_json_dict,
)
from bughunter.escalation.store import ESCALATIONS_FILE, StoreError
from bughunter.memory import Endpoint
from bughunter.memory.durable import LEDGER_LOCK_NAME
from bughunter.notebook import NotebookResult, write_notebook
from bughunter.notebook.leads import (
    LeadsReport,
    leads_json,
    load_table,
    render_leads_block,
    route_leads,
)
from bughunter.security.scope import Scope, parse_scope

_REPO = Path(__file__).resolve().parents[1]
SRC = _REPO / "src" / "bughunter"
ESC_DIR = SRC / "escalation"
FIXTURE = _REPO / "tests" / "fixtures" / "notebook_ws" / "demo.example"
HUNT_ROOT = SRC / "skills" / "hunt"
VULN = SRC / "skills" / "vuln"
TDIR = "bughunter_demo.example"
DRAFT = "findings/fd_1a2b3c4d5e6f708192a3b4c5.md"
FIXED_NOW = 1797328800.123
FIXED_TS = "2026-12-15T10:00:00.123Z"
ASK_SCOPE = "Trancher le scope : IN_SCOPE (ajouter à scope.json) ou OUT_OF_SCOPE"
OTHER_ID = "esc_6d9ac33e5f3d840344369ce5"  # record_id("scope?:demo.example:other.example")
NOTE_FAIL = ("note: escalations: not recorded ({}); no existing escalations.jsonl line "
             "rewritten\n")
DEMO_OUT = f"hunt.md: created\nleads.json: created\n{DRAFT}: created\n"
# The drops of test_i284_out_of_scope_and_excluded_targets_are_dropped: other.example is
# ambiguous; legacy.demo.example is explicitly excluded by the demo scope.json.
DROPS = [("https://other.example/api/x", "other.example"),
         ("https://legacy.demo.example/api/x", "legacy.demo.example"),
         ("https://LEGACY.demo.example/x?url=1", "legacy.demo.example")]


# --- helpers ---------------------------------------------------------------------------------

def _copy_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))  # absent: embedded skills
    monkeypatch.chdir(tmp_path)
    tdir = tmp_path / "workspaces" / TDIR
    shutil.copytree(FIXTURE, tdir)
    return tdir


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return _copy_fixture(tmp_path, monkeypatch)


def append_endpoints(tdir: Path, drops: Iterable[tuple[str, str]]) -> None:
    with (tdir / "endpoints.jsonl").open("a", encoding="utf-8") as fh:
        for i, (url, host) in enumerate(drops):
            path = urlsplit(url).path or "/"
            fh.write(json.dumps({"id": f"ep_oos{i}", "ts": "", "method": "GET", "url": url,
                                 "host": host, "path": path}) + "\n")


def add_drops(tdir: Path) -> None:
    append_endpoints(tdir, DROPS)
    doc = json.loads((tdir / "assets.json").read_text(encoding="utf-8"))
    doc["assets"].append({"host": "legacy.demo.example", "tech": ["MongoDB"]})
    (tdir / "assets.json").write_text(json.dumps(doc), encoding="utf-8")


def cli_run(capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = cli.main(["notebook", "demo.example"])
    out = capsys.readouterr()
    return code, out.out, out.err


def fixed_clock(monkeypatch: pytest.MonkeyPatch, now: float = FIXED_NOW) -> list[float]:
    """Inject a fixed clock into the emitter ``cmd_notebook`` calls; returns the call log."""
    calls: list[float] = []

    def clock() -> float:
        calls.append(now)
        return now

    def wrapper(target_dir: Path, target: str, **kw: Any) -> ScopeEmit | None:
        # S18-C (§S18C.9): the imported REFERENCE, never the module attribute (a 2nd
        # fixed_clock in the same test would otherwise stack two ``now``).
        return emit_notebook_escalations(target_dir, target, **kw, now=clock)  # the real one

    monkeypatch.setattr(emit_mod, "emit_notebook_escalations", wrapper)
    return calls


def counting_clock(now: float = FIXED_NOW) -> tuple[Callable[[], float], list[float]]:
    calls: list[float] = []

    def clock() -> float:
        calls.append(now)
        return now
    return clock, calls


def scope_doc(host: str, *, target: str = "demo.example", ts: str = FIXED_TS,
              rid: str) -> dict[str, Any]:
    return {"schema": "bughunter/escalation@1", "id": rid, "ts": ts,
            "reason_code": "SCOPE_AMBIGUOUS_ASSET", "family": "SCOPE", "target": target,
            "subject": {"host": host, "origin": None, "endpoint_id": None, "lead_key": None,
                        "finding_id": None, "identity": None},
            "trigger": {"source": "notebook", "raw_ref": "leads.json", "seq": None},
            "ask": ASK_SCOPE, "pending_behavior": "SKIP_LEAD", "state": "open",
            "resolution": None, "dedup_key": f"scope?:{target}:{host}"}


def jsonl(*docs: dict[str, Any]) -> bytes:
    return b"".join((json.dumps(d, ensure_ascii=False, sort_keys=True) + "\n").encode()
                    for d in docs)


# S18-C (§S18C.9): the demo routes 2 idor leads on api.demo.example (no accounts.json) and 1
# business-logic bl-flowpath medium lead: `bughunter notebook` records them in the SAME batch.
_SUBJECT_NONE = {"host": None, "origin": None, "endpoint_id": None, "lead_key": None,
                 "finding_id": None, "identity": None}
ACCT_DOC: dict[str, Any] = {
    "schema": "bughunter/escalation@1", "id": "esc_a59d99d244ab034747f0f7d1", "ts": FIXED_TS,
    "reason_code": "AUTH_SECOND_ACCOUNT_NEEDED", "family": "ACCESS", "target": "demo.example",
    "subject": {**_SUBJECT_NONE, "host": "api.demo.example"},
    "trigger": {"source": "notebook", "raw_ref": "leads.json", "seq": None},
    "ask": "Fournir un 2e compte de test (victime) pour le test inter-comptes",
    "pending_behavior": "SKIP_LEAD", "state": "open", "resolution": None,
    "dedup_key": "acct2:demo.example:api.demo.example"}
LOGIC_DOC: dict[str, Any] = {
    "schema": "bughunter/escalation@1", "id": "esc_b8f0616223acdb5ee07a614b", "ts": FIXED_TS,
    "reason_code": "LOGIC_INTENDED_BEHAVIOR_UNCLEAR", "family": "LOGIC", "target": "demo.example",
    "subject": {**_SUBJECT_NONE, "host": "api.demo.example",
                "lead_key": "lk_e9f49f44fdd9f6760ccdbbce"},
    "trigger": {"source": "notebook", "raw_ref": "leads.json", "seq": None},
    "ask": "Comportement voulu ? Confirmer si c'est le fonctionnement prévu",
    "pending_behavior": "SKIP_LEAD", "state": "open", "resolution": None,
    "dedup_key": "logic:lk_e9f49f44fdd9f6760ccdbbce"}


def strip_routing_candidates(tdir: Path) -> None:
    """Drop, from the COPIED demo, the 2 endpoints that route idor / business-logic leads."""
    path = tdir / "endpoints.jsonl"
    kept = [line for line in path.read_text(encoding="utf-8").splitlines(keepends=True)
            if json.loads(line)["id"] not in {"ep_api_orders", "ep_api_users"}]
    path.write_text("".join(kept), encoding="utf-8")


def scope(*assets: str, exclusions: tuple[str, ...] = ()) -> Scope:
    return parse_scope(json.dumps({"assets": list(assets), "exclusions": list(exclusions)}))


DEMO_SCOPE = scope("demo.example", "*.demo.example", exclusions=("legacy.demo.example",))


def ep(url: str, eid: str = "ep_x") -> Endpoint:
    split = urlsplit(url)
    return Endpoint(id=eid, ts="", method="GET", url=url, host=split.hostname or "",
                    path=split.path or "/", params=[], content_type="")


def route(eps: list[Endpoint], assets: object = None, *,
          sc: Scope | None = DEMO_SCOPE) -> LeadsReport:
    return route_leads(load_table(VULN), sc, assets, eps)


def files(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*")
            if "__pycache__" not in p.parts}


# --- I599 the scope emitter (pure part) ------------------------------------------------------

def test_i599_one_host_exactly_one_record() -> None:
    records, skipped = scope_ambiguous_records("demo.example", ["other.example"], FIXED_TS)
    assert skipped == 0 and len(records) == 1
    (r,) = records
    assert (r.reason_code, r.family.value, r.pending_behavior, r.state) == (
        ReasonCode.SCOPE_AMBIGUOUS_ASSET, "SCOPE", PendingBehavior.SKIP_LEAD, State.open)
    assert r.subject == Subject(host="other.example")
    assert r.trigger == Trigger(TriggerSource.notebook, raw_ref="leads.json", seq=None)
    assert r.dedup_key == "scope?:demo.example:other.example" and r.ts == FIXED_TS
    assert to_json_dict(r) == scope_doc("other.example", rid=OTHER_ID)


def test_i599_hosts_unique_and_sorted() -> None:
    records, skipped = scope_ambiguous_records(
        "demo.example", ["b.example", "a.example", "b.example", "c.example"], FIXED_TS)
    assert [r.subject.host for r in records] == ["a.example", "b.example", "c.example"]
    assert skipped == 0


def test_i599_cap_is_50_after_sort() -> None:
    assert MAX_SCOPE_RECORDS == 50
    hosts = [f"h{i:02d}.other.example" for i in range(51)]
    records, skipped = scope_ambiguous_records("demo.example", reversed(hosts), FIXED_TS)
    assert [r.subject.host for r in records] == hosts[:50] and skipped == 1
    many = [f"h{i:03d}.other.example" for i in range(120)]
    records, skipped = scope_ambiguous_records("demo.example", many, FIXED_TS)
    assert len(records) == 50 and skipped == 70


def test_i599_invalid_hosts_are_counted_skipped() -> None:
    bad = ["user:pw@h.example", "a b.example", "é.example", "x" * 254, "h\n.example",
           "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "", "a=b.example", "a;b.example",
           "a&b.example", "AKIAABCDEFGHIJKLMNOP"]
    records, skipped = scope_ambiguous_records("demo.example", [*bad, "ok.example"], FIXED_TS)
    assert [r.subject.host for r in records] == ["ok.example"] and skipped == len(bad)
    # refused hosts are removed BEFORE the cap: 50 valid hosts are all kept
    valid = [f"h{i:02d}.other.example" for i in range(50)]
    records, skipped = scope_ambiguous_records("demo.example", ["0@a", "0 b", *valid], FIXED_TS)
    assert [r.subject.host for r in records] == valid and skipped == 2


@pytest.mark.parametrize("target", ["user:pw@demo.example", "demo example", "", "a=b.example",
                                    "a;b.example", "a&b.example", "AKIAABCDEFGHIJKLMNOP",
                                    "eyJhbGciOi.eyJzdWIi.sig", "x" * 254])
def test_i599_refused_target_records_nothing(target: str) -> None:
    """An invalid target (or one with a scrubber-altered segment) is never recorded: every
    host is counted not recorded — closed rather than complete."""
    records, skipped = scope_ambiguous_records(target, ["a.example", "b.example"], FIXED_TS)
    assert records == () and skipped == 2


@pytest.mark.parametrize("target", ["auth.example", "session.example", "pass.example",
                                    "secret-santa.example", "my-token.io", "token"])
def test_i599_sensitive_looking_target_is_recorded(target: str) -> None:
    """The dedup key is judged segment-wise: ``scope?:auth.example:h`` is not a credential."""
    records, skipped = scope_ambiguous_records(target, ["other.example"], FIXED_TS)
    assert skipped == 0 and len(records) == 1
    (r,) = records
    assert r.reason_code is ReasonCode.SCOPE_AMBIGUOUS_ASSET and r.target == target
    assert r.dedup_key == f"scope?:{target}:other.example"


def test_i599_sensitive_looking_target_end_to_end(tmp_path: Path) -> None:
    res = emit_scope_ambiguous(tmp_path, "auth.example", ["session.example"],
                               now=lambda: FIXED_NOW)
    assert res == ScopeEmit(created=1, unchanged=0, skipped=0, error=None)
    (row,) = [json.loads(x) for x in (tmp_path / ESCALATIONS_FILE).read_bytes().splitlines()]
    assert row["dedup_key"] == "scope?:auth.example:session.example"
    assert row["subject"]["host"] == "session.example" and row["target"] == "auth.example"


# --- I599 the scope emitter (I/O) ------------------------------------------------------------

def test_i599_emit_one_host_one_line(tmp_path: Path) -> None:
    clock, calls = counting_clock()
    res = emit_scope_ambiguous(tmp_path, "demo.example", ["other.example"], now=clock)
    assert res == ScopeEmit(created=1, unchanged=0, skipped=0, error=None)
    assert calls == [FIXED_NOW]
    assert (tmp_path / ESCALATIONS_FILE).read_bytes() == jsonl(
        scope_doc("other.example", rid=OTHER_ID))


def test_i599_emit_reads_the_clock_once_per_batch(tmp_path: Path) -> None:
    clock, calls = counting_clock()
    res = emit_scope_ambiguous(tmp_path, "demo.example",
                               ("other.example", "b.example", "a.example"), now=clock)
    assert res == ScopeEmit(created=3, unchanged=0, skipped=0, error=None)
    assert calls == [FIXED_NOW]  # EXACTLY one clock read for the whole batch
    rows = [json.loads(x) for x in (tmp_path / ESCALATIONS_FILE).read_bytes().splitlines()]
    assert [r["subject"]["host"] for r in rows] == ["a.example", "b.example", "other.example"]
    assert {r["ts"] for r in rows} == {FIXED_TS}
    assert rows[2] == scope_doc("other.example", rid=OTHER_ID)


def test_i599_second_pass_is_idempotent(tmp_path: Path) -> None:
    hosts = ("a.example", "other.example")
    assert emit_scope_ambiguous(tmp_path, "demo.example", hosts,
                                now=lambda: FIXED_NOW).created == 2
    path = tmp_path / ESCALATIONS_FILE
    os.utime(path, ns=(10**18, 10**18))
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    res = emit_scope_ambiguous(tmp_path, "demo.example", hosts, now=lambda: FIXED_NOW + 3600)
    assert res == ScopeEmit(created=0, unchanged=2, skipped=0, error=None)
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before


@pytest.mark.parametrize("exc", [OSError("disk full at /home/someone password=hunter2"),
                                 PermissionError(13, "denied"),
                                 StoreError("escalations.jsonl: token=abc"),
                                 ValueError("Bearer abc")])
def test_i599_injected_failure_reports_the_class_name_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    def boom(target_dir: Path, records: object) -> tuple[int, int]:
        raise exc

    monkeypatch.setattr(emit_mod, "upsert_many", boom)
    hosts = [f"h{i:02d}.other.example" for i in range(51)]
    res = emit_scope_ambiguous(tmp_path, "demo.example", hosts, now=lambda: FIXED_NOW)
    assert res == ScopeEmit(created=0, unchanged=0, skipped=1, error=type(exc).__name__)
    assert str(exc) not in repr(res)


def test_i599_corrupt_store_is_reported_and_left_intact(tmp_path: Path) -> None:
    path = tmp_path / ESCALATIONS_FILE
    path.write_bytes(b"not json\n")
    res = emit_scope_ambiguous(tmp_path, "demo.example", ["a.example"], now=lambda: FIXED_NOW)
    assert res == ScopeEmit(created=0, unchanged=0, skipped=0, error="StoreError")
    assert path.read_bytes() == b"not json\n"


def test_i599_bad_clock_or_missing_dir_never_raises(tmp_path: Path) -> None:
    res = emit_scope_ambiguous(tmp_path, "demo.example", ["a.example"], now=lambda: math.nan)
    assert res.error == "ValueError" and (res.created, res.unchanged) == (0, 0)
    gone = tmp_path / "absent"
    res = emit_scope_ambiguous(gone, "demo.example", ["a.example"], now=lambda: FIXED_NOW)
    assert res.error == "FileNotFoundError" and not gone.exists()
    assert list(tmp_path.iterdir()) == []


# --- §S18.6 ambiguous_hosts: the dropped hosts minus the explicit exclusions -----------------

def test_s18_ambiguous_hosts_exclude_the_scope_exclusions() -> None:
    report = route([ep(url, f"ep_{i}") for i, (url, _) in enumerate(DROPS)],
                   {"schema": "bughunter/assets@2",
                    "assets": [{"host": "legacy.demo.example", "tech": ["MongoDB"]}]})
    assert report.dropped_out_of_scope > 0
    assert report.ambiguous_hosts == ("other.example",)  # legacy.demo.example is excluded


def test_s18_ambiguous_hosts_include_a_partially_covered_host() -> None:
    """hyp. 746: an off-prefix URL of a path-restricted asset is a drop worth asking about."""
    sc = scope("https://app.demo.example/api")
    assets = {"schema": "bughunter/assets@2",
              "assets": [{"host": "app.demo.example", "tech": ["MongoDB"]}]}
    report = route([ep("https://app.demo.example/api/v1", "ep_in"),
                    ep("https://app.demo.example/logout?next=x", "ep_out")], assets, sc=sc)
    assert report.dropped_out_of_scope == 5  # as test_i284_url_scope_with_a_path_prefix
    assert report.ambiguous_hosts == ("app.demo.example",)


def test_s18_ambiguous_hosts_sorted_unique_and_empty_without_drops() -> None:
    report = route([ep("https://b.other.example/api/x", "e1"),
                    ep("https://a.other.example/api/x", "e2"),
                    ep("https://b.other.example/api/y", "e3"),
                    ep("https://api.demo.example/api/x", "e4")])
    assert report.ambiguous_hosts == ("a.other.example", "b.other.example")
    assert route([ep("https://api.demo.example/api/x")]).ambiguous_hosts == ()
    assert route([ep("https://legacy.demo.example/api/x")]).ambiguous_hosts == ()


def test_s18_ambiguous_hosts_empty_for_no_scope_and_no_table() -> None:
    eps = [ep("https://other.example/api/x")]
    assert route(eps, sc=None).ambiguous_hosts == ()
    assert route_leads("absent", DEMO_SCOPE, None, eps).ambiguous_hosts == ()


def test_s18_a_key_both_dropped_and_kept_is_not_ambiguous() -> None:
    """``ambiguous_hosts`` derives from ``dropped - kept.keys()``, never from ``dropped``: a
    record whose ``host`` field is stale (not the hostname of its URL) is dropped, but its keys
    (built from the URL's hostname) are also KEPT by the consistent record of the same URL."""
    url = "https://api.demo.example/api/x?file=1"
    good = Endpoint(id="ep_good", ts="", method="GET", url=url, host="api.demo.example",
                    path="/api/x", params=[], content_type="")
    stale = dataclasses.replace(good, id="ep_stale", host="stale.example")
    alone_stale, alone_good = route([stale]), route([good])
    # precondition: the stale record alone drops exactly the keys the good one keeps
    assert alone_stale.leads == () and alone_good.leads
    assert alone_stale.dropped_out_of_scope == len(alone_good.leads) > 0
    assert alone_stale.ambiguous_hosts == ("api.demo.example",)
    for eps in ([good, stale], [stale, good]):
        both = route(eps)
        assert both.dropped_out_of_scope == 0 and both.notes == ()
        assert both.ambiguous_hosts == ()
        assert both.leads == alone_good.leads


def test_s18_fields_are_last_and_defaulted() -> None:
    assert LeadsReport("ok", (), 0, (), None).ambiguous_hosts == ()
    assert NotebookResult((), (), ()).ambiguous_hosts == ()
    assert [f.name for f in dataclasses.fields(LeadsReport)][-1] == "ambiguous_hosts"
    assert [f.name for f in dataclasses.fields(NotebookResult)][-1] == "ambiguous_hosts"


def test_s18_write_notebook_carries_the_hosts_and_writes_no_escalation(ws: Path) -> None:
    add_drops(ws)
    before = files(ws)
    res = write_notebook(ws, hunt_root=HUNT_ROOT)
    assert res.ambiguous_hosts == ("other.example",)
    assert files(ws) - before == {"hunt.md", "leads.json", "findings", DRAFT}  # no escalation
    assert write_notebook(ws, hunt_root=HUNT_ROOT).ambiguous_hosts == ("other.example",)


# --- I600 the emission is ADDITIVE -----------------------------------------------------------

def test_i600_outputs_do_not_depend_on_ambiguous_hosts() -> None:
    report = route([ep(url, f"ep_{i}") for i, (url, _) in enumerate(DROPS)])
    assert report.ambiguous_hosts  # precondition: there IS something to escalate
    bare = dataclasses.replace(report, ambiguous_hosts=())
    assert leads_json(report) == leads_json(bare)
    assert render_leads_block(report) == render_leads_block(bare)
    assert (report.notes, report.dropped_out_of_scope) == (bare.notes, bare.dropped_out_of_scope)
    assert "other.example" not in leads_json(report)  # leads@1 still never lists a drop


def test_i600_cli_with_drops_is_byte_identical_to_the_unwired_writer(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    add_drops(ws)
    twin = tmp_path / "twin" / "workspaces" / TDIR
    shutil.copytree(ws, twin)
    fixed_clock(monkeypatch)
    code, out, err = cli_run(capsys)
    plain = write_notebook(twin, hunt_root=HUNT_ROOT)  # the notebook alone, no emission
    assert code == 0 and plain.refused == ()
    for name in ("leads.json", "hunt.md", DRAFT):
        assert (ws / name).read_bytes() == (twin / name).read_bytes(), name
    status_lines = "".join(f"{n}: {s}\n" for n, s in plain.statuses)
    assert out == status_lines + "escalations: 3 recorded, 0 already present -> escalations.jsonl\n"
    assert err == "".join(f"note: {n}\n" for n in plain.notes)
    assert "leads: 9 candidate lead(s) dropped: target out of scope" in plain.notes
    assert json.loads((ws / "leads.json").read_text())["dropped_out_of_scope"] == 9
    assert files(ws) - files(twin) == {ESCALATIONS_FILE, LEDGER_LOCK_NAME}


def test_i600_cli_exact_stdout_store_content_and_rerun(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    add_drops(ws)
    calls = fixed_clock(monkeypatch)
    code, out, _ = cli_run(capsys)
    assert code == 0 and calls == [FIXED_NOW]
    assert out == DEMO_OUT + "escalations: 3 recorded, 0 already present -> escalations.jsonl\n"
    path = ws / ESCALATIONS_FILE
    assert path.read_bytes() == jsonl(scope_doc("other.example", rid=OTHER_ID), ACCT_DOC,
                                      LOGIC_DOC)
    first = path.read_bytes()
    fixed_clock(monkeypatch, FIXED_NOW + 86400)
    code, out, _ = cli_run(capsys)
    assert code == 0
    assert out == (f"hunt.md: unchanged\nleads.json: unchanged\n{DRAFT}: unchanged\n"
                   "escalations: 0 recorded, 3 already present -> escalations.jsonl\n")
    assert path.read_bytes() == first


def test_i600_cli_target_is_the_workspace_name_not_the_cli_argument(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """``demo.example.`` names the SAME workspace (``safe_target_name`` strips the trailing
    dot): the record's target is derived from the workspace dir, never from the argument."""
    from bughunter import config

    add_drops(ws)
    assert config.target_dir("demo.example.").resolve() == ws.resolve()
    fixed_clock(monkeypatch)
    code = cli.main(["notebook", "demo.example."])
    out = capsys.readouterr().out
    assert code == 0
    assert out == DEMO_OUT + "escalations: 3 recorded, 0 already present -> escalations.jsonl\n"
    lines = [json.loads(x) for x in (ws / ESCALATIONS_FILE).read_bytes().splitlines()]
    assert {x["target"] for x in lines} == {"demo.example"}
    (row,) = [x for x in lines if x["reason_code"] == "SCOPE_AMBIGUOUS_ASSET"]
    assert row["target"] == "demo.example"
    assert row["dedup_key"] == "scope?:demo.example:other.example"
    assert row == scope_doc("other.example", rid=OTHER_ID)


def test_i600_cli_reports_hosts_not_recorded(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    append_endpoints(ws, [(f"https://h{i:02d}.other.example/api/x", f"h{i:02d}.other.example")
                          for i in range(51)])
    fixed_clock(monkeypatch)
    code, out, _ = cli_run(capsys)
    assert code == 0
    assert out == DEMO_OUT + ("escalations: 52 recorded, 0 already present -> escalations.jsonl"
                              " (1 not recorded)\n")
    rows = (ws / ESCALATIONS_FILE).read_bytes().splitlines()
    assert [json.loads(r)["subject"]["host"] for r in rows
            if json.loads(r)["reason_code"] == "SCOPE_AMBIGUOUS_ASSET"] == [
        f"h{i:02d}.other.example" for i in range(50)]


def test_i600_cli_store_failure_keeps_the_exit_code(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    add_drops(ws)

    def boom(path: Path, record: object, *, repair: bool) -> str:
        raise OSError("no space left at /home/someone token=abc")

    monkeypatch.setattr(store_mod, "append_jsonl", boom)
    code, out, err = cli_run(capsys)
    assert code == 0 and out == DEMO_OUT
    assert err.endswith(NOTE_FAIL.format("OSError"))
    assert "token=abc" not in err and "someone" not in err
    assert not (ws / ESCALATIONS_FILE).exists()


def test_i600_cli_corrupt_store_left_byte_identical(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    add_drops(ws)
    path = ws / ESCALATIONS_FILE
    path.write_bytes(b'{"schema": "bughunter/escalation@2"}\nnot json\n')
    before = path.read_bytes()
    code, out, err = cli_run(capsys)
    assert code == 0 and out == DEMO_OUT
    assert err.endswith(NOTE_FAIL.format("StoreError"))
    assert path.read_bytes() == before


@pytest.mark.parametrize("fail", [False, True])
def test_i600_refused_notebook_keeps_exit_2_whatever_the_emission(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        fail: bool) -> None:
    add_drops(ws)
    (ws / "hunt.md").mkdir()  # not a regular file: hunt.md is REFUSED => exit 2
    if fail:
        (ws / ESCALATIONS_FILE).write_bytes(b"not json\n")
    code, out, err = cli_run(capsys)
    assert code == 2
    assert "hunt.md: REFUSED (not a regular file)" in err
    if fail:
        assert "escalations" not in out and err.endswith(NOTE_FAIL.format("StoreError"))
    else:
        assert out.endswith("escalations: 3 recorded, 0 already present -> escalations.jsonl\n")


@pytest.mark.parametrize("drops", [[], DROPS[1:]], ids=["no-drop", "excluded-drops-only"])
def test_i600_no_ambiguous_host_no_emission_no_footprint(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        drops: list[tuple[str, str]]) -> None:
    strip_routing_candidates(ws)  # S18-C (§S18C.9): no idor / business-logic lead either
    append_endpoints(ws, drops)

    def never() -> float:
        raise AssertionError("clock read without an escalation candidate")

    results: list[ScopeEmit | None] = []

    def wrapper(target_dir: Path, target: str, **kw: Any) -> ScopeEmit | None:
        results.append(emit_notebook_escalations(target_dir, target, **kw, now=never))
        return results[-1]

    monkeypatch.setattr(emit_mod, "emit_notebook_escalations", wrapper)
    before = files(ws)
    code, out, err = cli_run(capsys)
    assert results == [None]
    assert code == 0 and out == DEMO_OUT and "escalation" not in err
    assert files(ws) - before == {"hunt.md", "leads.json", "findings", DRAFT}
    assert not (ws / ESCALATIONS_FILE).exists() and not (ws / LEDGER_LOCK_NAME).exists()


# --- I601 no detector: imports, single caller ------------------------------------------------

ALLOWED_IMPORTS = {"__future__", "collections.abc", "dataclasses", "enum", "hashlib", "json",
                   "re", "time", "datetime", "pathlib", "typing", "bughunter.memory.durable",
                   "bughunter.tools.safety"}
FORBIDDEN_NAMES = {"status_code", "headers", "HttpClient", "HttpResponse", "httpx", "socket",
                   "request", "response", "urlopen"}


def _imports(path: Path, package: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                base = package.rsplit(".", node.level - 1)[0]
                module = f"{base}.{module}" if module else base
            found.add(module)
    return found


def test_i601_escalation_imports_are_the_allow_list() -> None:
    sources = sorted(ESC_DIR.glob("*.py"))
    assert {p.name for p in sources} == {"__init__.py", "record.py", "store.py", "emit.py"}
    for path in sources:
        found = {m for m in _imports(path, "bughunter.escalation")
                 if not m.startswith("bughunter.escalation")}
        assert found <= ALLOWED_IMPORTS, (path.name, sorted(found - ALLOWED_IMPORTS))


def test_i601_escalation_reads_no_server_signal() -> None:
    for path in sorted(ESC_DIR.glob("*.py")):
        names: set[str] = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
        assert names.isdisjoint(FORBIDDEN_NAMES), (path.name, sorted(names & FORBIDDEN_NAMES))


def _escalation_import_sites(path: Path) -> list[str]:
    """The enclosing function name of every import of ``bughunter.escalation``."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    sites: list[str] = []

    def visit(node: ast.AST, func: str) -> None:
        for child in ast.iter_child_nodes(node):
            name = func
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                name = child.name
            modules: list[str] = []
            if isinstance(child, ast.Import):
                modules = [a.name for a in child.names]
            elif isinstance(child, ast.ImportFrom) and not child.level:
                modules = [child.module or ""]
                if child.module == "bughunter":
                    modules += [f"bughunter.{a.name}" for a in child.names]
            if any(m == "bughunter.escalation" or m.startswith("bughunter.escalation.")
                   for m in modules):
                sites.append(func)
            visit(child, name)

    visit(tree, "<module>")
    return sites


def test_i601_escalation_callers_are_the_three_cli_sites() -> None:
    callers: dict[str, list[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        if ESC_DIR in path.parents:
            continue
        rel = path.relative_to(SRC).as_posix()
        sites = _escalation_import_sites(path)
        if sites:
            callers[rel] = sites
        text = path.read_text(encoding="utf-8")
        if "bughunter.escalation" in text or "escalations.jsonl" in text:
            assert rel == "cli.py", rel
    assert set(callers) == {"cli.py"}
    # S19-B-BENIGN-POST (PLAN §S19B.7): cmd_hunt is now a FOURTH escalation emitter — it collects
    # the manifestly-mutating POSTs http_fetch refused UNSENT and upserts human-review records via
    # the PUBLIC record/store API (lazy imports INSIDE the function; escalation/* byte-identical,
    # @1 intact). The caller list stays an EXACT, CLOSED MULTISET: cmd_hunt has two import
    # statements (record + store) so it appears TWICE — a multiset compare (NOT set()) still
    # catches any function that imports the substrate an unexpected extra time. Enumerated as the
    # prescribed non-weakening form in §S19B.9(i) / hyp.857.
    assert sorted(callers["cli.py"]) == [
        "_emit_auto_escalations", "cmd_escalations", "cmd_hunt", "cmd_hunt", "cmd_notebook",
    ]


def test_i601_autohunt_and_notebook_do_not_import_the_substrate() -> None:
    for rel in ("orchestrator/autohunt.py", "notebook/leads.py", "notebook/writer.py"):
        found = _imports(SRC / rel, "bughunter." + rel.rsplit("/", 1)[0])
        assert not any(m.startswith("bughunter.escalation") for m in found), rel
        assert "escalation" not in (SRC / rel).read_text(encoding="utf-8"), rel
