"""S18-C-NOTEBOOK-ESCALATIONS (tranche 3) — the escalations DERIVABLE FROM ROUTING ALONE are
recorded by ``bughunter notebook`` (PLAN §S18C.3–§S18C.10; I619 routing-time ACCOUNT / LOGIC,
I620 shape of the notebook emission, I621 uniqueness by ``dedup_key`` across notebook + hunt,
I622 the traffic-dependent emitters stay hunt-time, I623 preserved behaviour, I624 benign,
I625 ``.gitignore``; hyp. 793 the fail-closed ``accounts.json`` read of ``cmd_notebook``).

``cmd_notebook`` makes ONE call to ``emit_notebook_escalations``: one batch SCOPE → ACCOUNT →
LOGIC built by the SAME pure builders as tranches 1 and 2, so the ``dedup_key`` are identical
by construction and the insert-if-absent store keeps AT MOST one record per key whatever the
order of ``notebook`` / ``hunt``. Hermetic: ``chdir(tmp_path)`` + HOME / XDG /
``BUGHUNTER_STATE_DIR`` under ``tmp_path``, the ``BUGHUNTER_*`` environment scrubbed; the demo
notebook fixture is COPIED per test; the hunt rig of ``tests/test_escalation_wiring.py``
(``httpx.MockTransport``, fast guard) is REPRODUCED here, not imported; synthetic
``*.example`` / ``*.test`` data, no network, no model.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter import cli, config
from bughunter.escalation import emit as emit_mod
from bughunter.escalation import store as store_mod
from bughunter.escalation.emit import (
    MAX_AUTO_RECORDS,
    MAX_SCOPE_RECORDS,
    EmitResult,
    emit_auto_escalations,
    emit_notebook_escalations,
    emit_scope_ambiguous,
    lead_key,
)
from bughunter.escalation.record import (
    ASK,
    DEFAULT_PENDING,
    FAMILY_OF,
    EscalationRecord,
    ReasonCode,
    State,
    record_id,
)
from bughunter.escalation.store import ESCALATIONS_FILE, load
from bughunter.memory.durable import LEDGER_LOCK_NAME
from bughunter.notebook import write_notebook
from bughunter.orchestrator.autohunt import eligible_leads, load_leads
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient
from bughunter.tools.safety import redact_observation_text

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
CLI_PY = SRC / "cli.py"
EMIT_PY = SRC / "escalation" / "emit.py"
FIXTURE = REPO / "tests" / "fixtures" / "notebook_ws" / "demo.example"
HUNT_ROOT = SRC / "skills" / "hunt"
BASE = "819e1fc"  # the tranche base (S18-B merged)

DEMO, SHOP = "demo.example", "shop.example"
API = "api.demo.example"
BL = "business-logic"
FIXED_NOW = 1797328800.123
FIXED_TS = "2026-12-15T10:00:00.123Z"
DEMO_LK = "lk_e9f49f44fdd9f6760ccdbbce"  # the demo's bl-flowpath lead on /api/v1/orders/77
DEMO_ACCT_KEY = f"acct2:{DEMO}:{API}"
DEMO_LOGIC_KEY = f"logic:{DEMO_LK}"
NOTEBOOK_CODES = {ReasonCode.SCOPE_AMBIGUOUS_ASSET, ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED,
                  ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR}
NOTE_FAIL = ("note: escalations: not recorded ({}); no existing escalations.jsonl line "
             "rewritten")
EXTRA = {ESCALATIONS_FILE, LEDGER_LOCK_NAME}


def esc_line(created: int, unchanged: int, skipped: int = 0) -> str:
    line = f"escalations: {created} recorded, {unchanged} already present -> escalations.jsonl"
    return f"{line} ({skipped} not recorded)" if skipped else line


# --- hermetic rig ----------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))  # absent: embedded skills
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def demo_ws(*, accounts: object = None) -> Path:
    """A COPY of the demo workspace (2 idor leads on api.demo.example, 1 bl-flowpath medium)."""
    tdir = config.target_dir(DEMO)
    shutil.copytree(FIXTURE, tdir)
    if accounts is not None:
        write_accounts(tdir, accounts)
    return tdir


def write_accounts(tdir: Path, accounts: object) -> None:
    text = accounts if isinstance(accounts, str) else json.dumps(accounts)
    (tdir / "accounts.json").write_text(text, encoding="utf-8")


def ep_id(i: int) -> str:
    return f"ep_{i:024x}"  # R3: the exact Memory.new_id("ep") form


def shop_ws(eps: Iterable[tuple[str, tuple[str, ...]]], *,
            assets: tuple[str, ...] = (SHOP, f"*.{SHOP}"), accounts: object = None) -> Path:
    """A synthetic workspace: ``scope.json`` + ``endpoints.jsonl`` (url, query param names)."""
    tdir = config.target_dir(SHOP)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": list(assets), "exclusions": []}),
                                     encoding="utf-8")
    lines = []
    for i, (url, params) in enumerate(eps, start=1):
        u = httpx.URL(url)
        lines.append(json.dumps({"id": ep_id(i), "ts": "", "method": "GET", "url": url,
                                 "host": u.host, "path": u.path, "source": "recon",
                                 "params": [{"name": p, "in": "query"} for p in params]}))
    (tdir / "endpoints.jsonl").write_text("".join(f"{x}\n" for x in lines), encoding="utf-8")
    if accounts is not None:
        write_accounts(tdir, accounts)
    return tdir


def append_endpoints(tdir: Path, urls: Iterable[str]) -> None:
    with (tdir / "endpoints.jsonl").open("a", encoding="utf-8") as fh:
        for i, url in enumerate(urls):
            u = httpx.URL(url)
            fh.write(json.dumps({"id": f"ep_extra{i}", "ts": "", "method": "GET", "url": url,
                                 "host": u.host, "path": u.path}) + "\n")


def strip_routing_candidates(tdir: Path) -> None:
    """Drop, from the COPIED demo, the 2 endpoints that route idor / business-logic leads."""
    path = tdir / "endpoints.jsonl"
    kept = [line for line in path.read_text(encoding="utf-8").splitlines(keepends=True)
            if json.loads(line)["id"] not in {"ep_api_orders", "ep_api_users"}]
    path.write_text("".join(kept), encoding="utf-8")


def notebook(capsys: pytest.CaptureFixture[str], target: str = DEMO) -> tuple[int, str, str]:
    capsys.readouterr()
    code = cli.main(["notebook", target])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def fixed_clock(monkeypatch: pytest.MonkeyPatch, now: float = FIXED_NOW) -> list[float]:
    """The REAL notebook emitter with a fixed injected clock; returns the clock-call log. The
    wrapper calls the imported REFERENCE (never the module attribute: no stacked ``now``)."""
    calls: list[float] = []

    def clock() -> float:
        calls.append(now)
        return now

    def wrapper(target_dir: Path, target: str, **kw: Any) -> EmitResult | None:
        return emit_notebook_escalations(target_dir, target, **kw, now=clock)

    monkeypatch.setattr(emit_mod, "emit_notebook_escalations", wrapper)
    return calls


def counting_clock(now: float = FIXED_NOW) -> tuple[Callable[[], float], list[float]]:
    calls: list[float] = []

    def clock() -> float:
        calls.append(now)
        return now
    return clock, calls


def rows(tdir: Path) -> list[dict[str, Any]]:
    path = tdir / ESCALATIONS_FILE
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_bytes().splitlines()]


def by_code(tdir: Path, code: ReasonCode) -> list[dict[str, Any]]:
    return [r for r in rows(tdir) if r["reason_code"] == code.value]


def assert_notebook_codes_only(tdir: Path) -> None:
    """I622 (functional): notebook never creates an ACCESS nor a POLICY record."""
    assert {r.reason_code for r in load(tdir).values()} <= NOTEBOOK_CODES


def subject(**values: str | None) -> dict[str, str | None]:
    subj: dict[str, str | None] = {k: None for k in ("host", "origin", "endpoint_id",
                                                     "lead_key", "finding_id", "identity")}
    subj.update(values)
    return subj


def expected_doc(code: ReasonCode, target: str, subj: dict[str, str | None], dedup_key: str,
                 ts: str = FIXED_TS) -> dict[str, Any]:
    return {"schema": "bughunter/escalation@1", "id": record_id(dedup_key), "ts": ts,
            "reason_code": code.value, "family": FAMILY_OF[code].value, "target": target,
            "subject": subj, "trigger": {"source": "notebook", "raw_ref": "leads.json",
                                         "seq": None},
            "ask": ASK[code], "pending_behavior": DEFAULT_PENDING[code].value, "state": "open",
            "resolution": None, "dedup_key": dedup_key}


def lead(vuln_class: str, host: str, path: str | None = "/p", param: str | None = None,
         **extra: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "target": {"host": host, "path": path, "param": param}, "vuln_class": vuln_class,
        "signal": "idor-objpath", "source": "endpoints.jsonl", "confidence": "medium",
        "endpoint_ids": []}
    entry.update(extra)
    return entry


def bl(host: str, path: str = "/cart", param: str | None = "price",
       confidence: object = "medium", **extra: object) -> dict[str, object]:
    fields: dict[str, object] = {"signal": "bl-param", "confidence": confidence, **extra}
    return lead(BL, host, path, param, **fields)


def files(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*")}


def snapshot(root: Path) -> dict[str, bytes | None]:
    return {p.relative_to(root).as_posix(): (p.read_bytes() if p.is_file() else None)
            for p in sorted(root.rglob("*"))}


# --- I619 routing-time ACCOUNT / LOGIC from cmd_notebook -------------------------------------

@pytest.mark.parametrize("accounts", [
    None, {}, {"identities": {"a": {"Cookie": "sid=TOK-a"}}}, {"identities": ["a", "b"]},
    {"identities": {"a": {}}, "attacker": "a"}, "not json", "[]", '"victim"',
], ids=["absent", "empty", "one-identity", "identities-list", "attacker-only", "malformed",
        "json-list", "json-string"])
def test_i619_idor_lead_records_exactly_one_account_per_host(
        accounts: object, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws(accounts=accounts)
    calls = fixed_clock(monkeypatch)
    code, out, err = notebook(capsys)
    idor = [x for x in load_leads(DEMO) if x["vuln_class"] == "idor"]
    assert len(idor) == 2 and {x["target"]["host"] for x in idor} == {API}  # type: ignore[index]
    assert code == 0 and calls == [FIXED_NOW] and "escalation" not in err
    assert out.splitlines()[-1] == esc_line(2, 0)
    (acct,) = by_code(tdir, ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED)  # 2 leads, 1 host => 1
    assert acct == expected_doc(ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, DEMO, subject(host=API),
                                DEMO_ACCT_KEY)
    assert acct["dedup_key"] == f"acct2:{DEMO}:{API}"
    assert acct["family"] == "ACCESS" and acct["pending_behavior"] == "SKIP_LEAD"
    assert [r["dedup_key"] for r in rows(tdir)] == [DEMO_ACCT_KEY, DEMO_LOGIC_KEY]
    assert_notebook_codes_only(tdir)


@pytest.mark.parametrize("accounts", [
    {"victim": "B"}, {"victim": None, "identities": {}},
    {"identities": {"a": {"Cookie": "sid=TOK-a"}, "b": {"Cookie": "sid=TOK-b"}}},
    {"identities": {"a": {}, "b": {}, "c": {}}},
], ids=["victim", "victim-null", "two-identities", "three-identities"])
def test_i619_a_second_identity_means_no_account_logic_stays(
        accounts: object, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws(accounts=accounts)
    fixed_clock(monkeypatch)
    code, out, _ = notebook(capsys)
    assert code == 0 and out.splitlines()[-1] == esc_line(1, 0)
    assert by_code(tdir, ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED) == []
    assert [r["dedup_key"] for r in rows(tdir)] == [DEMO_LOGIC_KEY]


def test_i619_one_account_record_per_host_sorted(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    tdir = shop_ws([(f"https://{SHOP}/users/1", ()), (f"https://{SHOP}/items/2", ()),
                    (f"https://api.{SHOP}/users/3", ())])
    fixed_clock(monkeypatch)
    code, out, _ = notebook(capsys, SHOP)
    assert sum(x["vuln_class"] == "idor" for x in load_leads(SHOP)) == 3
    assert code == 0 and out.splitlines()[-1] == esc_line(2, 0)
    assert rows(tdir) == [
        expected_doc(ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, SHOP, subject(host=h),
                     f"acct2:{SHOP}:{h}") for h in (f"api.{SHOP}", SHOP)]


def test_i619_logic_for_medium_leads_none_for_low_stateparam(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    tdir = shop_ws([(f"https://{SHOP}/checkout", ()), (f"https://{SHOP}/item?price=1", ("price",)),
                    (f"https://{SHOP}/flow?step=2", ("step",)),
                    (f"https://{SHOP}/state?state=x&status=y", ("state", "status"))])
    fixed_clock(monkeypatch)
    code, out, _ = notebook(capsys, SHOP)
    routed = [x for x in load_leads(SHOP) if x["vuln_class"] == BL]
    signals = sorted((str(x["signal"]), str(x["confidence"])) for x in routed)
    assert signals == [("bl-flowpath", "medium"), ("bl-param", "medium"),
                       ("bl-stateparam", "low"), ("bl-stateparam", "low"),
                       ("bl-stateparam", "low")]  # precondition: low leads ARE routed
    flow = lead_key(SHOP, "/checkout", None, BL, "bl-flowpath")
    param = lead_key(SHOP, "/item", "price", BL, "bl-param")
    expected = sorted([(flow, ep_id(1)), (param, ep_id(2))])
    assert code == 0 and out.splitlines()[-1] == esc_line(2, 0)
    assert rows(tdir) == [
        expected_doc(ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, SHOP,
                     subject(host=SHOP, lead_key=lk, endpoint_id=eid), f"logic:{lk}")
        for lk, eid in expected]
    low = {lead_key(SHOP, str(x["target"]["path"]), str(x["target"]["param"]),  # type: ignore[index]
                    BL, "bl-stateparam") for x in routed if x["confidence"] == "low"}
    assert len(low) == 3 and not low & {r["subject"]["lead_key"] for r in rows(tdir)}
    assert_notebook_codes_only(tdir)


@pytest.mark.parametrize("confidence", ["low", None, "", "LOW", "Medium", "critical", 2, "absent"])
def test_i619_unknown_or_low_confidence_is_never_recorded(tmp_path: Path,
                                                         confidence: object) -> None:
    entry = bl("h.example")
    if confidence == "absent":
        del entry["confidence"]
    else:
        entry["confidence"] = confidence
    clock, calls = counting_clock()
    assert emit_notebook_escalations(tmp_path, "t.example", leads=[entry], now=clock) is None
    assert calls == [] and files(tmp_path) == set()


def test_i619_hyp758_routing_only_target_is_recorded_by_notebook_alone(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """hyp. 758 CLOSED: a target whose leads are ONLY idor / business-logic (no pilotable lead,
    so no auto pass in hunt) gets its records after ``bughunter notebook`` alone."""
    tdir = shop_ws([(f"https://{SHOP}/orders/77", ())], assets=(SHOP,))
    fixed_clock(monkeypatch)
    code, out, err = notebook(capsys, SHOP)
    leads = load_leads(SHOP)
    assert sorted((str(x["vuln_class"]), str(x["signal"])) for x in leads) == [
        (BL, "bl-flowpath"), ("idor", "idor-objpath")]
    assert eligible_leads(leads, configured_families=frozenset()) == []  # 0 pilotable
    assert code == 0 and "escalation" not in err
    assert out == f"hunt.md: created\nleads.json: created\n{esc_line(2, 0)}\n"
    lk = lead_key(SHOP, "/orders/77", None, BL, "bl-flowpath")
    assert rows(tdir) == [
        expected_doc(ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, SHOP, subject(host=SHOP),
                     f"acct2:{SHOP}:{SHOP}"),
        expected_doc(ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, SHOP,
                     subject(host=SHOP, lead_key=lk, endpoint_id=ep_id(1)), f"logic:{lk}")]


@pytest.mark.parametrize("accounts", [None, {"victim": "B"}, {"identities": {"a": {}}}])
@pytest.mark.parametrize("scene", ["demo", "shop"])
def test_i619_records_equal_the_hunt_time_builders(
        scene: str, accounts: object, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """Same inputs => the notebook records are byte-identical to ``emit_auto_escalations``'s
    (same builders, same ``dedup_key``, same ids)."""
    if scene == "demo":
        tdir, target = demo_ws(accounts=accounts), DEMO
    else:
        tdir, target = shop_ws([(f"https://{SHOP}/orders/77", ()),
                                (f"https://api.{SHOP}/cart?qty=1", ("qty",))],
                               accounts=accounts), SHOP
    fixed_clock(monkeypatch)
    assert notebook(capsys, target)[0] == 0
    other = tmp_path / "hunt-side"
    other.mkdir()
    res = emit_auto_escalations(other, target, leads=load_leads(target),
                                accounts=cli._load_accounts(target), now=lambda: FIXED_NOW)
    assert res is not None and res.error is None and res.created == len(rows(tdir)) >= 1
    assert (tdir / ESCALATIONS_FILE).read_bytes() == (other / ESCALATIONS_FILE).read_bytes()


def test_i619_refused_leads_json_directory_no_account_nor_logic_scope_kept(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    (tdir / "leads.json").mkdir()  # not a regular file: leads.json is REFUSED => exit 2
    append_endpoints(tdir, ["https://other.example/api/x"])  # one AMBIGUOUS host
    fixed_clock(monkeypatch)
    code, out, err = notebook(capsys)
    assert code == 2 and "leads.json: REFUSED (not a regular file)" in err
    assert out.splitlines()[-1] == esc_line(1, 0)
    assert [r["dedup_key"] for r in rows(tdir)] == [f"scope?:{DEMO}:other.example"]


def test_i619_refused_leads_json_without_ambiguous_host_no_footprint(
        capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    (tdir / "leads.json").mkdir()
    code, out, err = notebook(capsys)
    assert code == 2 and "escalation" not in out + err
    assert not (tdir / ESCALATIONS_FILE).exists() and not (tdir / LEDGER_LOCK_NAME).exists()


def test_i619_refused_symlinked_leads_json_is_never_read_for_escalations(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """hyp. 785: the writer REFUSES a symlinked ``leads.json`` that ``load_leads`` WOULD follow
    (valid idor / business-logic entries): those bytes are not the product of this routing."""
    stale = tmp_path / "stale-leads.json"
    stale.write_bytes((REPO / "tests" / "fixtures" / "notebook_ws" / "expected" /
                       "leads.json").read_bytes())
    tdir = demo_ws()
    (tdir / "leads.json").symlink_to(stale)
    assert any(x["vuln_class"] == "idor" for x in load_leads(DEMO))  # readable, valid
    fixed_clock(monkeypatch)
    code, out, err = notebook(capsys)
    assert code == 2 and "leads.json: REFUSED (not a regular file)" in err
    assert "escalation" not in out + err and not (tdir / ESCALATIONS_FILE).exists()
    assert not (tdir / LEDGER_LOCK_NAME).exists()


# --- hyp. 793 fail-closed accounts.json read of cmd_notebook ---------------------------------

DEEP = "[" * 100_000 + "]" * 100_000  # beyond the recursion limit of json.loads


def spy_load_accounts(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, bool]]:
    """Spy on ``cli._load_accounts``: logs ``(target, regular)``; delegates to the REAL reader
    for a regular (or absent) ``accounts.json`` only. A call on a NON-regular one is logged and
    answered ``None`` WITHOUT opening it (a FIFO would block the suite)."""
    real = cli._load_accounts
    calls: list[tuple[str, bool]] = []

    def spy(target: str) -> dict[str, object] | None:
        path = config.target_dir(target) / "accounts.json"
        regular = path.is_file() or not path.exists()
        calls.append((target, regular))
        return real(target) if regular else None

    monkeypatch.setattr(cli, "_load_accounts", spy)
    return calls


def notebook_bounded(capsys: pytest.CaptureFixture[str], *, fifo: Path | None = None,
                     timeout: float = 60.0) -> tuple[int, str, str]:
    """``bughunter notebook`` in a worker thread joined with a timeout: a run that OPENS a FIFO
    ``accounts.json`` blocks in ``open``; it is then released (a non-blocking writer opened and
    closed => EOF for the reader) and the test FAILS instead of hanging the suite."""
    capsys.readouterr()
    codes: list[int] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            codes.append(cli.main(["notebook", DEMO]))
        except BaseException as exc:  # noqa: BLE001 - re-raised in the test thread
            errors.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout)
    hung = worker.is_alive()
    if hung and fifo is not None:
        with contextlib.suppress(OSError):
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(timeout)
    cap = capsys.readouterr()
    assert not hung, "bughunter notebook blocked on a non-regular accounts.json"
    if errors:
        raise errors[0]
    (code,) = codes
    return code, cap.out, cap.err


def twin_of(tdir: Path, tmp_path: Path) -> Path:
    twin = tmp_path / "twin" / tdir.name
    shutil.copytree(tdir, twin)
    return twin


def assert_like_the_unwired_writer(tdir: Path, twin: Path, code: int, out: str, err: str,
                                   created: int) -> None:
    """Exit code, statuses, notes and EVERY file (``hunt.md``, ``leads.json`` included) ==
    the notebook writer alone on the twin; the only extra files are the escalation store."""
    plain = write_notebook(twin, hunt_root=HUNT_ROOT)
    assert plain.refused == () and code == 0
    after, alone = snapshot(tdir), snapshot(twin)
    assert {k: v for k, v in after.items() if k not in EXTRA} == alone
    assert set(after) - set(alone) == EXTRA
    assert out == "".join(f"{n}: {s}\n" for n, s in plain.statuses) + f"{esc_line(created, 0)}\n"
    assert err == "".join(f"note: {n}\n" for n in plain.notes)


def assert_account_as_if_absent(tdir: Path) -> None:
    (acct,) = by_code(tdir, ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED)
    assert acct == expected_doc(ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, DEMO, subject(host=API),
                                DEMO_ACCT_KEY)
    assert dedup_keys(tdir) == [DEMO_ACCT_KEY, DEMO_LOGIC_KEY]


@pytest.mark.parametrize("text", [DEEP, '{"victim": "B", "identities": ' + DEEP + "}"],
                         ids=["deep-list", "deep-under-a-victim-key"])
def test_hyp793_deeply_nested_accounts_is_read_as_absent(
        text: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """A too deeply nested ``accounts.json`` makes the SHARED reader raise ``RecursionError``
    (unchanged, hunt's own); ``cmd_notebook`` catches it: exit 0, outputs == the unwired
    writer, ACCOUNT recorded exactly as for an absent file (no second identity KNOWN)."""
    tdir = demo_ws(accounts=text)
    with pytest.raises(RecursionError):
        json.loads(text)
    with pytest.raises(RecursionError):
        cli._load_accounts(DEMO)  # precondition: the pinned reader really raises
    twin = twin_of(tdir, tmp_path)
    fixed_clock(monkeypatch)
    code, out, err = notebook(capsys)
    assert_like_the_unwired_writer(tdir, twin, code, out, err, created=2)
    assert_account_as_if_absent(tdir)
    assert_notebook_codes_only(tdir)


@pytest.mark.parametrize("kind", ["dir", "fifo", "symlink-to-fifo", "symlink-to-dir",
                                  "dangling-symlink"])
def test_hyp793_non_regular_accounts_is_never_opened(
        kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """A FIFO / directory (or a symlink to one, or a dangling symlink) in place of
    ``accounts.json`` is NEVER handed to the reader (a FIFO would hang the command): exit 0,
    outputs == the unwired writer, ACCOUNT recorded as for an absent file."""
    if "fifo" in kind and not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo unavailable on this platform")
    tdir = demo_ws()
    twin = twin_of(tdir, tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    fifo: Path | None = None

    def make(path: Path) -> None:
        if kind == "dir":
            path.mkdir()
        elif kind == "fifo":
            os.mkfifo(path)
        elif kind == "symlink-to-fifo":
            path.symlink_to(outside / "accounts.fifo")
        elif kind == "symlink-to-dir":
            path.symlink_to(outside, target_is_directory=True)
        else:
            path.symlink_to(outside / "missing.json")

    try:
        if kind == "symlink-to-fifo":
            os.mkfifo(outside / "accounts.fifo")
        for root in (tdir, twin):
            make(root / "accounts.json")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create a {kind} here: {type(exc).__name__}")
    if "fifo" in kind:
        fifo = tdir / "accounts.json"
    calls = spy_load_accounts(monkeypatch)
    fixed_clock(monkeypatch)
    code, out, err = notebook_bounded(capsys, fifo=fifo)
    assert calls == []  # never handed to the reader, hence never opened
    assert_like_the_unwired_writer(tdir, twin, code, out, err, created=2)
    assert_account_as_if_absent(tdir)
    assert_notebook_codes_only(tdir)


@pytest.mark.parametrize("link", [False, True], ids=["regular", "symlink-to-regular"])
def test_hyp793_regular_accounts_with_a_victim_still_suppresses_account(
        link: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """A regular ``accounts.json`` (or a symlink to one: ``is_file`` follows it, as hunt's
    reader does) IS read by the shared reader: a ``victim`` key suppresses ACCOUNT."""
    tdir = demo_ws()
    victim = json.dumps({"victim": "B", "identities": {"a": {"Cookie": "sid=TOK-a"}}})
    if link:
        outside = tmp_path / "outside-accounts.json"
        outside.write_text(victim, encoding="utf-8")
        (tdir / "accounts.json").symlink_to(outside)
    else:
        write_accounts(tdir, victim)
    calls = spy_load_accounts(monkeypatch)
    fixed_clock(monkeypatch)
    code, out, _ = notebook_bounded(capsys)
    assert calls == [(DEMO, True)]
    assert code == 0 and out.splitlines()[-1] == esc_line(1, 0)
    assert by_code(tdir, ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED) == []
    assert dedup_keys(tdir) == [DEMO_LOGIC_KEY]


# --- I620 shape of the notebook emission -----------------------------------------------------

@pytest.mark.parametrize(("hosts", "leads", "accounts"), [
    ((), (), None),
    ([], [lead("xss", "h.example"), lead("sqli", "h.example")], None),
    ((), [lead("idor", "h.example")], {"victim": "B"}),
    ((), [lead("idor", "h.example")], {"identities": {"a": {}, "b": {}}}),
    ((), [bl("h.example", confidence="low", signal="bl-stateparam")], None),
    ((), [lead("IDOR", "h.example"), lead("Business-Logic", "h.example"),
          lead("idor", ""), {"vuln_class": "idor"}, "junk"], None),
], ids=["nothing", "pilotable-only", "victim", "two-identities", "low", "malformed"])
def test_i620_no_candidate_none_no_clock_no_file(tmp_path: Path, hosts: Iterable[str],
                                                 leads: Iterable[Any], accounts: object) -> None:
    clock, calls = counting_clock()
    assert emit_notebook_escalations(tmp_path, "t.example", hosts=hosts, leads=leads,
                                     accounts=accounts, now=clock) is None
    assert calls == [] and files(tmp_path) == set()


def test_i620_one_clock_one_upsert_batch_order(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    batches: list[list[ReasonCode]] = []
    real = store_mod.upsert_many

    def spy(target_dir: Path, records: Iterable[EscalationRecord]) -> tuple[int, int]:
        batch = list(records)
        batches.append([r.reason_code for r in batch])
        return real(target_dir, batch)

    monkeypatch.setattr(emit_mod, "upsert_many", spy)
    clock, calls = counting_clock()
    leads = [bl("b.example"), lead("idor", "a.example"), lead("idor", "z.example")]
    res = emit_notebook_escalations(tmp_path, "t.example", hosts=["z.example", "a.example"],
                                    leads=iter(leads), now=clock)
    assert res == EmitResult(created=5, unchanged=0, skipped=0, error=None)
    assert calls == [FIXED_NOW] and len(batches) == 1
    assert batches[0] == [ReasonCode.SCOPE_AMBIGUOUS_ASSET] * 2 + [
        ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED] * 2 + [ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR]
    assert {r.ts for r in load(tmp_path).values()} == {FIXED_TS}
    again = emit_notebook_escalations(tmp_path, "t.example", hosts=["a.example", "z.example"],
                                      leads=leads, now=clock)
    assert again == EmitResult(created=0, unchanged=5, skipped=0, error=None)


@pytest.mark.parametrize("which", ["scope", "account", "logic", "all"])
def test_i620_cap_is_50_per_emitter(tmp_path: Path, which: str) -> None:
    assert MAX_SCOPE_RECORDS == MAX_AUTO_RECORDS == 50
    n = 51
    hosts = [f"h{i:02d}.other.example" for i in range(n)] if which in ("scope", "all") else []
    leads: list[dict[str, object]] = []
    if which in ("account", "all"):
        leads += [lead("idor", f"a{i:02d}.example") for i in range(n)]
    if which in ("logic", "all"):
        leads += [bl("c.example", f"/cart/{i:02d}") for i in range(n)]
    res = emit_notebook_escalations(tmp_path, "t.example", hosts=hosts, leads=leads,
                                    now=lambda: FIXED_NOW)
    groups = 3 if which == "all" else 1
    assert res == EmitResult(created=50 * groups, unchanged=0, skipped=groups, error=None)
    stored = load(tmp_path)
    for code in NOTEBOOK_CODES:
        count = sum(r.reason_code is code for r in stored.values())
        assert count in (0, 50)


@pytest.mark.parametrize("target", ["user:pw@demo.example", "demo example", "", "a=b.example"])
def test_i620_refused_target_records_nothing(tmp_path: Path, target: str) -> None:
    res = emit_notebook_escalations(tmp_path, target, hosts=["x.example"],
                                    leads=[lead("idor", "h.example"), bl("h.example")],
                                    now=lambda: FIXED_NOW)
    assert res == EmitResult(created=0, unchanged=0, skipped=3, error=None)
    assert files(tmp_path) == set()


def _seeded_store(tmp_path: Path) -> bytes:
    res = emit_scope_ambiguous(tmp_path, "t.example", ["old.example"], now=lambda: FIXED_NOW)
    assert res.created == 1
    return (tmp_path / ESCALATIONS_FILE).read_bytes()


@pytest.mark.parametrize("failure", ["oserror", "corrupt", "nan", "raise"])
def test_i620_failure_reports_the_class_name_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  failure: str) -> None:
    before = _seeded_store(tmp_path)
    now: Callable[[], float] = lambda: FIXED_NOW  # noqa: E731
    expected = {"oserror": "OSError", "corrupt": "StoreError", "nan": "ValueError",
                "raise": "ValueError"}[failure]
    if failure == "oserror":
        def boom(path: Path, record: object, *, repair: bool) -> str:
            raise OSError("no space left at /home/someone token=abc")
        monkeypatch.setattr(store_mod, "append_jsonl", boom)
    elif failure == "corrupt":
        before = b'{"schema": "bughunter/escalation@2"}\nnot json\n'
        (tmp_path / ESCALATIONS_FILE).write_bytes(before)
    elif failure == "nan":
        now = lambda: math.nan  # noqa: E731
    else:
        def bad() -> float:
            raise ValueError("clock secret=s3cr3t")
        now = bad
    # one REFUSED scope host + one REFUSED account host: skipped == 2 once the batch is built
    # (store failures); a clock failure happens BEFORE the batch, so nothing is counted yet.
    skipped = {"oserror": 2, "corrupt": 2, "nan": 0, "raise": 0}[failure]
    res = emit_notebook_escalations(tmp_path, "t.example", hosts=["x.example", "bad host"],
                                    leads=[lead("idor", "h.example"), lead("idor", "bad host"),
                                           bl("h.example")],
                                    now=now)
    assert res == EmitResult(created=0, unchanged=0, skipped=skipped, error=expected)
    assert (tmp_path / ESCALATIONS_FILE).read_bytes() == before


@pytest.mark.parametrize("hosts", [
    ["other.example"], ["b.example", "a.example", "a.example", "bad host", "u:pw@x.example"],
    [f"h{i:02d}.other.example" for i in range(53)],
], ids=["one", "refused-and-dupes", "beyond-cap"])
@pytest.mark.parametrize("leads", [
    (), [lead("xss", "h.example")], [bl("h.example", confidence="low")],
], ids=["no-lead", "pilotable", "low"])
def test_i620_tranche1_equivalence(tmp_path: Path, hosts: list[str],
                                   leads: list[dict[str, object]]) -> None:
    """Without an ACCOUNT / LOGIC candidate, the notebook emitter == ``emit_scope_ambiguous``:
    same result, same ts, same bytes (a workspace without such a lead behaves as at 819e1fc)."""
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    ref = emit_scope_ambiguous(one, "t.example", hosts, now=lambda: FIXED_NOW)
    got = emit_notebook_escalations(two, "t.example", hosts=hosts, leads=leads,
                                    accounts={"victim": "B"}, now=lambda: FIXED_NOW)
    assert got == ref
    assert files(one) == files(two)
    assert (one / ESCALATIONS_FILE).read_bytes() == (two / ESCALATIONS_FILE).read_bytes()


@pytest.mark.parametrize("refused", [False, True], ids=["ok", "hunt-md-refused"])
@pytest.mark.parametrize("emission", ["recorded", "failed", "absent"])
def test_i620_cli_one_line_last_exact_format_exit_code(
        emission: str, refused: bool, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    if emission == "absent":
        strip_routing_candidates(tdir)
    if emission == "failed":
        (tdir / ESCALATIONS_FILE).write_bytes(b"not json\n")
    if refused:
        (tdir / "hunt.md").mkdir()
    fixed_clock(monkeypatch)
    code, out, err = notebook(capsys)
    assert code == (2 if refused else 0)
    lines = (out + err).splitlines()
    assert sum("escalations" in ln for ln in lines) == (0 if emission == "absent" else 1)
    if emission == "recorded":
        assert out.endswith(f"\n{esc_line(2, 0)}\n") and "escalation" not in err
    elif emission == "failed":
        assert "escalation" not in out
        assert err.endswith(f"\n{NOTE_FAIL.format('StoreError')}\n")
        assert (tdir / ESCALATIONS_FILE).read_bytes() == b"not json\n"
    else:
        assert "escalation" not in out + err
        assert not (tdir / ESCALATIONS_FILE).exists()


def _function(path: Path, name: str) -> ast.FunctionDef:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    (node,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    return node


def _names(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            found.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            found.add(sub.attr)
        elif isinstance(sub, ast.alias):
            found.add(sub.asname or sub.name)
            found.add(sub.name)
    return found


def test_i620_cmd_notebook_has_one_escalation_import_of_the_notebook_emitter() -> None:
    func = _function(CLI_PY, "cmd_notebook")
    imports: list[ast.Import | ast.ImportFrom] = []
    for node in ast.walk(func):
        if isinstance(node, ast.ImportFrom) and not node.level:
            module = node.module or ""
            if (module.startswith("bughunter.escalation") or module == "bughunter" and any(
                    a.name.startswith("escalation") for a in node.names)):
                imports.append(node)
        elif isinstance(node, ast.Import) and any(
                a.name.startswith("bughunter.escalation") for a in node.names):
            imports.append(node)
    assert len(imports) == 1
    (imp,) = imports
    assert isinstance(imp, ast.ImportFrom) and imp.module == "bughunter.escalation.emit"
    assert [(a.name, a.asname) for a in imp.names] == [("emit_notebook_escalations", None)]
    assert "emit_scope_ambiguous" not in _names(func)
    calls = [n for n in ast.walk(func) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Name) and n.func.id == "emit_notebook_escalations"]
    assert len(calls) == 1  # ONE emission per command (hyp. 766)


# --- I621 uniqueness by dedup_key across notebook + hunt (rig REPRODUCED) --------------------

class _NoBrain:
    def complete(self, req: object) -> object:  # pragma: no cover - must never run
        raise AssertionError("no model call in these scenes")


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


@pytest.fixture
def hits(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The fake transport (every origin answers 200) + the fast guard; the request log."""
    seen: list[str] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(f"{req.url.host}:{req.url.port}")
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    def fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(handle),
                                                     follow_redirects=False))

    def fast_guard(scope: Any, target: str) -> ScopeGuard:
        return ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                        requests_per_second=1000))

    monkeypatch.setattr(cli, "make_provider", lambda card: _NoBrain())
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", fake_http)
    monkeypatch.setattr(config, "build_guard", fast_guard)
    return seen


def hunt(capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    code = cli.main(["hunt", DEMO])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def freeze(path: Path) -> tuple[bytes, int]:
    """Set a PAST mtime, return (bytes, mtime_ns): any rewrite would change the mtime."""
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    return path.read_bytes(), path.stat().st_mtime_ns


def dedup_keys(tdir: Path) -> list[str]:
    return [r["dedup_key"] for r in rows(tdir)]


def test_i621_notebook_then_hunt_exactly_one_record_per_key(
        hits: list[str], monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    assert not (tdir / "accounts.json").exists() and not (tdir / "leads.json").exists()
    code, out, _ = notebook(capsys)
    assert code == 0 and out.splitlines()[-1] == esc_line(2, 0)
    assert_notebook_codes_only(tdir)
    path = tdir / ESCALATIONS_FILE
    frozen = freeze(path)
    code, out, _ = hunt(capsys)
    assert code == 0 and "mode=auto-hunt" in out and hits  # the PURE auto pass ran
    assert out.splitlines()[-1] == esc_line(0, 2)
    assert (path.read_bytes(), path.stat().st_mtime_ns) == frozen
    assert dedup_keys(tdir) == [DEMO_ACCT_KEY, DEMO_LOGIC_KEY]
    assert len(set(dedup_keys(tdir))) == len(rows(tdir)) == 2


def test_i621_hunt_then_notebook_is_symmetric(
        hits: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    plain = write_notebook(tdir, hunt_root=HUNT_ROOT)  # leads.json PRODUCED by the writer
    assert plain.refused == () and not (tdir / ESCALATIONS_FILE).exists()
    code, out, _ = hunt(capsys)
    assert code == 0 and "mode=auto-hunt" in out and out.splitlines()[-1] == esc_line(2, 0)
    path = tdir / ESCALATIONS_FILE
    frozen = freeze(path)
    code, out, _ = notebook(capsys)
    assert code == 0 and out.splitlines()[-1] == esc_line(0, 2)
    assert (path.read_bytes(), path.stat().st_mtime_ns) == frozen
    assert dedup_keys(tdir) == [DEMO_ACCT_KEY, DEMO_LOGIC_KEY]


def test_i621_reruns_keep_two_lines(hits: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    seen: list[str] = []
    for step in (notebook, notebook, hunt, hunt):
        code, out, _ = step(capsys)
        assert code == 0
        seen.append(out.splitlines()[-1])
        assert len(rows(tdir)) == len(set(dedup_keys(tdir))) == 2
    assert seen == [esc_line(2, 0), esc_line(0, 2), esc_line(0, 2), esc_line(0, 2)]


def test_i621_a_dismissed_account_is_never_reopened(
        hits: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    assert notebook(capsys)[0] == 0
    rid = record_id(DEMO_ACCT_KEY)
    capsys.readouterr()
    assert cli.main(["escalations", DEMO, "dismiss", rid]) == 0
    assert len(rows(tdir)) == 3  # 2 + 1 transition line
    for step in (notebook, hunt):
        code, out, _ = step(capsys)
        assert code == 0 and out.splitlines()[-1] == esc_line(0, 2)
    assert len(rows(tdir)) == 3
    stored = load(tdir)
    assert stored[DEMO_ACCT_KEY].state is State.dismissed
    assert stored[DEMO_LOGIC_KEY].state is State.open


def test_i621_accounts_changed_between_notebook_and_hunt(
        hits: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    tdir = demo_ws()
    assert notebook(capsys)[0] == 0
    write_accounts(tdir, {"identities": {"a": {"Cookie": "sid=TOK-a"},
                                         "b": {"Cookie": "sid=TOK-b"}}})
    code, out, _ = hunt(capsys)
    assert code == 0 and "mode=auto-hunt" in out  # no configured vertical: still PURE
    assert out.splitlines()[-1] == esc_line(0, 1)  # LOGIC only; no ACCOUNT candidate
    assert dedup_keys(tdir) == [DEMO_ACCT_KEY, DEMO_LOGIC_KEY]
    assert load(tdir)[DEMO_ACCT_KEY].state is State.open


ALIAS = "alias.example"


@pytest.mark.parametrize("order", ["notebook-via-alias-first", "hunt-first"])
def test_i621_workspace_alias_records_the_resolved_workspace_name(
        order: str, hits: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """A symlinked workspace alias (``bughunter_alias.example -> bughunter_demo.example``)
    names the SAME workspace: ``notebook`` through the alias records the RESOLVED workspace
    name (never the alias), so its ``dedup_key`` equal those of ``hunt`` through the real name
    and each key keeps EXACTLY one line, whatever the order."""
    tdir = demo_ws()
    alias = config.target_dir(ALIAS)
    alias.symlink_to(tdir.name, target_is_directory=True)
    assert alias.name != tdir.name and alias.resolve() == tdir.resolve()
    if order == "hunt-first":
        assert write_notebook(tdir, hunt_root=HUNT_ROOT).refused == ()
        steps = [(hunt, DEMO), (notebook, ALIAS)]
    else:
        steps = [(notebook, ALIAS), (hunt, DEMO)]
    seen: list[str] = []
    for step, name in steps:
        capsys.readouterr()
        code = cli.main([step.__name__, name])
        out = capsys.readouterr().out
        assert code == 0
        seen.append(out.splitlines()[-1])
    assert seen == [esc_line(2, 0), esc_line(0, 2)]
    assert {r["target"] for r in rows(tdir)} == {DEMO}
    assert dedup_keys(tdir) == [DEMO_ACCT_KEY, DEMO_LOGIC_KEY]
    assert len(rows(tdir)) == len(set(dedup_keys(tdir))) == 2
    assert ALIAS.encode() not in (tdir / ESCALATIONS_FILE).read_bytes()


# --- I622 the traffic-dependent emitters stay hunt-time --------------------------------------

def test_i622_notebook_emitter_has_no_traffic_input_nor_emitter() -> None:
    func = _function(EMIT_PY, "emit_notebook_escalations")
    params = {a.arg for a in [*func.args.args, *func.args.kwonlyargs, *func.args.posonlyargs]}
    assert params == {"target_dir", "target", "hosts", "leads", "accounts", "now"}
    assert not {"origins", "window"} & params
    assert not {"access_records", "policy_records", "emit_auto_escalations"} & _names(func)
    assert {"scope_ambiguous_records", "account_records", "logic_records",
            "second_identity_present", "account_hosts", "logic_leads",
            "upsert_many"} <= _names(func)
    cmd = _function(CLI_PY, "cmd_notebook")
    assert not {"_emit_auto_escalations", "_collecting_reporter", "_outside_window",
                "emit_auto_escalations", "origins", "window"} & _names(cmd)


# --- I623 preserved behaviour (twin) and static tranche pins ---------------------------------

@pytest.mark.parametrize("scene", ["demo", "demo-drops", "hyp758"])
def test_i623_outputs_byte_identical_to_the_unwired_writer(
        scene: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    if scene == "hyp758":
        tdir, target = shop_ws([(f"https://{SHOP}/orders/77", ())], assets=(SHOP,)), SHOP
    else:
        tdir, target = demo_ws(), DEMO
        if scene == "demo-drops":
            append_endpoints(tdir, ["https://other.example/api/x",
                                    "https://legacy.demo.example/api/x"])
    twin = tmp_path / "twin" / tdir.name
    shutil.copytree(tdir, twin)
    fixed_clock(monkeypatch)
    code, out, err = notebook(capsys, target)
    plain = write_notebook(twin, hunt_root=HUNT_ROOT)  # the notebook alone, no emission
    assert code == (2 if plain.refused else 0) == 0
    after, alone = snapshot(tdir), snapshot(twin)
    assert {k: v for k, v in after.items() if k not in EXTRA} == alone
    assert set(after) - set(alone) == EXTRA
    status_lines = "".join(f"{n}: {s}\n" for n, s in plain.statuses)
    created = {"demo": 2, "demo-drops": 3, "hyp758": 2}[scene]
    assert out == status_lines + f"{esc_line(created, 0)}\n"
    assert err == "".join(f"note: {n}\n" for n in plain.notes)
    assert (json.loads((tdir / "leads.json").read_bytes())["dropped_out_of_scope"]
            == json.loads((twin / "leads.json").read_bytes())["dropped_out_of_scope"])


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment."""
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        for name in names:
            out[name] = hashlib.sha256(segment.encode("utf-8")).hexdigest()
    return out


# TRANCHE pins (S18-C, PLAN I623(b), amendment rule of I611): computed on `git show 819e1fc:…`.
# A later increment that changes one of these definitions AMENDS the pin explicitly.
# S18-D (PLAN §S18D.9): the S18D_AMENDED pins are RECALCULATED on the S18-D definitions.
# S18-E (PLAN §S18E.11(B)): cmd_hunt, _run_pure_autohunt, _run_pure_autovalidate and cmd_validate
# RECALCULATED on the S18-E definitions (one breaker-arming statement each); S18D_AMENDED now
# reads "amended since 819e1fc".
CLI_PINS = {
    # S19 (PLAN §S19.13(1)): RECALCULATED on the live cli.py (free-hunt now serves http_fetch/
    # emit_finding and advertises hunter_tool_specs()); cmd_hunt stays in S18D_AMENDED.
    # S19-FIX-EVIDENCE-HANDLE (PLAN v1.78.1, §S19.13 discipline): RECALCULATED LIVE again — the
    # free-hunt tools dict now serves http_probe wrapped by HttpFetch.with_evidence_ref
    # (was 3f36fbad440bc4b0bb4dea5284ccaabe82d305b14869a6cb71ace8c858db25c2 at 7b9358b).
    # S19-B-BENIGN-POST (PLAN §S19B.9, hyp. 856): RECALCULATED LIVE — cmd_hunt now collects the
    # refused mutating POSTs and upserts human-review escalation records via the record/store API
    # (lazy imports inside the function); cmd_hunt stays in S18D_AMENDED (was
    # 90a4d85f30fd11667091f4c5bacd64f82a28178e7b7e1a9f5353156ca617bce9 at 084e7a9).
    # CC1 (PLAN §CC1.8): RECALCULATED LIVE, compensated by I798
    # GUIDE1 (PLAN §GUIDE1.7): RECALCULATED LIVE, compensated by I824 — cmd_hunt gains the
    # 2nd-account IDOR synthesis block (synth_idor_inputs when >= 2 identities and no id_map);
    # cmd_hunt stays in S18D_AMENDED (was
    # 1b887b90db73127490f5ca0ee4ac0430d191cae1aaaff774cc868a8dd347e073 at 24993be).
    # BH73 (PLAN §BH73.7): RECALCULATED EN DIRECT / LIVE (not a hardcoded hash) — §BH73.5 amends
    # the body of cmd_hunt (double opt-in `--as` resolution + model_hunt_eyes eyes), so its AST
    # hash moves; cmd_hunt stays in S18D_AMENDED, so test_i623_pins_match_git_show_of_the_base
    # still requires base != live for it (never stale). Was
    # 3c08b74a80ae5ad4fabfec583a5f278b21dce14bceff9956b7e8624bea90a164 (v1.90, af31dc1).
    "cmd_hunt": _definition_hashes(CLI_PY.read_text(encoding="utf-8"))["cmd_hunt"],
    "_run_pure_autohunt": "3ede1044dff56cdc1eab2b5187938d1fff0f46e2a798425f13d4095f8b27e7a8",
    "_run_pure_autovalidate": "de91b36a455b7f094e9b801aaebfe1c0987237baf1e3d229358aeb06bc518565",
    "_emit_auto_escalations": "9ec170ae49686ef226bf86944d8690995bce75414fa70449b5522328ad529fa4",
    "_collecting_reporter": "a812981ef5d5622f050866db4360f2ea9e3e6a5ef03b7340194e65cf44f3f26f",
    "_outside_window": "c95a4efac5d51850e35f0a03c709da07f275fc4bef0d8bc1f5b4f277f7ab7e2b",
    "_load_accounts": "2040d37f41913b5babbdaf7267204a95b13ea8e95fc4dc01dda1a1a9f2a44410",
    # BH73 (PLAN §BH73.13): RECALCULATED LIVE, compensated by I1080 (was
    # 75435168a692a527ed61296844e14140d83eedac7b8f5e8829883c213d3b0809 at 1dd6543).
    # BH75 (PLAN §BH75.6): RECALCULATED LIVE, compensated by I1097 (was
    # 5844a98a4a919bdb2e45f005b13e62824cef5cfd7ab1502688e77d1f691b5a81 at d4c20a0).
    "cmd_validate": "dc584eb9fcdfec2df692d4db27c00d6782d6c267e68ab3795fc6da6002084dcc",
    # MH1 (PLAN §MH1.8): RECALCULATED LIVE, compensated by I715 (was
    # fdbbd86a85eb9dc4a8e7dd4bdcfbd380a6111a85273091c4955ddf19382582ef at 746662f).
    # BH24 (PLAN §BH24.9): RECALCULATED LIVE, compensated by I743 (was
    # bbf70a50d674a45ff6efe9be234ec88ccf8771b807f4f8a1b58f7089f7215fdc at f5463f8).
    "cmd_report": "65b1772807b97128be81d8011397bf746b7b343ce83d733067e53ed88bcdd406",
    "cmd_escalations": "2591ff271767c10fb00ff1f903b794e7aae556eebd2521ef1f85d5712f78a907",
}
EMIT_PINS = {
    "MAX_SCOPE_RECORDS": "63fd84c755093e71818e3b0269f4ad1899a5b81ae5563b17f19161dd30dd3d28",
    "SCOPE_RAW_REF": "674a47ab4b22b7aa22bb18642a1c12cfb2e54511b9fdd1ae9ff134a2f0c76599",
    "MAX_AUTO_RECORDS": "187effa713f65af6159dc11ff9baf8dced44f523a992215b5b0bdc71ae647721",
    "ACCOUNT_CLASSES": "04e2ab2c2c524d3c318f25336966391d9f9ebd5ce320cbe4dc1421f2bff1cd52",
    "LOGIC_CLASSES": "11c03238bcdb9d6c02601c4c340f289ce4703c1c76e534378a51d5304117c995",
    "LOGIC_CONFIDENCES": "286659161fad81b00579b36f526f99848a4b1aa066dd2123ccee780f329758ee",
    "LEADS_RAW_REF": "8c0a6dcf5f2f94a7e09bc6a9bd815ef92350992e63e3376313cc6f41dcd49a8a",
    "POLICY_RAW_REF": "5b9d1c9cda6a2e16de9d753fe3ee6bdfd678eeff1d8374db4e477e17f4ceaa98",
    "HUMAN_ACTOR": "7d16aa876575d48948c925c22b2f0a0a9c21b294cedd7eab8b1270864b475eee",
    "NETLOC_RE": "80069d7a0749919881d7eb5ac49fce8ede325f9c7a1dad83e22bd468ce6122d1",
    "ENDPOINT_ID_RE": "28c9221cbd97f35bc1c742a197f25dd911ac561a2ebdd3e0d28e90ee1fd90d94",
    "ScopeEmit": "40c832767f090b99873676b2dd7bfa34f3597a9e329c70f885a8277d3983f5a9",
    "EmitResult": "a2a6cb46d002f33fadb9ef566a895325458846d036d20ffeb2671e5dd448c6ec",
    "LogicLead": "ca26a55a740247903584841dd9ccf29d7aa967b8eca5645df20d97e1060d5235",
    "_iso_utc": "269d21a29411af0005739b8d17a1f29fec84768996d35e2c54e2aa0de8498cb6",
    "scope_ambiguous_records": "a49e2b28570c13520fda36030fa43dcb9f9cd77e79099038e5cba602a8853a30",
    "emit_scope_ambiguous": "6c8e02d6e1f511ce2bd2246b0890b5849457ed1f239ae665d165e60e5e6b777d",
    "_nonempty": "e4de3ebd8aaa09e8fbc4c0c72a5e8450c3674a0ab1aa130cc9f43071fe90defa",
    "lead_key": "5ff226d7765a0d4afa3dba6b61836c7e9f58f4e86f7eef80b22209c600295b7a",
    "_endpoint_id": "41596d615a2e525afc92e2faf004c155228c438962ff42fd696fdca47a53b3ba",
    "_lead_class": "cc43db129491354387aa795cb49a3e0cfd306b84f4ec53031c8420a2dcb24a07",
    "second_identity_present": "6c353fec1b71ce682cdbf08d75c217052f2f64d629dcb7f9346f77e1ad4aa0c1",
    "account_hosts": "a8b759f0c4744745d50f18d2355b239c57766d0cfbae2d03e656eff3707a95b2",
    "logic_leads": "45cbe93fe0620e3c76c5caf321b91c9250797aceafe2f015afb94a41897c4da3",
    "_unique_strings": "432ff2b612bd37b0247dd0487cae5a0fca059a9a7901b26f4a0cd0db3fd47b00",
    "_capped": "c3e70d0bdf9365857632fcbf2f4a6372c81db84c336171054d686a41f1a954bf",
    "_netloc_records": "5d058581fa6bc87e6c13a4cf47565eda75ea165464ba0ab0f57d8fa5ee6df3ab",
    "policy_records": "7c66007e27acbc6b1541743c6e68b0b880901bf70905f601b8cf6d284c230bf2",
    "access_records": "02c6527a26eb4c9e6646ec22fd70394d5307fbc6bb9d81bd26f3a8bb2f24d1fc",
    "account_records": "c3bad1d2cd80fc9136bed35f644bc834dcf5ca12450af233be2eaba9dbf0c0b3",
    "logic_records": "e7b77d87b7f3c1759922e9c89e530e5021c06679055c7c01ef95d0b0d11bba8b",
    "emit_auto_escalations": "e721dc57316f7ba9513bc7d6efe8d8807d3c719ce4a4578bba591d59e589a3b4",
    "human_resolution": "ceb745548ff8e2a347be095ff8c97a9c24fd2e6714798047f2cd38c9f502d0d2",
}
# MH1 (PLAN §MH1.8): + cmd_report, per-FILE, compensated by I715.
S18D_AMENDED = frozenset({"cmd_hunt", "_run_pure_autohunt", "_run_pure_autovalidate",
                          "_emit_auto_escalations", "cmd_validate", "emit_auto_escalations",
                          "cmd_report"})
FROZEN_PATHS = ["src/bughunter/orchestrator", "src/bughunter/notebook", "src/bughunter/tools",
                "src/bughunter/campaign", "src/bughunter/runner", "src/bughunter/memory",
                "src/bughunter/security", "src/bughunter/escalation/record.py",
                "src/bughunter/escalation/store.py", "tests/golden", "tests/fixtures",
                ":(exclude)src/bughunter/tools/http.py",
                # BH85 (PLAN §BH85.2): the NEW lanes package (under orchestrator)
                ":(exclude)src/bughunter/orchestrator/lanes",
                ":(exclude)src/bughunter/orchestrator/autohunt.py",
                ":(exclude)src/bughunter/security/scope_guard.py",
                # S18-E (PLAN §S18E.15.4): per-FILE exclusion of the csrf restore edit (I659).
                ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
                # S19 (PLAN §S19.13(2)): per-FILE excludes of the model-path toolbelt — the 3 new
                # tools files (under src/bughunter/tools) + tools_registry.py (under orchestrator).
                ":(exclude)src/bughunter/tools/recon/http_fetch.py",
                ":(exclude)src/bughunter/tools/finding_verifier.py",
                ":(exclude)src/bughunter/tools/emit_finding.py",
                ":(exclude)src/bughunter/orchestrator/tools_registry.py",
                # BH73 (PLAN §BH73.7): the NEW identity-carrier module (under src/bughunter/tools)
                ":(exclude)src/bughunter/tools/identity_carrier.py",
                # T1 (PLAN §T1.6): per-FILE, compensated by I688
                ":(exclude)src/bughunter/security/scope.py",
                # MH1 (PLAN §MH1.8): per-FILE, compensated by I715
                ":(exclude)src/bughunter/orchestrator/recon_pipeline.py",
                ":(exclude)src/bughunter/tools/recon/external.py",
                # PC1 (PLAN §PC1.7): per-FILE, compensated by I783
                ":(exclude)src/bughunter/orchestrator/react.py",
                # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
                ":(exclude)src/bughunter/orchestrator/pipeline.py",
                ":(exclude)src/bughunter/orchestrator/run_control.py",
                # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
                ":(exclude)src/bughunter/memory/replay.py",
                ":(exclude)src/bughunter/tools/proof.py",
                ":(exclude)src/bughunter/tools/replay.py",
                ":(exclude)src/bughunter/tools/base.py",
                ":(exclude)src/bughunter/tools/recon/http_probe.py",
                ":(exclude)src/bughunter/tools/vuln/cmdi_probe.py",
                ":(exclude)src/bughunter/tools/vuln/cors_probe.py",
                ":(exclude)src/bughunter/tools/vuln/idor_probe.py",
                ":(exclude)src/bughunter/tools/vuln/jwt_probe.py",
                ":(exclude)src/bughunter/tools/vuln/nosqli_probe.py",
                ":(exclude)src/bughunter/tools/vuln/open_redirect_probe.py",
                ":(exclude)src/bughunter/tools/vuln/path_traversal_probe.py",
                ":(exclude)src/bughunter/tools/vuln/sqli_probe.py",
                ":(exclude)src/bughunter/tools/vuln/ssti_probe.py",
                ":(exclude)src/bughunter/tools/vuln/xss_probe.py",
                # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
                ":(exclude)src/bughunter/memory/ledger.py",
                ":(exclude)src/bughunter/memory/views.py",
                ":(exclude)src/bughunter/campaign/report.py",
                # BH26 (PLAN §BH26.6): per-FILE, compensated by I929
                ":(exclude)src/bughunter/notebook/leads.py",
                # BH68 (PLAN §BH68.7): per-FILE, compensated by I943
                ":(exclude)src/bughunter/notebook/writer.py",
                # GUIDE1 (PLAN §GUIDE1.7): per-FILE, compensated by I824 (the tranche's own guard)
                ":(exclude)src/bughunter/orchestrator/context.py",
                ":(exclude)src/bughunter/orchestrator/verticals.py",
                ":(exclude)src/bughunter/notebook/scoring.py",
                ":(exclude)tests/golden/routing_single_card.json",
                ":(exclude)tests/golden/burp_off.json",
                ":(exclude)tests/golden/pipeline_idor_orchestration.json",
                ":(exclude)tests/golden/campaign_report.md",
                ":(exclude)tests/golden/campaign_report.json",
                # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
                ":(exclude)tests/golden/s4_state_files.json"]


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, check=False)
    except OSError:
        return None


def _git_ready() -> bool:
    if not (REPO / ".git").exists():
        return False
    probe = _git("rev-parse", "--is-inside-work-tree")
    return probe is not None and probe.returncode == 0


def test_i623_frozen_definitions_are_byte_identical_to_the_base() -> None:
    cli_now = _definition_hashes(CLI_PY.read_text(encoding="utf-8"))
    assert {n: cli_now.get(n) for n in CLI_PINS} == CLI_PINS
    emit_now = _definition_hashes(EMIT_PY.read_text(encoding="utf-8"))
    assert {n: emit_now.get(n) for n in EMIT_PINS} == EMIT_PINS
    assert set(emit_now) - set(EMIT_PINS) == {
        "emit_notebook_escalations", "AVAIL_RAW_REF_PREFIX", "availability_records"}  # ADDITIVE


def test_i623_pins_match_git_show_of_the_base() -> None:
    known = _git("cat-file", "-e", f"{BASE}^{{commit}}") if _git_ready() else None
    if known is None or known.returncode != 0:
        pytest.skip("git history unavailable: the content pins above are the guard")
    for rel, pins in (("src/bughunter/cli.py", CLI_PINS),
                      ("src/bughunter/escalation/emit.py", EMIT_PINS)):
        shown = _git("show", f"{BASE}:{rel}")
        assert shown is not None and shown.returncode == 0
        base = _definition_hashes(shown.stdout.decode("utf-8"))
        kept = {n: v for n, v in pins.items() if n not in S18D_AMENDED}
        assert {n: base[n] for n in kept} == kept, rel
        assert all(base[n] != pins[n] for n in pins if n in S18D_AMENDED), rel  # never stale
    assert set(CLI_PINS) | set(EMIT_PINS) >= S18D_AMENDED
    diff = _git("diff", "--quiet", BASE, "--", *FROZEN_PATHS)
    assert diff is not None and diff.returncode == 0, FROZEN_PATHS


# --- I624 benign -----------------------------------------------------------------------------

SEEDS = ("PHPSESSID", "TOK-", "Bearer", "s3cr3tT0k3n", "alice", "bob", "corp.example",
         "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxIn0", "AKIAABCDEFGHIJKLMNOP", "hunter2",
         "password", "token", "price")
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"


def _segment_fixed_point(value: str) -> bool:
    return all(redact_observation_text(s) == s for s in re.split(r"[:/?#]", value) if s)


@pytest.mark.parametrize("identities", [("alice",), ("alice", "bob")])
def test_i624_seeded_accounts_and_endpoints_never_reach_a_record_or_a_line(
        identities: tuple[str, ...], monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    accounts = {"identities": {name: {"Cookie": f"PHPSESSID=TOK-{name}-s3cr3t",
                                      "Authorization": "Bearer s3cr3tT0k3n",
                                      "email": f"{name}@corp.example"} for name in identities}}
    tdir = shop_ws([(f"https://{SHOP}/orders/{JWT}", ()),
                    (f"https://{SHOP}/cart?token=AKIAABCDEFGHIJKLMNOP", ("token",)),
                    (f"https://{SHOP}/users/42?password=hunter2", ("password",)),
                    (f"https://{SHOP}/item?price=1", ("price",))], accounts=accounts)
    fixed_clock(monkeypatch)
    code, out, err = notebook(capsys, SHOP)
    classes = {str(x["vuln_class"]) for x in load_leads(SHOP)}
    assert {"idor", BL} <= classes  # precondition: candidates ARE routed
    assert code == 0
    data = (tdir / ESCALATIONS_FILE).read_bytes()
    lines = [ln for ln in (out + err).splitlines() if "escalations" in ln]
    assert lines == [esc_line(4 if len(identities) == 1 else 3, 0)]
    for seed in SEEDS:
        assert seed.encode() not in data, seed
        assert all(seed not in ln for ln in lines), seed
    stored = load(tdir)
    codes = {r.reason_code for r in stored.values()}
    assert (ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED in codes) is (len(identities) == 1)
    assert ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR in codes and codes <= NOTEBOOK_CODES
    for r in stored.values():
        idents = [r.target, r.dedup_key, *(v for v in vars(r.subject).values() if v),
                  *([r.trigger.raw_ref] if r.trigger.raw_ref else [])]
        assert all(_segment_fixed_point(v) for v in idents), idents
        assert r.subject.identity is None and r.subject.origin is None
        assert r.resolution is None and redact_observation_text(r.ask) == r.ask


# --- I625 .gitignore -------------------------------------------------------------------------

LOCAL_SETTINGS = ".claude/settings.local.json"


def test_i625_local_settings_is_an_exact_gitignore_line() -> None:
    lines = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert LOCAL_SETTINGS in lines
    i = lines.index(LOCAL_SETTINGS)
    assert lines[i - 2:i] == [
        ".claude/worktrees/",
        "# Claude Code per-user local settings (permissions, local paths; never commit)."]


def test_i625_ignored_independently_of_the_global_excludes() -> None:
    if not _git_ready():
        pytest.skip("git or .git unavailable: the exact-line check above is the guard")
    no_global = ("-c", "core.excludesFile=/dev/null")
    res = _git(*no_global, "check-ignore", "-q", "--no-index", LOCAL_SETTINGS)
    assert res is not None and res.returncode == 0
    tracked = _git("ls-files", "-z", "--", ".claude/README.md", ".claude/agents",
                   ".claude/commands")
    assert tracked is not None and tracked.returncode == 0
    names = [n for n in tracked.stdout.decode("utf-8").split("\0") if n]
    assert ".claude/README.md" in names
    assert any(n.startswith(".claude/agents/") for n in names)
    assert any(n.startswith(".claude/commands/") for n in names)
    for name in names:
        res = _git(*no_global, "check-ignore", "-q", "--no-index", name)
        assert res is not None and res.returncode == 1, name
    ignored = _git(*no_global, "ls-files", "-ci", "--exclude-standard")
    assert ignored is not None and ignored.returncode == 0 and ignored.stdout == b""
