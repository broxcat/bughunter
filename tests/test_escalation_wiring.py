"""S18-B-ESCALATION-WIRING — the four SAFE emitters and their CLI wiring (PLAN §S18B.2–§S18B.6;
I603 built identifiers, I604 ACCESS, I605 ACCOUNT, I606 LOGIC, I607 POLICY, I608 emission I/O,
I609 CLI wiring, I610 anti-noise, I611 strict regression, I615 benign — emitter side).

The emission happens in the CLI layer only (``cmd_hunt`` / ``_run_pure_autohunt`` /
``_run_pure_autovalidate``), from facts already exposed there: the ``on_unreachable``
callback, ``leads.json`` and the ``ScopeViolation`` at the boundary. ``autohunt.py`` is
untouched, so every counter, skip, exit code and existing line is unchanged: each CLI scene is
replayed from scratch with ``bughunter.escalation.emit_auto_escalations`` stubbed out
(``lambda *a, **k: None``) and the two runs are compared.

Hermetic: ``chdir(tmp_path)`` + ``BUGHUNTER_STATE_DIR`` under ``tmp_path``; the rig of
``tests/test_autohunt_e2e.py`` is REPRODUCED here (fake ``httpx.MockTransport``, fast guard),
not imported; synthetic ``*.test`` / ``*.example`` data, no network, no model.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

import bughunter.escalation as esc_pkg
from bughunter import cli, config
from bughunter.escalation import emit as emit_mod
from bughunter.escalation.emit import (
    ACCOUNT_CLASSES,
    ENDPOINT_ID_RE,
    HUMAN_ACTOR,
    LEADS_RAW_REF,
    LOGIC_CLASSES,
    LOGIC_CONFIDENCES,
    MAX_AUTO_RECORDS,
    NETLOC_RE,
    POLICY_RAW_REF,
    EmitResult,
    LogicLead,
    ScopeEmit,
    access_records,
    account_hosts,
    account_records,
    emit_auto_escalations,
    human_resolution,
    lead_key,
    logic_leads,
    logic_records,
    policy_records,
    second_identity_present,
)
from bughunter.escalation.record import (
    ASK,
    EscalationRecord,
    Family,
    PendingBehavior,
    ReasonCode,
    State,
    Subject,
    Trigger,
    TriggerSource,
    to_json_dict,
)
from bughunter.escalation.store import ESCALATIONS_FILE, StoreError, load
from bughunter.memory import Endpoint, Memory
from bughunter.memory.durable import LEDGER_LOCK_NAME
from bughunter.orchestrator.autohunt import AutoResult
from bughunter.security import ScopeGuard
from bughunter.security.halt import Halt
from bughunter.security.policy import ExecutionPolicy, TimeWindow
from bughunter.security.scope_guard import Decision
from bughunter.tools.base import ScopeViolation
from bughunter.tools.http import HttpClient
from bughunter.tools.safety import redact_observation_text

REPO = Path(__file__).resolve().parents[1]
AUTOHUNT = REPO / "src" / "bughunter" / "orchestrator" / "autohunt.py"
AUTOHUNT_SHA256_AT_BASE = "445a85f838e1e9e5b1c5534fc4a9412b5de88d98c3ac9efa4604d1cc147a9688"
# S18-E (PLAN §S18E.11(C)): the S18-E content of autohunt.py (OriginQuarantined per-lead skip).
AUTOHUNT_SHA256_S18E = "66f958444fa5dce790f6f1e7bae17e6391743eb74993b52f36cf3dd13b7b9617"
# MH1 (PLAN §MH1.8): RECALCULATED LIVE, compensated by I715 (was
# 66f958444fa5dce790f6f1e7bae17e6391743eb74993b52f36cf3dd13b7b9617 at 746662f) — host-fair caps.
AUTOHUNT_SHA256_MH1 = "cc98001e8493ed5499053d5d805570d8357be00868261c06c80f2e2f8aabf0b8"
MH1_BASE = "746662f"
# RE1 (PLAN §RE1.9): RECALCULATED LIVE, compensated by I814 — one line of run_autohunt
AUTOHUNT_SHA256_RE1 = "c21ec4a5d5daa582b5af8a0b318af67b990140d9b201ff5cc9e9a10ce73dabb4"
RE1_BASE = "24993be"
# GUIDE1 (PLAN §GUIDE1.7): RECALCULATED LIVE, compensated by I824 — eligible_leads sorts by
# lead_priority, run_autohunt/run_autovalidate build host_scores from score_assets, new
# load_assets_doc + the notebook.scoring import.
AUTOHUNT_SHA256_GUIDE1 = "7dbb59f2935c90afdf42caa35bd2e36935449a6369b0e654a000e75aba186981"
GUIDE1_BASE = "cfa1bc2"
# BH61 (PLAN §BH61.6): RECALCULATED LIVE — is_json_api_endpoint + _endpoint_param_in NEW, a
# body (JSON) variant added to run_autohunt, body localisation read off the draft endpoint in
# run_autovalidate. autohunt.py at 1dbd9d8 is still the GUIDE1 content (HF1/VA1/BH52 left it
# untouched), so the provenance chain gains one link: git show 1dbd9d8 == AUTOHUNT_SHA256_GUIDE1.
AUTOHUNT_SHA256_BH61 = "faf9a5efed93a07c4965feaf90ea3d936e2993797c8e05d4526efc0d09d0648d"
BH61_BASE = "1dbd9d8"
# BH62 (PLAN §BH62.6): RECALCULATED LIVE — nosqli GROUP variant (body-group): NOSQLI_GROUP_*
# constants, synth_point body-group branch, probe_args group_params, a 3rd (group) probe in
# run_autohunt, a body-group branch in run_autovalidate. autohunt.py at c4b775d is still the
# BH61 content (this tranche's base), so the provenance chain gains one link:
# git show c4b775d == AUTOHUNT_SHA256_BH61.
AUTOHUNT_SHA256_BH62 = "7326607eabd36c5d94953ae8fbdb6c6e0c0e40198108ac5918dfe935a14f6648"
BH62_BASE = "c4b775d"
# BH63 (PLAN §BH63.6): RECALCULATED LIVE — body_candidate_params NEW + GROUP path switched to
# it (run_autohunt l.1033 + run_autovalidate l.1214); no other src file. The BH62 content is
# exactly autohunt.py at 5a91346 (this tranche's base), so the provenance chain gains one link:
# git show 5a91346 == AUTOHUNT_SHA256_BH62.
AUTOHUNT_SHA256_BH63 = "3d37bb4ef967f5171c7a9c5d6a3eb2cc6bc21a6a71f4527315e15ef7950a60d1"
BH63_BASE = "5a91346"
BASE = "3b99b8f"
CARD = str(REPO / "tests" / "fixtures" / "offline-card.yaml")

TARGET = "http://host-a.test"
NAME = "http_host-a.test"  # R5: the WORKSPACE name, never the CLI argument
HOST, HOST_B = "host-a.test", "host-b.test"
ORIGIN_A, ORIGIN_B = f"{HOST}:8080", f"{HOST_B}:8081"
PATH = "/page"
EP1 = "ep_0000000000000001deadbeef"
EP2 = "ep_00000000000000020badcafe"
FIXED_NOW = 1797328800.123  # 2026-12-15T10:00:00.123Z (outside the 03:00-03:01 UTC window)
FIXED_TS = "2026-12-15T10:00:00.123Z"
LK_CART = "lk_aae773ec3b17edabe34eb890"  # lead_key("host-a.test", "/cart", "price", …)
LK_CHECKOUT = "lk_9c9937b18f487fa6a2f1b0d3"
NOTE_FAIL = ("note: escalations: not recorded ({}); no existing escalations.jsonl line "
             "rewritten")
UNREACHABLE_A = (f"auto-hunt: skipped unreachable lead: family=ssti origin={ORIGIN_A} "
                 "(ConnectError)")
VIOLATION_LINE = ("error: hunt aborted: ScopeViolation: scope denied [OUTSIDE_TIME_WINDOW]: "
                  "outside authorised hours")
SECRETS = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "AKIAABCDEFGHIJKLMNOP",
           "Bearer s3cr3tT0k3n", "Cookie: sid=c00k1e", "password=hunter2", "alice@corp.example",
           "u:pw@h.test", "%3D", "s3cr3t", "hunter2", "c00k1e")


def esc_line(created: int, unchanged: int, skipped: int = 0) -> str:
    line = f"escalations: {created} recorded, {unchanged} already present -> escalations.jsonl"
    return f"{line} ({skipped} not recorded)" if skipped else line


# --- rig (reproduced from tests/test_autohunt_e2e.py, not imported) --------------------------

@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


@dataclass
class Net:
    """Per-origin behaviour of the fake transport (decided per request, stateless)."""

    down: set[str] = field(default_factory=set)
    violation: dict[str, str] = field(default_factory=dict)  # origin -> ScopeViolation reason
    halt: set[str] = field(default_factory=set)
    boom: set[str] = field(default_factory=set)
    hits: list[str] = field(default_factory=list)

    def handle(self, req: httpx.Request) -> httpx.Response:
        origin = f"{req.url.host}:{req.url.port}"
        self.hits.append(origin)
        if origin in self.down:  # secret-bearing message: must never reach any output
            raise httpx.ConnectError(f"[Errno 111] refused {req.url}&tok=s3cr3t", request=req)
        if origin in self.violation:
            raise ScopeViolation(Decision(False, self.violation[origin], "x"))  # type: ignore[arg-type]
        if origin in self.halt:
            raise Halt("KILL_SWITCH", "test")
        if origin in self.boom:
            raise RuntimeError("boom")
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})


class _NoBrain:
    def complete(self, req: object) -> object:  # pragma: no cover - must never run
        raise AssertionError("no model call in these scenes")


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def wire(monkeypatch: pytest.MonkeyPatch, net: Net, *, window_closed: bool = False) -> None:
    def fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(net.handle),
                                                     follow_redirects=False))

    def fast_guard(scope: Any, target: str) -> ScopeGuard:
        if window_closed:  # the REAL guard refuses outside the window (no halt source)
            return ScopeGuard(scope.assets, ExecutionPolicy(
                required_user_agent="t/1.0", requests_per_second=1000,
                time_windows=[TimeWindow("03:00", "03:01", "UTC")]), clock=lambda: FIXED_NOW)
        return ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                        requests_per_second=1000))

    monkeypatch.setattr(cli, "make_provider", lambda card: _NoBrain())
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", fake_http)
    monkeypatch.setattr(config, "build_guard", fast_guard)


def lead(vuln_class: str, host: str = HOST, path: str | None = PATH,
         param: str | None = "name", **extra: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "target": {"host": host, "path": path, "param": param}, "vuln_class": vuln_class,
        "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
        "endpoint_ids": []}
    entry.update(extra)
    return entry


def bl(host: str = HOST_B, path: str = "/cart", param: str | None = "price",
       confidence: object = "medium", **extra: object) -> dict[str, object]:
    fields: dict[str, object] = {"signal": "bl-param", "confidence": confidence, **extra}
    return lead("business-logic", host, path, param, **fields)


SSTI_A = lead("ssti", HOST)
SSTI_B = lead("ssti", HOST_B)
XSS_A = lead("xss", HOST, "/search", "q")
IDOR_A = lead("idor", HOST, "/api/users/12", None, signal="idor-objpath", confidence="medium")
SSTI_CONFIG = {"identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
               "model_hunt_identities": {"alice": [TARGET, f"https://{HOST}"]},
               "ssti": {"identity": "alice",
                        "points": [{"endpoint": PATH, "param": "name", "method": "GET"}]}}


def ws() -> Path:
    return config.target_dir(TARGET)


def write_ws(leads: Iterable[dict[str, object]] | None, *,
             accounts: dict[str, object] | None = None, scope: bool = True,
             assets: tuple[str, ...] = (HOST, HOST_B)) -> Path:
    tdir = ws()
    tdir.mkdir(parents=True, exist_ok=True)
    if scope:
        (tdir / "scope.json").write_text(json.dumps({"assets": list(assets), "exclusions": []}),
                                         encoding="utf-8")
    if leads is not None:
        doc = {"schema": "bughunter/leads@1", "leads": list(leads)}
        (tdir / "leads.json").write_text(json.dumps(doc), encoding="utf-8")
    if accounts is not None:
        (tdir / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    memory = Memory(tdir)
    for url in (f"http://{ORIGIN_A}/", f"http://{ORIGIN_B}/"):  # the recon-known origins
        u = httpx.URL(url)
        memory.add_endpoint(Endpoint(id=memory.new_id("ep"), ts="", method="GET", url=url,
                                     host=u.host, path="/", source="httpx"))
    return tdir


@pytest.fixture
def autos(monkeypatch: pytest.MonkeyPatch) -> list[AutoResult]:
    """Spy on ``cli.run_autohunt`` / ``cli.run_autovalidate``: every AutoResult returned."""
    seen: list[AutoResult] = []
    real_h, real_v = cli.run_autohunt, cli.run_autovalidate

    def spy_h(**kw: Any) -> AutoResult:
        seen.append(real_h(**kw))
        return seen[-1]

    def spy_v(**kw: Any) -> AutoResult:
        seen.append(real_v(**kw))
        return seen[-1]

    monkeypatch.setattr(cli, "run_autohunt", spy_h)
    monkeypatch.setattr(cli, "run_autovalidate", spy_v)
    return seen


@dataclass(frozen=True)
class Run:
    code: int
    out: str
    err: str
    tree: tuple[str, ...]
    autos: tuple[tuple[object, ...], ...]
    esc: bytes | None


_IDS = re.compile(r"\b(?:fd|ep|hy)_[0-9a-f]{24}\b")
_RAW = re.compile(r"[0-9]+_[0-9]+-[0-9a-f]{8}")


def _view(r: AutoResult) -> tuple[object, ...]:
    return (r.probed, [(f.title, f.status) for f in r.findings], dict(r.by_family),
            r.skipped_non_pilotable, r.skipped_out_of_scope, r.skipped_no_config_room,
            r.skipped_unreachable, tuple(r.unreachable), r.skipped_rate_limited,
            r.rate_limit_waits)


def tree() -> tuple[str, ...]:
    root = config.workspace_root()
    if not root.exists():
        return ()
    return tuple(sorted(_RAW.sub("<ev>", p.relative_to(root).as_posix())
                        for p in root.rglob("*")))


def run_cli(argv: list[str], capsys: pytest.CaptureFixture[str],
            autos: list[AutoResult]) -> Run:
    autos.clear()
    capsys.readouterr()  # discard what a build step printed
    code = cli.main(argv)
    cap = capsys.readouterr()
    path = ws() / ESCALATIONS_FILE
    return Run(code, _IDS.sub("<id>", cap.out), _IDS.sub("<id>", cap.err), tree(),
               tuple(_view(r) for r in autos), path.read_bytes() if path.exists() else None)


def fixed_clock(monkeypatch: pytest.MonkeyPatch, calls: list[object] | None = None) -> None:
    """The REAL emitter, with a fixed injected clock (and an optional call log)."""
    real = emit_mod.emit_auto_escalations

    def wrapper(*a: Any, **k: Any) -> EmitResult | None:
        if calls is not None:
            calls.append((a, k))
        return real(*a, **k, now=lambda: FIXED_NOW)

    monkeypatch.setattr(esc_pkg, "emit_auto_escalations", wrapper)


def record_emissions(monkeypatch: pytest.MonkeyPatch) -> list[EmitResult | None]:
    """Every value the REAL emitter returns during the wired run (the twin's clock wrapper
    calls the module attribute patched here)."""
    results: list[EmitResult | None] = []
    real = emit_mod.emit_auto_escalations

    def recording(*a: Any, **k: Any) -> EmitResult | None:
        results.append(real(*a, **k))
        return results[-1]

    monkeypatch.setattr(emit_mod, "emit_auto_escalations", recording)
    return results


def twin(build: Callable[[], object], argv: list[str], capsys: pytest.CaptureFixture[str],
         monkeypatch: pytest.MonkeyPatch, autos: list[AutoResult]) -> tuple[Run, Run]:
    """(wired, witness): the scene with the real emitter (fixed clock), then the SAME scene
    rebuilt from scratch with ``emit_auto_escalations`` replaced by ``lambda *a, **k: None``."""
    with monkeypatch.context() as m:
        fixed_clock(m)
        build()
        wired = run_cli(argv, capsys, autos)
    shutil.rmtree(config.workspace_root())
    with monkeypatch.context() as m:
        m.setattr(esc_pkg, "emit_auto_escalations", lambda *a, **k: None)
        build()
        witness = run_cli(argv, capsys, autos)
    return wired, witness


def assert_additive(wired: Run, witness: Run, *, out_line: str | None = None,
                    err_line: str | None = None) -> None:
    """I611: same code, same AutoResult, same existing lines; at most ONE escalation line, the
    LAST of its stream; same tree apart from escalations.jsonl / .ledger.lock."""
    assert wired.code == witness.code
    assert wired.autos == witness.autos
    assert wired.out == witness.out + (f"{out_line}\n" if out_line else "")
    assert wired.err == witness.err + (f"{err_line}\n" if err_line else "")
    extra = {ESCALATIONS_FILE, LEDGER_LOCK_NAME}
    strip = [p for p in wired.tree if p.rsplit("/", 1)[-1] not in extra]
    assert strip == [p for p in witness.tree if p.rsplit("/", 1)[-1] not in extra]
    assert sum("escalations" in ln for ln in (wired.out + wired.err).splitlines()) <= 1
    if out_line is None and err_line is None:  # no candidate: byte for byte, tree included
        assert wired == witness


def rows(data: bytes | None) -> list[dict[str, Any]]:
    assert data is not None
    return [json.loads(x) for x in data.splitlines()]


def record_doc(code: ReasonCode, subject: dict[str, str], trigger: tuple[str, str | None],
               dedup_key: str, *, target: str = NAME) -> dict[str, Any]:
    from bughunter.escalation.record import DEFAULT_PENDING, FAMILY_OF, record_id

    subj: dict[str, str | None] = {k: None for k in ("host", "origin", "endpoint_id",
                                                      "lead_key", "finding_id", "identity")}
    subj.update(subject)
    return {"schema": "bughunter/escalation@1", "id": record_id(dedup_key), "ts": FIXED_TS,
            "reason_code": code.value, "family": FAMILY_OF[code].value, "target": target,
            "subject": subj, "trigger": {"source": trigger[0], "raw_ref": trigger[1],
                                         "seq": None},
            "ask": ASK[code], "pending_behavior": DEFAULT_PENDING[code].value, "state": "open",
            "resolution": None, "dedup_key": dedup_key}


def access_doc(origin: str = ORIGIN_A) -> dict[str, Any]:
    return record_doc(ReasonCode.ACCESS_ENV_OR_SECRET_MISSING, {"origin": origin},
                      ("probe", None), f"access:{NAME}:{origin}")


def account_doc(host: str = HOST) -> dict[str, Any]:
    return record_doc(ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, {"host": host},
                      ("notebook", "leads.json"), f"acct2:{NAME}:{host}")


def logic_doc(entry: dict[str, Any], endpoint_id: str | None = None) -> dict[str, Any]:
    t = entry["target"]
    lk = lead_key(t["host"], t["path"], t["param"], entry["vuln_class"], entry["signal"])
    subject = {"host": t["host"], "lead_key": lk}
    if endpoint_id is not None:
        subject["endpoint_id"] = endpoint_id
    return record_doc(ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, subject,
                      ("notebook", "leads.json"), f"logic:{lk}")


def policy_doc() -> dict[str, Any]:
    return record_doc(ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT, {},
                      ("guard", "scope.json"), f"policy:{NAME}:window")


# --- I603 identifiers built from validated parts (§S18B.2) -----------------------------------

def test_i603_lead_key_frozen_vectors_and_form() -> None:
    assert lead_key("host-a.test", "/cart", "price", "business-logic", "bl-param") == LK_CART
    assert lead_key("host-a.test", "/checkout", None, "business-logic",
                    "bl-flowpath") == LK_CHECKOUT
    assert re.fullmatch(r"lk_[0-9a-f]{24}", LK_CART)
    # R2 normalisation: empty path / param => null, non-string signal => ""
    assert lead_key("h.test", "", "", "business-logic", "s") == lead_key(
        "h.test", None, None, "business-logic", "s")
    assert lead_key("h.test", "/p", None, "business-logic",
                    None) == lead_key("h.test", "/p", None, "business-logic", "")  # type: ignore[arg-type]


def test_i603_lead_key_is_sensitive_to_each_of_the_five_fields() -> None:
    base = ("host-a.test", "/cart", "price", "business-logic", "bl-param")
    keys = {lead_key(*base)}
    for i, other in enumerate(("host-b.test", "/carts", "qty", "idor", "bl-flowpath")):
        variant = list(base)
        variant[i] = other
        keys.add(lead_key(*variant))  # type: ignore[arg-type]
    assert len(keys) == 6


def test_i603_lead_key_ignores_source_confidence_and_endpoint_ids() -> None:
    a = bl(HOST, "/cart", "price", "medium", source="endpoints.jsonl", endpoint_ids=[EP1])
    b = bl(HOST, "/cart", "price", "high", source="burp", endpoint_ids=[EP2])
    (la,), (lb,) = logic_leads([a]), logic_leads([b])
    assert la.lead_key == lb.lead_key == LK_CART
    assert la.lead_key == lead_key(HOST, "/cart", "price", "business-logic", "bl-param")
    assert logic_leads([a, b]) == (la,)  # unique by lead_key, the FIRST is kept (EP1)
    assert la.endpoint_id == EP1


@pytest.mark.parametrize(("endpoint_ids", "expected"), [
    (["ep-body"], None), (["ep_0123"], None), ([1, 2, None], None), (EP1, None),
    (None, None), ([], None), (["x", EP1], EP1), ([EP2, EP1], EP2),
    (["EP_0000000000000001DEADBEEF"], None), ([EP1 + "0"], None),
    (["Bearer s3cr3tT0k3n", SECRETS[0], EP2], EP2),
])
def test_i603_endpoint_id_is_r3(endpoint_ids: object, expected: str | None) -> None:
    (one,) = logic_leads([bl(endpoint_ids=endpoint_ids)])
    assert one.endpoint_id == expected
    assert expected is None or ENDPOINT_ID_RE.fullmatch(expected)


BAD_NETLOCS = ["a/b", "h?x", "u@h", "h.example/token=s", "", "h x.test", "h.test#f",
               "h.test%3D", "u:pw@h.test", "x" * 254, "a;b", "a&b", "a=b", "h!", "h~x"]


def test_i603_bad_netloc_is_refused_and_counted() -> None:
    for value in BAD_NETLOCS:
        assert NETLOC_RE.fullmatch(value) is None, value
    records, skipped = access_records(NAME, [*BAD_NETLOCS, ORIGIN_A], FIXED_TS)
    assert [r.subject.origin for r in records] == [ORIGIN_A]
    assert skipped == len(BAD_NETLOCS)
    records, skipped = account_records(NAME, [*BAD_NETLOCS, HOST], FIXED_TS)
    assert [r.subject.host for r in records] == [HOST] and skipped == len(BAD_NETLOCS)
    leads = [LogicLead(host=h, lead_key=LK_CART, endpoint_id=None) for h in BAD_NETLOCS[:1]]
    records, skipped = logic_records(NAME, leads, FIXED_TS)
    assert records == () and skipped == 1
    records, skipped = access_records(NAME, [None, 3, ["l"]], FIXED_TS)  # type: ignore[list-item]
    assert records == () and skipped == 3  # non-strings refused (even unhashable)


def test_i603_secrets_in_path_param_signal_never_reach_the_store(tmp_path: Path) -> None:
    entry = bl(HOST, f"/cart/{SECRETS[0]}/password=hunter2", "Bearer s3cr3tT0k3n",
               signal="Cookie: sid=c00k1e alice@corp.example", endpoint_ids=[SECRETS[1], EP1])
    res = emit_auto_escalations(tmp_path, NAME, leads=[entry], now=lambda: FIXED_NOW)
    assert res == EmitResult(created=1, unchanged=0, skipped=0, error=None)
    data = (tmp_path / ESCALATIONS_FILE).read_bytes()
    for seed in (*SECRETS, "/cart", "price", "bl-param"):
        assert seed.encode() not in data, seed
    (row,) = rows(data)
    assert row["subject"]["endpoint_id"] == EP1 and row["subject"]["lead_key"].startswith("lk_")


# --- I604 ACCESS / I605 ACCOUNT / I606 LOGIC / I607 POLICY (pure builders) -------------------

def test_i604_access_one_origin_one_record() -> None:
    (r,), skipped = access_records(NAME, [ORIGIN_A, ORIGIN_A, ORIGIN_A], FIXED_TS)
    assert skipped == 0
    assert (r.reason_code, r.family, r.pending_behavior, r.state) == (
        ReasonCode.ACCESS_ENV_OR_SECRET_MISSING, Family.ACCESS,
        PendingBehavior.QUARANTINE_ORIGIN, State.open)
    assert r.subject == Subject(origin=ORIGIN_A)
    assert r.trigger == Trigger(TriggerSource.probe, raw_ref=None, seq=None)
    assert r.dedup_key == f"access:{NAME}:{ORIGIN_A}" and r.ts == FIXED_TS
    assert to_json_dict(r) == access_doc()


@pytest.mark.parametrize("origin", ["host-a.test:8080", "[::1]:8080", "host-a.test",
                                    "10.0.0.7:8443", "[2001:db8::1]"])
def test_i604_port_and_ipv6_origins_are_accepted(origin: str) -> None:
    (r,), skipped = access_records(NAME, [origin], FIXED_TS)
    assert skipped == 0 and r.subject.origin == origin
    assert r.dedup_key == f"access:{NAME}:{origin}"


def test_i604_cap_is_50_after_sort() -> None:
    assert MAX_AUTO_RECORDS == 50
    origins = [f"h{i:02d}.host-a.test:8080" for i in range(51)]
    records, skipped = access_records(NAME, reversed(origins), FIXED_TS)
    assert [r.subject.origin for r in records] == origins[:50] and skipped == 1


def test_i605_account_hosts_and_records() -> None:
    assert frozenset({"idor"}) == ACCOUNT_CLASSES
    leads = [IDOR_A, lead("idor", HOST, "/api/orders/7", None), lead("idor", HOST_B, "/u/1"),
             lead("idor", "", "/u/2"), lead("idor", 7, "/u/3"),  # type: ignore[arg-type]
             {"vuln_class": "idor", "target": "nope"}, SSTI_A, "junk", {"vuln_class": ["x"]}]
    assert account_hosts(leads) == (HOST, HOST_B)  # type: ignore[arg-type]
    records, skipped = account_records(NAME, account_hosts(leads), FIXED_TS)  # type: ignore[arg-type]
    assert skipped == 0 and len(records) == 2  # 3 idor leads on 2 hosts => 2 records
    r = records[0]
    assert (r.reason_code, r.family, r.pending_behavior, r.state) == (
        ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED, Family.ACCESS, PendingBehavior.SKIP_LEAD,
        State.open)
    assert r.subject == Subject(host=HOST)
    assert r.trigger == Trigger(TriggerSource.notebook, raw_ref=LEADS_RAW_REF, seq=None)
    assert r.dedup_key == f"acct2:{NAME}:{HOST}"
    assert to_json_dict(r) == account_doc()


@pytest.mark.parametrize(("accounts", "present"), [
    (None, False), ({}, False), ([], False), ("victim", False),
    ({"identities": {"A": {}}}, False), ({"identities": {"A": {}, "B": {}}}, True),
    ({"identities": ["A", "B"]}, False), ({"victim": "B"}, True),
    ({"attacker": "A", "victim": "B", "id_map": {"/u/{id}": [1, 2]}}, True),
    ({"identities": {"A": {}}, "ssti": {}}, False),
])
def test_i605_second_identity_present(accounts: object, present: bool) -> None:
    assert second_identity_present(accounts) is present


@pytest.mark.parametrize("accounts", [{"victim": "B"}, {"identities": {"A": {}, "B": {}}}])
def test_i605_a_second_identity_means_no_account_record(tmp_path: Path, accounts: object) -> None:
    assert emit_auto_escalations(tmp_path, NAME, leads=[IDOR_A], accounts=accounts,
                                 now=lambda: FIXED_NOW) is None
    assert list(tmp_path.iterdir()) == []


def test_i606_logic_leads_filter_and_record() -> None:
    assert frozenset({"business-logic"}) == LOGIC_CLASSES
    assert frozenset({"high", "medium"}) == LOGIC_CONFIDENCES
    medium = bl(HOST, "/cart", "price", "medium", endpoint_ids=["x", EP1])
    high = bl(HOST_B, "/checkout", None, "high", signal="bl-flowpath")
    ignored = [bl(HOST, "/x", "status", "low", signal="bl-stateparam"), bl(confidence=None),
               bl(confidence="HIGH"), bl(confidence="critical"), bl(confidence=["high"]),
               {**bl(), "confidence": None}, bl(host=""), lead("idor"), lead("jwt")]
    del ignored[5]["confidence"]  # absent confidence
    found = logic_leads([*ignored, high, medium, dict(medium)])
    assert [(x.host, x.endpoint_id) for x in found] == [(HOST, EP1), (HOST_B, None)]
    assert found[0].lead_key == LK_CART
    assert found[1].lead_key == lead_key(HOST_B, "/checkout", None, "business-logic",
                                         "bl-flowpath")
    records, skipped = logic_records(NAME, found, FIXED_TS)
    assert skipped == 0 and len(records) == 2
    r = records[0]
    assert (r.reason_code, r.family, r.pending_behavior, r.state) == (
        ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, Family.LOGIC, PendingBehavior.SKIP_LEAD,
        State.open)
    assert r.subject == Subject(host=HOST, lead_key=LK_CART, endpoint_id=EP1)
    assert r.trigger == Trigger(TriggerSource.notebook, raw_ref=LEADS_RAW_REF, seq=None)
    assert r.dedup_key == f"logic:{LK_CART}"
    assert to_json_dict(r) == logic_doc(medium, EP1)


def test_i606_duplicates_and_cap() -> None:
    one = bl()
    assert len(logic_records(NAME, logic_leads([one, dict(one)]), FIXED_TS)[0]) == 1
    many = [bl(param=f"p{i:02d}") for i in range(51)]
    found = logic_leads(many)
    assert len(found) == 51
    records, skipped = logic_records(NAME, found, FIXED_TS)
    assert len(records) == 50 and skipped == 1
    assert [r.subject.lead_key for r in records] == sorted(x.lead_key for x in found)[:50]
    twice = [found[0], LogicLead(found[0].host, found[0].lead_key, EP2)]
    (r,), skipped = logic_records(NAME, twice, FIXED_TS)
    assert r.subject.endpoint_id == found[0].endpoint_id and skipped == 0  # first kept


def test_i607_policy_record() -> None:
    (r,), skipped = policy_records(NAME, FIXED_TS)
    assert skipped == 0
    assert (r.reason_code, r.family, r.pending_behavior, r.state) == (
        ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT, Family.SCOPE,
        PendingBehavior.PAUSE_TARGET, State.open)
    assert r.subject == Subject()
    assert r.trigger == Trigger(TriggerSource.guard, raw_ref=POLICY_RAW_REF, seq=None)
    assert r.dedup_key == f"policy:{NAME}:window"
    assert to_json_dict(r) == policy_doc()
    assert policy_records("user:pw@h", FIXED_TS) == ((), 1)


@pytest.mark.parametrize("target", ["AKIAABCDEFGHIJKLMNOP", "user:pw@demo.test", "a=b",
                                    "x" * 254, "eyJhbGciOi.eyJzdWIi.sig", ""])
def test_i603_refused_target_records_nothing(tmp_path: Path, target: str) -> None:
    res = emit_auto_escalations(tmp_path, target, origins=[ORIGIN_A], leads=[IDOR_A, bl()],
                                window=True, now=lambda: FIXED_NOW)
    assert res == EmitResult(created=0, unchanged=0, skipped=4, error=None)
    assert list(tmp_path.iterdir()) == []  # empty batch: no file, no lock


# --- I608 the emission I/O -------------------------------------------------------------------

def _clock() -> tuple[Callable[[], float], list[float]]:
    calls: list[float] = []

    def clock() -> float:
        calls.append(FIXED_NOW)
        return FIXED_NOW
    return clock, calls


def test_i608_no_candidate_no_clock_no_file(tmp_path: Path) -> None:
    clock, calls = _clock()
    noise = [SSTI_A, lead("jwt"), lead("csrf"), bl(confidence="low"), {"vuln_class": "idor"}]
    assert emit_auto_escalations(tmp_path, NAME, now=clock) is None
    assert emit_auto_escalations(tmp_path, NAME, origins=(), leads=noise, now=clock) is None
    assert emit_auto_escalations(tmp_path, NAME, leads=[IDOR_A], accounts={"victim": "B"},
                                 now=clock) is None
    assert calls == [] and list(tmp_path.iterdir()) == []


def test_i608_one_clock_one_upsert_batch_order(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    batches: list[list[EscalationRecord]] = []
    real = emit_mod.upsert_many

    def spy(target_dir: Path, records: Iterable[EscalationRecord]) -> tuple[int, int]:
        batches.append(list(records))
        return real(target_dir, batches[-1])

    monkeypatch.setattr(emit_mod, "upsert_many", spy)
    clock, calls = _clock()
    medium = bl()
    res = emit_auto_escalations(tmp_path, NAME, origins=iter([ORIGIN_B, ORIGIN_A, ORIGIN_A]),
                                leads=iter([medium, IDOR_A]), window=True, now=clock)
    assert res == ScopeEmit(created=5, unchanged=0, skipped=0, error=None)
    assert calls == [FIXED_NOW] and len(batches) == 1
    assert [r.reason_code for r in batches[0]] == [
        ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT, ReasonCode.ACCESS_ENV_OR_SECRET_MISSING,
        ReasonCode.ACCESS_ENV_OR_SECRET_MISSING, ReasonCode.AUTH_SECOND_ACCOUNT_NEEDED,
        ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR]
    assert rows((tmp_path / ESCALATIONS_FILE).read_bytes()) == [
        policy_doc(), access_doc(ORIGIN_A), access_doc(ORIGIN_B), account_doc(),
        logic_doc(medium)]


def test_i608_second_pass_is_idempotent(tmp_path: Path) -> None:
    kw: dict[str, Any] = {"origins": [ORIGIN_A], "leads": [IDOR_A, bl()], "window": True}
    assert emit_auto_escalations(tmp_path, NAME, **kw, now=lambda: FIXED_NOW).created == 4
    path = tmp_path / ESCALATIONS_FILE
    os.utime(path, ns=(10**18, 10**18))
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    res = emit_auto_escalations(tmp_path, NAME, **kw, now=lambda: FIXED_NOW + 3600)
    assert res == EmitResult(created=0, unchanged=4, skipped=0, error=None)
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before


@pytest.mark.parametrize("exc", [OSError("disk full /home/someone password=hunter2"),
                                 PermissionError(13, "denied"),
                                 StoreError("escalations.jsonl: token=abc")])
def test_i608_injected_failure_reports_the_class_name_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    def boom(target_dir: Path, records: object) -> tuple[int, int]:
        raise exc

    monkeypatch.setattr(emit_mod, "upsert_many", boom)
    origins = [f"h{i:02d}.host-a.test" for i in range(51)]
    res = emit_auto_escalations(tmp_path, NAME, origins=origins, now=lambda: FIXED_NOW)
    assert res == EmitResult(created=0, unchanged=0, skipped=1, error=type(exc).__name__)
    assert str(exc) not in repr(res)


def test_i608_corrupt_store_nan_clock_missing_dir(tmp_path: Path) -> None:
    corrupt, clean = tmp_path / "corrupt", tmp_path / "clean"
    corrupt.mkdir()
    clean.mkdir()
    path = corrupt / ESCALATIONS_FILE
    path.write_bytes(b"not json\n")
    res = emit_auto_escalations(corrupt, NAME, origins=[ORIGIN_A], now=lambda: FIXED_NOW)
    assert res == EmitResult(0, 0, 0, "StoreError") and path.read_bytes() == b"not json\n"
    res = emit_auto_escalations(clean, NAME, window=True, now=lambda: math.nan)
    assert res is not None and res.error == "ValueError" and list(clean.iterdir()) == []
    gone = tmp_path / "absent"
    res = emit_auto_escalations(gone, NAME, origins=[ORIGIN_A], now=lambda: FIXED_NOW)
    assert res is not None and res.error == "FileNotFoundError" and not gone.exists()


def test_i608_human_resolution_reads_the_clock_once() -> None:
    clock, calls = _clock()
    res = human_resolution("ok", now=clock)
    assert calls == [FIXED_NOW]
    assert (res.actor, res.note, res.ts) == (HUMAN_ACTOR, "ok", FIXED_TS) == (
        "human-cli", "ok", FIXED_TS)
    with pytest.raises(ValueError):
        human_resolution("a@b", now=clock)
    assert len(calls) == 2


# --- I604–I607, I609, I611 through the CLI (wired vs witness) ---------------------------------

def test_i604_pure_hunt_unreachable_origin(monkeypatch: pytest.MonkeyPatch,
                                          capsys: pytest.CaptureFixture[str],
                                          autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}))
    wired, witness = twin(lambda: write_ws([SSTI_A, SSTI_B]), ["hunt", TARGET], capsys,
                          monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.code == 0 and wired.out.splitlines()[-1] == esc_line(1, 0)
    assert [ln for ln in wired.err.splitlines() if "unreachable" in ln] == [UNREACHABLE_A]
    assert rows(wired.esc) == [access_doc()]
    assert wired.autos[0][6] == 1  # skipped_unreachable unchanged
    assert "s3cr3t" not in wired.out + wired.err + str(wired.esc)


def test_i604_same_origin_many_skips_one_record(monkeypatch: pytest.MonkeyPatch,
                                               capsys: pytest.CaptureFixture[str],
                                               autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}))
    leads = [SSTI_A, XSS_A, lead("sqli", HOST, "/item", "id")]
    wired, witness = twin(lambda: write_ws(leads), ["hunt", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.autos[0][6] == 3 and rows(wired.esc) == [access_doc()]


def test_i604_pure_validate_unreachable_origin(monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str],
                                              autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}))

    def build() -> None:
        write_ws([SSTI_A])
        _make_draft(monkeypatch)

    wired, witness = twin(build, ["validate", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.code == 0 and wired.autos[0][6] == 1
    assert ("auto-validate: skipped unreachable lead: family=ssti origin=host-a.test:8080 "
            "(ConnectError)") in wired.err.splitlines()
    assert rows(wired.esc) == [access_doc()]


def _ssti_sink(req: httpx.Request) -> httpx.Response:
    value = req.url.params.get("name", "")
    rendered = "9801547" if "1337*7331" in value else value
    return httpx.Response(200, text=f"<html><body><p>Hello {rendered}</p></body></html>",
                          headers={"content-type": "text/html"})


def _make_draft(monkeypatch: pytest.MonkeyPatch) -> None:
    """A REAL auto draft to re-test (an SSTI sink, the window open), emitter stubbed."""
    with monkeypatch.context() as m:
        m.setattr(cli, "HttpClient", lambda guard, **kw: HttpClient(
            guard, client=httpx.Client(transport=httpx.MockTransport(_ssti_sink),
                                       follow_redirects=False)))
        m.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
            scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                          requests_per_second=1000)))
        m.setattr(esc_pkg, "emit_auto_escalations", lambda *a, **k: None)
        assert cli.main(["hunt", TARGET]) == 0
    assert any(json.loads(x)["status"] == "draft"
               for x in (ws() / "findings.jsonl").read_text().splitlines())


def _mixed(monkeypatch: pytest.MonkeyPatch, vertical: Callable[..., object] | None = None
           ) -> None:
    """The MIXED path: accounts.json configures ssti (a MODEL vertical, stubbed: no model call)
    and leads.json carries an auto-eligible xss lead (the auto pass)."""
    monkeypatch.setattr(cli, "run_hunt_ssti", vertical or (lambda deps, **kw: []))


def test_i604_i605_i606_mixed_auto_pass(monkeypatch: pytest.MonkeyPatch,
                                       capsys: pytest.CaptureFixture[str],
                                       autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}))
    _mixed(monkeypatch)
    medium = bl()
    leads = [XSS_A, IDOR_A, medium, SSTI_A]
    wired, witness = twin(lambda: write_ws(leads, accounts=SSTI_CONFIG),
                          ["--model", CARD, "hunt", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(3, 0))
    assert wired.code == 0 and "mode=ssti" in wired.out and "mode=auto-hunt" in wired.out
    assert wired.out.splitlines()[-2].startswith("next: bughunter --model ")
    assert ("auto-hunt: skipped unreachable lead: family=xss origin=host-a.test:8080 "
            "(ConnectError)") in wired.err.splitlines()
    assert rows(wired.esc) == [access_doc(), account_doc(), logic_doc(medium)]


def test_i605_i606_pure_hunt_leads(monkeypatch: pytest.MonkeyPatch,
                                  capsys: pytest.CaptureFixture[str],
                                  autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net())
    medium, high = bl(endpoint_ids=[EP1]), bl(HOST, "/checkout", None, "high",
                                              signal="bl-flowpath")
    leads = [SSTI_A, IDOR_A, lead("idor", HOST, "/o/3", None), lead("idor", HOST_B, "/u/1"),
             medium, high, dict(medium)]
    accounts = {"identities": {"A": {"Cookie": "sid=TOK-A"}}}  # ONE identity, no vertical
    wired, witness = twin(lambda: write_ws(leads, accounts=accounts), ["hunt", TARGET], capsys,
                          monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(4, 0))
    assert rows(wired.esc) == [account_doc(HOST), account_doc(HOST_B), logic_doc(high),
                               logic_doc(medium, EP1)]
    assert "TOK-A" not in str(wired.esc)


@pytest.mark.parametrize("mode", ["hunt", "validate", "mixed"])
def test_i607_outside_window_stops_the_auto_pass(monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str],
                                                autos: list[AutoResult], mode: str) -> None:
    wire(monkeypatch, Net(), window_closed=True)  # the REAL guard refuses: ScopeViolation
    argv, accounts, leads = ["hunt", TARGET], None, [SSTI_A]
    if mode == "validate":
        argv = ["validate", TARGET]
    elif mode == "mixed":
        _mixed(monkeypatch)
        argv, accounts, leads = ["--model", CARD, "hunt", TARGET], SSTI_CONFIG, [XSS_A]

    def build() -> None:
        write_ws(leads, accounts=accounts)
        if mode == "validate":  # a draft to re-test, written with the window open
            _make_draft(monkeypatch)

    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.code == 1 and witness.code == 1 and wired.autos == ()
    word = "validate" if mode == "validate" else "hunt"
    expected = VIOLATION_LINE.replace("hunt aborted", f"{word} aborted")
    assert wired.err.splitlines()[0] == expected
    if mode == "mixed":
        assert wired.err.splitlines()[1].startswith("       (is the LLM endpoint reachable")
    assert rows(wired.esc) == [policy_doc()]


def test_i607_vertical_outside_window_before_the_auto_pass_records_nothing(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}))

    def vertical(deps: object, **kw: object) -> list[object]:
        raise ScopeViolation(Decision(False, "OUTSIDE_TIME_WINDOW", "outside authorised hours"))

    _mixed(monkeypatch, vertical)
    leads = [XSS_A, IDOR_A, bl()]  # candidates that WOULD be recorded had the pass run
    wired, witness = twin(lambda: write_ws(leads, accounts=SSTI_CONFIG),
                          ["--model", CARD, "hunt", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness)
    assert wired.code == 1 and wired.esc is None and wired.autos == ()
    assert wired.err.splitlines()[0] == VIOLATION_LINE


@pytest.mark.parametrize("reason", ["OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "DENY_CATEGORY",
                                    "UNSAFE_ACTION", "REDIRECT_OUT_OF_SCOPE",
                                    "CALLBACK_NOT_ALLOWED", "<RuntimeError>"])
def test_i607_other_stops_record_no_policy(monkeypatch: pytest.MonkeyPatch,
                                          capsys: pytest.CaptureFixture[str],
                                          autos: list[AutoResult], reason: str) -> None:
    net = Net(boom={ORIGIN_A}) if reason == "<RuntimeError>" else Net(violation={ORIGIN_A: reason})
    wire(monkeypatch, net)
    wired, witness = twin(lambda: write_ws([SSTI_A]), ["hunt", TARGET], capsys, monkeypatch,
                          autos)
    assert_additive(wired, witness)  # no candidate at all: byte for byte, no file
    assert wired.code == 1 and wired.esc is None


def test_i604_transport_skip_then_abort_still_records_access(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}, violation={ORIGIN_B: "OUT_OF_SCOPE"}))
    wired, witness = twin(lambda: write_ws([SSTI_A, SSTI_B]), ["hunt", TARGET], capsys,
                          monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(1, 0))
    assert wired.code == 1 and "hunt aborted: ScopeViolation" in wired.err
    assert wired.err.splitlines()[0] == UNREACHABLE_A
    assert rows(wired.esc) == [access_doc()]  # collected by the callback BEFORE the abort


def test_i609_halt_after_a_transport_skip_records_nothing(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}, halt={ORIGIN_B}))
    calls = record_emissions(monkeypatch)
    wired, witness = twin(lambda: write_ws([SSTI_A, SSTI_B, IDOR_A]), ["hunt", TARGET], capsys,
                          monkeypatch, autos)
    assert_additive(wired, witness)
    assert wired.code == 14 and wired.esc is None and calls == []
    assert UNREACHABLE_A in wired.err.splitlines()


def test_i609_refused_candidates_line_and_no_file(monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str],
                                                 autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net())
    leads = [SSTI_A, lead("idor", "u:pw@h.test", "/u/1"), bl(host="AKIAABCDEFGHIJKLMNOP")]
    wired, witness = twin(lambda: write_ws(leads), ["hunt", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness, out_line=esc_line(0, 0, 2))
    assert wired.code == 0 and wired.esc is None
    assert not any(p.endswith(LEDGER_LOCK_NAME) for p in set(wired.tree) - set(witness.tree))
    assert "AKIA" not in wired.out + wired.err and "u:pw" not in wired.out + wired.err


@pytest.mark.parametrize("corrupt", [b"not json\n", b'{"schema": "bughunter/escalation@2"}\n'])
def test_i609_corrupt_store_keeps_code_and_bytes(monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str],
                                                autos: list[AutoResult],
                                                corrupt: bytes) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}))

    def build() -> None:
        write_ws([SSTI_A])
        (ws() / ESCALATIONS_FILE).write_bytes(corrupt)

    wired, witness = twin(build, ["hunt", TARGET], capsys, monkeypatch, autos)
    assert_additive(wired, witness, err_line=NOTE_FAIL.format("StoreError"))
    assert wired.code == 0 and wired.esc == corrupt == witness.esc


def test_i609_store_oserror_keeps_code(monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str],
                                      autos: list[AutoResult]) -> None:
    from bughunter.escalation import store as store_mod

    def boom(path: Path, record: object, *, repair: bool) -> str:
        raise OSError("no space left at /home/someone token=abc")

    wire(monkeypatch, Net(down={ORIGIN_A}))
    monkeypatch.setattr(store_mod, "append_jsonl", boom)
    wired, witness = twin(lambda: write_ws([SSTI_A]), ["hunt", TARGET], capsys, monkeypatch,
                          autos)
    assert_additive(wired, witness, err_line=NOTE_FAIL.format("OSError"))
    assert wired.code == 0 and wired.esc is None and "token=abc" not in wired.err


def test_i609_target_is_the_workspace_name_and_reruns_are_idempotent(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        autos: list[AutoResult]) -> None:
    wire(monkeypatch, Net(down={ORIGIN_A}))
    fixed_clock(monkeypatch)
    write_ws([SSTI_A, IDOR_A])
    assert config.target_dir("http://host-a.test.").resolve() == ws().resolve()
    first = run_cli(["hunt", "http://host-a.test."], capsys, autos)
    assert first.out.splitlines()[-1] == esc_line(2, 0)
    assert {r["target"] for r in rows(first.esc)} == {NAME}
    assert rows(first.esc) == [access_doc(), account_doc()]
    again = run_cli(["hunt", TARGET], capsys, autos)
    assert again.out.splitlines()[-1] == esc_line(0, 2) and again.esc == first.esc


@pytest.mark.parametrize(("scene", "reads"), [("pure", 1), ("mixed", 1), ("mixed_goal", 0)])
def test_i609_leads_json_is_read_once(scene: str, reads: int, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    """§S18B.6(4): the ONE `leads.json` read of `cmd_hunt` is HOISTED, never doubled: the
    emitter sees the very entries the auto pass was decided on (same value, same count)."""
    wire(monkeypatch, Net())
    argv = ["hunt", TARGET]
    accounts: dict[str, object] | None = None
    if scene != "pure":
        _mixed(monkeypatch)  # a configured (stubbed) MODEL vertical: the MIXED path
        argv, accounts = ["--model", CARD, "hunt", TARGET], SSTI_CONFIG
    if scene == "mixed_goal":
        monkeypatch.setattr(cli, "run_react", lambda task, **kw: [])
        argv = [*argv, "--goal", "probe"]
    write_ws([XSS_A, IDOR_A, bl()], accounts=accounts)
    real, calls = cli.load_leads, []

    def counted(target: str) -> list[dict[str, Any]]:
        calls.append(target)
        return real(target)

    monkeypatch.setattr(cli, "load_leads", counted)
    capsys.readouterr()
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    assert len(calls) == reads
    assert ("mode=auto-hunt" in out) is (scene != "mixed_goal")
    if scene == "mixed":
        assert "mode=ssti" in out
    if reads:
        assert out.splitlines()[-1] == esc_line(2, 0)  # ACCOUNT + LOGIC from that one read


# --- I610 anti-noise: every exclusion of §S18B.4, taken alone --------------------------------

def _scene(name: str, monkeypatch: pytest.MonkeyPatch, net: Net
           ) -> tuple[Callable[[], object], list[str]]:
    """(build, argv) of one excluded case; nothing in it may be recorded."""
    hunt = ["hunt", TARGET]
    model_hunt = ["--model", CARD, "hunt", TARGET]
    if name == "rate_limited":
        net.violation[ORIGIN_A] = "RATE_LIMITED"
        return (lambda: write_ws([SSTI_A])), hunt
    if name == "out_of_scope_at_probe":
        return (lambda: write_ws([SSTI_A, lead("ssti", "host-z.test")])), hunt
    if name == "non_pilotable_classes":
        noise = [lead(c) for c in ("jwt", "csrf", "ssrf", "xxe", "subdomain-takeover",
                                   "mystery", "Business-Logic", "IDOR")]
        return (lambda: write_ws([SSTI_A, *noise])), hunt
    if name == "no_config_room":
        return (lambda: write_ws([SSTI_A, SSTI_B, XSS_A])), [*hunt, "--max-leads", "1"]
    if name == "idor_with_victim":
        return (lambda: write_ws([SSTI_A, IDOR_A], accounts={"victim": "B"})), hunt
    if name == "idor_with_two_identities":
        accounts = {"identities": {"A": {"Cookie": "a=1"}, "B": {"Cookie": "b=2"}}}
        return (lambda: write_ws([SSTI_A, IDOR_A], accounts=accounts)), hunt
    if name == "business_logic_low_absent_unknown":
        absent = bl()
        del absent["confidence"]
        leads = [SSTI_A, bl(HOST, "/x", "state", "low", signal="bl-stateparam"), absent,
                 bl(confidence="critical"), bl(confidence=None)]
        return (lambda: write_ws(leads)), hunt
    if name == "other_scope_violation":
        net.violation[ORIGIN_A] = "EXCLUDED"
        return (lambda: write_ws([SSTI_A])), hunt
    if name == "other_exception":
        net.boom.add(ORIGIN_A)
        return (lambda: write_ws([SSTI_A])), hunt
    if name == "halt":
        net.down.add(ORIGIN_A)
        net.halt.add(ORIGIN_B)
        return (lambda: write_ws([SSTI_A, SSTI_B, IDOR_A, bl()])), hunt
    if name == "model_vertical_raises_first":
        net.down.add(ORIGIN_A)

        def vertical(deps: object, **kw: object) -> list[object]:
            raise RuntimeError("vertical failed")

        _mixed(monkeypatch, vertical)
        return (lambda: write_ws([XSS_A, IDOR_A, bl()], accounts=SSTI_CONFIG)), model_hunt
    if name == "mixed_without_auto_pass":  # a configured vertical, no auto-eligible lead
        _mixed(monkeypatch)
        return (lambda: write_ws([IDOR_A, bl(), lead("jwt")], accounts=SSTI_CONFIG)), model_hunt
    if name == "generic_fallback":
        monkeypatch.setattr(cli, "run_react", lambda task, **kw: [])
        return (lambda: write_ws([IDOR_A, bl(), lead("jwt")])), model_hunt
    if name == "goal":
        net.down.add(ORIGIN_A)
        monkeypatch.setattr(cli, "run_react", lambda task, **kw: [])
        return (lambda: write_ws([SSTI_A, IDOR_A, bl()])), [*model_hunt, "--goal", "probe"]
    if name == "early_max_steps":
        return (lambda: write_ws([SSTI_A, IDOR_A, bl()])), [*hunt, "--max-steps", "0"]
    if name == "early_no_scope":
        return (lambda: write_ws([SSTI_A, IDOR_A, bl()], scope=False)), hunt
    if name == "early_no_card":
        return (lambda: write_ws([IDOR_A, bl()])), hunt
    if name == "validate_without_config":
        return (lambda: write_ws(None)), ["--model", CARD, "validate", TARGET]
    if name == "validate_model_path":
        monkeypatch.setattr(cli, "run_validate_ssti", lambda deps, **kw: [])
        return ((lambda: write_ws([IDOR_A, bl(), XSS_A], accounts=SSTI_CONFIG)),
                ["--model", CARD, "validate", TARGET])
    if name == "validate_never_account_nor_logic":
        return (lambda: write_ws([SSTI_A, IDOR_A, bl(), bl(confidence="high")])), \
            ["validate", TARGET]
    raise AssertionError(name)


NOT_CALLED = {"halt", "model_vertical_raises_first", "mixed_without_auto_pass",
              "generic_fallback", "goal", "early_max_steps", "early_no_scope", "early_no_card",
              "validate_without_config", "validate_model_path"}
ANTI_NOISE = ["rate_limited", "out_of_scope_at_probe", "non_pilotable_classes", "no_config_room",
              "idor_with_victim", "idor_with_two_identities",
              "business_logic_low_absent_unknown", "other_scope_violation", "other_exception",
              "validate_never_account_nor_logic", *sorted(NOT_CALLED)]


@pytest.mark.parametrize("name", ANTI_NOISE)
def test_i610_excluded_cases_record_nothing(name: str, monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str],
                                            autos: list[AutoResult]) -> None:
    net = Net()
    wire(monkeypatch, net)
    build, argv = _scene(name, monkeypatch, net)
    results = record_emissions(monkeypatch)
    wired, witness = twin(build, argv, capsys, monkeypatch, autos)
    assert_additive(wired, witness)  # byte for byte: code, lines, AutoResult, tree
    assert wired.esc is None
    assert "escalations" not in wired.out + wired.err
    assert all(r is None for r in results)  # the emitter (if reached) had NO candidate
    if name in NOT_CALLED:
        assert results == []
    if name == "rate_limited":
        assert wired.autos[0][8] == 1  # skipped_rate_limited: a LOCAL cap, never recorded
    if name == "out_of_scope_at_probe":
        assert wired.autos[0][4] == 1
    if name == "no_config_room":
        assert wired.autos[0][5] == 2
    if name == "halt":
        assert wired.code == 14 and UNREACHABLE_A in wired.err.splitlines()


# --- I611 strict regression (static) ---------------------------------------------------------

def test_i611_autohunt_is_untouched() -> None:
    """TRANCHE pin (S18-B, PLAN I611): ``AUTOHUNT_SHA256_AT_BASE`` is the content of
    ``autohunt.py`` at 3b99b8f and pins THIS tranche only. A later increment that changes
    ``autohunt.py`` AMENDS this test explicitly (new value + a mention in its own PLAN
    section, like the frozen-legacy skill pin); it never deletes nor silently bypasses it.

    S18-E (PLAN §S18E.11(C)): amended — the content is pinned EXACTLY at
    ``AUTOHUNT_SHA256_S18E``, and the provenance is proven: ``git show 3b99b8f`` still hashes to
    ``AUTOHUNT_SHA256_AT_BASE`` (kept), which differs from the S18-E value.

    MH1 (PLAN §MH1.8): amended — the content is pinned EXACTLY at ``AUTOHUNT_SHA256_MH1``; the
    provenance chain gains ``git show 746662f`` == ``AUTOHUNT_SHA256_S18E``, and the three values
    differ pairwise."""
    data = AUTOHUNT.read_bytes()
    assert hashlib.sha256(data).hexdigest() == AUTOHUNT_SHA256_BH63  # BH63 (PLAN §BH63.6)
    assert b"escalation" not in data
    try:
        known = subprocess.run(["git", "cat-file", "-e", f"{BASE}^{{commit}}"], cwd=REPO,
                               capture_output=True, check=False).returncode == 0
    except OSError:
        known = False
    if not known:
        pytest.skip("git history unavailable: the content hash above is the guard")
    # S18-E (PLAN §S18E.11(C)): PROVENANCE chain instead of `git diff --quiet` (never stale).
    shown = subprocess.run(["git", "show", f"{BASE}:src/bughunter/orchestrator/autohunt.py"],
                           cwd=REPO, capture_output=True, check=False)
    assert shown.returncode == 0
    assert hashlib.sha256(shown.stdout).hexdigest() == AUTOHUNT_SHA256_AT_BASE
    # MH1 (PLAN §MH1.8): the S18-E content is exactly autohunt.py at 746662f.
    shown_mh1 = subprocess.run(
        ["git", "show", f"{MH1_BASE}:src/bughunter/orchestrator/autohunt.py"],
        cwd=REPO, capture_output=True, check=False)
    assert shown_mh1.returncode == 0
    assert hashlib.sha256(shown_mh1.stdout).hexdigest() == AUTOHUNT_SHA256_S18E
    # RE1 (PLAN §RE1.9): the MH1 content is exactly autohunt.py at 24993be
    shown_re1 = subprocess.run(
        ["git", "show", f"{RE1_BASE}:src/bughunter/orchestrator/autohunt.py"],
        cwd=REPO, capture_output=True, check=False)
    assert shown_re1.returncode == 0
    assert hashlib.sha256(shown_re1.stdout).hexdigest() == AUTOHUNT_SHA256_MH1
    # GUIDE1 (PLAN §GUIDE1.7): the RE1 content is exactly autohunt.py at cfa1bc2 (this tranche's
    # base); the live hash is AUTOHUNT_SHA256_GUIDE1, and all four historical values differ.
    shown_guide1 = subprocess.run(
        ["git", "show", f"{GUIDE1_BASE}:src/bughunter/orchestrator/autohunt.py"],
        cwd=REPO, capture_output=True, check=False)
    assert shown_guide1.returncode == 0
    assert hashlib.sha256(shown_guide1.stdout).hexdigest() == AUTOHUNT_SHA256_RE1
    # BH61 (PLAN §BH61.6): the GUIDE1 content is exactly autohunt.py at 1dbd9d8 (this tranche's
    # base — HF1/VA1/BH52 left autohunt.py untouched); the live hash is AUTOHUNT_SHA256_BH61,
    # and all five historical values differ pairwise.
    shown_bh61 = subprocess.run(
        ["git", "show", f"{BH61_BASE}:src/bughunter/orchestrator/autohunt.py"],
        cwd=REPO, capture_output=True, check=False)
    assert shown_bh61.returncode == 0
    assert hashlib.sha256(shown_bh61.stdout).hexdigest() == AUTOHUNT_SHA256_GUIDE1
    # BH62 (PLAN §BH62.6): the BH61 content is exactly autohunt.py at c4b775d (this tranche's
    # base); the live hash is AUTOHUNT_SHA256_BH62, and all seven historical values differ.
    shown_bh62 = subprocess.run(
        ["git", "show", f"{BH62_BASE}:src/bughunter/orchestrator/autohunt.py"],
        cwd=REPO, capture_output=True, check=False)
    assert shown_bh62.returncode == 0
    assert hashlib.sha256(shown_bh62.stdout).hexdigest() == AUTOHUNT_SHA256_BH61
    # BH63 (PLAN §BH63.6): the BH62 content is exactly autohunt.py at 5a91346 (this tranche's
    # base); the live hash is AUTOHUNT_SHA256_BH63, and all eight historical values differ.
    shown_bh63 = subprocess.run(
        ["git", "show", f"{BH63_BASE}:src/bughunter/orchestrator/autohunt.py"],
        cwd=REPO, capture_output=True, check=False)
    assert shown_bh63.returncode == 0
    assert hashlib.sha256(shown_bh63.stdout).hexdigest() == AUTOHUNT_SHA256_BH62
    _historical = [AUTOHUNT_SHA256_AT_BASE, AUTOHUNT_SHA256_S18E, AUTOHUNT_SHA256_MH1,
                   AUTOHUNT_SHA256_RE1, AUTOHUNT_SHA256_GUIDE1, AUTOHUNT_SHA256_BH61,
                   AUTOHUNT_SHA256_BH62, AUTOHUNT_SHA256_BH63]
    assert len(set(_historical)) == len(_historical)  # all eight differ pairwise
    assert AUTOHUNT_SHA256_GUIDE1 not in {AUTOHUNT_SHA256_AT_BASE, AUTOHUNT_SHA256_S18E,
                                          AUTOHUNT_SHA256_MH1, AUTOHUNT_SHA256_RE1}
    assert AUTOHUNT_SHA256_RE1 not in {AUTOHUNT_SHA256_AT_BASE, AUTOHUNT_SHA256_S18E,
                                       AUTOHUNT_SHA256_MH1}
    assert AUTOHUNT_SHA256_AT_BASE != AUTOHUNT_SHA256_S18E != AUTOHUNT_SHA256_MH1
    assert AUTOHUNT_SHA256_AT_BASE != AUTOHUNT_SHA256_MH1


# --- I615 benign (emitter side) --------------------------------------------------------------

def _segment_fixed_point(value: str) -> bool:
    return all(redact_observation_text(s) == s for s in re.split(r"[:/?#]", value) if s)


def test_i615_seeded_inputs_are_refused_or_absent(tmp_path: Path) -> None:
    hosts = ["u:pw@h.test", "alice@corp.example", SECRETS[0], SECRETS[1], "h.test%3Dx",
             "Bearer s3cr3tT0k3n", "Cookie: sid=c00k1e", "password=hunter2", "a.test/x?t=s3cr3t"]
    leads = [lead("idor", h, "/u/1") for h in hosts]
    leads += [bl(h) for h in hosts]
    leads += [bl(HOST, f"/cart/{s}", s, signal=s, endpoint_ids=[s, EP1]) for s in SECRETS]
    origins = [*hosts, "[::1]:8080", ORIGIN_A]
    res = emit_auto_escalations(tmp_path, NAME, origins=origins, leads=leads,
                                now=lambda: FIXED_NOW)
    assert res is not None and res.error is None
    data = (tmp_path / ESCALATIONS_FILE).read_bytes()
    for seed in (*SECRETS, "u:pw", "alice", "corp.example", "%"):
        assert seed.encode() not in data, seed
    stored = load(tmp_path)
    # kept: 2 origins + every LOGIC lead whose host is clean (one key per secret variant)
    assert {r.reason_code for r in stored.values()} == {
        ReasonCode.ACCESS_ENV_OR_SECRET_MISSING, ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR}
    assert res.skipped == len(hosts) * 3  # every seeded host / origin refused (R4 / §S18.2)
    for r in stored.values():
        idents = [r.target, r.dedup_key, *(v for v in vars(r.subject).values() if v),
                  *([r.trigger.raw_ref] if r.trigger.raw_ref else [])]
        assert all(_segment_fixed_point(v) for v in idents), idents
        assert r.resolution is None and redact_observation_text(r.ask) == r.ask
