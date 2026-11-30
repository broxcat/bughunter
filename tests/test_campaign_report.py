"""S1b-2 — local campaign report (PLAN §S1.11, §S1.13 I13 report part, I9).

Golden ``.md``/``.json`` on a fixed fixture (deterministic: severity then item id, no
timestamp), the NOT-SUBMITTED banner, the FULL ``is_confirmable`` re-check at write time
(no ``evidence_ref`` / verdict != CONFIRMED / not independent / not ``confirmed`` =>
excluded with a warning), scrubbing + diff cap, writes only under ``state/<t>/reports``
with the lock held, and no network / no submission code anywhere in ``campaign/``.
"""

from __future__ import annotations

import ast
import json
import os
import socket
from dataclasses import replace
from pathlib import Path

import pytest

import bughunter.campaign
from bughunter.campaign import (
    CampaignConfig,
    CampaignMeta,
    CampaignStore,
    Transition,
    WorkItem,
    write_report,
)
from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory, ValidatorVerdict

GOLDEN = Path(__file__).parent / "golden"
CANARY = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign report test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


class _Clock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


META = CampaignMeta(id="cp_report", target="t", created_ts="2023-11-14T22:13:20.000Z",
                    config=CampaignConfig(), state="running")


def _finding(memory: Memory, n: int, *, severity: str, family: str = "idor",
             verdict: str = "CONFIRMED", independent: bool = True, evidence_ref: str | None = None,
             status: str = "validated", title: str = "", diff: str = "status 200 vs 403",
             step: str = "Fetch the object as the other user.") -> Finding:
    base = memory.endpoints_path.parent
    ep = memory.add_endpoint(Endpoint(
        id=f"ep_{n}", ts="2023-11-14T22:13:20.000Z", method="GET",
        url=f"https://shop.example/items/{n}?sid=abc", host="shop.example",
        path=f"/items/{n}", auth=True, source="test"))
    hyp = memory.add_hypothesis(Hypothesis(
        id=f"hy_{n}", ts="2023-11-14T22:13:20.000Z", endpoint_id=ep.id, family=family,
        state="confirmed", agent="hunter", model_id="hunter-card"))
    raw = base / "raw" / "idor_probe"
    ref = str(raw / f"res-{n}.txt") if evidence_ref is None else evidence_ref
    return memory.add_finding(Finding(
        id=f"fd_{n}", ts="2023-11-14T22:13:20.000Z", hypothesis_id=hyp.id,
        title=title or f"IDOR on /items/{n}", severity=severity, cwe=["CWE-639"],
        wstg=["WSTG-ATHZ-04"], repro_steps=["Authenticate as two users.", step],
        evidence=Evidence(request_ref=str(raw / f"req-{n}.txt"),
                          response_ref=str(raw / f"res-{n}.txt"), diff=diff, captured=True),
        validator=ValidatorVerdict(verdict=verdict, independent=independent,
                                   model_id="validator-card", evidence_ref=ref),
        status=status))


def _item(store: CampaignStore, n: int, finding: Finding, *, status: str = "confirmed",
          family: str = "idor") -> WorkItem:
    return store.put(WorkItem(
        id=f"wi_{n}", ts="", campaign_id=META.id, kind="endpoint",
        key=f"{family}:GET:/items/{n}:id", ref_id=f"ep_{n}", family=family,  # type: ignore[arg-type]
        status=status, finding_id=finding.id, approved_by="import", source="import",  # type: ignore[arg-type]
        last=Transition(src=None, dst=status, event="IMPORTED", reason="IMPORTED",  # type: ignore[arg-type]
                        actor="engine", step=0),
    ), create=True)


@pytest.fixture
def env(tmp_path: Path) -> tuple[CampaignStore, Memory]:
    clock = _Clock()
    target = tmp_path / "t"
    return CampaignStore(target, clock=clock), Memory(target, clock=clock)


def _fixture(store: CampaignStore, memory: Memory) -> list[str]:
    with store.lock():
        _item(store, 1, _finding(memory, 1, severity="MEDIUM"))
        _item(store, 2, _finding(memory, 2, severity="CRITICAL",
                                 step=f"Send header Authorization: Bearer {CANARY}",
                                 diff="x" * 1000))
        _item(store, 3, _finding(memory, 3, severity="HIGH", evidence_ref=""))      # no ref
        _item(store, 4, _finding(memory, 4, severity="HIGH", verdict="REJECTED"))
        _item(store, 5, _finding(memory, 5, severity="LOW", independent=False))
        _item(store, 6, _finding(memory, 6, severity="HIGH"), status="to_validate")  # not confirmed
    return ["wi_1", "wi_2", "wi_3", "wi_4", "wi_5", "wi_6", "wi_404"]


def test_golden_markdown_and_json(env: tuple[CampaignStore, Memory]) -> None:
    store, memory = env
    ids = _fixture(store, memory)
    out_dir = store.meta_path.parent / "reports"
    with store.lock():
        md, js = write_report(memory, store, META, ids, out_dir=out_dir, seq=1)
    assert (md.name, js.name) == ("cp_report-01.md", "cp_report-01.json")
    if os.environ.get("BUGHUNTER_REGEN_GOLDEN"):
        (GOLDEN / "campaign_report.md").write_text(md.read_text(encoding="utf-8"))
        (GOLDEN / "campaign_report.json").write_text(js.read_text(encoding="utf-8"))
    assert md.read_text(encoding="utf-8") == (GOLDEN / "campaign_report.md").read_text()
    assert js.read_text(encoding="utf-8") == (GOLDEN / "campaign_report.json").read_text()
    with store.lock():                                       # deterministic re-write
        write_report(memory, store, META, ids, out_dir=out_dir, seq=1)
    assert md.read_text(encoding="utf-8") == (GOLDEN / "campaign_report.md").read_text()


def test_i13_only_fully_confirmable_confirmed_items_are_reported(
    env: tuple[CampaignStore, Memory],
) -> None:
    store, memory = env
    ids = _fixture(store, memory)
    with store.lock():
        _, js = write_report(memory, store, META, ids, out_dir=store.meta_path.parent / "reports",
                             seq=1)
    data = json.loads(js.read_text())
    assert [f["item_id"] for f in data["findings"]] == ["wi_2", "wi_1"]   # severity, then id
    assert [x["item_id"] for x in data["excluded"]] == ["wi_3", "wi_4", "wi_5", "wi_6", "wi_404"]
    assert data["requested_ids"] == ids
    assert data["banner"].startswith("NOT SUBMITTED")


def test_report_is_scrubbed_relative_and_capped(env: tuple[CampaignStore, Memory]) -> None:
    store, memory = env
    ids = _fixture(store, memory)
    with store.lock():
        md, js = write_report(memory, store, META, ids,
                              out_dir=store.meta_path.parent / "reports", seq=1)
    for text in (md.read_text(), js.read_text()):
        assert CANARY not in text and "sid=abc" not in text
        assert str(store.meta_path.parent) not in text                  # refs are relative
    data = json.loads(js.read_text())
    top = data["findings"][0]
    assert len(top["diff"]) == 400
    assert top["evidence"]["request_ref"] == "raw/idor_probe/req-2.txt"
    assert md.read_text().startswith("# bughunter campaign report cp_report-01\n\n> **NOT "
                                     "SUBMITTED")


def test_i13_report_written_only_under_state_reports_with_the_lock(
    env: tuple[CampaignStore, Memory], tmp_path: Path,
) -> None:
    store, memory = env
    ids = _fixture(store, memory)
    with pytest.raises(RuntimeError, match="lock"):
        write_report(memory, store, META, ids, out_dir=store.meta_path.parent / "reports",
                     seq=1)
    with store.lock():
        for bad in (tmp_path / "elsewhere", store.meta_path.parent,
                    store.meta_path.parent / "reports" / "sub"):
            with pytest.raises(ValueError, match="only under"):
                write_report(memory, store, META, ids, out_dir=bad, seq=1)
        with pytest.raises(ValueError):
            write_report(memory, store, META, ids, out_dir=store.meta_path.parent / "reports",
                         seq=0)
    assert not (tmp_path / "elsewhere").exists()
    assert not (store.meta_path.parent / "reports").exists()


def test_a_finding_changed_after_approval_is_excluded(env: tuple[CampaignStore, Memory]) -> None:
    store, memory = env
    with store.lock():
        finding = _finding(memory, 1, severity="HIGH")
        _item(store, 1, finding)
        memory.add_finding(replace(finding, ts="", validator=replace(
            finding.validator, evidence_ref="")))                         # type: ignore[type-var]
        _, js = write_report(memory, store, META, ["wi_1"],
                             out_dir=store.meta_path.parent / "reports", seq=2)
    data = json.loads(js.read_text())
    assert data["findings"] == [] and data["excluded"][0]["item_id"] == "wi_1"
    assert js.name == "cp_report-02.json"


# --- I13: nothing in campaign/ can reach the network or a platform ---------------------------

_NETWORK_MODULES = {"socket", "httpx", "requests", "urllib.request", "http.client", "aiohttp",
                    "bughunter.tools.http", "smtplib", "ftplib"}


def test_i13_campaign_package_has_no_network_import_and_no_submit_function() -> None:
    root = Path(bughunter.campaign.__file__).parent
    for path in sorted(root.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names = {node.module or ""}
            else:
                names = set()
            assert not names & _NETWORK_MODULES, f"{path.name} imports {names}"
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                words = set(node.name.lower().strip("_").split("_"))
                assert not words & {"submit", "send", "upload", "publish"}, (
                    f"{path.name} defines {node.name}")


def test_r6_bearer_canary_in_the_diff_never_reaches_the_report(
    env: tuple[CampaignStore, Memory],
) -> None:
    store, memory = env
    with store.lock():
        _item(store, 1, _finding(memory, 1, severity="HIGH",
                                 diff=f"request carried Authorization: Bearer {CANARY} -> 200"))
        _item(store, 2, _finding(memory, 2, severity="LOW", diff=f"token Bearer {CANARY}"))
        md, js = write_report(memory, store, META, ["wi_1", "wi_2"],
                              out_dir=store.meta_path.parent / "reports", seq=1)
    for text in (md.read_text(), js.read_text()):
        assert CANARY not in text and "eyJhbGci" not in text
    assert [f["item_id"] for f in json.loads(js.read_text())["findings"]] == ["wi_1", "wi_2"]
