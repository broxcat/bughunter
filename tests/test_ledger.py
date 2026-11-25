"""Tests for the append-only JSONL ledgers (PLAN §7/§9)."""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from bughunter.memory.ledger import (
    Endpoint,
    Evidence,
    Finding,
    Hypothesis,
    Memory,
    NoEvidence,
    ValidatorVerdict,
)


def _endpoint(**kw: object) -> Endpoint:
    base: dict[str, object] = {
        "id": "ep_1",
        "ts": "2026-01-01T00:00:00.000Z",
        "method": "GET",
        "url": "https://x/api/orders/1",
        "host": "x",
        "path": "/api/orders/{id}",
        "params": [{"name": "id", "in": "path"}],
        "auth": True,
        "source": "crawl",
        "status": 200,
        "content_type": "application/json",
        "tested_for": ["idor"],
        "notes": "n",
    }
    base.update(kw)
    return Endpoint(**base)  # type: ignore[arg-type]


def _hypothesis(**kw: object) -> Hypothesis:
    base: dict[str, object] = {
        "id": "hy_1",
        "ts": "2026-01-01T00:00:00.000Z",
        "endpoint_id": "ep_1",
        "family": "idor",
        "wstg": ["WSTG-ATHZ-04"],
        "state": "open",
        "rationale": "r",
        "reject_reason": None,
        "skill": "idor",
        "agent": "hunter",
        "model_id": "m",
    }
    base.update(kw)
    return Hypothesis(**base)  # type: ignore[arg-type]


def _finding(**kw: object) -> Finding:
    base: dict[str, object] = {
        "id": "fd_1",
        "ts": "2026-01-01T00:00:00.000Z",
        "hypothesis_id": "hy_1",
        "title": "IDOR on basket",
        "severity": "HIGH",
        "cwe": ["CWE-639"],
        "wstg": ["WSTG-ATHZ-04"],
        "repro_steps": ["login as A", "GET basket of B"],
        "evidence": Evidence("raw/req", "raw/resp", "diff", True),
        "validator": ValidatorVerdict("CONFIRMED", True, "m", "raw/v"),
        "status": "validated",
    }
    base.update(kw)
    return Finding(**base)  # type: ignore[arg-type]


# -- round-trip --------------------------------------------------------------


def test_endpoint_round_trip() -> None:
    ep = _endpoint()
    assert Endpoint.from_record(ep.to_record()) == ep


def test_hypothesis_round_trip() -> None:
    h = _hypothesis()
    assert Hypothesis.from_record(h.to_record()) == h


def test_evidence_round_trip() -> None:
    ev = Evidence("raw/req", "raw/resp", "d", True)
    assert Evidence.from_record(ev.to_record()) == ev


def test_validator_verdict_round_trip() -> None:
    v = ValidatorVerdict("REJECTED", True, "m", "raw/v")
    assert ValidatorVerdict.from_record(v.to_record()) == v


def test_finding_round_trip_with_and_without_validator() -> None:
    f = _finding()
    assert Finding.from_record(f.to_record()) == f
    f2 = _finding(validator=None, status="draft")
    restored = Finding.from_record(f2.to_record())
    assert restored == f2
    assert restored.validator is None


# -- append-only + fold ------------------------------------------------------


def test_endpoints_append_only_and_folds_last_wins(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_endpoint(_endpoint(tested_for=[]))
    mem.add_endpoint(_endpoint(tested_for=["idor"]))  # same id, update
    # both records are physically present (append-only)
    assert mem.endpoints_path.read_text().count("\n") == 2
    # but the folded view keeps only the last state
    eps = mem.endpoints()
    assert len(eps) == 1
    assert eps[0].tested_for == ["idor"]


def test_hypotheses_fold_by_id_last_wins(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_hypothesis(_hypothesis(state="open"))
    mem.add_hypothesis(_hypothesis(state="confirmed", rationale="now confirmed"))
    mem.add_hypothesis(_hypothesis(id="hy_2", state="rejected"))
    hyps = {h.id: h for h in mem.hypotheses()}
    assert len(hyps) == 2
    assert hyps["hy_1"].state == "confirmed"
    assert hyps["hy_1"].rationale == "now confirmed"
    assert hyps["hy_2"].state == "rejected"


def test_findings_fold_last_wins(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_finding(_finding(status="draft"))
    mem.add_finding(_finding(status="validated"))
    findings = mem.findings()
    assert len(findings) == 1
    assert findings[0].status == "validated"


# -- NoEvidence hard rule ----------------------------------------------------


def test_add_finding_raises_when_not_captured(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    bad = _finding(evidence=Evidence("raw/req", "raw/resp", "d", False))
    with pytest.raises(NoEvidence):
        mem.add_finding(bad)
    # nothing was written
    assert not mem.findings_path.exists() or mem.findings_path.read_text() == ""


def test_add_finding_raises_when_request_ref_empty(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    bad = _finding(evidence=Evidence("", "raw/resp", "d", True))
    with pytest.raises(NoEvidence):
        mem.add_finding(bad)


def test_add_finding_raises_when_response_ref_empty(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    bad = _finding(evidence=Evidence("raw/req", "", "d", True))
    with pytest.raises(NoEvidence):
        mem.add_finding(bad)


def test_add_finding_accepts_captured_with_refs(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_finding(_finding())
    assert len(mem.findings()) == 1


# -- ids & timestamps --------------------------------------------------------


def test_new_id_unique_and_prefixed(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    ids = {mem.new_id("ep") for _ in range(1000)}
    assert len(ids) == 1000
    assert all(i.startswith("ep_") for i in ids)


def test_new_id_sortable_by_time(tmp_path: Path) -> None:
    ticks = itertools.count(1000.0, 1.0)
    mem = Memory(tmp_path, clock=lambda: next(ticks))
    a = mem.new_id("hy")
    b = mem.new_id("hy")
    assert a < b


def test_ts_stamped_from_clock_when_empty(tmp_path: Path) -> None:
    mem = Memory(tmp_path, clock=lambda: 0.0)
    ep = mem.add_endpoint(_endpoint(ts=""))
    assert ep.ts == "1970-01-01T00:00:00.000Z"
    assert ep.ts.endswith("Z")


def test_ts_preserved_when_already_set(tmp_path: Path) -> None:
    mem = Memory(tmp_path, clock=lambda: 0.0)
    ep = mem.add_endpoint(_endpoint(ts="2026-05-05T12:00:00.000Z"))
    assert ep.ts == "2026-05-05T12:00:00.000Z"


def test_memory_creates_parent_dirs(tmp_path: Path) -> None:
    nested = tmp_path / "state" / "target"
    Memory(nested)
    assert nested.is_dir()
