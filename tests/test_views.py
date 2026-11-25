"""Tests for deterministic filtered views (PLAN §7)."""

from __future__ import annotations

from pathlib import Path

from bughunter.memory.ledger import (
    Endpoint,
    Evidence,
    Finding,
    Hypothesis,
    Memory,
    ValidatorVerdict,
)
from bughunter.memory.views import (
    draft_findings,
    open_hypotheses,
    untested_endpoints,
)


def _finding(id_: str, status: str) -> Finding:
    return Finding(
        id=id_,
        ts="2026-01-01T00:00:00.000Z",
        hypothesis_id="hy_1",
        title="t",
        severity="HIGH",
        cwe=["CWE-639"],
        wstg=["WSTG-ATHZ-04"],
        repro_steps=["s"],
        evidence=Evidence("raw/req", "raw/resp", "d", True),
        validator=ValidatorVerdict("CONFIRMED", True, "m", "raw/v"),
        status=status,
    )


def _ep(id_: str, *, tested_for: list[str], auth: bool) -> Endpoint:
    return Endpoint(
        id=id_,
        ts="2026-01-01T00:00:00.000Z",
        method="GET",
        url=f"https://x{id_}",
        host="x",
        path="/p",
        auth=auth,
        tested_for=tested_for,
    )


def test_untested_endpoints_filters_by_family(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_endpoint(_ep("ep_a", tested_for=[], auth=True))
    mem.add_endpoint(_ep("ep_b", tested_for=["idor"], auth=True))
    mem.add_endpoint(_ep("ep_c", tested_for=["xss"], auth=True))
    got = [e.id for e in untested_endpoints(mem, "idor")]
    assert got == ["ep_a", "ep_c"]


def test_untested_endpoints_filters_by_auth(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_endpoint(_ep("ep_a", tested_for=[], auth=True))
    mem.add_endpoint(_ep("ep_b", tested_for=[], auth=False))
    assert [e.id for e in untested_endpoints(mem, "idor", auth=True)] == ["ep_a"]
    assert [e.id for e in untested_endpoints(mem, "idor", auth=False)] == ["ep_b"]
    # auth=None => both
    assert [e.id for e in untested_endpoints(mem, "idor")] == ["ep_a", "ep_b"]


def test_untested_endpoints_stable_order_by_id(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    for id_ in ("ep_c", "ep_a", "ep_b"):
        mem.add_endpoint(_ep(id_, tested_for=[], auth=True))
    assert [e.id for e in untested_endpoints(mem, "idor")] == ["ep_a", "ep_b", "ep_c"]


def test_untested_endpoints_respects_fold(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_endpoint(_ep("ep_a", tested_for=[], auth=True))
    # later record marks it tested -> should drop out of the untested view
    mem.add_endpoint(_ep("ep_a", tested_for=["idor"], auth=True))
    assert untested_endpoints(mem, "idor") == []


def test_open_hypotheses_filters(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_hypothesis(
        Hypothesis(id="hy_1", ts="t", endpoint_id="ep_1", family="idor", state="open")
    )
    mem.add_hypothesis(
        Hypothesis(id="hy_2", ts="t", endpoint_id="ep_2", family="idor", state="confirmed")
    )
    mem.add_hypothesis(
        Hypothesis(id="hy_3", ts="t", endpoint_id="ep_3", family="xss", state="open")
    )
    assert [h.id for h in open_hypotheses(mem)] == ["hy_1", "hy_3"]
    assert [h.id for h in open_hypotheses(mem, family="idor")] == ["hy_1"]


def test_draft_findings_filters(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_finding(_finding("fd_1", "draft"))
    mem.add_finding(_finding("fd_2", "validated"))
    assert [f.id for f in draft_findings(mem)] == ["fd_1"]
