"""Unit tests for the PURE decision tails extracted from the verticals (PLAN §S10-C3.5, I299).

For each of the eight auto families, ``decide_hunt_<family>`` / ``decide_validate_<family>``
are the decision tail of ``hunt_<family>_one`` / ``validate_<family>_one`` lifted VERBATIM, with
``model_id`` turned into a parameter (its ONLY variation point: ``deps.card.id`` for the model
path, ``AUTO_MODEL_ID`` for the auto path). These tests drive the helpers directly on canned
``facts`` (positive / negative / ``None``) and assert the produced Finding/Hypothesis/Outcome
fields AND that the passed ``model_id`` lands in ``Hypothesis.model_id`` /
``ValidatorVerdict.model_id`` (reviewer mutant (1): freezing ``deps.card.id`` would break this).

The byte-for-byte identity of the MODEL path after the extraction is proven separately by the
existing ``tests/test_verticals_*.py`` / ``tests/test_cli_*.py`` suites passing UNCHANGED (they
exercise ``*_one`` through the model-fake, which now routes through these same helpers).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bughunter.memory import Endpoint, Evidence, Finding, Memory
from bughunter.orchestrator.autohunt import synth_point
from bughunter.orchestrator.pipeline import (
    decide_hunt_cmdi,
    decide_hunt_cors,
    decide_hunt_nosqli,
    decide_hunt_open_redirect,
    decide_hunt_path_traversal,
    decide_hunt_sqli,
    decide_hunt_ssti,
    decide_hunt_xss,
    decide_validate_cmdi,
    decide_validate_cors,
    decide_validate_nosqli,
    decide_validate_open_redirect,
    decide_validate_path_traversal,
    decide_validate_sqli,
    decide_validate_ssti,
    decide_validate_xss,
)

MODEL_ID = "unit/decide-model-xyz"  # distinct, so we can prove it is parameterised

_DECIDE_HUNT = {
    "cmdi": decide_hunt_cmdi, "xss": decide_hunt_xss, "ssti": decide_hunt_ssti,
    "open_redirect": decide_hunt_open_redirect, "cors": decide_hunt_cors,
    "path_traversal": decide_hunt_path_traversal, "nosqli": decide_hunt_nosqli,
    "sqli": decide_hunt_sqli,
}
_DECIDE_VALIDATE = {
    "cmdi": decide_validate_cmdi, "xss": decide_validate_xss, "ssti": decide_validate_ssti,
    "open_redirect": decide_validate_open_redirect, "cors": decide_validate_cors,
    "path_traversal": decide_validate_path_traversal, "nosqli": decide_validate_nosqli,
    "sqli": decide_validate_sqli,
}

# family -> (signal key, severity, cwe, wstg, extra benign facts)
FAMILIES: dict[str, tuple[str, str, list[str], list[str], dict[str, object]]] = {
    "cmdi": ("executed", "CRITICAL", ["CWE-78"], ["WSTG-INPV-12"], {"separator_used": ";"}),
    "xss": ("reflected_unescaped", "MEDIUM", ["CWE-79"], ["WSTG-INPV-01"],
            {"variant_used": "raw"}),
    "ssti": ("evaluated", "HIGH", ["CWE-1336", "CWE-94"], ["WSTG-INPV-18"],
             {"variant_used": "jinja"}),
    "open_redirect": ("redirected_offsite", "MEDIUM", ["CWE-601"], ["WSTG-CLNT-04"],
                      {"vector": "location"}),
    "cors": ("reflected_with_credentials", "MEDIUM", ["CWE-942", "CWE-346"], ["WSTG-CLNT-07"],
             {}),
    "path_traversal": ("traversed", "HIGH", ["CWE-22"], ["WSTG-ATHZ-01"],
                       {"variant_used": "../../"}),
    "nosqli": ("confirmed", "HIGH", ["CWE-943"], ["WSTG-INPV-05"],
               {"location": "query", "operator_used": "$ne"}),
    "sqli": ("confirmed", "HIGH", ["CWE-89"], ["WSTG-INPV-05"],
             {"signal_type": "boolean", "variant_used": "v1", "engine": "mysql",
              "second_order": False}),
}


def _memory(tmp_path: Path) -> Memory:
    return Memory(tmp_path / "ws")


def _point(family: str) -> object:
    param = None if family == "cors" else "q"
    return synth_point(family, path="/p", param=param)  # type: ignore[arg-type]


def _endpoint(memory: Memory, family: str) -> Endpoint:
    params = [] if family == "cors" else [{"name": "q", "in": "query"}]
    return memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url="https://h.test/p",
        host="h.test", path="/p", params=params, auth=False,
        source=f"{family}_test", tested_for=[],
    ))


def _facts(key: str, *, positive: bool, extra: dict[str, object]) -> dict[str, object]:
    return {
        key: positive, "captured": True, "request_ref": "/tmp/req", "response_ref": "/tmp/resp",
        "diff": "benign-diff", **extra,
    }


def _draft(memory: Memory, family: str, sev: str, cwe: list[str], wstg: list[str]) -> Finding:
    return memory.add_finding(Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id="hy_x",
        title=f"{family} draft", severity=sev, cwe=cwe, wstg=wstg,
        repro_steps=["step"],
        evidence=Evidence(request_ref="/tmp/req", response_ref="/tmp/resp", diff="d",
                          captured=True),
        validator=None, status="draft",
    ))


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_decide_hunt_positive_builds_finding_and_carries_model_id(
    family: str, tmp_path: Path
) -> None:
    key, sev, cwe, wstg, extra = FAMILIES[family]
    memory = _memory(tmp_path)
    ep, point = _endpoint(memory, family), _point(family)
    out = _DECIDE_HUNT[family](memory, MODEL_ID, ep, point, _facts(key, positive=True, extra=extra))
    assert out.probed is True and out.positive is True
    assert out.hypothesis is not None and out.hypothesis.state == "confirmed"
    assert out.hypothesis.model_id == MODEL_ID  # mutant (1): deps.card.id would differ
    assert out.finding is not None
    f = out.finding
    assert f.severity == sev and f.cwe == cwe and f.wstg == wstg
    assert f.status == "draft" and f.evidence.captured is True


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_decide_hunt_negative_rejects_without_finding(family: str, tmp_path: Path) -> None:
    key, _sev, _cwe, _wstg, extra = FAMILIES[family]
    memory = _memory(tmp_path)
    ep, point = _endpoint(memory, family), _point(family)
    out = _DECIDE_HUNT[family](memory, MODEL_ID, ep, point,
                               _facts(key, positive=False, extra=extra))
    assert out.probed is True and out.positive is False and out.finding is None
    assert out.hypothesis is not None and out.hypothesis.state == "rejected"
    assert out.hypothesis.model_id == MODEL_ID


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_decide_hunt_none_facts_leaves_endpoint_unprobed(family: str, tmp_path: Path) -> None:
    memory = _memory(tmp_path)
    ep, point = _endpoint(memory, family), _point(family)
    out = _DECIDE_HUNT[family](memory, MODEL_ID, ep, point, None, scope_refused=True)
    assert out.probed is False and out.finding is None and out.hypothesis is None
    assert out.scope_refused is True
    # BH97 mutant (c): a no-facts hunt must NOT mark the endpoint tested, so a later run
    # (once the cause clears) can re-open it. Folded last-wins, ``tested_for`` stays empty.
    (folded,) = [e for e in memory.endpoints() if e.id == ep.id]
    assert folded.tested_for == []


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_decide_validate_positive_confirms_and_carries_model_id(
    family: str, tmp_path: Path
) -> None:
    key, sev, cwe, wstg, extra = FAMILIES[family]
    memory = _memory(tmp_path)
    ep, point = _endpoint(memory, family), _point(family)
    draft = _draft(memory, family, sev, cwe, wstg)
    out = _DECIDE_VALIDATE[family](memory, MODEL_ID, draft, ep, point,
                                   _facts(key, positive=True, extra=extra))
    assert out.confirmed is True and out.finding is not None
    assert out.finding.status == "validated"
    assert out.finding.validator is not None
    assert out.finding.validator.verdict == "CONFIRMED"
    assert out.finding.validator.model_id == MODEL_ID  # mutant (1)


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_decide_validate_negative_retracts(family: str, tmp_path: Path) -> None:
    key, sev, cwe, wstg, extra = FAMILIES[family]
    memory = _memory(tmp_path)
    ep, point = _endpoint(memory, family), _point(family)
    draft = _draft(memory, family, sev, cwe, wstg)
    out = _DECIDE_VALIDATE[family](memory, MODEL_ID, draft, ep, point,
                                   _facts(key, positive=False, extra=extra))
    assert out.confirmed is False and out.finding is not None
    assert out.finding.status == "retracted"
    assert out.finding.validator is not None
    assert out.finding.validator.verdict == "REJECTED"
    assert out.finding.validator.model_id == MODEL_ID


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_decide_validate_none_facts_persist_unprobed_false(family: str, tmp_path: Path) -> None:
    memory = _memory(tmp_path)
    key, sev, cwe, wstg, _extra = FAMILIES[family]
    ep, point = _endpoint(memory, family), _point(family)
    draft = _draft(memory, family, sev, cwe, wstg)
    out = _DECIDE_VALIDATE[family](memory, MODEL_ID, draft, ep, point, None,
                                   persist_unprobed=False, step_budget_exhausted=True)
    assert out.probed is False and out.finding is None
    assert out.step_budget_exhausted is True
