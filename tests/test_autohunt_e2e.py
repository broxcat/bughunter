"""End-to-end auto-hunt confirmation loop, ZERO model (PLAN §S10-C3, I308).

Drives the real ``bughunter.cli.main(["hunt", TARGET])`` then ``main(["validate", TARGET])``
with NO ``--model`` flag, a ``leads.json`` on disk and NO ``accounts.json``. The deterministic
auto path must: (1) create >= 1 draft from the true-positive lead, (2) independently CONFIRM it
on validate, (3) capture real evidence — and (4) NEVER construct a model Provider.

Mirrors ``tests/test_cli_ssti.py`` for the transport/guard/seams; there is no ``_Brain`` because
no model is ever consulted — the probe is driven directly by ``run_autohunt``/``run_autovalidate``.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from bughunter import cli, config
from bughunter.cli import main
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient

TARGET = "http://host-a.test"
HOST = "host-a.test"
PATH = "/page"


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def _mock_ssti_vuln() -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != PATH:
            return httpx.Response(404)
        value = request.url.params.get("name", "")
        # A real template engine evaluates the injected arithmetic to its product.
        rendered = "9801547" if "1337*7331" in value else value
        body = f"<html><body><p>Hello {rendered}</p></body></html>"
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


class _ProviderSpy:
    calls = 0

    def __call__(self, card: object) -> object:  # pragma: no cover - must never run
        _ProviderSpy.calls += 1
        raise AssertionError("auto-hunt/validate must construct NO model Provider (I300/I308)")


def _wire(monkeypatch: pytest.MonkeyPatch, transport: httpx.MockTransport) -> _ProviderSpy:
    def _fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))

    def _fast_guard(scope: object, target: str) -> ScopeGuard:
        return ScopeGuard(
            scope.assets,  # type: ignore[attr-defined]
            ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000),
        )

    spy = _ProviderSpy()
    _ProviderSpy.calls = 0
    monkeypatch.setattr(cli, "make_provider", spy)
    monkeypatch.setattr(cli, "HttpClient", _fake_http)
    monkeypatch.setattr(config, "build_guard", _fast_guard)
    return spy


def _write_scope_and_leads() -> None:
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [HOST], "exclusions": []}), encoding="utf-8")
    leads = {
        "schema": "bughunter/leads@1",
        "leads": [
            {"target": {"host": HOST, "path": PATH, "param": "name"}, "vuln_class": "ssti",
             "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
             "endpoint_ids": []},
        ],
    }
    (config.target_dir(TARGET) / "leads.json").write_text(json.dumps(leads), encoding="utf-8")
    # NO accounts.json is written on purpose: the auto path owns this run.
    assert not (config.target_dir(TARGET) / "accounts.json").exists()


def _findings() -> list[dict[str, object]]:
    path = config.target_dir(TARGET) / "findings.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_autohunt_e2e_hunt_then_validate_zero_model(monkeypatch: pytest.MonkeyPatch) -> None:
    spy = _wire(monkeypatch, _mock_ssti_vuln())
    _write_scope_and_leads()

    # HUNT (auto, no --model) -> at least one draft, evidence captured.
    assert main(["hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) >= 1, "auto-hunt produced no draft from the true-positive lead"
    d = next(r for r in drafts if r["status"] == "draft")
    assert d["title"] == f"Server-side template injection on {PATH} [name]"
    assert d["cwe"] == ["CWE-1336", "CWE-94"] and d["wstg"] == ["WSTG-INPV-18"]
    assert d["evidence"]["captured"] is True
    assert d["evidence"]["request_ref"] and d["evidence"]["response_ref"]

    # VALIDATE (auto, no --model) -> the draft is independently CONFIRMED.
    assert main(["validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    assert v["validator"]["model_id"] == "deterministic/auto-hunt"
    assert v["evidence"]["captured"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "9801547" in evidence  # the computed product was captured on re-test

    # ZERO model: the Provider factory was NEVER called across hunt AND validate.
    assert spy.calls == 0
