"""`mcp doctor` report + the CLI `mcp serve`/`mcp doctor` wiring (preflight, no network)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from bughunter import config
from bughunter.cli import main
from bughunter.mcp import build_mcp_report
from bughunter.security import Scope, detect_scope_asset


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


def _scope() -> Scope:
    return Scope(assets=[detect_scope_asset("example.com")], exclusions=["admin.example.com"])


def test_report_without_scope_flags_not_loaded() -> None:
    report = build_mcp_report(
        target="example.com", scope=None, card=None, enable_mutation=False,
        models_dir=Path("models"),
    )
    rendered = report.render()
    assert "scope: NOT LOADED" in rendered
    assert "model card: (none" in rendered
    # mutating tool hidden by default.
    assert "auth_login: HIDDEN" in rendered


def test_report_with_scope_and_mutation_enabled() -> None:
    report = build_mcp_report(
        target="example.com", scope=_scope(), card=None, enable_mutation=True,
        models_dir=Path("models"),
    )
    rendered = report.render()
    assert "scope: LOADED (1 assets, 1 exclusions)" in rendered
    assert "mutating tools: ENABLED" in rendered
    assert "auth_login: exposed" in rendered
    # the scope-gated probes and the no-scope status tool are all listed.
    for name in ("status", "recon", "http_probe", "idor_probe", "surface", "hunt", "validate"):
        assert f"- {name}:" in rendered


def test_cli_mcp_doctor_reports_not_loaded(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["mcp", "doctor", "example.com"]) == 0
    assert "scope: NOT LOADED" in capsys.readouterr().out


def test_cli_mcp_doctor_sees_a_written_scope(capsys: pytest.CaptureFixture[str]) -> None:
    path = config.scope_path("example.com")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"assets": ["example.com"], "exclusions": []}), encoding="utf-8")
    assert main(["mcp", "doctor", "example.com"]) == 0
    assert "scope: LOADED" in capsys.readouterr().out


def test_cli_mcp_serve_refuses_without_a_scope(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["mcp", "serve", "example.com"]) == 2
    assert "refuses to start without a loaded scope" in capsys.readouterr().err


def test_cli_mcp_serve_runs_until_eof(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    path = config.scope_path("example.com")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"assets": ["example.com"], "exclusions": []}), encoding="utf-8")
    # Empty stdin => the serve loop reaches EOF immediately and returns cleanly.
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["mcp", "serve", "example.com"]) == 0
    assert "serving over stdio" in capsys.readouterr().err
