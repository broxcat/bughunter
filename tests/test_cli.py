"""CLI: global --model placement, aliases, deterministic recon, scope derivation, report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bughunter import config
from bughunter.cli import main


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


@pytest.fixture(autouse=True)
def _no_external_recon_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hermeticity guard: the deterministic ``recon`` pipeline must NEVER shell out to a
    real recon tool during the test suite — not even on a machine where subfinder / httpx /
    katana / gau / nuclei happen to be installed.

    The CLI builds the pipeline with the default ``SubprocessRunner``
    (``runner or SubprocessRunner()``), which resolves tools via ``PATH``. On a box where
    the Go tools are present, ``main(["recon", "example.com"])`` would otherwise make live
    outbound requests to the target (e.g. ``gau --subs example.com``) and break the
    ``[skip]`` assertion. Replace that default with a runner that reports every tool absent,
    so each step skips gracefully and no request is ever sent, regardless of the host.
    """

    class _NoToolsRunner:
        def available(self, tool: str) -> bool:
            return False

        def run(
            self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0
        ) -> object:
            raise AssertionError(
                "recon tests must not spawn a real subprocess (hermeticity guard)"
            )

    monkeypatch.setattr(
        "bughunter.orchestrator.recon_pipeline.SubprocessRunner", _NoToolsRunner
    )


def test_status_runs(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "model cards:" in out
    assert "external recon tools:" in out


def test_recon_derives_scope_and_records_seed(capsys: pytest.CaptureFixture[str]) -> None:
    # No external tools installed in the sandbox -> every step skipped gracefully, but the
    # in-scope seed is still recorded and scope.json is derived from the target.
    assert main(["recon", "example.com"]) == 0
    scope_file = config.scope_path("example.com")
    assert scope_file.exists()
    derived = json.loads(scope_file.read_text())
    assert derived["assets"] == ["example.com"]
    endpoints = config.target_dir("example.com") / "endpoints.jsonl"
    assert endpoints.exists()
    recs = [json.loads(line) for line in endpoints.read_text().splitlines()]
    assert any(r["url"] == "https://example.com/" for r in recs)
    assert "[skip]" in capsys.readouterr().out  # tools gated


def test_recon_alias_r_works() -> None:
    assert main(["r", "example.com"]) == 0


def test_target_name_is_sanitised_for_wildcard() -> None:
    assert main(["recon", "*.example.com"]) == 0
    # "*.example.com" -> safe dir name (no glob / separators)
    assert config.safe_target_name("*.example.com") == "example.com"
    assert config.target_dir("*.example.com").name == "bughunter_example.com"


def test_report_with_no_findings(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["report", "example.com"]) == 0
    assert "no findings yet" in capsys.readouterr().out


def test_commands_needing_a_model_fail_clearly_without_one(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # --model is a GLOBAL lever before the command; omitting it is a clean error, not a crash.
    assert main(["surface", "example.com"]) == 2
    err = capsys.readouterr().err
    assert "needs a model card" in err and "--model BEFORE the command" in err


def test_global_model_is_parsed_before_command() -> None:
    # Placing --model before the command is accepted (status ignores it, but it parses).
    assert main(["--model", "models/claude-opus.yaml", "status"]) == 0


def test_recon_on_non_asset_target_is_a_clean_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["recon", "this is not a host"]) == 2
    assert "no usable scope" in capsys.readouterr().err


def test_bench_needs_a_model(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["bench"]) == 2
    assert "needs a model card" in capsys.readouterr().err


def test_bench_runs_and_emits_json_metrics(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    # No XBOW root / no docker in the sandbox -> everything skips gracefully, but the
    # harness still runs and emits a metrics report.
    code = main(["--model", "models/claude-opus.yaml", "bench",
                 "--xbow-root", str(tmp_path / "nope"), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["suite"] == "xbow"
    assert payload["model_id"] == "claude-opus"
    assert payload["metrics"]["attempted"] == 0  # nothing to run, cleanly
