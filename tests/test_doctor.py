"""Doctor report: lists model cards (valid + invalid) and external-tool presence."""

from __future__ import annotations

from pathlib import Path

from bughunter import doctor
from test_recon_external import FakeRunner


def test_report_lists_cards_and_tools(tmp_path: Path) -> None:
    models = tmp_path / "models"
    models.mkdir()
    (models / "good.yaml").write_text(
        (Path("models/claude-opus.yaml").read_text()), encoding="utf-8"
    )
    (models / "bad.yaml").write_text("not: a valid card\n", encoding="utf-8")
    runner = FakeRunner({}, present={"subfinder"})
    report = doctor.build_report(models, runner)

    ok = [c for c in report.cards if c.ok]
    bad = [c for c in report.cards if not c.ok]
    assert any(c.id == "claude-opus" for c in ok)
    assert len(bad) == 1 and "bad.yaml" in bad[0].path

    rendered = report.render()
    assert "subfinder: present" in rendered
    assert "httpx: absent" in rendered
    assert "INVALID" in rendered


def test_report_with_no_models_dir(tmp_path: Path) -> None:
    report = doctor.build_report(tmp_path / "nope", FakeRunner({}, present=set()))
    assert report.cards == []
    assert "none found" in report.render()


# --- Claude Code bootstrap checks (hermetic: injected which + burp probe) --------------------


def _which(found: set[str]):
    return lambda name: f"/usr/bin/{name}" if name in found else None


def _write_mcp(tmp_path: Path, obj: object) -> Path:
    import json
    (tmp_path / ".mcp.json").write_text(json.dumps(obj), encoding="utf-8")
    return tmp_path


def test_bootstrap_all_ok(tmp_path: Path) -> None:
    root = _write_mcp(tmp_path, {"mcpServers": {"bughunter": {}, "burp": {}}})
    checks = doctor.bootstrap_checks(
        root, "http://127.0.0.1:9876/mcp",
        which=_which({"claude", "bughunter"}),
        burp_probe=lambda url: (True, f"reachable at {url}"),
    )
    by = {c.name: c for c in checks}
    assert by["claude CLI on PATH"].ok
    assert by["bughunter on PATH"].ok
    assert by["project .mcp.json"].ok and "bughunter + burp" in by["project .mcp.json"].detail
    assert by["Burp Suite MCP"].ok and by["Burp Suite MCP"].advisory
    assert "ok" in doctor.render_bootstrap(checks)


def test_bootstrap_missing_tools_and_mcp(tmp_path: Path) -> None:
    checks = doctor.bootstrap_checks(
        tmp_path, which=_which(set()), burp_probe=lambda url: (True, "x"),
    )
    by = {c.name: c for c in checks}
    assert not by["claude CLI on PATH"].ok and not by["claude CLI on PATH"].advisory
    assert not by["bughunter on PATH"].ok
    assert not by["project .mcp.json"].ok and "missing" in by["project .mcp.json"].detail
    assert "MISSING" in doctor.render_bootstrap(checks)


def test_bootstrap_mcp_without_bughunter_entry_fails(tmp_path: Path) -> None:
    root = _write_mcp(tmp_path, {"mcpServers": {"burp": {}}})
    (check,) = [c for c in doctor.bootstrap_checks(root, which=_which(set()),
                burp_probe=lambda u: (True, "x")) if c.name == "project .mcp.json"]
    assert not check.ok and "bughunter" in check.detail


def test_bootstrap_burp_down_is_advisory_not_fatal(tmp_path: Path) -> None:
    root = _write_mcp(tmp_path, {"mcpServers": {"bughunter": {}, "burp": {}}})
    (burp,) = [c for c in doctor.bootstrap_checks(
        root, which=_which({"claude", "bughunter"}),
        burp_probe=lambda u: (False, "not reachable")) if c.name == "Burp Suite MCP"]
    assert not burp.ok and burp.advisory
    assert "BApp Store" in burp.detail  # actionable guidance
