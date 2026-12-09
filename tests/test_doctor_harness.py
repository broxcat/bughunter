"""Doctor harness selection: the qwen-code branch checks the qwen CLI + the project
``.qwen/settings.json``, while the default (claude) branch is unchanged. Hermetic: ``which``
and the Burp probe are injected."""

from __future__ import annotations

import json
from pathlib import Path

from bughunter import doctor


def _which(found: set[str]):
    return lambda name: f"/usr/bin/{name}" if name in found else None


def test_qwen_harness_checks_qwen_cli_and_qwen_settings(tmp_path: Path) -> None:
    qwen_dir = tmp_path / ".qwen"
    qwen_dir.mkdir()
    (qwen_dir / "settings.json").write_text(
        json.dumps({"mcpServers": {"bughunter": {}, "burp": {}}}), encoding="utf-8"
    )
    checks = doctor.bootstrap_checks(
        tmp_path, "http://127.0.0.1:9876/mcp",
        harness="qwen-code",
        which=_which({"qwen", "bughunter"}),
        burp_probe=lambda url: (True, f"reachable at {url}"),
    )
    by = {c.name: c for c in checks}
    assert by["qwen CLI on PATH"].ok
    assert "claude CLI on PATH" not in by  # claude check is not run under qwen-code
    assert by["bughunter on PATH"].ok
    assert by["project .qwen settings"].ok
    assert by["Burp Suite MCP"].advisory
    assert "Qwen Code" in doctor.render_bootstrap(checks, "qwen-code")


def test_qwen_settings_missing_burp_entry_fails(tmp_path: Path) -> None:
    qwen_dir = tmp_path / ".qwen"
    qwen_dir.mkdir()
    (qwen_dir / "settings.json").write_text(
        json.dumps({"mcpServers": {"bughunter": {}}}), encoding="utf-8"
    )
    (check,) = [
        c for c in doctor.bootstrap_checks(
            tmp_path, harness="qwen-code", which=_which({"qwen", "bughunter"}),
            burp_probe=lambda u: (True, "x"),
        )
        if c.name == "project .qwen settings"
    ]
    assert not check.ok and "burp" in check.detail


def test_qwen_settings_missing_file_fails(tmp_path: Path) -> None:
    (check,) = [
        c for c in doctor.bootstrap_checks(
            tmp_path, harness="qwen-code", which=_which(set()),
            burp_probe=lambda u: (True, "x"),
        )
        if c.name == "project .qwen settings"
    ]
    assert not check.ok and "missing" in check.detail


def test_default_harness_is_unchanged(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"bughunter": {}, "burp": {}}}), encoding="utf-8"
    )
    checks = doctor.bootstrap_checks(
        tmp_path, which=_which({"claude", "bughunter"}),
        burp_probe=lambda u: (True, "x"),
    )
    names = {c.name for c in checks}
    assert "claude CLI on PATH" in names
    assert "project .mcp.json" in names
    assert "qwen CLI on PATH" not in names
    assert "Claude Code" in doctor.render_bootstrap(checks)
