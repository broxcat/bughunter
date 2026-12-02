"""External recon wrappers: deterministic parse, scope RE-FILTERING, graceful gating.

No external tool is installed; a FakeRunner feeds canned stdout so every parse + scope
decision is exercised deterministically.
"""

from __future__ import annotations

import os
import sysconfig
from pathlib import Path

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.recon.external import (
    CommandResult,
    ReconIdentity,
    SubprocessRunner,
    run_gau,
    run_httpx,
    run_katana,
    run_nuclei,
    run_subfinder,
)


class FakeRunner:
    """Injects canned stdout per tool; ``present`` controls graceful gating."""

    def __init__(self, outputs: dict[str, str], present: set[str] | None = None) -> None:
        self._outputs = outputs
        self._present = present if present is not None else set(outputs)
        self.calls: list[list[str]] = []

    def available(self, tool: str) -> bool:
        return tool in self._present

    def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
        self.calls.append(argv)
        if argv[0] not in self._present:
            return CommandResult(present=False, returncode=127, stdout="", stderr="")
        return CommandResult(
            present=True, returncode=0, stdout=self._outputs.get(argv[0], ""), stderr=""
        )


def _guard() -> ScopeGuard:
    return ScopeGuard(
        [detect_scope_asset("*.example.com")],
        ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=7),
    )


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(
        target="t", raw_dir=tmp_path / "raw",
        tool_output_max_tokens=10_000, count_tokens=lambda s: len(s.split()),
    )


def test_subfinder_keeps_only_in_scope_hosts(tmp_path: Path) -> None:
    out = "api.example.com\nwww.example.com\nevil.attacker.com\napi.example.com\n"
    runner = FakeRunner({"subfinder": out})
    step = run_subfinder(runner, _guard(), _ctx(tmp_path), "example.com")
    assert step.ran is True
    # out-of-scope subdomain dropped; duplicates collapsed; apex-wildcard subs kept
    assert step.hosts == ["api.example.com", "www.example.com"]
    assert step.dropped_out_of_scope == 1
    assert Path(step.raw_ref).exists()


def test_subfinder_absent_is_skipped_not_error(tmp_path: Path) -> None:
    runner = FakeRunner({}, present=set())
    step = run_subfinder(runner, _guard(), _ctx(tmp_path), "example.com")
    assert step.ran is False
    assert "skipped" in step.note


def test_httpx_parses_json_and_drops_out_of_scope(tmp_path: Path) -> None:
    out = (
        '{"url":"https://api.example.com/","status_code":200,"title":"API","webserver":"nginx"}\n'
        '{"url":"https://admin.example.com/login","status_code":401}\n'
        '{"url":"https://evil.attacker.com/","status_code":200}\n'
    )
    runner = FakeRunner({"httpx": out})
    identity = ReconIdentity.from_guard(_guard())
    step = run_httpx(
        runner, _guard(), _ctx(tmp_path), ["api.example.com", "admin.example.com"], identity
    )
    assert step.ran is True
    urls = {str(e["url"]) for e in step.endpoints}
    assert urls == {"https://api.example.com/", "https://admin.example.com/login"}
    # 401 => auth required is recorded
    assert any(e["auth"] is True for e in step.endpoints if "admin" in str(e["url"]))
    assert step.dropped_out_of_scope == 1


def test_httpx_passes_rate_limit_and_identity_headers(tmp_path: Path) -> None:
    runner = FakeRunner({"httpx": ""})
    identity = ReconIdentity.from_guard(_guard())
    run_httpx(runner, _guard(), _ctx(tmp_path), ["api.example.com"], identity)
    argv = runner.calls[0]
    assert "-rl" in argv and "7" in argv  # requests_per_second from the policy
    joined = " ".join(argv)
    assert "User-Agent: bh/1.0" in joined


def test_katana_and_gau_refilter_urls(tmp_path: Path) -> None:
    identity = ReconIdentity.from_guard(_guard())
    katana_out = "https://api.example.com/v1/users\nhttps://evil.attacker.com/x\n"
    gau_out = "https://www.example.com/old\nhttp://sub.example.com/a\nhttps://nope.com/\n"
    runner = FakeRunner({"katana": katana_out, "gau": gau_out})
    k = run_katana(runner, _guard(), _ctx(tmp_path), "https://api.example.com/", identity)
    g = run_gau(runner, _guard(), _ctx(tmp_path), "example.com")
    assert k.urls == ["https://api.example.com/v1/users"] and k.dropped_out_of_scope == 1
    assert "https://www.example.com/old" in g.urls and g.dropped_out_of_scope == 1


def test_nuclei_signals_are_in_scope_only(tmp_path: Path) -> None:
    out = (
        '{"template-id":"tech-detect","info":{"severity":"info"},'
        '"matched-at":"https://api.example.com/"}\n'
        '{"template-id":"x","info":{"severity":"low"},"matched-at":"https://evil.attacker.com/"}\n'
    )
    runner = FakeRunner({"nuclei": out})
    identity = ReconIdentity.from_guard(_guard())
    (tmp_path / ".nuclei-ignore").write_text("tags: []\n")
    step = run_nuclei(
        runner, _guard(), _ctx(tmp_path), ["https://api.example.com/"], identity,
        templates_dir=str(tmp_path),
    )
    assert len(step.endpoints) == 1
    assert step.endpoints[0]["template"] == "tech-detect"
    assert step.dropped_out_of_scope == 1


def test_katana_refilter_is_path_granular_for_url_assets(tmp_path: Path) -> None:
    # A URL-path scope asset rejects sibling paths at the recon re-filter (not just host).
    guard = ScopeGuard(
        [detect_scope_asset("https://example.com/app/")],
        ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=5),
    )
    out = "https://example.com/app/a\nhttps://example.com/other/b\nhttps://example.com/\n"
    runner = FakeRunner({"katana": out})
    identity = ReconIdentity.from_guard(guard)
    step = run_katana(runner, guard, _ctx(tmp_path), "https://example.com/app/", identity)
    assert step.urls == ["https://example.com/app/a"]
    assert step.dropped_out_of_scope == 2  # /other/b and the bare host


def test_available_excludes_python_console_scripts(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # A tool whose which() resolves inside the Python scripts dir (e.g. the httpx CLI from
    # the httpx package) must NOT be treated as the Go recon tool of the same name.
    scripts = sysconfig.get_path("scripts")
    fake = os.path.join(scripts, "httpx")
    monkeypatch.setattr("bughunter.tools.recon.external.shutil.which", lambda _t: fake)
    assert SubprocessRunner().available("httpx") is False
    # A tool resolved outside the Python dirs is accepted.
    monkeypatch.setattr(
        "bughunter.tools.recon.external.shutil.which", lambda _t: "/usr/local/bin/httpx"
    )
    assert SubprocessRunner().available("httpx") is True
