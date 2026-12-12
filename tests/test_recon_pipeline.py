"""Deterministic recon pipeline: chaining, scope re-filtering, wildcard, graceful gating."""

from __future__ import annotations

from pathlib import Path

from bughunter.memory import Memory
from bughunter.orchestrator.recon_pipeline import OOS_KEYS, run_recon_pipeline
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from test_recon_external import FakeRunner


def _scope(asset: str) -> Scope:
    return Scope(assets=[detect_scope_asset(asset)], exclusions=[])


def _guard(asset: str) -> ScopeGuard:
    return ScopeGuard(
        _scope(asset).assets,
        ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=50),
    )


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(
        target="t", raw_dir=tmp_path / "raw",
        tool_output_max_tokens=10_000, count_tokens=lambda s: len(s.split()),
    )


def test_wildcard_pipeline_enumerates_and_refilters(tmp_path: Path) -> None:
    outputs = {
        "subfinder": "api.example.com\nshop.example.com\nevil.attacker.com\n",
        "httpx": (
            '{"url":"https://api.example.com/","status_code":200}\n'
            '{"url":"https://shop.example.com/","status_code":200}\n'
        ),
        "katana": "https://api.example.com/users/42\nhttps://evil.attacker.com/leak\n",
        "gau": "https://shop.example.com/orders/7\n",
    }
    runner = FakeRunner(outputs)
    memory = Memory(tmp_path / "state")
    report = run_recon_pipeline(
        scope=_scope("*.example.com"), guard=_guard("*.example.com"),
        ctx=_ctx(tmp_path), memory=memory, runner=runner,
    )
    urls = {e.url for e in report.endpoints}
    # apex example.com is NOT in a *.example.com scope (wildcard = subdomains only)
    assert "https://example.com/" not in urls
    assert "https://api.example.com/" in urls
    assert "https://api.example.com/users/42" in urls
    assert "https://shop.example.com/orders/7" in urls
    # every out-of-scope discovery was dropped before persistence
    assert all("attacker.com" not in e.host for e in report.endpoints)
    # numeric id segment => object-id endpoint (IDOR candidate)
    users = next(e for e in report.endpoints if e.path == "/users/42")
    assert users.params == [{"name": "id", "in": "path", "source": "path-id"}]  # S10-PD.2


def test_endpoints_are_persisted_to_the_ledger(tmp_path: Path) -> None:
    runner = FakeRunner({"subfinder": "api.example.com\n", "httpx": ""})
    memory = Memory(tmp_path / "state")
    report = run_recon_pipeline(
        scope=_scope("*.example.com"), guard=_guard("*.example.com"),
        ctx=_ctx(tmp_path), memory=memory, runner=runner, crawl=False,
    )
    # the ledger on disk holds what the report returned (source tagged "recon")
    persisted = memory.endpoints()
    assert {e.url for e in persisted} == {e.url for e in report.endpoints}
    assert persisted and all(e.source == "recon" for e in persisted)


def test_all_tools_absent_still_records_in_scope_seeds(tmp_path: Path) -> None:
    runner = FakeRunner({}, present=set())  # nothing installed
    memory = Memory(tmp_path / "state")
    report = run_recon_pipeline(
        scope=_scope("example.com"), guard=_guard("example.com"),  # DOMAIN: apex in scope
        ctx=_ctx(tmp_path), memory=memory, runner=runner,
    )
    # S6-2: the synthetic phase0 step (ran, never a tool) heads the steps; every TOOL step
    # is skipped gracefully. A DOMAIN feeds httpx only (no subfinder / gau, hyp. 395).
    assert report.steps[0].tool == "phase0" and report.steps[0].ran
    assert report.steps[0].note == "0 apex, 1 host(s), 0 URL(s), 0 IP(s) [oos: 0 dropped]"
    assert all(not s.ran for s in report.steps[1:])
    assert [s.tool for s in report.steps] == ["phase0", "httpx", "nmap", "katana"]
    assert all("[oos:" not in s.note for s in report.steps[1:])  # skipped => no suffix
    assert {e.url for e in report.endpoints} == {"https://example.com/"}  # seed still recorded
    assert report.oos_drops == dict.fromkeys(OOS_KEYS, 0)
    assert list(report.oos_drops) == list(OOS_KEYS)


def test_url_path_scope_rejects_sibling_paths(tmp_path: Path) -> None:
    # A path-restricted URL asset must enforce at PATH granularity: sibling paths and the
    # bare host are out of scope and never probed/persisted (reviewer BLOCK-1).
    outputs = {"katana": "https://example.com/app/users/1\nhttps://example.com/admin/secret\n"}
    runner = FakeRunner(outputs)
    memory = Memory(tmp_path / "state")
    report = run_recon_pipeline(
        scope=_scope("https://example.com/app/"), guard=_guard("https://example.com/app/"),
        ctx=_ctx(tmp_path), memory=memory, runner=runner,
    )
    urls = {e.url for e in report.endpoints}
    assert "https://example.com/app/users/1" in urls  # in-path discovery kept
    assert "https://example.com/app/" in urls         # the seed itself
    assert "https://example.com/admin/secret" not in urls  # sibling path dropped
    assert "https://example.com/" not in urls              # bare host never probed


def test_crawl_disabled_skips_katana_and_gau(tmp_path: Path) -> None:
    runner = FakeRunner(
        {"subfinder": "api.example.com\n", "httpx": "", "katana": "x", "gau": "y"}
    )
    memory = Memory(tmp_path / "state")
    run_recon_pipeline(
        scope=_scope("*.example.com"), guard=_guard("*.example.com"),
        ctx=_ctx(tmp_path), memory=memory, runner=runner, crawl=False,
    )
    assert not any(c[0] in ("katana", "gau", "ffuf") for c in runner.calls)


def test_domain_no_longer_feeds_subfinder_or_gau(tmp_path: Path) -> None:
    # S6-2.2 (hyp. 395): an exact DOMAIN is probed by httpx only; enumeration (subfinder) and
    # history (gau) need a WILDCARD asset.
    runner = FakeRunner({"subfinder": "api.example.com\n", "httpx": "", "gau": "", "katana": ""})
    report = run_recon_pipeline(
        scope=_scope("example.com"), guard=_guard("example.com"),
        ctx=_ctx(tmp_path), memory=Memory(tmp_path / "state"), runner=runner,
    )
    assert [c[0] for c in runner.calls] == ["httpx", "katana"]  # katana on the host root
    assert [s.tool for s in report.steps] == ["phase0", "httpx", "nmap", "katana"]


def test_wildcard_steps_carry_the_oos_suffix(tmp_path: Path) -> None:
    runner = FakeRunner({"subfinder": "api.example.com\nevil.attacker.com\n", "httpx": ""})
    report = run_recon_pipeline(
        scope=_scope("*.example.com"), guard=_guard("*.example.com"),
        ctx=_ctx(tmp_path), memory=Memory(tmp_path / "state"), runner=runner, crawl=False,
    )
    # the apex example.com is proposed to httpx then refused by the guard (hyp. 378)
    assert report.steps[0].note == "1 apex, 0 host(s), 0 URL(s), 0 IP(s) [oos: 1 dropped]"
    sub = report.steps[1]
    assert sub.tool == "subfinder" and sub.note.endswith(" [oos: 1 dropped]")
    assert report.oos_drops["phase0"] == 1 and report.oos_drops["subfinder"] == 1
    assert "  [ran ] subfinder: 1 in-scope subdomain(s), 1 dropped out of scope " \
        "[oos: 1 dropped]" in report.tool_lines()
