"""BH85 — WSTG lanes architecture (PLAN §BH85). Invariants I1134–I1140.

Deterministic, no LLM, no real target: the router/coverage are pure, the dispatcher is driven
with injected ``run_specialist`` stubs, and the flag-OFF non-regression is proven by wiring +
the truthiness table. ``BUGHUNTER_STATE_DIR`` is monkeypatched per test to an isolated tmp dir.
"""

from __future__ import annotations

import ast
import subprocess
import threading
import time
from pathlib import Path

import pytest

from bughunter import assets, cli
from bughunter.orchestrator import lanes
from bughunter.orchestrator.lanes import LaneDispatch, LaneLead
from bughunter.orchestrator.lanes.dispatcher import dispatch_lanes

REPO = Path(__file__).resolve().parents[1]
BASE = "dbb2daa"  # the BH85 tranche base (post-BH84)
LANES_ROOT = assets.skills_root() / "lanes"

XSS = "WSTG-INPV-01"
SQLI = "WSTG-INPV-05"
IDOR = "WSTG-ATHZ-04"


@pytest.fixture
def registry() -> list[lanes.Lane]:
    reg = lanes.load_lane_registry(LANES_ROOT)
    assert {lane.wstg_id for lane in reg} == {XSS, SQLI, IDOR}
    return reg


def _lead(**kw: object) -> LaneLead:
    base: dict[str, object] = {
        "host": "shop.example", "path": None, "param": None, "vuln_class": "xss", "signal": ""
    }
    base.update(kw)
    return LaneLead(**base)  # type: ignore[arg-type]


# --- I1134 : flag OFF = strict non-regression -------------------------------------------------


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "On", " on "])
def test_i1134_flag_truthy(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("BUGHUNTER_LANES_BETA", value)
    assert cli._lanes_beta_enabled() is True


@pytest.mark.parametrize("value", ["0", "", "off", "false", "no", "2", "enable"])
def test_i1134_flag_falsy(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("BUGHUNTER_LANES_BETA", value)
    assert cli._lanes_beta_enabled() is False


def test_i1134_flag_absent_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BUGHUNTER_LANES_BETA", raising=False)
    assert cli._lanes_beta_enabled() is False


def test_i1134_cmd_hunt_guards_the_lanes_branch_before_pure_auto() -> None:
    """The guarded branch exists in cmd_hunt: ``if _lanes_beta_enabled(): return
    _run_lanes_hunt(...)`` — OFF ⇒ the ``if`` is never taken, legacy path intact."""
    src = (REPO / "src" / "bughunter" / "cli.py").read_text(encoding="utf-8")
    cmd_hunt = next(
        node for node in ast.parse(src).body
        if isinstance(node, ast.FunctionDef) and node.name == "cmd_hunt"
    )
    guarded = [
        node for node in ast.walk(cmd_hunt)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Call)
        and isinstance(node.test.func, ast.Name)
        and node.test.func.id == "_lanes_beta_enabled"
    ]
    (branch,) = guarded
    (ret,) = branch.body
    assert isinstance(ret, ast.Return)
    assert isinstance(ret.value, ast.Call) and isinstance(ret.value.func, ast.Name)
    assert ret.value.func.id == "_run_lanes_hunt"
    assert branch.orelse == []  # a pure guard, no else


def test_i1134_off_never_calls_run_lanes_hunt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("BUGHUNTER_LANES_BETA", raising=False)

    def boom(*_a: object, **_k: object) -> int:
        raise AssertionError("lanes branch taken while the flag is OFF")

    monkeypatch.setattr(cli, "_run_lanes_hunt", boom)
    code = cli.main(["hunt", "shop.example"])  # no --model ⇒ legacy model path refuses (exit 2)
    assert code == 2  # legacy behaviour, lanes never entered


def test_i1134_on_enters_run_lanes_hunt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_LANES_BETA", "1")
    seen: list[str] = []

    def spy(args: object, **kw: object) -> int:
        seen.append("called")
        return 77

    monkeypatch.setattr(cli, "_run_lanes_hunt", spy)
    code = cli.main(["hunt", "shop.example"])
    assert code == 77 and seen == ["called"]


# --- I1135 : router correct and bounded -------------------------------------------------------


def _provable(id_map: bool) -> lanes.Provability:
    return lanes.build_provability(
        has_param_probe=lambda cls: cls in {"xss", "sqli"},
        configured=frozenset({"idor"}) if id_map else frozenset(),
    )


def test_i1135_reflected_xss_routes_only_to_inpv01(registry: list[lanes.Lane]) -> None:
    lead = _lead(vuln_class="xss", param="q", path="/search")
    assert [lane.wstg_id for lane in lanes.resolve(lead, registry, provable=_provable(False))] == [
        XSS
    ]


def test_i1135_sqli_lead_routes_only_to_inpv05(registry: list[lanes.Lane]) -> None:
    lead = _lead(vuln_class="sqli", param="id", path="/item")
    assert [lane.wstg_id for lane in lanes.resolve(lead, registry, provable=_provable(False))] == [
        SQLI
    ]


def test_i1135_object_id_routes_to_idor_only_with_id_map(registry: list[lanes.Lane]) -> None:
    lead = _lead(vuln_class="idor", path="/orders/1", param=None)
    assert [lane.wstg_id for lane in lanes.resolve(lead, registry, provable=_provable(True))] == [
        IDOR
    ]
    # gate de prouvabilité : sans id_map, la lane config-vertical n'est PAS routée
    assert lanes.resolve(lead, registry, provable=_provable(False)) == []


def test_i1135_unprovable_inband_lane_is_refused(registry: list[lanes.Lane]) -> None:
    """A matched lead whose in-band probe does not exist is NEVER routed (anti-noise)."""
    no_probe = lanes.build_provability(has_param_probe=lambda cls: False, configured=frozenset())
    lead = _lead(vuln_class="xss", param="q", path="/s")
    assert lanes.resolve(lead, registry, provable=no_probe) == []


def test_i1135_order_is_deterministic_by_wstg(registry: list[lanes.Lane]) -> None:
    shuffled = list(reversed(registry))
    lead = _lead(vuln_class="sqli", param="id")
    out = lanes.resolve(lead, shuffled, provable=_provable(False))
    assert [lane.wstg_id for lane in out] == sorted(lane.wstg_id for lane in out)


# --- I1136 : context really filtered per lane -------------------------------------------------


def test_i1136_build_lane_task_slice_holds_only_this_lanes_leads(
    registry: list[lanes.Lane],
) -> None:
    by = {lane.wstg_id: lane for lane in registry}
    mixed = [
        _lead(vuln_class="xss", param="q", path="/s"),
        _lead(vuln_class="sqli", param="id", path="/item"),
        _lead(vuln_class="idor", path="/orders/1"),
    ]
    task = lanes.build_lane_task(by[XSS], mixed, max_steps=4)
    slice_leads = task.state_slice["leads"]
    assert isinstance(slice_leads, list)
    assert {lead["vuln_class"] for lead in slice_leads} == {"xss"}
    assert task.state_slice["wstg_id"] == XSS
    assert task.skill == by[XSS].name and task.agent == f"lane:{by[XSS].name}"


def test_i1136_skill_body_is_only_this_lane_never_the_global_view(
    registry: list[lanes.Lane],
) -> None:
    skills_root = assets.skills_root()
    by = {lane.wstg_id: lane for lane in registry}
    xss_body = lanes.load_lane_skill_md(skills_root, by[XSS])
    sqli_body = lanes.load_lane_skill_md(skills_root, by[SQLI])
    idor_body = lanes.load_lane_skill_md(skills_root, by[IDOR])
    assert "Reflected Cross-Site Scripting" in xss_body
    # no other lane's methodology leaks into the xss specialist's skill body
    assert "SQL Injection" not in xss_body and "Insecure Direct Object" not in xss_body
    assert "SQL Injection" in sqli_body and "Insecure Direct Object" in idor_body


# --- I1137 : dispatcher bounded / robust WITHOUT an LLM ---------------------------------------


def _dispatches(registry: list[lanes.Lane]) -> list[LaneDispatch]:
    return [LaneDispatch(lane=lane, leads=()) for lane in registry]


def test_i1137_concurrency_is_bounded(registry: list[lanes.Lane]) -> None:
    current = 0
    peak = 0
    lock = threading.Lock()

    def counting(_d: LaneDispatch) -> tuple[object, ...]:
        nonlocal current, peak
        with lock:
            current += 1
            peak = max(peak, current)
        time.sleep(0.05)
        with lock:
            current -= 1
        return ()

    results = dispatch_lanes(
        _dispatches(registry) * 3, run_specialist=counting,  # type: ignore[arg-type]
        concurrency=2, timeout_seconds=5.0, max_retries=1,
    )
    assert peak <= 2
    assert all(r.status == "done" and r.attempts == 1 for r in results)


def test_i1137_hang_times_out_and_gives_up_bounded(registry: list[lanes.Lane]) -> None:
    def hang(_d: LaneDispatch) -> tuple[object, ...]:
        time.sleep(30)
        return ()

    start = time.monotonic()
    results = dispatch_lanes(
        _dispatches(registry), run_specialist=hang,  # type: ignore[arg-type]
        concurrency=3, timeout_seconds=0.1, max_retries=1,
    )
    elapsed = time.monotonic() - start
    assert elapsed < 10  # never an infinite loop
    assert all(r.status == "gave_up" and r.attempts == 2 for r in results)


def test_i1137_raise_retries_then_gives_up(registry: list[lanes.Lane]) -> None:
    calls = {lane.wstg_id: 0 for lane in registry}
    lock = threading.Lock()

    def boom(d: LaneDispatch) -> tuple[object, ...]:
        with lock:
            calls[d.lane.wstg_id] += 1
        raise RuntimeError("boom")

    results = dispatch_lanes(
        _dispatches(registry), run_specialist=boom,  # type: ignore[arg-type]
        concurrency=3, timeout_seconds=1.0, max_retries=2,
    )
    assert all(r.status == "gave_up" and r.attempts == 3 for r in results)
    assert all(count == 3 for count in calls.values())  # 1 + max_retries, bounded


def test_i1137_empty_dispatch_list_is_noop(registry: list[lanes.Lane]) -> None:
    assert dispatch_lanes([], run_specialist=lambda d: (), concurrency=3,
                          timeout_seconds=1.0, max_retries=1) == []


# --- I1138 : benign + secret-free error -------------------------------------------------------


def test_i1138_every_lane_is_benign(registry: list[lanes.Lane]) -> None:
    assert all(lane.benign is True for lane in registry)


def test_i1138_dispatch_error_is_class_name_only(registry: list[lanes.Lane]) -> None:
    secret = "COOKIE=session=supersecretvalue"

    class LeakyError(Exception):
        def __str__(self) -> str:
            return secret

    def leak(_d: LaneDispatch) -> tuple[object, ...]:
        raise LeakyError(secret)

    results = dispatch_lanes(
        _dispatches(registry)[:1], run_specialist=leak,  # type: ignore[arg-type]
        concurrency=1, timeout_seconds=1.0, max_retries=0,
    )
    (result,) = results
    assert result.status == "gave_up"
    assert result.error == "LeakyError"
    assert "supersecret" not in (result.error or "")


# --- I1139 : WSTG coverage index --------------------------------------------------------------


def test_i1139_coverage_enumerates_all_twelve_categories(registry: list[lanes.Lane]) -> None:
    items = lanes.wstg_coverage(registry, [XSS, SQLI, IDOR])
    categories = {item.category for item in items}
    assert categories == {cat.id for cat in lanes.WSTG_CATEGORIES}
    assert len(lanes.WSTG_CATEGORIES) == 12
    tested = {item.wstg_id for item in items if item.status == "tested"}
    assert tested == {XSS, SQLI, IDOR}
    for item in items:
        if item.status != "tested":
            assert item.status in {"not-applicable", "out-of-scope"}
            assert item.lane is None


def test_i1139_render_coverage_is_honest(registry: list[lanes.Lane]) -> None:
    items = lanes.wstg_coverage(registry, [XSS, SQLI, IDOR])
    rendered = lanes.render_coverage(items)
    assert "WSTG coverage index" in rendered
    assert XSS in rendered and SQLI in rendered and IDOR in rendered
    assert "not applicable" in rendered  # says what is NOT tested
    for cat in lanes.WSTG_CATEGORIES:
        assert cat.id in rendered


def test_i1139_undispatched_lane_is_not_tested(registry: list[lanes.Lane]) -> None:
    items = lanes.wstg_coverage(registry, [XSS])  # only xss dispatched
    status = {item.wstg_id: item.status for item in items}
    assert status[XSS] == "tested"
    assert status[SQLI] == "not-applicable" and status[IDOR] == "not-applicable"


# --- I1140 : clean-room + frozen zone ---------------------------------------------------------


def _git(*argv: str) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, text=True,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _base_available() -> bool:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    return probe is not None and probe.returncode == 0


def test_i1140_src_diff_is_confined_to_cli_and_lanes() -> None:
    if not _base_available():
        pytest.skip("git history unavailable")
    tracked = _git("diff", "--name-only", BASE, "--", "src/")
    untracked = _git("ls-files", "--others", "--exclude-standard", "--", "src/")
    assert tracked is not None and untracked is not None
    changed = {ln for ln in (tracked.stdout + untracked.stdout).splitlines() if ln.strip()}
    for path in changed:
        ok = (
            path == "src/bughunter/cli.py"
            or path.startswith("src/bughunter/orchestrator/lanes/")
            or path.startswith("src/bughunter/skills/lanes/")
        )
        assert ok, f"unexpected src change outside the lanes perimeter: {path}"


def test_i1140_frozen_zone_untouched() -> None:
    if not _base_available():
        pytest.skip("git history unavailable")
    frozen = [
        "src/bughunter/tools/http.py", "src/bughunter/tools/proof.py",
        "src/bughunter/tools/emit_finding.py", "src/bughunter/memory/replay.py",
        "src/bughunter/memory/ledger.py",
    ]
    quiet = _git("diff", "--quiet", BASE, "--", *frozen)
    assert quiet is not None and quiet.returncode == 0


def test_i1140_clean_room_no_cyberstrike_trace() -> None:
    for path in sorted(LANES_ROOT.rglob("*")):
        if path.is_file():
            assert "cyberstrike" not in path.read_text(encoding="utf-8").lower(), path
    pkg = REPO / "src" / "bughunter" / "orchestrator" / "lanes"
    for path in sorted(pkg.rglob("*.py")):
        assert "cyberstrike" not in path.read_text(encoding="utf-8").lower(), path
