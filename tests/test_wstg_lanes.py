"""BH85 — WSTG lanes architecture (PLAN §BH85). Invariants I1134–I1141.

Deterministic, no LLM, no real target: the router/coverage are pure, the dispatcher is driven
with injected ``run_specialist`` stubs, and the flag-OFF non-regression is proven by wiring +
the truthiness table. ``BUGHUNTER_STATE_DIR`` is monkeypatched per test to an isolated tmp dir.
"""

from __future__ import annotations

import ast
import json
import subprocess
import threading
import time
import types
from pathlib import Path

import pytest

from bughunter import assets, cli
from bughunter.orchestrator import lanes
from bughunter.orchestrator.lanes import LaneDispatch, LaneLead
from bughunter.orchestrator.lanes.dispatcher import dispatch_lanes

REPO = Path(__file__).resolve().parents[1]
# BH90 (PLAN §BH90): the src/ of this tranche is the last lane-skills commit; later tranches
# have their own perimeter. ``git diff 0535309 39b2504 -- src/`` is exactly the 4 NEW SKILL.md
# + the manifest, all under ``src/bughunter/skills/lanes/`` (proven by I1140 below). This test
# file's own edits live in a commit POSTERIOR to 39b2504, outside this range.
BASE = "0535309"  # the BH90 tranche base (post-BH89 close)
HEAD = "39b2504"  # and its last src/ commit: the 4 lane skills + manifest
LANES_ROOT = assets.skills_root() / "lanes"

XSS = "WSTG-INPV-01"
SQLI = "WSTG-INPV-05"
IDOR = "WSTG-ATHZ-04"
CMDI = "WSTG-INPV-12"
SSTI = "WSTG-INPV-18"
CORS = "WSTG-CLNT-07"
NOSQLI = "WSTG-INPV-05.6"

ALL_IDS = {XSS, SQLI, IDOR, CMDI, SSTI, CORS, NOSQLI}


@pytest.fixture
def registry() -> list[lanes.Lane]:
    reg = lanes.load_lane_registry(LANES_ROOT)
    assert {lane.wstg_id for lane in reg} == ALL_IDS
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


# --- BH90 : the 4 NEW WSTG lanes (PLAN §BH90) — routing / negative / isolation / collision ----
# These tests reuse the EXISTING signals only; the real probe behaviour is proven elsewhere
# (test_cli_cmdi/ssti/nosqli/cors). Here we prove routing, the provability gate, the shape gates
# (require_param/require_path), per-lane isolation (DRIFT C) and that nosqli does not collide
# with sqli in the registry. PURE: no network, no model.


def _auto_provable(configured: frozenset[str] = frozenset()) -> lanes.Provability:
    """Mirror ``cli._run_lanes_hunt``'s gate: an in-band lane is provable iff every one of its
    selector classes has an inert auto-hunt probe (``cls in AUTO_FAMILIES``)."""
    from bughunter.orchestrator.autohunt import AUTO_FAMILIES

    inband = frozenset(AUTO_FAMILIES)
    return lanes.build_provability(
        has_param_probe=lambda cls: cls in inband, configured=configured
    )


# --- I1161 : POSITIVE routing — each new lead routes to exactly ITS lane ----------------------


@pytest.mark.parametrize(
    "vuln_class, wstg_id", [("cmdi", CMDI), ("ssti", SSTI), ("nosqli", NOSQLI)]
)
def test_i1161_param_lead_routes_only_to_its_lane(
    registry: list[lanes.Lane], vuln_class: str, wstg_id: str
) -> None:
    lead = _lead(vuln_class=vuln_class, param="q", path="/x")
    routed = [lane.wstg_id for lane in lanes.resolve(lead, registry, provable=_auto_provable())]
    assert routed == [wstg_id]  # exactly one lane, the matching class, and it is provable


def test_i1161_cors_lead_with_path_routes_only_to_clnt07(registry: list[lanes.Lane]) -> None:
    lead = _lead(vuln_class="cors", path="/api/data", param=None)  # require_path, no param
    routed = [lane.wstg_id for lane in lanes.resolve(lead, registry, provable=_auto_provable())]
    assert routed == [CORS]


# --- I1162 : NEGATIVE — nothing is fabricated ------------------------------------------------


@pytest.mark.parametrize("vuln_class", ["ssrf", "jwt", "open_redirect", "path_traversal"])
def test_i1162_uncovered_class_routes_to_no_new_lane(
    registry: list[lanes.Lane], vuln_class: str
) -> None:
    """A lead of a class no BH90 lane covers routes nowhere — even when its class happens to be
    in AUTO_FAMILIES (open_redirect/path_traversal), since no lane selector declares it."""
    lead = _lead(vuln_class=vuln_class, param="q", path="/x")
    assert lanes.resolve(lead, registry, provable=_auto_provable(frozenset({"idor"}))) == []


@pytest.mark.parametrize("vuln_class", ["cmdi", "ssti", "nosqli"])
def test_i1162_param_lane_without_param_does_not_match(
    registry: list[lanes.Lane], vuln_class: str
) -> None:
    lead = _lead(vuln_class=vuln_class, param=None, path="/x")  # require_param gate fails
    assert lanes.resolve(lead, registry, provable=_auto_provable()) == []


def test_i1162_cors_lane_without_path_does_not_match(registry: list[lanes.Lane]) -> None:
    lead = _lead(vuln_class="cors", path=None, param=None)  # require_path gate fails
    assert lanes.resolve(lead, registry, provable=_auto_provable()) == []


def test_i1162_dispatch_with_empty_specialist_fabricates_no_finding(
    registry: list[lanes.Lane],
) -> None:
    """At the dispatch level, a specialist that returns ``()`` yields ZERO findings and a clean
    ``done`` — the dispatcher never synthesises a finding of its own."""
    by = {lane.wstg_id: lane for lane in registry}
    dispatches = [
        LaneDispatch(lane=by[CMDI], leads=()),
        LaneDispatch(lane=by[SSTI], leads=()),
        LaneDispatch(lane=by[NOSQLI], leads=()),
        LaneDispatch(lane=by[CORS], leads=()),
    ]
    results = dispatch_lanes(
        dispatches, run_specialist=lambda _d: (), concurrency=2, timeout_seconds=2.0,
        max_retries=0,
    )
    assert all(r.status == "done" for r in results)
    assert all(r.findings == () for r in results)
    assert {r.lane for r in results} == {CMDI, SSTI, NOSQLI, CORS}


# --- I1163 : DRIFT C — per-lane isolation of the filtered slice -------------------------------


def test_i1163_build_lane_task_slice_is_per_lane_for_the_new_lanes(
    registry: list[lanes.Lane],
) -> None:
    """A mixed lead list (cmdi + cors) yields a cmdi slice holding ONLY the cmdi lead and a cors
    slice holding ONLY the cors lead — no lead leaks across lanes (DRIFT C)."""
    by = {lane.wstg_id: lane for lane in registry}
    mixed = [
        _lead(vuln_class="cmdi", param="host", path="/ping"),
        _lead(vuln_class="cors", param=None, path="/api/data"),
    ]
    cmdi_task = lanes.build_lane_task(by[CMDI], mixed, max_steps=4)
    cors_task = lanes.build_lane_task(by[CORS], mixed, max_steps=4)
    cmdi_leads = cmdi_task.state_slice["leads"]
    cors_leads = cors_task.state_slice["leads"]
    assert isinstance(cmdi_leads, list) and isinstance(cors_leads, list)
    assert {lead["vuln_class"] for lead in cmdi_leads} == {"cmdi"}
    assert {lead["vuln_class"] for lead in cors_leads} == {"cors"}
    assert cmdi_task.state_slice["wstg_id"] == CMDI
    assert cors_task.state_slice["wstg_id"] == CORS
    assert cmdi_task.agent == f"lane:{by[CMDI].name}"
    assert cors_task.agent == f"lane:{by[CORS].name}"


def test_i1163_skill_body_is_only_this_lanes_methodology(registry: list[lanes.Lane]) -> None:
    """``load_lane_skill_md`` renders ONE lane's SKILL body; no other lane's methodology leaks."""
    skills_root = assets.skills_root()
    by = {lane.wstg_id: lane for lane in registry}
    cmdi_body = lanes.load_lane_skill_md(skills_root, by[CMDI])
    cors_body = lanes.load_lane_skill_md(skills_root, by[CORS])
    nosqli_body = lanes.load_lane_skill_md(skills_root, by[NOSQLI])
    ssti_body = lanes.load_lane_skill_md(skills_root, by[SSTI])
    assert cmdi_body and cors_body and nosqli_body and ssti_body  # each non-empty
    # each body is ONLY its own lane's frontmatter/methodology
    assert "WSTG-INPV-12" in cmdi_body and "WSTG-CLNT-07" not in cmdi_body
    assert "WSTG-CLNT-07" in cors_body and "WSTG-INPV-12" not in cors_body
    assert "WSTG-INPV-05.6" in nosqli_body and "WSTG-INPV-18" not in nosqli_body


# --- I1164 : nosqli does NOT collide with sqli in the registry --------------------------------


def test_i1164_sqli_and_nosqli_are_two_distinct_lanes(registry: list[lanes.Lane]) -> None:
    """WSTG-INPV-05 (sqli) and WSTG-INPV-05.6 (nosqli) share a WSTG prefix but are two separate
    lanes — no dedup swallows one, their names and signals differ."""
    by = {lane.wstg_id: lane for lane in registry}
    assert SQLI in by and NOSQLI in by
    sqli_lane, nosqli_lane = by[SQLI], by[NOSQLI]
    assert sqli_lane.wstg_id != nosqli_lane.wstg_id
    assert sqli_lane.name != nosqli_lane.name
    assert sqli_lane.signal == "boolean_differential"
    assert nosqli_lane.signal == "operator_differential"
    # both present in the full 7-lane registry, neither elided
    assert len(registry) == 7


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
    items = lanes.wstg_coverage(registry, sorted(ALL_IDS))  # every lane dispatched
    categories = {item.category for item in items}
    assert categories == {cat.id for cat in lanes.WSTG_CATEGORIES}
    assert len(lanes.WSTG_CATEGORIES) == 12
    tested = {item.wstg_id for item in items if item.status == "tested"}
    assert tested == ALL_IDS  # the 7 lanes all dispatched ⇒ all tested
    for item in items:
        if item.status != "tested":
            assert item.status in {"not-applicable", "out-of-scope"}
            assert item.lane is None
    # BH90: only categories that own a lane lose their ``WSTG-<cat>-*`` placeholder.
    covered = {lane.category for lane in registry}
    assert covered == {"INPV", "ATHZ", "CLNT"}  # CLNT is now covered by the cors lane
    inpv = {lane.wstg_id for lane in registry if lane.category == "INPV"}
    assert inpv == {XSS, SQLI, CMDI, SSTI, NOSQLI}  # 5 INPV lanes
    assert {lane.wstg_id for lane in registry if lane.category == "ATHZ"} == {IDOR}  # 1 ATHZ
    assert {lane.wstg_id for lane in registry if lane.category == "CLNT"} == {CORS}  # 1 CLNT
    placeholders = {item.wstg_id for item in items if item.lane is None}
    expected = {f"WSTG-{cat.id}-*" for cat in lanes.WSTG_CATEGORIES if cat.id not in covered}
    assert placeholders == expected and len(expected) == 9  # 12 - 3 covered
    assert "WSTG-CLNT-*" not in placeholders  # no longer a placeholder: CLNT has a lane


def test_i1139_render_coverage_is_honest(registry: list[lanes.Lane]) -> None:
    items = lanes.wstg_coverage(registry, [XSS, SQLI, IDOR])  # 3 of 7 lanes dispatched
    rendered = lanes.render_coverage(items)
    assert "WSTG coverage index" in rendered
    assert XSS in rendered and SQLI in rendered and IDOR in rendered
    # the 4 BH90 lanes appear as rows too, even though undispatched this run
    assert CMDI in rendered and SSTI in rendered and CORS in rendered and NOSQLI in rendered
    assert "not applicable" in rendered  # says what is NOT tested
    for cat in lanes.WSTG_CATEGORIES:
        assert cat.id in rendered


def test_i1139_undispatched_lane_is_not_tested(registry: list[lanes.Lane]) -> None:
    items = lanes.wstg_coverage(registry, [XSS])  # only xss dispatched
    status = {item.wstg_id: item.status for item in items}
    assert status[XSS] == "tested"
    # every other lane (including the 4 BH90 lanes) is not-applicable this run
    for other in (SQLI, IDOR, CMDI, SSTI, CORS, NOSQLI):
        assert status[other] == "not-applicable"


# --- I1140 : clean-room + frozen zone ---------------------------------------------------------


def _git(*argv: str) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, text=True,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _base_available() -> bool:
    probes = [_git("cat-file", "-e", f"{rev}^{{commit}}") for rev in (BASE, HEAD)]
    return all(probe is not None and probe.returncode == 0 for probe in probes)


def test_i1140_src_diff_is_confined_to_cli_and_lanes() -> None:
    if not _base_available():
        pytest.skip("git history unavailable")
    tracked = _git("diff", "--name-only", BASE, HEAD, "--", "src/")
    assert tracked is not None and tracked.returncode == 0
    changed = {ln for ln in tracked.stdout.splitlines() if ln.strip()}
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
    quiet = _git("diff", "--quiet", BASE, HEAD, "--", *frozen)
    assert quiet is not None and quiet.returncode == 0


def test_i1140_clean_room_no_cyberstrike_trace() -> None:
    for path in sorted(LANES_ROOT.rglob("*")):
        if path.is_file():
            assert "cyberstrike" not in path.read_text(encoding="utf-8").lower(), path
    pkg = REPO / "src" / "bughunter" / "orchestrator" / "lanes"
    for path in sorted(pkg.rglob("*.py")):
        assert "cyberstrike" not in path.read_text(encoding="utf-8").lower(), path


# --- I1141 : DRIFT C — per-lane isolation (no shared client/memory, orphan-safe) --------------

_LANES_TARGET = "http://localhost:3000"


def _write_two_inband_leads() -> None:
    """A workspace scope + a ``leads.json`` carrying one xss and one sqli lead so the router
    dispatches TWO in-band lanes (INPV-01 then INPV-05, by wstg_id)."""
    from bughunter import config

    scope_file = config.scope_path(_LANES_TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(
        json.dumps({"assets": [_LANES_TARGET], "exclusions": []}), encoding="utf-8"
    )
    leads = {
        "schema": "bughunter/leads@1",
        "leads": [
            {"vuln_class": "xss", "target": {"host": "localhost", "path": "/s", "param": "q"}},
            {"vuln_class": "sqli", "target": {"host": "localhost", "path": "/i", "param": "id"}},
        ],
    }
    (config.target_dir(_LANES_TARGET) / "leads.json").write_text(
        json.dumps(leads), encoding="utf-8"
    )


def test_i1141_each_specialist_is_isolated_and_the_orphan_never_shares(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """DRIFT C (hard acceptance criterion): two specialists — INCLUDING a timed-out orphan the
    dispatcher abandoned (daemon still alive after its semaphore slot released) — NEVER touch the
    same ``HttpClient`` or ``Memory`` at once. Each ``run_specialist`` builds its OWN; the
    dispatcher stays generic. Bounded, no LLM, no network (``run_autohunt`` is stubbed).

    Mutation: the pre-fix code shared ONE ``http`` + ONE ``deps.memory`` across every in-band
    specialist, so ``xss_h == sqli_h`` and ``xss_m == sqli_m`` — the distinctness asserts fail.
    """
    from bughunter import config
    from bughunter.orchestrator.autohunt import AUTO_FAMILIES
    from bughunter.security import ScopeGuard
    from bughunter.security.policy import ExecutionPolicy
    from bughunter.tools.http import HttpClient

    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_LANES_BETA", "1")
    monkeypatch.setenv("BUGHUNTER_LANE_CONCURRENCY", "1")  # serialise to expose the orphan
    monkeypatch.setenv("BUGHUNTER_LANE_TIMEOUT_SECONDS", "1")  # wall timeout (env minimum)
    monkeypatch.setenv("BUGHUNTER_LANE_MAX_RETRIES", "0")  # one attempt => exactly one orphan
    _write_two_inband_leads()

    def _fast_guard(scope: object, target: str) -> ScopeGuard:
        # A fresh guard per call (its .ratelimit/cap files are shared on disk); fast RPS so a
        # real request would not block — though run_autohunt is stubbed, so none is sent.
        return ScopeGuard(
            scope.assets,  # type: ignore[attr-defined]
            ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
        )

    monkeypatch.setattr(config, "build_guard", _fast_guard)  # cli.config is this same module

    lane2_recorded = threading.Event()
    orphan_done = threading.Event()
    events: list[tuple[str, int, int]] = []
    lock = threading.Lock()

    def fake_autohunt(**kw: object) -> types.SimpleNamespace:
        configured = set(kw["configured_families"])  # type: ignore[arg-type]
        (family,) = set(AUTO_FAMILIES) - configured  # the ONE class this lane hunts
        hid, mid = id(kw["http"]), id(kw["memory"])
        if family == "xss":  # lane 1 — blocks past the wall timeout => abandoned as an orphan
            with lock:
                events.append(("xss-enter", hid, mid))
            lane2_recorded.wait(5)  # released only AFTER lane 2 has recorded on its own runtime
            with lock:
                events.append(("xss-orphan", hid, mid))  # still using ITS OWN client post-release
            orphan_done.set()
        else:  # lane 2 (sqli) — runs on a fresh runtime WHILE the orphan is still alive
            with lock:
                events.append(("sqli", hid, mid))
            lane2_recorded.set()
        return types.SimpleNamespace(findings=())

    monkeypatch.setattr(cli, "run_autohunt", fake_autohunt)
    # the real HttpClient / _memory constructors are KEPT: the point is that each specialist
    # gets a DISTINCT object; run_autohunt's stub keeps them off the network.
    assert cli.HttpClient is HttpClient

    start = time.monotonic()
    code = cli.main(["--model", "tests/fixtures/offline-card.yaml", "hunt", _LANES_TARGET])
    assert code == 0
    assert orphan_done.wait(5), "orphan never resumed"
    elapsed = time.monotonic() - start
    assert elapsed < 10  # bounded

    with lock:
        by_phase = {phase: (hid, mid) for phase, hid, mid in events}
    assert {"xss-enter", "xss-orphan", "sqli"} <= set(by_phase), by_phase
    xss_h, xss_m = by_phase["xss-enter"]
    orphan_h, orphan_m = by_phase["xss-orphan"]
    sqli_h, sqli_m = by_phase["sqli"]
    # the orphan keeps using ITS OWN client/memory before and after the timeout (never rebinds)
    assert (xss_h, xss_m) == (orphan_h, orphan_m)
    # per-lane isolation: each dispatch got a DISTINCT HttpClient AND a DISTINCT Memory
    assert xss_h != sqli_h, "two specialists shared one HttpClient (DRIFT C)"
    assert xss_m != sqli_m, "two specialists shared one Memory (DRIFT C)"
    # and the still-alive orphan NEVER touches the next dispatch's client/memory
    assert orphan_h != sqli_h and orphan_m != sqli_m
