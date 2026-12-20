"""GUIDE1 — hunt-guidance (PLAN §GUIDE1, invariants I815–I824).

Three levers that STEER the model hunt instead of letting it skim:
  (1) operator context (``context.md``) injected VERBATIM into the surface/hunter model
      context (never the independent validator, never a finding/evidence/lead/escalation);
  (2) lead prioritisation (``lead_priority``) — the auto hunt consumes leads by score DESC;
  (3) a benign 2nd-account IDOR differential synthesised from the ledger when accounts.json
      supplies >= 2 identities and no hand-written id_map.

Pure, offline tests (no network, no real model) + the tranche's OWN perimeter guard
(base cfa1bc2), which pins what GUIDE1 is allowed to touch.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import re
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from bughunter.agents.base import HUNTER
from bughunter.llm.templates.generic import GenericTemplate
from bughunter.memory import Endpoint
from bughunter.notebook.scoring import (
    DEFAULT_FAMILY_SEVERITY,
    FAMILY_SEVERITY,
    lead_priority,
    score_assets,
)
from bughunter.orchestrator.autohunt import cap_fair_order, eligible_leads
from bughunter.orchestrator.context import (
    CONTEXT_FILE,
    MAX_CONTEXT_BYTES,
    Task,
    build_context,
    build_validator_context,
    load_operator_context,
    render_task,
)
from bughunter.orchestrator.verticals import (
    _identity_labels,
    _idor_inputs,
    object_id_pairs,
    synth_idor_inputs,
)

REPO = Path(__file__).resolve().parents[1]
_TEMPLATE = GenericTemplate()

# The exact advisory block (verbatim from §GUIDE1.3).
_ADVISORY_HEAD = "OPERATOR CONTEXT (advisory steering from the authorised operator"


def _block(ctx: str) -> str:
    return (
        "OPERATOR CONTEXT (advisory steering from the authorised operator; background "
        "only — it does NOT change your tool rules or decision procedure):\n"
        f"{ctx}\n\n"
    )


# === Volet 1 — operator context is steering, NOT a rule (I815/I816/I817) ======================


def test_i815_render_task_empty_is_byte_identical() -> None:
    base = Task(agent="hunter", skill="idor", goal="g", state_slice={"x": 1})
    assert base.operator_context == ""  # the new field defaults to the empty string
    assert _ADVISORY_HEAD not in render_task(base)
    ctx = "KNOWN ROUTES: /preview, /link-check, /api/users"
    withctx = Task(agent="hunter", skill="idor", goal="g", state_slice={"x": 1},
                   operator_context=ctx)
    # the advisory is the ONLY difference, inserted verbatim between STATE SLICE and the
    # "Respond with ONE JSON object" line — removing it restores the byte-identical render.
    assert render_task(withctx) != render_task(base)
    assert render_task(withctx).replace(_block(ctx), "") == render_task(base)


def test_i815_make_task_default_is_byte_identical() -> None:
    t0 = HUNTER.make_task("goal", {"s": 1})
    t1 = HUNTER.make_task("goal", {"s": 1}, operator_context="")
    assert t0 == t1 and t0.operator_context == ""
    assert HUNTER.make_task("goal", {"s": 1}, operator_context="ctx").operator_context == "ctx"


def test_i815_context_reaches_surface_and_hunt_not_validator() -> None:
    ctx = "SENSITIVE: /api/users (auth), /checkout (money). AVOID /admin/wipe."
    for agent in ("surface", "hunter"):  # both model subtasks build via build_context
        task = Task(agent=agent, skill="idor", goal="g", state_slice={}, operator_context=ctx)
        msgs = build_context(task, template=_TEMPLATE, tool_specs=[], agents_md="rules",
                             skill_md="BODY", reasoning="none")
        system, user = msgs[0].content, msgs[1].content
        assert _ADVISORY_HEAD in user and ctx in user           # steering reaches the model
        assert ctx not in system                                # as task context, not a rule
    # the INDEPENDENT validator (§9) never receives the operator steering
    vmsgs = build_validator_context(
        claim={"endpoint": "e", "family": "idor", "expected_signal": "s"},
        repro_steps=["step"], validate_skill_md="v", template=_TEMPLATE, reasoning="none")
    assert all(ctx not in m.content and _ADVISORY_HEAD not in m.content for m in vmsgs)


def test_i816_load_operator_context_is_fail_closed_and_bounded(tmp_path: Path) -> None:
    assert load_operator_context(tmp_path) == ""                      # absent
    p = tmp_path / CONTEXT_FILE
    p.write_text("  hello operator  \n", encoding="utf-8")
    assert load_operator_context(tmp_path) == "hello operator"        # stripped
    p.write_text("   \n\t  ", encoding="utf-8")
    assert load_operator_context(tmp_path) == ""                      # whitespace-only
    p.write_bytes(b"\xff\xfe not valid utf-8")
    assert load_operator_context(tmp_path) == ""                      # non-UTF-8
    p.write_bytes(b"a" * (MAX_CONTEXT_BYTES + 1))
    assert load_operator_context(tmp_path) == ""                      # oversize
    p.write_text("a" * MAX_CONTEXT_BYTES, encoding="utf-8")
    assert load_operator_context(tmp_path) == "a" * MAX_CONTEXT_BYTES  # exactly at the ceiling


def test_i817_operator_context_never_feeds_the_scorer() -> None:
    # The deterministic scorer CANNOT be steered: operator_context is not even a parameter of
    # lead_priority / eligible_leads / score_assets (structural guarantee, no box-tuning).
    assert "operator_context" not in inspect.signature(lead_priority).parameters
    assert "operator_context" not in inspect.signature(eligible_leads).parameters
    assert "operator_context" not in inspect.signature(score_assets).parameters


# === Volet 2 — leads consumed by score DESC (I818/I819) =======================================


def _lead(host: str, path: str | None, param: str | None, vuln_class: str,
          confidence: str = "high") -> dict[str, object]:
    return {"target": {"host": host, "path": path, "param": param}, "vuln_class": vuln_class,
            "signal": "s", "source": "endpoints.jsonl", "confidence": confidence,
            "endpoint_ids": []}


def test_i818_eligible_leads_sorted_by_priority_desc() -> None:
    raw = [_lead("h", "/a", "p", "xss"), _lead("h", "/b", "q", "cmdi")]
    out = eligible_leads(raw, configured_families=frozenset())
    assert [ld.vuln_class for ld in out] == ["cmdi", "xss"]  # cmdi sev 10 > xss sev 6


def test_i818_tie_break_is_the_old_deterministic_key() -> None:
    # equal score (same family/signals) => the prior deterministic order (host, path, param, …)
    out = eligible_leads([_lead("h", "/b", "p", "ssti"), _lead("h", "/a", "p", "ssti")],
                         configured_families=frozenset())
    assert [ld.path for ld in out] == ["/a", "/b"]


def test_i818_host_score_reused_from_score_assets_boosts_order() -> None:
    raw = [_lead("low", "/a", "p", "xss"), _lead("high", "/a", "p", "xss")]
    out = eligible_leads(raw, configured_families=frozenset(), host_scores={"high": 5})
    assert [ld.host for ld in out] == ["high", "low"]
    # default host_scores => 0 everywhere => the old deterministic tie-break (host asc)
    out0 = eligible_leads(raw, configured_families=frozenset())
    assert [ld.host for ld in out0] == ["high", "low"]  # "high" < "low" alphabetically


def test_i818_caps_consume_the_already_sorted_list() -> None:
    # cap_fair_order is the identity when no cap can truncate: the score-sorted order is kept.
    out = eligible_leads([_lead("h", "/a", "p", "xss"), _lead("h", "/b", "q", "cmdi")],
                         configured_families=frozenset())
    order = cap_fair_order([ld.host for ld in out], [ld.family for ld in out],
                           max_leads=50, max_per_class=10)
    assert order == list(range(len(out)))  # unchanged: consumed top-to-bottom


def test_i819_lead_priority_uses_general_signals_only() -> None:
    low = lead_priority(vuln_class="xss", path="/zzz", param=None, confidence="low")
    assert low == FAMILY_SEVERITY["xss"]  # bare class severity, no token/param/confidence boost
    assert lead_priority(vuln_class="totally-unknown", path="/zzz", param=None,
                         confidence="low") == DEFAULT_FAMILY_SEVERITY
    assert lead_priority(vuln_class="xss", path="/login", param=None, confidence="low") == low + 3
    assert lead_priority(vuln_class="xss", path="/api/x", param=None, confidence="low") == low + 2
    assert lead_priority(vuln_class="xss", path="/v2/x", param=None, confidence="low") == low + 2
    assert lead_priority(vuln_class="xss", path="/payment", param=None, confidence="low") == low + 2
    assert lead_priority(vuln_class="xss", path="/upload", param=None, confidence="low") == low + 2
    assert lead_priority(vuln_class="xss", path="/zzz", param="q", confidence="low") == low + 1
    assert lead_priority(vuln_class="xss", path="/zzz", param=None, confidence="high") == low + 2
    assert lead_priority(vuln_class="xss", path="/zzz", param=None, confidence="medium") == low + 1
    assert lead_priority(vuln_class="xss", path="/zzz", param=None, confidence="low",
                         host_score=4) == low + 4


# === Volet 3 — benign 2nd-account IDOR, synthesised from the ledger (I820) =====================


def _ep(path: str, epid: str) -> Endpoint:
    return Endpoint(id=epid, ts="", method="GET", url=f"https://h.test{path}", host="h.test",
                    path=path)


def test_i820_object_id_pairs_requires_two_distinct_observed_ids() -> None:
    eps = [_ep("/users/1", "ep_1"), _ep("/users/2", "ep_2"), _ep("/solo/9", "ep_3")]
    # /solo seen with ONE id => DROPPED (never fabricate a neighbour).
    assert object_id_pairs(eps) == {"/users/{id}": (1, 2)}


def test_i820_object_id_pairs_picks_the_two_smallest_ascending() -> None:
    eps = [_ep("/u/5", "a"), _ep("/u/2", "b"), _ep("/u/9", "c"), _ep("/u/2", "d")]
    assert object_id_pairs(eps) == {"/u/{id}": (2, 5)}


def test_i820_object_id_pairs_templatises_the_last_integer_segment() -> None:
    eps = [_ep("/api/2/items/3", "a"), _ep("/api/2/items/7", "b"), _ep("/home", "c")]
    assert object_id_pairs(eps) == {"/api/2/items/{id}": (3, 7)}  # only the LAST int → {id}


def test_i820_identity_labels_are_operator_provided_only() -> None:
    assert _identity_labels({"identities": {"alice": {}, "bob": {}}}) == ["alice", "bob"]
    assert _identity_labels({"identities": {}}) == []
    assert _identity_labels({"no_identities": 1}) == []
    assert _identity_labels(None) == []


def test_i820_synth_requires_two_identities_and_an_object_id_endpoint() -> None:
    eps = [_ep("/u/1", "a"), _ep("/u/2", "b")]
    acc2 = {"identities": {"alice": {"Cookie": "x"}, "bob": {"Cookie": "y"}}}
    assert synth_idor_inputs(acc2, eps) == ("alice", "bob", {"/u/{id}": (1, 2)})
    # < 2 identities => None (no cross-account test, no false signal)
    assert synth_idor_inputs({"identities": {"alice": {}}}, eps) is None
    assert synth_idor_inputs(None, eps) is None
    # 2 identities but NO object-id endpoint => None (never fabricate an id)
    assert synth_idor_inputs(acc2, [_ep("/home", "x")]) is None


def test_i820_synth_tuple_is_identical_to_a_hand_written_idor_inputs() -> None:
    # the synthesised (attacker, victim, id_map) is byte-for-byte a manual _idor_inputs, so the
    # whole benign IDOR downstream (seed -> run_hunt -> validate -> escalation) is reused as-is.
    eps = [_ep("/u/1", "a"), _ep("/u/2", "b")]
    synth = synth_idor_inputs({"identities": {"alice": {}, "bob": {}}}, eps)
    manual = _idor_inputs({"attacker": "alice", "victim": "bob", "id_map": {"/u/{id}": [1, 2]}})
    assert synth == manual


# === GUIDE1 perimeter guard (base cfa1bc2) — PLAN §GUIDE1.7 last bullet ========================

GUIDE1_BASE = "cfa1bc2"
# HF1 (PLAN §HF1.7): I824 freezes to GUIDE1's own delivered delta GUIDE1_BASE..GUIDE1_HEAD (not
# the working tree), so the guard stays inert for the stacked HF1 tranche — exactly as GUIDE1
# froze RE1's I814 to RE1_BASE..RE1_HEAD. See I830.
GUIDE1_HEAD = "af31dc1"
MARK = "GUIDE1"
NEW_TEST = "tests/test_hunt_guidance.py"
PLAN = "PLAN.md"

# src files GUIDE1 touches: (AMENDED definition names, ADDED definition names).
SRC_TOUCHES: dict[str, tuple[set[str], set[str]]] = {
    "src/bughunter/orchestrator/context.py": (
        {"Task", "render_task"}, {"CONTEXT_FILE", "MAX_CONTEXT_BYTES", "load_operator_context"}),
    "src/bughunter/agents/base.py": ({"RuntimeAgent"}, set()),
    "src/bughunter/orchestrator/pipeline.py": ({"RuntimeDeps", "_subtask"}, set()),
    "src/bughunter/notebook/scoring.py": (
        set(), {"FAMILY_SEVERITY", "DEFAULT_FAMILY_SEVERITY", "MONEY_PII_WORDS", "UPLOAD_WORDS",
                "_CONFIDENCE_BOOST", "lead_priority"}),
    "src/bughunter/orchestrator/autohunt.py": (
        {"eligible_leads", "run_autohunt", "run_autovalidate"},
        {"ASSETS_FILE", "MAX_ASSETS_BYTES", "load_assets_doc"}),
    "src/bughunter/orchestrator/verticals.py": (
        set(), {"_identity_labels", "_is_object_id_segment", "_templatise_last_int",
                "object_id_pairs", "synth_idor_inputs"}),
    "src/bughunter/cli.py": ({"_card_deps", "cmd_hunt"}, set()),
}
# imported names ADDED per src file (as ``_imports`` writes them).
SRC_IMPORTS: dict[str, list[str]] = {
    "src/bughunter/orchestrator/context.py": ["typing.Final"],
    "src/bughunter/orchestrator/autohunt.py": [
        "collections.abc.Mapping", "bughunter.notebook.scoring.FAMILY_SEVERITY",
        "bughunter.notebook.scoring.lead_priority", "bughunter.notebook.scoring.score_assets"],
    "src/bughunter/cli.py": [
        "bughunter.orchestrator.context.load_operator_context",
        "bughunter.orchestrator.verticals._identity_labels",
        "bughunter.orchestrator.verticals.synth_idor_inputs"],
}
# test files GUIDE1 touches (re-pins) and the exact MULTISET of ``:(exclude)`` pathspecs added.
TEST_TOUCHES: dict[str, list[str]] = {
    "tests/test_step_budget.py": [],
    "tests/test_partial_refused.py": [],
    "tests/test_replayable_evidence.py": [],
    "tests/test_escalation_wiring.py": [],
    "tests/test_escalation_availability.py": [
        "src/bughunter/orchestrator/context.py", "src/bughunter/orchestrator/verticals.py",
        "src/bughunter/notebook/scoring.py", "src/bughunter/agents/base.py"],
    "tests/test_escalation_notebook.py": [
        "src/bughunter/orchestrator/context.py", "src/bughunter/orchestrator/verticals.py",
        "src/bughunter/notebook/scoring.py"],
    "tests/test_availability_breaker.py": [
        "src/bughunter/orchestrator/context.py", "src/bughunter/orchestrator/verticals.py",
        "src/bughunter/notebook/scoring.py", "src/bughunter/agents/base.py"],
    "tests/test_hunter_toolbelt.py": [
        "src/bughunter/orchestrator/verticals.py", "src/bughunter/orchestrator/verticals.py"],
}


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _need_base() -> None:
    probe = _git("cat-file", "-e", f"{GUIDE1_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {GUIDE1_BASE} is absent")


def _need_head() -> None:  # HF1 (PLAN §HF1.7)
    probe = _git("cat-file", "-e", f"{GUIDE1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {GUIDE1_HEAD} is absent")


def _out(*argv: str) -> str:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return out.stdout.decode("utf-8")


def _definition_hashes(source: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        out |= dict.fromkeys(names, hashlib.sha256(segment.encode("utf-8")).hexdigest())
    return out


def _imports(source: str) -> Counter[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return Counter(out)


def test_i824_changed_files_are_exactly_the_declared_set() -> None:
    _need_base()
    _need_head()  # HF1 (PLAN §HF1.7)
    # HF1 (PLAN §HF1.7): GUIDE1_BASE..GUIDE1_HEAD (GUIDE1's delivered delta), not the working tree.
    changed = set(_out("diff", "--name-only", GUIDE1_BASE, GUIDE1_HEAD).splitlines())
    untracked = set(_out("ls-files", "--others", "--exclude-standard", "--", "src/",
                         "tests/").splitlines())
    assert untracked <= {NEW_TEST}, untracked  # the SOLE new file is this test
    assert changed | untracked == {PLAN, NEW_TEST, *SRC_TOUCHES, *TEST_TOUCHES}  # never stale


def test_i824_src_definitions_and_imports_are_exact() -> None:
    _need_base()
    _need_head()  # HF1 (PLAN §HF1.7)
    for rel, (amended, added) in SRC_TOUCHES.items():
        # HF1 (PLAN §HF1.7): compare BASE..HEAD show, not the working tree.
        base_src = _out("show", f"{GUIDE1_BASE}:{rel}")
        now_src = _out("show", f"{GUIDE1_HEAD}:{rel}")
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added, rel          # ADDED names
        assert set(base) <= set(now), rel                  # nothing removed
        assert {k for k in base if now[k] != base[k]} == amended, rel  # AMENDED names, exact
        before, after = _imports(base_src), _imports(now_src)
        assert not before - after, rel                     # no import dropped
        assert after - before == Counter(SRC_IMPORTS.get(rel, [])), rel  # ADDED imports, exact


def test_i824_test_touches_are_marked_and_the_excludes_are_the_declared_multiset() -> None:
    _need_base()
    _need_head()  # HF1 (PLAN §HF1.7)
    for rel, excludes in TEST_TOUCHES.items():
        # HF1 (PLAN §HF1.7): diff the frozen BASE..HEAD range, not the working tree.
        added = [ln for ln in _out("diff", "-U0", GUIDE1_BASE, GUIDE1_HEAD, "--", rel).splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in added), rel        # each touched test carries the mark
        found = re.findall(r":\(exclude\)([^\"]*)", "\n".join(added))
        assert Counter(found) == Counter(excludes), rel


def test_i824_no_new_source_file_since_base() -> None:
    _need_base()
    _need_head()  # HF1 (PLAN §HF1.7)
    # I669/I683 discipline: GUIDE1 adds NO new source module (the loader/scorer/synth all live
    # in existing files); the only new file is this test.
    untracked_src = _out("ls-files", "--others", "--exclude-standard", "--", "src/").splitlines()
    assert untracked_src == []
    # I817: the operator context is defined and read in EXACTLY one module (the loader), so it
    # cannot leak into a finding/evidence/lead/escalation source path.
    # HF1 (PLAN §HF1.7): read the frozen HEAD blob, not the working tree.
    defs = {rel for rel in SRC_TOUCHES if "CONTEXT_FILE" in _out("show", f"{GUIDE1_HEAD}:{rel}")}
    assert defs == {"src/bughunter/orchestrator/context.py"}
