"""S1b-2 — deterministic campaign engine (PLAN §S1.9, §S1.13 I3–I6, I9, I16, I17, I19).

Every run uses an injected ``CampaignEnv``: FAKE verticals (scripted ``HuntOutcome`` /
``ValidateOutcome`` from benign ``FactsDigest`` values), a fake recon callable and a spy
guard. The only exception is I3, which drives the REAL ``hunt_idor_one`` /
``validate_idor_one`` through a test-owned vertical, a scripted provider and a fake
``idor_probe`` tool (no HTTP client, no probe, no payload). The autouse fixture makes any
socket connection fail (I9).
"""

from __future__ import annotations

import json
import logging
import socket
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

import bughunter.campaign.engine as engine_mod
from _campaign_fakes import FakeDeps, FakeVertical, World, add_draft, verdict, world
from bughunter.campaign import (
    EXIT_CAP,
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_NEEDS_HUMAN,
    CampaignConfig,
    decide,
    run_campaign,
)
from bughunter.campaign.admission import admit_lead
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.budget import Budget
from bughunter.llm.model_card import load_model_card
from bughunter.llm.templates import get_template
from bughunter.memory import Endpoint, Finding, Memory
from bughunter.orchestrator.pipeline import (
    HuntOutcome,
    RuntimeDeps,
    ValidateOutcome,
    hunt_idor_one,
    validate_idor_one,
)
from bughunter.orchestrator.tools_registry import _IDOR_PROBE
from bughunter.orchestrator.verticals import Lead
from bughunter.tools.base import RunCtx, ToolResult
from test_pipeline import _balanced, _Counter

NO_GATES: frozenset[Any] = frozenset()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign engine test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def cfg(**kw: Any) -> CampaignConfig:
    base: dict[str, Any] = {"surface": False, "skip_recon": True, "gates": NO_GATES}
    base.update(kw)
    return CampaignConfig(**base)


def approve_all(w: World, ck_id: str | None, **kw: Any) -> None:
    assert ck_id is not None
    with w.store.lock():
        decide(w.store, w.meta(), ck_id, **(kw or {"approve": "all"}))


# --- default path: the three gates --------------------------------------------------------

def test_default_three_gate_path_ends_with_a_local_report(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]})
    w = world(tmp_path, [v], config=CampaignConfig(surface=False),
              found={"shop.example": ["https://app.shop.example/x/1"]})
    assert w.meta().config.gates == frozenset({"after_recon", "before_hunt", "before_report"})

    r1 = w.run()
    assert (r1.exit_code, r1.state) == (EXIT_CHECKPOINT, "paused")
    ck1 = w.store.pending_checkpoint(w.meta().id)
    assert ck1 is not None and ck1.gate == "after_recon" and ck1.id == r1.pending_checkpoint
    assert w.recon.calls == ["shop.example", "*.shop.example"]          # scope assets only
    assert v.hunt_calls == []

    again = w.run()                                                     # pending => no work
    assert (again.exit_code, again.iterations) == (EXIT_CHECKPOINT, r1.iterations)
    assert w.recon.calls == ["shop.example", "*.shop.example"]

    approve_all(w, r1.pending_checkpoint)
    r2 = w.run()
    assert w.recon.calls[-1] == "https://app.shop.example/"
    assert r2.exit_code == EXIT_CHECKPOINT
    ck2 = w.store.pending_checkpoint(w.meta().id)
    assert ck2 is not None and ck2.gate == "before_hunt" and v.hunt_calls == []

    approve_all(w, r2.pending_checkpoint)
    r3 = w.run()
    ck3 = w.store.pending_checkpoint(w.meta().id)
    assert r3.exit_code == EXIT_CHECKPOINT and ck3 is not None and ck3.gate == "before_report"
    assert w.item("idor:").status == "confirmed" and r3.report_paths == ()

    approve_all(w, r3.pending_checkpoint)
    r4 = w.run()
    assert (r4.exit_code, r4.state) == (EXIT_DONE, "done")
    md, js = r4.report_paths
    assert md.parent == tmp_path / "bughunter_t" / "reports" and md.exists() and js.exists()
    assert w.meta().reports == (f"reports/{w.meta().id}-01.md", f"reports/{w.meta().id}-01.json")
    assert json.loads(js.read_text())["requested_ids"] == [w.item("idor:").id]
    assert w.meta().last_exit == EXIT_DONE

    r5 = w.run()                                     # nothing new: no second report
    assert r5.exit_code == EXIT_DONE and r5.report_paths == ()


def test_no_report_gate_writes_the_report_directly(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]})
    w = world(tmp_path, [v], config=cfg())
    r = w.run()
    assert r.exit_code == EXIT_DONE and len(r.report_paths) == 2
    assert w.store.checkpoints(w.meta().id) == []


# --- I17: after_recon -----------------------------------------------------------------------

def test_i17_discovered_asset_is_not_reconned_before_approval_and_reject_discards(
    tmp_path: Path,
) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=CampaignConfig(surface=False),
              found={"shop.example": ["https://app.shop.example/x/1"]})
    r = w.run()
    assert r.exit_code == EXIT_CHECKPOINT
    discovered = w.item("app.shop.example")
    assert discovered.status == "to_recon" and discovered.approved_by is None
    assert "https://app.shop.example/" not in w.recon.calls             # zero invocation

    approve_all(w, r.pending_checkpoint, reject="all")
    r2 = w.run()
    assert w.item("app.shop.example").status == "discarded"
    assert "https://app.shop.example/" not in w.recon.calls             # never reconned
    ck = w.store.pending_checkpoint(w.meta().id)
    assert r2.exit_code == EXIT_CHECKPOINT and ck is not None and ck.gate == "before_hunt"


def test_i17_no_discovered_asset_opens_no_after_recon_gate(tmp_path: Path) -> None:
    w = world(tmp_path, [FakeVertical("idor")], config=CampaignConfig(surface=False))
    r = w.run()
    gates = [c.gate for c in w.store.checkpoints(w.meta().id)]
    assert r.exit_code == EXIT_CHECKPOINT and gates == ["before_hunt"]


def test_discovered_asset_out_of_scope_is_dropped_not_queued(tmp_path: Path) -> None:
    w = world(tmp_path, [FakeVertical("idor")], config=cfg(skip_recon=False),
              found={"shop.example": ["https://other.example/z", "https://app.shop.example/q"]})
    w.run()
    keys = {i.key for i in w.items() if i.kind == "asset"}
    assert "https://app.shop.example/" in keys and not any("other" in k for k in keys)
    assert [d.reason for d in w.store.dropped(w.meta().id)] == ["OUT_OF_SCOPE"]


def test_recon_failure_is_the_items_and_exhausts_to_needs_human(tmp_path: Path) -> None:
    w = world(tmp_path, [], config=cfg(skip_recon=False, max_attempts=1), assets=("shop.example",))
    w.recon.fail = OSError
    r = w.run()
    item = w.item("shop.example")
    assert (item.status, item.attempts, item.feedback) == ("needs_human", 1, ("OSError",))
    assert item.last.reason == "EXHAUSTED_RECON"
    assert (r.exit_code, r.state) == (EXIT_NEEDS_HUMAN, "blocked")


def test_admission_value_error_propagates_never_recon_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, [], config=cfg(skip_recon=False), assets=("shop.example",),
              found={"shop.example": ["https://app.shop.example/q"]})

    def broken(*_a: object, **_k: object) -> None:
        raise ValueError("approved_by must be None here")

    monkeypatch.setattr(engine_mod, "admit_asset", broken)
    with pytest.raises(ValueError, match="approved_by"):
        w.run()
    assert w.items() == []          # bootstrap itself went through the broken admission


# --- I6: before_hunt -------------------------------------------------------------------------

def test_i6_before_hunt_blocks_every_hunt_then_only_approved_items_run(tmp_path: Path) -> None:
    v = FakeVertical("idor", paths=("/a", "/b", "/c"), hunts={"/a": ["positive"]})
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"})))
    r = w.run()
    assert (r.exit_code, r.state) == (EXIT_CHECKPOINT, "paused")
    assert v.hunt_calls == [] and v.validate_calls == [] and r.iterations == 0

    approve_all(w, r.pending_checkpoint, approve=["#1"])
    r2 = w.run()
    assert [p for p, _ in v.hunt_calls] == ["/a"]
    assert w.item(":/a:").status == "confirmed"
    assert {w.item(":/b:").status, w.item(":/c:").status} == {"discarded"}
    assert r2.exit_code == EXIT_DONE and r2.iterations == 2


# --- I4 / I5: convergence -------------------------------------------------------------------

def test_i4_adversarial_positive_then_rejected_caps_at_max_attempts(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]}, validates={"/a": ["reject"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    r = w.run()
    item = w.item(":/a:")
    assert (item.status, item.attempts, item.finding_id) == ("needs_human", 2, None)
    assert item.last.reason == "EXHAUSTED_DISPUTED"
    assert len(v.validate_calls) == 2 and r.iterations <= 2 * 2
    assert item.feedback[-1].startswith("a2 VALIDATE_REJECTED idor: ")
    assert (r.exit_code, r.state) == (EXIT_NEEDS_HUMAN, "blocked")


def test_i4_consistent_negatives_end_discarded(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["negative"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    r = w.run()
    item = w.item(":/a:")
    assert (item.status, item.last.reason, item.attempts) == ("discarded", "EXHAUSTED_NEGATIVE", 2)
    assert r.iterations == 2 and r.exit_code == EXIT_DONE


def test_i5_max_iterations_stops_before_exhaustion(tmp_path: Path) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"), hunts={"/a": ["unprobed"], "/b": ["negative"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=10, max_iterations=3))
    r = w.run()
    assert (r.exit_code, r.state, r.iterations) == (EXIT_CAP, "capped", 3)
    assert len(v.hunt_calls) == 3
    assert all(i.status == "to_hunt" for i in w.items())              # kept, non terminal
    assert w.meta().state == "capped" and w.meta().last_exit == EXIT_CAP


def test_unprobed_validate_leaves_the_draft_and_exhausts(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]}, validates={"/a": ["unprobed"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=2))
    w.run()
    item = w.item(":/a:")
    assert (item.status, item.last.reason) == ("needs_human", "EXHAUSTED_UNPROBED")
    finding = {f.id: f for f in w.memory.findings()}[item.finding_id]
    assert finding.status == "draft" and item.feedback == ()


# --- feedback: hunter only ------------------------------------------------------------------

def test_feedback_reaches_the_next_hunt_never_the_validator(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["negative", "positive"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=3))
    w.run()
    (first, second) = v.hunt_calls
    assert first == ("/a", ())
    assert second[1] == ("a1 HUNT_NEGATIVE idor: cross_user_access=false; hint: previous "
                         "attempt was negative with these facts; change ONE thing (identity "
                         "order, variant, parameter form) instead of repeating the same call",)
    ((_, given),) = v.validate_calls
    ledger = {f.id: f for f in w.memory.findings()}
    draft_id = w.item(":/a:").finding_id
    assert given.id == draft_id and given.repro_steps == ["Authenticate as two users.",
                                                          "Fetch the object."]
    assert "HUNT_NEGATIVE" not in repr(given) and ledger[draft_id].status == "validated"


# --- I16: in_scope before every dispatch ----------------------------------------------------

def test_i16_in_scope_is_replayed_right_before_every_dispatch(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["negative", "positive"]}, validates={"/a": ["reject",
                                                                                   "confirm"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=3))
    v.on_hunt = lambda lead: w.log.append(("hunt", lead.key))
    w.run()
    hunts = [n for n, (kind, _) in enumerate(w.log) if kind == "hunt"]
    assert len(hunts) == 3
    for n in hunts:
        assert w.log[n - 1] == ("covers", "https://shop.example/a")    # the replay, just before


def test_i16_scope_revoked_mid_run_withdraws_without_dispatch(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["negative"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=3))
    guard = cast(Any, w.guard)
    v.on_hunt = lambda _lead: guard.revoked.add("https://shop.example/a")
    r = w.run()
    item = w.item(":/a:")
    assert len(v.hunt_calls) == 1
    assert (item.status, item.last.event, item.last.reason) == (
        "discarded", "WITHDRAWN", "SCOPE_REVOKED")
    assert r.iterations == 2                                  # the withdrawal is an iteration


def test_i16_another_guard_in_deps_for_is_refused_at_start(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=cfg())
    other = world(tmp_path / "o", [], config=cfg()).guard
    w.env.deps_for = lambda p: cast(Any, FakeDeps(other if p == "validate" else w.guard,
                                                  str(p), w.memory))
    with pytest.raises(RuntimeError, match="validate"):
        w.run()
    assert w.items() == [] and v.hunt_calls == []


def test_i2_scope_shrunk_between_runs_withdraws_at_resume(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"})))
    assert w.run().exit_code == EXIT_CHECKPOINT
    approve_all(w, w.store.pending_checkpoint(w.meta().id).id)          # type: ignore[union-attr]
    cast(Any, w.guard).revoked.add("https://shop.example/")
    r = w.run()
    item = w.item(":/a:")
    assert (item.status, item.last.reason) == ("discarded", "SCOPE_REVOKED")
    assert v.hunt_calls == [] and r.iterations == 0


def test_config_removed_between_runs_withdraws(tmp_path: Path) -> None:
    w = world(tmp_path, [FakeVertical("idor")], config=cfg(gates=frozenset({"before_hunt"})))
    assert w.run().exit_code == EXIT_CHECKPOINT
    approve_all(w, w.store.pending_checkpoint(w.meta().id).id)          # type: ignore[union-attr]
    w.env.verticals = []
    w.run()
    assert w.item(":/a:").last.reason == "CONFIG_REMOVED"


# --- I19: a mutating replay is approved first; drafts bound to their lead ----------------------

def _seed_tested(w: World, v: FakeVertical) -> Any:
    v.seed(w.memory, w.env.scope)
    (lead,) = v.leads(w.memory)
    w.memory.add_endpoint(replace(lead.endpoint, ts="", tested_for=[v.family]))
    return lead


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_i19_unapproved_mutating_replay_is_gated_not_dispatched(
    tmp_path: Path, decision: str
) -> None:
    v = FakeVertical("csrf", mutating=True)
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"}), enable_mutation=True))
    lead = _seed_tested(w, v)
    draft = add_draft(w.memory, lead.endpoint.id, "csrf")
    r = w.run()
    item = w.item("csrf:")
    assert (item.status, item.finding_id, item.approved_by) == ("to_validate", draft.id, None)
    assert v.validate_calls == [] and v.hunt_calls == []
    ck = w.store.pending_checkpoint(w.meta().id)
    assert r.exit_code == EXIT_CHECKPOINT and ck is not None
    assert (ck.gate, ck.item_ids) == ("before_hunt", (item.id,))
    assert w.run().exit_code == EXIT_CHECKPOINT and v.validate_calls == []   # still gated
    approve_all(w, ck.id, **{decision: "all"})
    r2 = w.run()
    if decision == "approve":                         # replayed only after the approval
        assert [given.id for _, given in v.validate_calls] == [draft.id]
        assert w.item("csrf:").status == "confirmed" and r2.exit_code == EXIT_DONE
    else:
        assert w.item("csrf:").status == "discarded" and v.validate_calls == []
    assert v.hunt_calls == []


def test_non_mutating_imported_draft_is_validated_without_hunt_gate(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"})))
    lead = _seed_tested(w, v)
    add_draft(w.memory, lead.endpoint.id, "idor")
    r = w.run()
    assert len(v.validate_calls) == 1 and w.item("idor:").status == "confirmed"
    assert r.exit_code == EXIT_DONE


@pytest.mark.parametrize("other", ["family", "endpoint"])
def test_i19_draft_of_another_lead_is_never_attached(tmp_path: Path, other: str) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=cfg(retest=True))
    lead = _seed_tested(w, v)
    if other == "family":
        add_draft(w.memory, lead.endpoint.id, "cmdi")             # same endpoint, other family
    else:
        add_draft(w.memory, "ep_someone_else", "idor")            # same family, other endpoint
    with w.store.lock():
        engine = engine_mod._Engine(w.env, w.meta())
        engine.preconditions()
        engine.seed_leads()
    item = w.item("idor:")
    assert (item.status, item.finding_id) == ("to_hunt", None)


def test_imported_confirmed_needs_the_full_confirmable_predicate(tmp_path: Path) -> None:
    good, bad = FakeVertical("idor", paths=("/a",)), FakeVertical("cmdi", paths=("/b",))
    w = world(tmp_path, [good, bad], config=cfg())
    for v in (good, bad):
        lead = _seed_tested(w, v)
        draft = add_draft(w.memory, lead.endpoint.id, v.family)
        verdict(w.memory, draft, confirmed=True, evidence_ref="" if v is bad else None)
    w.run()
    item = w.item("idor:")
    assert (item.status, item.source, item.approved_by, item.last.event) == (
        "confirmed", "import", "import", "IMPORTED")
    assert not [i for i in w.items() if i.family == "cmdi"]          # not confirmable: skipped


# --- reconciliation after a crash ------------------------------------------------------------

def test_reconciliation_attaches_the_draft_written_before_a_crash(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["crash-after-draft", "negative"]})
    w = world(tmp_path, [v], config=cfg())
    r = w.run()
    assert (r.exit_code, r.state) == (EXIT_INTERRUPTED, "paused")
    assert w.item(":/a:").status == "to_hunt" and r.iterations == 1
    r2 = w.run()
    item = w.item(":/a:")
    assert len(v.hunt_calls) == 1                                    # not re-hunted
    assert item.status == "confirmed" and r2.exit_code == EXIT_DONE


@pytest.mark.parametrize(("kind", "status"), [("crash-after-verdict", "confirmed")])
def test_reconciliation_applies_a_verdict_written_before_a_crash(
    tmp_path: Path, kind: str, status: str
) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]}, validates={"/a": [kind]})
    w = world(tmp_path, [v], config=cfg())
    assert w.run().exit_code == EXIT_INTERRUPTED
    assert w.item(":/a:").status == "to_validate"
    w.run()
    assert w.item(":/a:").status == status and len(v.validate_calls) == 1


def test_reconciliation_turns_a_retracted_finding_into_a_rejection(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive", "negative"]})
    w = world(tmp_path, [v], config=cfg(max_attempts=3, gates=frozenset({"before_hunt"})))
    lead = _seed_tested(w, v)
    draft = add_draft(w.memory, lead.endpoint.id, "idor")
    with w.store.lock():
        admit_lead(w.store, w.guard, w.meta(), lead, status="to_validate", finding_id=draft.id,
                   approved_by=None, source="config")
    verdict(w.memory, draft, confirmed=False)                        # crash after the verdict
    r = w.run()
    item = w.item("idor:")
    assert item.last.event == "VALIDATE_REJECTED" and item.finding_id is None
    assert item.feedback == ("a1 VALIDATE_REJECTED idor: ; hint: an independent re-test did "
                             "NOT reproduce the signal; reformulate the hypothesis, do not "
                             "re-send the identical request",)
    assert v.validate_calls == [] and r.exit_code == EXIT_CHECKPOINT  # back to the hunt gate


def test_torn_last_line_after_kill_is_skipped_and_noted(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"})))
    assert w.run().exit_code == EXIT_CHECKPOINT
    with w.store.campaign_path.open("ab") as fh:
        fh.write(b'{"type": "work_item", "id": "wi_torn", "sta')
    with w.store.checkpoints_path.open("ab") as fh:
        fh.write(b'{"type": "checkpoint", "id": "ck_t')
    with caplog.at_level(logging.WARNING, logger="bughunter.campaign.engine"):
        r = w.run()
    assert r.exit_code == EXIT_CHECKPOINT and "torn last line" in caplog.text
    approve_all(w, r.pending_checkpoint)
    assert w.run().exit_code == EXIT_DONE
    for path in (w.store.campaign_path, w.store.checkpoints_path):
        lines = path.read_text(encoding="utf-8").splitlines()
        assert all(json.loads(line) for line in lines)              # repaired on next append
        assert "wi_torn" not in path.read_text(encoding="utf-8")


# --- surface, errors, preconditions ----------------------------------------------------------

def test_surface_ranking_orders_hunts_and_its_failure_is_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    v = FakeVertical("idor", paths=("/a", "/b", "/c"))
    w = world(tmp_path, [v], config=cfg(surface=True, max_attempts=1))
    eps = {e.path: e.id for e in (v.seed(w.memory, w.env.scope) and w.memory.endpoints())}
    monkeypatch.setattr(engine_mod, "run_surface",
                        lambda deps: [{"endpoint_id": eps["/c"], "reason": "r"}])
    w.run()
    assert [p for p, _ in v.hunt_calls] == ["/c", "/a", "/b"]
    assert {w.item(f":{p}:").priority for p in ("/a", "/b", "/c")} == {0, 1, 2}

    v2 = FakeVertical("idor", paths=("/a", "/b"))
    w2 = world(tmp_path / "2", [v2], config=cfg(surface=True, max_attempts=1))

    def down(deps: object) -> list[dict[str, Any]]:
        raise ConnectionError("model unreachable")

    monkeypatch.setattr(engine_mod, "run_surface", down)
    r = w2.run()
    assert r.exit_code == EXIT_DONE and [p for p, _ in v2.hunt_calls] == ["/a", "/b"]
    assert [w2.item(f":{p}:").priority for p in ("/a", "/b")] == [0, 1]


def test_provider_error_leaves_the_item_untouched_and_resumes(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["raise", "positive"]})
    w = world(tmp_path, [v], config=cfg())
    r = w.run()
    item = w.item(":/a:")
    assert (r.exit_code, r.state, r.iterations) == (EXIT_ERROR, "error", 1)
    assert (item.status, item.attempts, item.last.event) == ("to_hunt", 0, "CREATED")
    r2 = w.run()
    assert r2.exit_code == EXIT_DONE and w.item(":/a:").status == "confirmed"


def test_preconditions_lock_target_and_meta(tmp_path: Path) -> None:
    w = world(tmp_path, [], config=cfg())
    with pytest.raises(RuntimeError, match="lock"):
        run_campaign(w.env, w.meta())
    with w.store.lock(), pytest.raises(RuntimeError, match="target"):
        run_campaign(w.env, replace(w.meta(), target="another-target"))
    with w.store.lock(), pytest.raises(RuntimeError, match="persisted"):
        run_campaign(w.env, replace(w.meta(), id="cp_other"))


def test_max_items_caps_admission(tmp_path: Path) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = world(tmp_path, [v], config=cfg(max_items=1, max_attempts=1))
    w.run()
    assert len(w.items()) == 1
    assert [d.reason for d in w.store.dropped(w.meta().id)] == ["CAP_ITEMS"]


# --- I3: the validator context carries no feedback and no hunter reasoning ----------------------

FEEDBACK_SENTINEL = "FEEDBACK_SENTINEL_7"
THOUGHT_SENTINEL = "THOUGHT_SENTINEL_hunter_9"


_CARD = Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml"
_TEMPLATE_URL = "https://shop.example/rest/basket/{id}"


class _ScriptedBrain:
    """Drives one idor_probe call then ``final``; every request is recorded."""

    def __init__(self, thought: str) -> None:
        self.thought = thought
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        done = any(m.role == "user" and m.content.startswith("OBSERVATION:")
                   for m in req.messages)
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or _balanced(user, "CLAIM:") or {}
        action: dict[str, object] = {"tool": "final", "args": {}}
        if not done and "url_template" in state:
            action = {"tool": "idor_probe", "args": {
                k: state[k] for k in
                ("url_template", "id_self", "id_other", "identity_self", "identity_other")}}
        return CompletionResult(text=json.dumps({"thought": self.thought, "action": action}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


class _FakeIdorProbe:
    """Stands in for ``idor_probe`` (NO HTTP): 1st call negative with a sentinel status
    value, every later call a captured cross-user read."""

    name = "idor_probe"
    category = "AUTHENTICATED_TESTING"

    def __init__(self, status_value: str) -> None:
        self.status_value = status_value
        self.calls = 0

    def run(self, args: dict[str, Any], guard: object, ctx: RunCtx) -> ToolResult:
        self.calls += 1
        if self.calls == 1:
            facts: dict[str, Any] = {"cross_user_access": False,
                                     "status_self_own": self.status_value, "captured": False}
        else:
            raw = ctx.raw_dir / "idor_probe"
            facts = {"cross_user_access": True, "status_self_other": 200, "captured": True,
                     "request_ref": str(raw / f"req-{self.calls}.txt"),
                     "response_ref": str(raw / f"res-{self.calls}.txt")}
        return ToolResult(tool="idor_probe", summary=f"cross_user_access="
                          f"{facts['cross_user_access']}", facts=facts, raw_ref="",
                          truncated=False)


class _PipelineIdor:
    """A test-owned Vertical over the REAL hunt_idor_one / validate_idor_one."""

    family: Any = "idor"
    mutating = False

    def __init__(self) -> None:
        self.hunts = 0

    def seed(self, memory: Memory, scope: object) -> int:
        if any(e.path == "/rest/basket/{id}" for e in memory.endpoints()):
            return 0
        memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=_TEMPLATE_URL, host="shop.example",
            path="/rest/basket/{id}", params=[{"name": "id", "in": "path"}], auth=True,
            source="fake:idor", tested_for=[]))
        return 1

    def leads(self, memory: Memory, *, key_version: int = 1) -> list[Lead]:
        return [Lead("idor", ep, "idor:GET:/rest/basket/{id}:id",
                     (ep.url.replace("{id}", "1"), ep.url.replace("{id}", "2")))
                for ep in sorted(memory.endpoints(), key=lambda e: e.id)
                if ep.path == "/rest/basket/{id}"]

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Any, *,
             max_steps: int | None = None) -> HuntOutcome:
        self.hunts += 1
        return hunt_idor_one(deps, lead.endpoint, attacker="alice", victim="bob",
                             id_pair=(1, 2), feedback=feedback)

    def validate(self, deps: RuntimeDeps, lead: Lead, finding: Finding, *,
                 persist_unprobed: bool, max_steps: int | None = None) -> ValidateOutcome:
        return validate_idor_one(deps, finding, lead.endpoint, attacker="alice", victim="bob",
                                 id_pair=(1, 2), persist_unprobed=persist_unprobed)


def _runtime_deps(w: World, provider: _ScriptedBrain, tool: _FakeIdorProbe) -> RuntimeDeps:
    card = load_model_card(_CARD)
    target = w.store.meta_path.parent
    pkg = Path("src/bughunter").resolve()
    return RuntimeDeps(
        card=card, provider=cast(Any, provider), template=get_template(card.chat_template),
        budget=Budget(card, _Counter()), guard=w.guard,
        ctx=RunCtx(target="t", raw_dir=target / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split())),
        memory=w.memory,
        logger=TrajectoryLogger(target / "traj.jsonl", run_id="r", model_id=card.id),
        tools={"idor_probe": cast(Any, tool)}, tool_specs=[_IDOR_PROBE], pkg_root=pkg,
        skills_root=pkg / "skills")


def test_i3_validator_requests_carry_no_feedback_and_no_hunter_thought(tmp_path: Path) -> None:
    vertical = _PipelineIdor()
    w = world(tmp_path, [vertical], config=cfg(max_attempts=3))
    tool = _FakeIdorProbe(FEEDBACK_SENTINEL)
    hunter, validator = _ScriptedBrain(THOUGHT_SENTINEL), _ScriptedBrain("re-test the claim")
    hunt_deps = _runtime_deps(w, hunter, tool)
    validate_deps = _runtime_deps(w, validator, tool)
    w.env.deps_for = lambda p: validate_deps if p == "validate" else hunt_deps
    hunt_reqs, validate_reqs = hunter.requests, validator.requests
    with hunt_deps.logger, validate_deps.logger:
        r = w.run()
    assert r.exit_code == EXIT_DONE and w.item("idor:").status == "confirmed"

    hunt_text = ["\n".join(m.content for m in req.messages) for req in hunt_reqs]
    validate_text = ["\n".join(m.content for m in req.messages) for req in validate_reqs]
    assert validate_text, "the validator was never called"
    # positive control: the feedback DID travel to the 2nd hunt (so its absence below means
    # something). The hunter's thought is never persisted by react (only the action is), so
    # it can only leak through the engine — which must not carry it either.
    assert any(FEEDBACK_SENTINEL in t for t in hunt_text)
    assert len(hunter.requests) >= 4 and validator.requests
    for text in validate_text:
        assert FEEDBACK_SENTINEL not in text
        assert THOUGHT_SENTINEL not in text
    assert vertical.hunts == 2


# --- §S1.15: item.feedback reaches the REAL cmdi/xss/sqli/csrf verticals' hunt_*_one ----------

_POINTS: dict[str, dict[str, Any]] = {
    "cmdi": {"points": [{"endpoint": "/ping", "param": "host"}]},
    "xss": {"points": [{"endpoint": "/search", "param": "q"}]},
    "sqli": {"points": [{"endpoint": "/items", "param": "id"}]},
    "csrf": {"points": [{"endpoint": "/account", "fields": {"name": "a"}, "success": "Saved",
                         "restore": {"name": "b"}}]},
}


@pytest.mark.parametrize("family", ["cmdi", "xss", "sqli", "csrf"])
def test_feedback_is_forwarded_by_the_real_vertical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: Any
) -> None:
    import bughunter.orchestrator.verticals as verticals_mod
    from _campaign_fakes import digest

    seen: list[tuple[str, ...]] = []

    def record(_deps: object, ep: Endpoint, *_a: object, feedback: Any = (),
               **_k: object) -> HuntOutcome:
        seen.append(tuple(feedback))                    # no request, no probe
        return HuntOutcome(ep.id, family, probed=True, positive=False, hypothesis=None,
                           finding=None, digest=digest(family, probed=True))

    monkeypatch.setattr(verticals_mod, f"hunt_{family}_one", record)
    mutating = family == "csrf"
    (vertical,) = verticals_mod.build_verticals(
        {family: _POINTS[family]}, enable_mutation=mutating, enable_timing=False,
        enable_second_order=False)
    gates = frozenset({"before_hunt"}) if mutating else NO_GATES
    w = world(tmp_path, [vertical], assets=("shop.example",),
              config=cfg(max_attempts=2, gates=gates, enable_mutation=mutating))
    r = w.run()
    if mutating:
        approve_all(w, r.pending_checkpoint)
        r = w.run()
    assert r.exit_code == EXIT_DONE
    first, second = seen
    assert first == ()
    (entry,) = second
    assert entry.startswith(f"a1 HUNT_NEGATIVE {family}: ") and "; hint: " in entry
    assert w.item(f"{family}:").last.reason == "EXHAUSTED_NEGATIVE"


# --- store strictness around the torn-tail repair; campaign creation ---------------------------

def test_only_the_last_line_may_be_torn(tmp_path: Path) -> None:
    w = world(tmp_path, [FakeVertical("idor")], config=cfg(gates=frozenset({"before_hunt"})))
    w.run()
    lines = w.store.campaign_path.read_text(encoding="utf-8").splitlines()
    w.store.campaign_path.write_text("\n".join([lines[0], '{"type": "work', *lines[1:]]) + "\n",
                                     encoding="utf-8")
    with pytest.raises(ValueError):
        w.store.items(w.meta().id)                                # a corrupt middle line: loud


def test_a_complete_last_record_without_newline_is_kept(tmp_path: Path) -> None:
    w = world(tmp_path, [FakeVertical("idor")], config=cfg(gates=frozenset({"before_hunt"})))
    w.run()
    raw = w.store.campaign_path.read_bytes()
    w.store.campaign_path.write_bytes(raw.rstrip(b"\n"))           # newline lost, record whole
    before = w.store.items(w.meta().id)
    approve_all(w, w.store.pending_checkpoint(w.meta().id).id)     # type: ignore[union-attr]
    assert {i.id for i in w.store.items(w.meta().id)} == {i.id for i in before}
    assert all(json.loads(x) for x in w.store.campaign_path.read_text().splitlines())


def test_new_campaign_never_overwrites_an_active_one(tmp_path: Path) -> None:
    from bughunter.campaign import new_campaign

    w = world(tmp_path, [], config=cfg())
    with w.store.lock():
        with pytest.raises(ValueError, match="abandon"):
            new_campaign(w.store, "t", cfg(), card_id="c")
        with pytest.raises(ValueError, match="target"):
            new_campaign(w.store, "other", cfg(), card_id="c")
        w.store.save_meta(replace(w.meta(), state="abandoned"))
        fresh = new_campaign(w.store, "t", cfg(), card_id="c")
    assert fresh.id != "" and w.meta().id == fresh.id
    with w.store.lock(), pytest.raises(RuntimeError, match="abandoned"):
        run_campaign(w.env, replace(fresh, state="abandoned"))


# --- review: E2 — an asset whose scope shrank is withdrawn and never reconned ---------------

def test_e2_discovered_asset_scope_shrunk_between_runs_is_withdrawn(tmp_path: Path) -> None:
    w = world(tmp_path, [], config=cfg(skip_recon=False, gates=frozenset({"after_recon"})),
              found={"shop.example": ["https://app.shop.example/q"]})
    r = w.run()
    assert r.exit_code == EXIT_CHECKPOINT
    approve_all(w, r.pending_checkpoint)
    cast(Any, w.guard).revoked.add("https://app.shop.example/")
    w.run()
    asset = w.item("app.shop.example")
    assert (asset.status, asset.last.event, asset.last.reason) == (
        "discarded", "WITHDRAWN", "SCOPE_REVOKED")
    assert "https://app.shop.example/" not in w.recon.calls


def test_e2_discovered_asset_scope_shrunk_mid_run_is_withdrawn(tmp_path: Path) -> None:
    w = world(tmp_path, [], config=cfg(skip_recon=False),
              found={"shop.example": ["https://a.shop.example/q", "https://b.shop.example/q"]})
    guard = cast(Any, w.guard)

    def revoke_b(asset: str) -> None:
        if asset == "https://a.shop.example/":
            guard.revoked.add("https://b.shop.example/")

    w.recon.on_call = revoke_b
    r = w.run()
    b = w.item("b.shop.example")
    assert (b.status, b.last.reason) == ("discarded", "SCOPE_REVOKED")
    assert "https://a.shop.example/" in w.recon.calls
    assert "https://b.shop.example/" not in w.recon.calls
    assert r.exit_code == EXIT_DONE


# --- review: E10 — iterations persisted BEFORE the dispatch ------------------------------------

def test_e10_iterations_are_persisted_before_each_dispatch(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["negative", "positive"]})
    w = world(tmp_path, [v], config=cfg(skip_recon=False, max_attempts=3),
              assets=("shop.example",))
    seen: list[tuple[str, int]] = []
    w.recon.on_call = lambda _a: seen.append(("recon", w.meta().iterations))
    v.on_hunt = lambda _lead: seen.append(("hunt", w.meta().iterations))
    r = w.run()
    assert seen == [("recon", 1), ("hunt", 2), ("hunt", 3)]          # already on disk
    assert r.iterations == 4 and w.meta().iterations == 4               # + the validation


# --- review: E21/E29/E22 — an outcome or a draft of another lead never attaches -------------

class _WrongOutcome(FakeVertical):
    wrong: str = ""

    def hunt(self, deps: Any, lead: Any, feedback: Any, *,
             max_steps: int | None = None) -> HuntOutcome:
        out = super().hunt(deps, lead, feedback)
        if self.wrong == "endpoint":
            return replace(out, endpoint_id="ep_someone_else")
        if self.wrong == "family":
            return replace(out, family="cmdi")
        other = add_draft(cast(Any, deps).memory, "ep_someone_else", self.family)
        return replace(out, finding=other)                         # draft of another lead


@pytest.mark.parametrize("wrong", ["endpoint", "family", "draft"])
def test_e21_e29_outcome_of_another_lead_fails_and_does_not_attach(
    tmp_path: Path, wrong: str
) -> None:
    v = _WrongOutcome("idor", hunts={"/a": ["positive"]})
    v.wrong = wrong
    w = world(tmp_path, [v], config=cfg())
    r = w.run()
    item = w.item(":/a:")
    assert (r.exit_code, r.state) == (EXIT_ERROR, "error")
    assert (item.status, item.finding_id, item.last.event) == ("to_hunt", None, "CREATED")
    assert v.validate_calls == []


def _approved_to_hunt(tmp_path: Path, v: FakeVertical) -> World:
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"}), max_attempts=3))
    assert w.run().exit_code == EXIT_CHECKPOINT
    approve_all(w, w.store.pending_checkpoint(w.meta().id).id)          # type: ignore[union-attr]
    return w


@pytest.mark.parametrize("other", ["family", "endpoint"])
def test_e22_reconciliation_never_attaches_another_leads_draft(
    tmp_path: Path, other: str
) -> None:
    v = FakeVertical("idor", hunts={"/a": ["negative"]})
    w = _approved_to_hunt(tmp_path, v)
    ep_id = w.item(":/a:").ref_id
    if other == "family":
        add_draft(w.memory, ep_id, "cmdi")                         # newer, same endpoint
    else:
        add_draft(w.memory, "ep_someone_else", "idor")             # newer, same family
    w.run()
    item = w.item(":/a:")
    assert item.finding_id is None and len(v.hunt_calls) >= 1      # hunted, not reconciled
    assert item.last.event == "HUNT_NEGATIVE"


def test_e23_reconciliation_ignores_a_draft_older_than_the_item(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["negative"]})
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"}), max_attempts=3))
    assert w.run().exit_code == EXIT_CHECKPOINT
    add_draft(w.memory, w.item(":/a:").ref_id, "idor")             # BEFORE the approval write
    approve_all(w, w.store.pending_checkpoint(w.meta().id).id)          # type: ignore[union-attr]
    w.run()
    item = w.item(":/a:")
    assert item.finding_id is None and item.last.event == "HUNT_NEGATIVE"
    assert len(v.hunt_calls) >= 1


def test_e35_reconciliation_never_touches_an_unapproved_item(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"})))
    assert w.run().exit_code == EXIT_CHECKPOINT
    add_draft(w.memory, w.item(":/a:").ref_id, "idor")             # newer, own lead
    with w.store.lock():
        engine = engine_mod._Engine(w.env, w.meta())
        engine.preconditions()
        engine.reconcile()                                          # must not raise / attach
    item = w.item(":/a:")
    assert (item.status, item.approved_by, item.finding_id) == ("to_hunt", None, None)


# --- review: E31 / E34 ---------------------------------------------------------------------------

def test_e31_the_assets_own_host_is_not_a_discovery_candidate(tmp_path: Path) -> None:
    w = world(tmp_path, [], config=cfg(skip_recon=False), assets=("https://shop.example/app/",),
              found={"https://shop.example/app/": ["https://shop.example/app/x"]})
    r = w.run()
    assert w.recon.calls == ["https://shop.example/app/"]
    assert w.store.dropped(w.meta().id) == []                      # not even a dropped trace
    assert [i.key for i in w.items()] == ["https://shop.example/app/"]
    assert r.exit_code == EXIT_DONE


def test_e34_config_families_restricts_the_verticals(tmp_path: Path) -> None:
    idor, cmdi = FakeVertical("idor", paths=("/a",)), FakeVertical("cmdi", paths=("/b",))
    w = world(tmp_path, [idor, cmdi], config=cfg(families=("cmdi",), max_attempts=1))
    w.run()
    assert {i.family for i in w.items()} == {"cmdi"}
    assert idor.hunt_calls == [] and len(cmdi.hunt_calls) == 1
