"""S1b-2 — human checkpoints (PLAN §S1.10, §S1.13 I19 ``decide`` part).

``decide`` (``all`` / ``#n`` / ids, approve or reject, complement, non-pending refused,
approval ONLY with a ``ck_…`` id, scrubbed + capped note, every item decided, nothing
written on an invalid decision), ``resolve_selector``, ``open_checkpoint`` validation,
``requeue`` (scope re-checked first), ``discard`` and a scrubbed ``render_review``. Fake
verticals, fake clock, benign placeholder URLs; no network (autouse blocker).
"""

from __future__ import annotations

import json
import socket
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

from _campaign_fakes import FakeVertical, World, add_draft, world
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_NEEDS_HUMAN,
    NOTE_MAX_CHARS,
    CampaignConfig,
    Checkpoint,
    IllegalTransition,
    decide,
    discard,
    open_checkpoint,
    render_review,
    requeue,
    resolve_selector,
)
from bughunter.memory import Endpoint

GATED = frozenset({"before_hunt"})
CANARY = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign checkpoint test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _paused(tmp_path: Path, paths: tuple[str, ...] = ("/a", "/b", "/c"),
            **kw: Any) -> tuple[World, Checkpoint, FakeVertical]:
    v = FakeVertical("idor", paths=paths, **kw)
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, skip_recon=True, gates=GATED))
    assert w.run().exit_code == EXIT_CHECKPOINT
    ck = w.store.pending_checkpoint(w.meta().id)
    assert ck is not None
    return w, ck, v


def _lines(w: World) -> tuple[int, int]:
    def count(path: Path) -> int:
        return len(path.read_text().splitlines()) if path.exists() else 0

    return count(w.store.campaign_path), count(w.store.checkpoints_path)


# --- decide --------------------------------------------------------------------------------

def test_approve_all_decides_every_item_with_the_checkpoint_id(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock():
        out = decide(w.store, w.meta(), ck.id, approve="all")
    assert (out.state, out.approved_ids, out.rejected_ids) == ("decided", ck.item_ids, ())
    assert out.decided_ts and w.store.pending_checkpoint(w.meta().id) is None
    assert {i.approved_by for i in w.items()} == {ck.id}
    assert {i.status for i in w.items()} == {"to_hunt"}


def test_only_selectors_approve_and_the_complement_is_discarded(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock():
        out = decide(w.store, w.meta(), ck.id, approve=["#3", ck.item_ids[0]], note="ok")
    assert out.approved_ids == (ck.item_ids[0], ck.item_ids[2])     # frozen checkpoint order
    assert out.rejected_ids == (ck.item_ids[1],)
    assert set(out.approved_ids) | set(out.rejected_ids) == set(ck.item_ids)
    by_id = {i.id: i for i in w.items()}
    rejected = by_id[ck.item_ids[1]]
    assert (rejected.status, rejected.last.event, rejected.last.actor, rejected.last.note) == (
        "discarded", "HUMAN_DISCARD", "human", "ok")
    assert by_id[ck.item_ids[0]].approved_by == ck.id


def test_reject_selectors_approve_the_complement(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock():
        out = decide(w.store, w.meta(), ck.id, reject=["#2"])
    assert out.rejected_ids == (ck.item_ids[1],)
    assert out.approved_ids == (ck.item_ids[0], ck.item_ids[2])


def test_reject_all(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock():
        out = decide(w.store, w.meta(), ck.id, reject="all")
    assert out.approved_ids == () and out.rejected_ids == ck.item_ids
    assert {i.status for i in w.items()} == {"discarded"}


@pytest.mark.parametrize("kwargs", [{}, {"approve": "all", "reject": "all"},
                                    {"approve": "#1"}, {"approve": ["#9"]},
                                    {"approve": ["wi_unknown"]}, {"reject": ["#0"]}])
def test_malformed_decisions_write_nothing(tmp_path: Path, kwargs: dict[str, Any]) -> None:
    w, ck, _ = _paused(tmp_path)
    before = _lines(w)
    with w.store.lock(), pytest.raises((ValueError, TypeError)):
        decide(w.store, w.meta(), ck.id, **kwargs)
    assert _lines(w) == before


def test_a_decided_or_unknown_checkpoint_is_refused(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock():
        decide(w.store, w.meta(), ck.id, approve="all")
        with pytest.raises(ValueError, match="not pending"):
            decide(w.store, w.meta(), ck.id, approve="all")
        with pytest.raises(ValueError, match="unknown"):
            decide(w.store, w.meta(), "ck_nope", approve="all")


def test_i19_decide_approves_only_with_a_ck_id(tmp_path: Path) -> None:
    """A checkpoint whose id is not ``ck_…`` (hand-edited) never approves anything."""
    w2, ck2, _ = _paused(tmp_path)
    lines = w2.store.checkpoints_path.read_text()
    w2.store.checkpoints_path.write_text(lines.replace(ck2.id, "human"))
    before = _lines(w2)
    with w2.store.lock(), pytest.raises(ValueError, match="ck_"):
        decide(w2.store, w2.meta(), "human", approve="all")
    assert _lines(w2) == before
    assert {i.approved_by for i in w2.items()} == {None}


def test_note_is_scrubbed_and_capped(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    note = f"Authorization: {CANARY} " + "x" * 400
    with w.store.lock():
        out = decide(w.store, w.meta(), ck.id, reject=["#1"], note=note)
    assert "eyJhbGci" not in out.note and len(out.note) <= NOTE_MAX_CHARS
    rejected = next(i for i in w.items() if i.id == ck.item_ids[0])
    assert "eyJhbGci" not in rejected.last.note and len(rejected.last.note) <= NOTE_MAX_CHARS


def test_before_report_decision_makes_no_transition(tmp_path: Path) -> None:
    v = FakeVertical("idor", paths=("/a", "/b"), hunts={"/a": ["positive"], "/b": ["positive"]})
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, skip_recon=True,
                                                   gates=frozenset({"before_report"})))
    r = w.run()
    ck = w.store.pending_checkpoint(w.meta().id)
    assert r.exit_code == EXIT_CHECKPOINT and ck is not None and ck.gate == "before_report"
    before = w.store.campaign_path.read_text()
    with w.store.lock():
        out = decide(w.store, w.meta(), ck.id, approve=["#2"])
    assert w.store.campaign_path.read_text() == before                # confirmed is terminal
    assert out.approved_ids == (ck.item_ids[1],)
    r2 = w.run()
    (md, js) = r2.report_paths
    assert json.loads(js.read_text())["requested_ids"] == [ck.item_ids[1]]


def test_i19_imported_mutating_draft_is_approved_then_replayed(tmp_path: Path) -> None:
    """A mutating vertical's imported draft held by before_hunt is approved by ``decide``
    (first approval on to_validate, PLAN amendment) and only THEN validated."""
    v = FakeVertical("csrf", mutating=True)
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, skip_recon=True, gates=GATED,
                                                   enable_mutation=True))
    v.seed(w.memory, w.env.scope)
    (lead,) = v.leads(w.memory)
    w.memory.add_endpoint(replace(lead.endpoint, ts="", tested_for=["csrf"]))
    draft = add_draft(w.memory, lead.endpoint.id, "csrf")
    assert w.run().exit_code == EXIT_CHECKPOINT
    ck = w.store.pending_checkpoint(w.meta().id)
    assert ck is not None and v.validate_calls == []                  # never before approval
    with w.store.lock():
        out = decide(w.store, w.meta(), ck.id, approve="all")
    assert out.approved_ids == ck.item_ids and v.validate_calls == []
    item = w.item("csrf:")
    assert (item.status, item.approved_by, item.finding_id) == ("to_validate", ck.id, draft.id)
    r = w.run()
    assert [given.id for _, given in v.validate_calls] == [draft.id]
    assert w.item("csrf:").status == "confirmed" and r.exit_code == EXIT_DONE
    assert v.hunt_calls == []


# --- selectors / open_checkpoint -----------------------------------------------------------

def test_resolve_selector() -> None:
    ck = Checkpoint(id="ck_1", ts="", campaign_id="cp_1", gate="before_hunt", state="pending",
                    item_ids=("wi_a", "wi_b", "wi_c"))
    assert resolve_selector(ck, ["#2", "wi_a", "#2", " #3 "]) == ["wi_b", "wi_a", "wi_c"]
    for bad in (["#0"], ["#4"], ["#x"], ["2"], ["wi_z"], ["#"]):
        with pytest.raises(ValueError):
            resolve_selector(ck, bad)
    with pytest.raises(TypeError):
        resolve_selector(ck, "#1")


def test_open_checkpoint_validates_its_items(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock():
        decide(w.store, w.meta(), ck.id, approve="all")               # items now approved
        for gate, ids in (("before_hunt", []), ("before_hunt", ["wi_nope"]),
                          ("before_hunt", [ck.item_ids[0]]),          # already approved
                          ("after_recon", [ck.item_ids[0]]),          # not an asset
                          ("before_report", [ck.item_ids[0]])):       # not confirmed
            with pytest.raises(ValueError):
                open_checkpoint(w.store, w.meta(), cast(Any, gate), ids)


# --- requeue / discard ---------------------------------------------------------------------

def _blocked(tmp_path: Path) -> World:
    v = FakeVertical("idor", hunts={"/a": ["unprobed"]})
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, skip_recon=True,
                                                   gates=frozenset(), max_attempts=1))
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    return w


def test_requeue_resets_attempts_with_a_human_approval(tmp_path: Path) -> None:
    w = _blocked(tmp_path)
    item = w.item(":/a:")
    with w.store.lock():
        out = requeue(w.store, w.meta(), w.guard, w.memory, w.env.verticals, item.id,
                      note="retry after rate limit")
    assert (out.status, out.attempts, out.approved_by, out.last.event) == (
        "to_hunt", 0, "human", "HUMAN_REQUEUE")


def test_requeue_out_of_scope_is_refused_and_item_unchanged(tmp_path: Path) -> None:
    w = _blocked(tmp_path)
    item = w.item(":/a:")
    cast(Any, w.guard).revoked.add("https://shop.example/")
    before = _lines(w)
    with w.store.lock(), pytest.raises(ValueError, match="out of scope"):
        requeue(w.store, w.meta(), w.guard, w.memory, w.env.verticals, item.id)
    assert _lines(w) == before and w.item(":/a:").status == "needs_human"
    with w.store.lock(), pytest.raises(ValueError, match="no longer configured"):
        requeue(w.store, w.meta(), w.guard, w.memory, [], item.id)


def test_requeue_needs_a_needs_human_item(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock(), pytest.raises(IllegalTransition):
        requeue(w.store, w.meta(), w.guard, w.memory, w.env.verticals, ck.item_ids[0])


def test_discard_is_all_or_nothing(tmp_path: Path) -> None:
    w, ck, _ = _paused(tmp_path)
    with w.store.lock():
        decide(w.store, w.meta(), ck.id, approve="all")
        before = _lines(w)
        with pytest.raises(ValueError):
            discard(w.store, w.meta(), [ck.item_ids[0], "wi_unknown"])
        assert _lines(w) == before
        out = discard(w.store, w.meta(), list(ck.item_ids[:2]), note="out of program")
    assert [i.status for i in out] == ["discarded", "discarded"]
    assert all(i.last.note == "out of program" for i in out)


# --- render_review --------------------------------------------------------------------------

def test_render_review_is_scrubbed_text_and_json(tmp_path: Path) -> None:
    w, ck, v = _paused(tmp_path, paths=("/a",))
    w.memory.add_endpoint(Endpoint(
        id=w.memory.new_id("ep"), ts="", method="GET",
        url="https://shop.example/x?token=s3cr3tvalue&q=1", host="shop.example", path="/x",
        source="recon"))
    (lead,) = v.leads(w.memory)
    (w.memory.endpoints_path.parent / "surface.json").write_text(json.dumps(
        [{"endpoint_id": lead.endpoint.id, "reason": f"Authorization: {CANARY}"}]))
    items = w.items()
    text = render_review(ck, items, w.memory, as_json=False)
    data = json.loads(render_review(ck, items, w.memory, as_json=True))
    for out in (text, json.dumps(data)):
        assert "eyJhbGci" not in out and "s3cr3tvalue" not in out
    assert text.splitlines()[1].startswith(f"#1 {ck.item_ids[0]} endpoint idor GET "
                                           "https://shop.example/a")
    assert data["items"][0]["n"] == 1 and data["gate"] == "before_hunt"
    assert data["unconfigured_endpoints"] == ["GET https://shop.example/x?token=[REDACTED]&"
                                              "q=[REDACTED]"]


def test_render_review_before_report_shows_finding_fields(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["positive"]})
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, skip_recon=True,
                                                   gates=frozenset({"before_report"})))
    w.run()
    ck = w.store.pending_checkpoint(w.meta().id)
    assert ck is not None
    data = json.loads(render_review(ck, w.items(), w.memory, as_json=True))
    row = data["items"][0]
    assert (row["severity"], row["cwe"], row["hunter_model_id"], row["validator_model_id"]) == (
        "HIGH", ["CWE-639"], "fake-hunter", "fake-validator")
    assert len(row["evidence_refs"]) == 3 and "unconfigured_endpoints" in data


def test_k10_review_never_prints_a_raw_url_secret(tmp_path: Path) -> None:
    """The item row URL goes through safe_observation_url: a path token after ``/token/``
    and every query value are redacted in BOTH renderings."""
    from bughunter.campaign import Transition, WorkItem
    from bughunter.memory import Memory

    memory = Memory(tmp_path / "t")
    memory.add_endpoint(Endpoint(
        id="ep_k", ts="", method="GET",
        url="https://shop.example/token/K10PATHCANARY99/view?sid=K10QUERYCANARY77",
        host="shop.example", path="/token/{t}/view", source="test"))
    item = WorkItem(id="wi_k", ts="", campaign_id="cp_1", kind="endpoint",
                    key="idor:GET:/token/{t}/view:sid", ref_id="ep_k", family="idor",
                    status="to_hunt", source="config",
                    last=Transition(src=None, dst="to_hunt", event="CREATED", reason="CREATED",
                                    actor="engine", step=0))
    ck = Checkpoint(id="ck_k", ts="", campaign_id="cp_1", gate="before_hunt", state="pending",
                    item_ids=("wi_k",))
    text = render_review(ck, [item], memory, as_json=False)
    data = render_review(ck, [item], memory, as_json=True)
    for out in (text, data):
        assert "K10PATHCANARY99" not in out and "K10QUERYCANARY77" not in out
    assert json.loads(data)["items"][0]["url"] == (
        "https://shop.example/token/[REDACTED]/view?sid=[REDACTED]")
