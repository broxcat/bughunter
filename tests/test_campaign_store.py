"""S1b-1 — campaign store (PLAN §S1.5, §S1.13 I10/I15, §S1.14).

Fold last-wins, record round-trips, atomic ``campaign.json``, ``compact_ledger`` on
``campaign.jsonl`` preserving state, the ``flock`` lock (I10: a second holder — in-process
or another process — is refused and writes nothing), and the create/update discipline
of ``put`` (I15: ``create=False`` on an unknown id => ``KeyError``). Fake clock, tmp dirs.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from bughunter.campaign.model import (
    DEFAULT_GATES,
    CampaignConfig,
    CampaignMeta,
    Checkpoint,
    DroppedCandidate,
    Transition,
    WorkItem,
    validate_config,
)
from bughunter.campaign.store import CampaignLocked, CampaignStore
from bughunter.campaign.transitions import IllegalTransition, transition, with_approval
from bughunter.memory import compact_ledger


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign unit test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


class _Clock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


@pytest.fixture
def store(tmp_path: Path) -> Iterator[CampaignStore]:
    s = CampaignStore(tmp_path / "t", clock=_Clock())
    with s.lock():
        yield s


def _new_item(s: CampaignStore, key: str = "idor:GET:/r/{id}:id", *, ref: str = "ep_1",
              campaign: str = "cp_1", approved_by: str | None = "ck_1") -> WorkItem:
    return WorkItem(
        id=s.new_id("wi"), ts="", campaign_id=campaign, kind="endpoint", key=key,
        ref_id=ref, family="idor", status="to_hunt", approved_by=approved_by,
        source="config",
        last=Transition(src=None, dst="to_hunt", event="CREATED", reason="CREATED",
                        actor="engine", step=0),
    )


def _meta(**cfg: object) -> CampaignMeta:
    return CampaignMeta(id="cp_1", target="t", created_ts="2026-01-01T00:00:00.000Z",
                        config=CampaignConfig(**cfg), state="running")  # type: ignore[arg-type]


# --- fold + round-trip ------------------------------------------------------------

def test_fold_last_wins_and_order(store: CampaignStore) -> None:
    a = store.put(_new_item(store, "k:a"), create=True)
    b = store.put(_new_item(store, "k:b"), create=True)
    a2 = store.put(transition(a, "HUNT_NEGATIVE", actor="engine", step=1, feedback="fb"))
    assert a2.ts != "" and a2.ts != a.ts
    items = store.items("cp_1")
    assert [i.id for i in items] == sorted([a.id, b.id])
    assert {i.id: i for i in items}[a.id] == a2
    assert store.items("cp_other") == []
    lines = store.campaign_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3


def test_records_are_sorted_json_with_a_type(store: CampaignStore) -> None:
    store.put(_new_item(store), create=True)
    raw = store.campaign_path.read_text(encoding="utf-8").splitlines()[0]
    record = json.loads(raw)
    assert record["type"] == "work_item"
    assert raw == json.dumps(record, ensure_ascii=False, sort_keys=True)


def test_round_trips() -> None:
    item = WorkItem(
        id="wi_1", ts="x", campaign_id="cp_1", kind="endpoint", key="idor:GET:/r:id",
        ref_id="ep_1", family="idor", status="to_validate", attempts=1, finding_id="fd_1",
        approved_by="ck_1", priority=0, source="config", feedback=("a1 x",),
        last=Transition(src="to_hunt", dst="to_validate", event="HUNT_POSITIVE",
                        reason="HUNT_POSITIVE", actor="engine", step=7),
    )
    assert WorkItem.from_record(json.loads(json.dumps(item.to_record()))) == item
    dropped = DroppedCandidate(id="dr_1", ts="x", campaign_id="cp_1",
                               candidate="https://other.example/", source="recon",
                               reason="OUT_OF_SCOPE", detail="d")
    assert DroppedCandidate.from_record(dropped.to_record()) == dropped
    ck = Checkpoint(id="ck_1", ts="x", campaign_id="cp_1", gate="before_hunt",
                    state="decided", item_ids=("wi_a", "wi_b"), approved_ids=("wi_a",),
                    rejected_ids=("wi_b",), note="n", decided_ts="y")
    assert Checkpoint.from_record(json.loads(json.dumps(ck.to_record()))) == ck
    meta = _meta(families=("idor", "cmdi"), enable_timing=True)
    assert CampaignMeta.from_record(json.loads(json.dumps(meta.to_record()))) == meta
    assert CampaignConfig().gates == DEFAULT_GATES


@pytest.mark.parametrize(("patch", "exc"), [
    ({"kind": "endpoint", "status": "done"}, ValueError),     # done is asset-only
    ({"kind": "asset", "status": "to_hunt"}, ValueError),     # to_hunt is endpoint-only
    ({"kind": "asset", "status": "to_recon"}, ValueError),    # asset with a family
    ({"family": None}, ValueError),                           # endpoint without family
    ({"status": "bogus"}, ValueError),
    ({"feedback": "a bare str"}, TypeError),
    ({"feedback": ["x"] * 5}, ValueError),
    ({"feedback": ["x" * 241]}, ValueError),
])
def test_from_record_validates(patch: dict[str, object], exc: type[Exception]) -> None:
    record = WorkItem(id="wi_1", ts="", campaign_id="cp_1", kind="endpoint", key="k",
                      ref_id="ep_1", family="idor", status="to_hunt",
                      source="config").to_record()
    record.update(patch)
    with pytest.raises(exc):
        WorkItem.from_record(record)


# --- campaign.json ----------------------------------------------------------------

def test_meta_save_load_and_atomicity(store: CampaignStore,
                                      monkeypatch: pytest.MonkeyPatch) -> None:
    assert store.load_meta() is None
    meta = _meta()
    store.save_meta(meta)
    assert store.load_meta() == meta
    before = store.meta_path.read_bytes()

    def crash(*_a: object, **_k: object) -> None:
        raise OSError("simulated crash before rename")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(OSError):
        store.save_meta(replace(meta, iterations=5))
    assert store.meta_path.read_bytes() == before                    # old file intact
    assert [p.name for p in store.meta_path.parent.iterdir() if "tmp" in p.name] == []


def test_load_meta_revalidates_config(store: CampaignStore) -> None:
    record = _meta().to_record()
    record["config"]["enable_mutation"] = True
    record["config"]["gates"] = ["after_recon"]                       # no before_hunt
    store.meta_path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError):
        store.load_meta()


@pytest.mark.parametrize("flag", ["enable_mutation", "enable_second_order"])
def test_state_writing_flags_force_before_hunt(flag: str) -> None:
    for gates in (frozenset(), frozenset({"after_recon", "before_report"})):
        with pytest.raises(ValueError):
            validate_config(CampaignConfig(gates=gates, **{flag: True}))  # type: ignore[arg-type]
        record = CampaignConfig().to_record() | {"gates": sorted(gates), flag: True}
        with pytest.raises(ValueError):
            CampaignConfig.from_record(record)
    validate_config(CampaignConfig(gates=frozenset({"before_hunt"}), **{flag: True}))  # type: ignore[arg-type]
    validate_config(CampaignConfig(gates=frozenset()))  # --gates none without them: accepted


def _decided(store: CampaignStore, ck_id: str, *approved: str, campaign: str = "cp_1") -> None:
    """A decided checkpoint approving ``approved`` — what ``decide`` writes FIRST."""
    store.put_checkpoint(Checkpoint(id=ck_id, ts="", campaign_id=campaign, gate="before_hunt",
                                    state="decided", item_ids=tuple(approved),
                                    approved_ids=tuple(approved), decided_ts="z"))


# --- compaction -------------------------------------------------------------------

def test_compact_ledger_preserves_state(store: CampaignStore) -> None:
    a = store.put(_new_item(store, "k:a", approved_by=None), create=True)
    _decided(store, "ck_1", a.id)
    a = store.put(with_approval(a, "ck_1"))
    a = store.put(transition(a, "HUNT_NEGATIVE", actor="engine", step=1, feedback="f1"))
    store.put(_new_item(store, "k:b"), create=True)
    store.put_dropped(DroppedCandidate(id=store.new_id("dr"), ts="", campaign_id="cp_1",
                                       candidate="https://other.example/", source="recon",
                                       reason="OUT_OF_SCOPE"))
    items, dropped = store.items("cp_1"), store.dropped("cp_1")
    result = compact_ledger(store.campaign_path)
    assert result.compacted and result.dropped == 2
    assert store.items("cp_1") == items and store.dropped("cp_1") == dropped


# --- I10: lock --------------------------------------------------------------------

def test_i10_second_holder_is_refused_and_writes_nothing(tmp_path: Path) -> None:
    first = CampaignStore(tmp_path / "t", clock=_Clock())
    second = CampaignStore(tmp_path / "t", clock=_Clock())
    with first.lock():
        assert first.locked
        first.put(_new_item(first), create=True)
        jsonl = first.campaign_path.read_bytes()
        lock_body = first.lock_path.read_bytes()
        with pytest.raises(CampaignLocked), second.lock():
            pass  # pragma: no cover
        assert not second.locked
        with pytest.raises(RuntimeError):
            second.put(_new_item(second, "k:other"), create=True)
        assert first.campaign_path.read_bytes() == jsonl
        assert first.lock_path.read_bytes() == lock_body              # not even truncated
        assert str(os.getpid()) in lock_body.decode()
    assert not first.locked
    with second.lock():                                               # released => free
        assert second.locked


def test_i10_lock_is_exclusive_across_processes(tmp_path: Path) -> None:
    target = tmp_path / "t"
    store = CampaignStore(target, clock=_Clock())
    child = (
        "import sys\n"
        "from pathlib import Path\n"
        "from bughunter.campaign.store import CampaignLocked, CampaignStore\n"
        "s = CampaignStore(Path(sys.argv[1]))\n"
        "try:\n"
        "    with s.lock():\n"
        "        print('ACQUIRED')\n"
        "except CampaignLocked:\n"
        "    print('LOCKED')\n"
    )
    src = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src}

    def run_child() -> str:
        proc = subprocess.run([sys.executable, "-c", child, str(target)], env=env,
                              capture_output=True, text=True, timeout=60, check=True)
        return proc.stdout.strip()

    with store.lock():
        assert run_child() == "LOCKED"
    assert run_child() == "ACQUIRED"


def test_lock_is_not_reentrant(store: CampaignStore) -> None:
    with pytest.raises(CampaignLocked), store.lock():
        pass  # pragma: no cover
    assert store.locked                                               # outer hold intact


def test_every_write_requires_the_lock(tmp_path: Path) -> None:
    s = CampaignStore(tmp_path / "t", clock=_Clock())
    ck = Checkpoint(id="ck_1", ts="", campaign_id="cp_1", gate="before_hunt",
                    state="pending", item_ids=("wi_1",))
    dr = DroppedCandidate(id="dr_1", ts="", campaign_id="cp_1", candidate="x",
                          source="recon", reason="BAD_URL")
    for write in (lambda: s.put(_new_item(s), create=True), lambda: s.put_dropped(dr),
                  lambda: s.put_checkpoint(ck), lambda: s.save_meta(_meta())):
        with pytest.raises(RuntimeError):
            write()
    assert not s.campaign_path.exists() and not s.checkpoints_path.exists()
    assert not s.meta_path.exists()


# --- I15 + put discipline ---------------------------------------------------------

def test_i15_update_of_unknown_id_is_keyerror(store: CampaignStore) -> None:
    with pytest.raises(KeyError):
        store.put(_new_item(store))
    assert not store.campaign_path.exists()


def test_create_refuses_known_id_or_key(store: CampaignStore) -> None:
    a = store.put(_new_item(store, "k:a"), create=True)
    with pytest.raises(ValueError):
        store.put(replace(a, key="k:z"), create=True)                 # known id
    with pytest.raises(ValueError):
        store.put(_new_item(store, "k:a"), create=True)               # known key
    store.put(_new_item(store, "k:a", campaign="cp_2"), create=True)  # other campaign: ok
    with pytest.raises(ValueError):                                   # creation is src=None
        store.put(replace(_new_item(store, "k:c"), last=Transition(
            src="needs_human", dst="to_hunt", event="HUMAN_REQUEUE", reason="HUMAN_REQUEUE",
            actor="human", step=0)), create=True)


@pytest.mark.parametrize("field", ["key", "ref_id", "campaign_id", "family", "source"])
def test_update_cannot_change_identity(store: CampaignStore, field: str) -> None:
    a = store.put(_new_item(store), create=True)
    value = {"family": "cmdi"}.get(field, "changed")
    with pytest.raises(ValueError):
        store.put(replace(a, **{field: value}))  # type: ignore[arg-type]


def test_stale_update_is_refused(store: CampaignStore) -> None:
    a = store.put(_new_item(store), create=True)
    b = store.put(transition(a, "HUNT_POSITIVE", actor="engine", step=1,
                             finding=_draft()))
    assert b.status == "to_validate"
    with pytest.raises(ValueError):                                   # built from stale `a`
        store.put(transition(a, "HUNT_NEGATIVE", actor="engine", step=2, feedback="f"))
    store.put(replace(b, ts="", priority=0))                          # same-state update: ok


def _draft() -> object:
    from bughunter.memory import Evidence, Finding

    return Finding(id="fd_1", ts="", hypothesis_id="hy_1", title="t", severity="LOW",
                   cwe=[], wstg=[], repro_steps=[],
                   evidence=Evidence("raw/a", "raw/b", captured=True), validator=None,
                   status="draft")


# --- checkpoints ------------------------------------------------------------------

def test_checkpoints_fold_pending_then_decided(store: CampaignStore) -> None:
    ck = store.put_checkpoint(Checkpoint(id=store.new_id("ck"), ts="", campaign_id="cp_1",
                                         gate="before_hunt", state="pending",
                                         item_ids=("wi_a", "wi_b")))
    assert store.pending_checkpoint("cp_1") == ck
    with pytest.raises(ValueError):                                   # one pending at a time
        store.put_checkpoint(Checkpoint(id=store.new_id("ck"), ts="", campaign_id="cp_1",
                                        gate="after_recon", state="pending",
                                        item_ids=("wi_c",)))
    with pytest.raises(ValueError):                                   # item order is frozen
        store.put_checkpoint(replace(ck, ts="", item_ids=("wi_b", "wi_a")))
    decided = store.put_checkpoint(replace(ck, ts="", state="decided", approved_ids=("wi_a",),
                                           rejected_ids=("wi_b",), decided_ts="z"))
    assert store.pending_checkpoint("cp_1") is None
    assert store.checkpoints("cp_1") == [decided]
    with pytest.raises(ValueError):                                   # decided is final
        store.put_checkpoint(replace(decided, ts="", state="pending"))


def test_new_id_uses_the_memory_generator_shape(store: CampaignStore) -> None:
    ids = [store.new_id("wi") for _ in range(3)]
    assert all(i.startswith("wi_") and len(i) == 3 + 16 + 8 for i in ids)
    assert ids == sorted(ids)                                         # clock advances


# --- BLOCK 2: put(create=False) accepts only legal successors ---------------------------

def _stored(store: CampaignStore, status: str = "to_hunt") -> WorkItem:
    item = store.put(_new_item(store), create=True)
    if status == "to_validate":
        item = store.put(transition(item, "HUNT_POSITIVE", actor="engine", step=1,
                                    finding=_draft()))  # type: ignore[arg-type]
    return item


def test_stale_replay_of_a_step0_copy_is_refused(store: CampaignStore) -> None:
    a0 = store.put(_new_item(store), create=True)
    a1 = store.put(transition(a0, "HUNT_NEGATIVE", actor="engine", step=1, feedback="f1"))
    assert a1.attempts == 1
    with pytest.raises(ValueError):            # same src/edge, but attempts not prev + 1
        store.put(transition(a0, "HUNT_NEGATIVE", actor="engine", step=2, feedback="f2"))
    with pytest.raises(ValueError):            # feedback overwritten instead of appended
        store.put(replace(transition(a1, "HUNT_NEGATIVE", actor="engine", step=2,
                                     feedback="f2"), feedback=("f2",)))
    assert store.items("cp_1") == [a1]


@pytest.mark.parametrize("forge", [
    {"attempts": 1}, {"max_attempts": 5}, {"approved_by": "human"},
    {"finding_id": "fd_x"}, {"feedback": ("forged",)}, {"status": "to_validate"},
])
def test_same_state_forging_is_refused(store: CampaignStore, forge: dict[str, object]) -> None:
    a = store.put(_new_item(store), create=True)                  # approved_by="ck_1"
    with pytest.raises(ValueError):
        store.put(replace(a, ts="", **forge))  # type: ignore[arg-type]


def test_first_approval_only_once_and_valid(store: CampaignStore) -> None:
    a = store.put(_new_item(store, approved_by=None), create=True)
    with pytest.raises(ValueError):                               # not a valid approver
        store.put(replace(a, ts="", approved_by="root"))
    _decided(store, "ck_9", a.id)
    _decided(store, "ck_10", a.id)
    b = store.put(replace(a, ts="", approved_by="ck_9"))
    with pytest.raises(ValueError):                               # cannot be re-approved
        store.put(replace(b, ts="", approved_by="ck_10"))
    v = store.put(transition(b, "HUNT_POSITIVE", actor="engine", step=1,
                             finding=_draft()))  # type: ignore[arg-type]
    with pytest.raises(ValueError):                               # never withdrawn
        store.put(replace(v, ts="", approved_by=None))


def test_forged_human_confirmation_edge_is_refused(store: CampaignStore) -> None:
    v = _stored(store, "to_validate")
    forged = replace(v, ts="", status="confirmed", last=Transition(
        src="to_validate", dst="confirmed", event="VALIDATE_CONFIRMED",
        reason="VALIDATE_CONFIRMED", actor="human", step=5))
    with pytest.raises(ValueError):
        store.put(forged)


def test_exhaustion_must_match_attempts(store: CampaignStore) -> None:
    a = store.put(_new_item(store), create=True)                  # max_attempts=2
    early = replace(a, ts="", status="discarded", attempts=1, feedback=("f",),
                    last=Transition(src="to_hunt", dst="discarded", event="HUNT_NEGATIVE",
                                    reason="EXHAUSTED_NEGATIVE", actor="engine", step=1))
    with pytest.raises(ValueError):                               # exhausted too early
        store.put(early)
    b = store.put(transition(a, "HUNT_NEGATIVE", actor="engine", step=1, feedback="f"))
    late = replace(b, ts="", attempts=2, feedback=("f", "g"),
                   last=Transition(src="to_hunt", dst="to_hunt", event="HUNT_NEGATIVE",
                                   reason="HUNT_NEGATIVE", actor="engine", step=2))
    with pytest.raises(ValueError):                               # escaped exhaustion
        store.put(late)
    # Reason consistent with the attempt count, STATUS not: only the status check refuses.
    early_status = replace(early, last=replace(early.last, reason="HUNT_NEGATIVE"))  # type: ignore[type-var]
    with pytest.raises(ValueError):
        store.put(early_status)
    late_status = replace(late, last=replace(late.last, reason="EXHAUSTED_NEGATIVE"))  # type: ignore[type-var]
    with pytest.raises(ValueError):
        store.put(late_status)


def test_row_effects_are_enforced(store: CampaignStore) -> None:
    v = _stored(store, "to_validate")
    rejected = transition(v, "VALIDATE_REJECTED", actor="engine", step=2,
                          finding=replace(_draft(), status="retracted"),  # type: ignore[type-var]
                          feedback="f")
    with pytest.raises(ValueError):                               # row 7 clears finding_id
        store.put(replace(rejected, finding_id="fd_1"))
    with pytest.raises(ValueError):                               # step went backwards
        store.put(replace(rejected, last=replace(rejected.last, step=0)))  # type: ignore[type-var]
    with pytest.raises(ValueError):                               # priority is not a row effect
        store.put(replace(rejected, priority=3))
    store.put(rejected)


def test_requeue_must_reset_and_set_human(store: CampaignStore) -> None:
    a = store.put(_new_item(store), create=True)
    a = store.put(transition(a, "HUNT_UNPROBED", actor="engine", step=1, feedback="f"))
    stuck = store.put(transition(a, "HUNT_UNPROBED", actor="engine", step=2, feedback="g"))
    assert stuck.status == "needs_human"
    good = transition(stuck, "HUMAN_REQUEUE", actor="human", step=3)
    with pytest.raises(ValueError):
        store.put(replace(good, approved_by="ck_1"))
    with pytest.raises(ValueError):
        store.put(replace(good, attempts=2))
    assert store.put(good).approved_by == "human"


def test_legal_chain_is_accepted(store: CampaignStore) -> None:
    asset = WorkItem(id=store.new_id("wi"), ts="", campaign_id="cp_1", kind="asset",
                     key="app.example", ref_id="app.example", family=None,
                     status="to_recon", approved_by="scope", source="scope", max_attempts=3,
                     last=Transition(src=None, dst="to_recon", event="CREATED",
                                     reason="CREATED", actor="engine", step=0))
    asset = store.put(asset, create=True)
    asset = store.put(transition(asset, "RECON_FAILED", actor="engine", step=1,
                                 feedback="TimeoutError"))
    asset = store.put(transition(asset, "RECON_FAILED", actor="engine", step=2))
    asset = store.put(transition(asset, "RECON_DONE", actor="engine", step=3))
    assert (asset.status, asset.attempts, asset.feedback) == ("done", 2, ("TimeoutError",))


# --- model validation (BLOCK 4 + advisories) ------------------------------------------

@pytest.mark.parametrize("cfg", [
    {"max_attempts": 0}, {"max_attempts": -1}, {"max_attempts": 11},
    {"max_iterations": 0}, {"max_items": 0}, {"max_steps": -3},
    {"gates": frozenset({"after_recon", "bogus"})}, {"families": ("idor", "ssrf")},
])
def test_validate_config_rejects(cfg: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        validate_config(CampaignConfig(**cfg))  # type: ignore[arg-type]


def test_config_from_record_rejects_unknown_keys() -> None:
    with pytest.raises(ValueError):
        CampaignConfig.from_record(CampaignConfig().to_record() | {"enable_submit": True})


def test_save_meta_validates_the_config(store: CampaignStore) -> None:
    bad = replace(_meta(), config=CampaignConfig(enable_mutation=True, gates=frozenset()))
    with pytest.raises(ValueError):
        store.save_meta(bad)
    assert not store.meta_path.exists()


def _wi(**kw: object) -> WorkItem:
    base: dict[str, object] = {
        "id": "wi_1", "ts": "", "campaign_id": "cp_1", "kind": "asset", "key": "app.example",
        "ref_id": "app.example", "family": None, "status": "to_recon", "source": "scope",
    }
    base.update(kw)
    return WorkItem(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [
    {"ref_id": "other.example"},                                   # asset ref_id != key
    {"last": Transition(src=None, dst="done", event="CREATED", reason="CREATED",
                        actor="engine", step=0)},                  # last.dst != status
    {"approved_by": "root"}, {"approved_by": "ck_"},
    {"source": "config"}, {"source": ""}, {"source": "burp"},
    {"max_attempts": 11},
])
def test_workitem_rejects(bad: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        _wi(**bad)


@pytest.mark.parametrize("kw", [
    {"src": None, "event": "HUNT_NEGATIVE", "reason": "HUNT_NEGATIVE"},
    {"src": "to_hunt", "event": "CREATED", "reason": "CREATED"},
    {"src": "to_hunt", "event": "SUBMITTED", "reason": "SUBMITTED"},
    {"src": "to_hunt", "event": "HUNT_NEGATIVE", "reason": "SCOPE_REVOKED"},
    {"src": "to_hunt", "event": "WITHDRAWN", "reason": "WITHDRAWN"},
])
def test_transition_record_rejects(kw: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Transition(dst="to_hunt", actor="engine", step=0, **kw)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [
    {"state": "pending", "approved_ids": ("wi_a",)},
    {"state": "decided", "approved_ids": ("wi_a", "wi_b"), "rejected_ids": ("wi_b",),
     "decided_ts": "z"},                                             # overlap
    {"state": "decided", "approved_ids": ("wi_a", "wi_x"), "rejected_ids": ("wi_b",),
     "decided_ts": "z"},                                             # not a subset
    {"state": "decided", "approved_ids": ("wi_a",), "rejected_ids": ("wi_b",)},  # no ts
    {"state": "decided", "approved_ids": ("wi_a",), "decided_ts": "z"},  # wi_b undecided
    {"state": "pending", "item_ids": ("wi_a", "wi_a")},
])
def test_checkpoint_rejects(bad: dict[str, object]) -> None:
    base: dict[str, object] = {"id": "ck_1", "ts": "", "campaign_id": "cp_1",
                               "gate": "before_hunt", "item_ids": ("wi_a", "wi_b")}
    base.update(bad)
    with pytest.raises(ValueError):
        Checkpoint(**base)  # type: ignore[arg-type]


def test_put_dropped_dedupes_and_returns_the_existing_record(store: CampaignStore) -> None:
    rec = DroppedCandidate(id=store.new_id("dr"), ts="", campaign_id="cp_1",
                           candidate="https://other.example/", source="recon",
                           reason="OUT_OF_SCOPE")
    first = store.put_dropped(rec)
    again = store.put_dropped(replace(rec, id=store.new_id("dr"), detail="other"))
    assert again == first and store.dropped("cp_1") == [first]
    third = store.put_dropped(replace(rec, id=store.new_id("dr"), reason="EXCLUDED"))
    assert third != first and len(store.dropped("cp_1")) == 2


def test_first_approval_on_to_validate_is_accepted_once(store: CampaignStore) -> None:
    """PLAN amendment (after S1b-2): an imported draft (e.g. of a mutating vertical) gated
    at before_hunt is approved before its replay — a first approval on to_validate."""
    v = store.put(replace(_new_item(store, approved_by=None), status="to_validate",
                          finding_id="fd_1", last=Transition(
                              src=None, dst="to_validate", event="CREATED",
                              reason="CREATED", actor="engine", step=0)), create=True)
    with pytest.raises(ValueError):                               # not a valid approver
        store.put(replace(v, ts="", approved_by="root"))
    _decided(store, "ck_1", v.id)
    _decided(store, "ck_2", v.id)
    approved = store.put(with_approval(v, "ck_1"))
    assert (approved.status, approved.approved_by, approved.last) == ("to_validate", "ck_1",
                                                                      v.last)
    with pytest.raises(ValueError):                               # cannot be re-approved
        store.put(replace(approved, ts="", approved_by="ck_2"))
    with pytest.raises(ValueError):                               # nor withdrawn
        store.put(replace(approved, ts="", approved_by=None))


@pytest.mark.parametrize(("kind", "status"), [
    ("endpoint", "confirmed"), ("endpoint", "discarded"), ("endpoint", "needs_human"),
    ("asset", "done"), ("asset", "discarded"), ("asset", "needs_human"),
])
def test_first_approval_refused_outside_recon_hunt_validate(
    store: CampaignStore, kind: str, status: str
) -> None:
    key = f"https://{status}.example/" if kind == "asset" else f"idor:GET:/{status}:id"
    item = WorkItem(
        id=store.new_id("wi"), ts="", campaign_id="cp_1", kind=kind, key=key,  # type: ignore[arg-type]
        ref_id=key if kind == "asset" else "ep_1", family=None if kind == "asset" else "idor",
        status=status, approved_by=None,  # type: ignore[arg-type]
        finding_id="fd_1" if status == "confirmed" else None,
        source="recon" if kind == "asset" else "config",
        last=Transition(src=None, dst=status, event="CREATED", reason="CREATED",  # type: ignore[arg-type]
                        actor="engine", step=0))
    stored = store.put(item, create=True)
    _decided(store, "ck_1", stored.id)                    # even WITH a checkpoint: refused
    with pytest.raises(ValueError):
        store.put(replace(stored, ts="", approved_by="ck_1"))
    with pytest.raises(IllegalTransition):
        with_approval(stored, "ck_1")
    assert store.items("cp_1") == [stored]


def test_stale_replay_of_a_no_feedback_row_is_refused(store: CampaignStore) -> None:
    v0 = _stored(store, "to_validate")
    v1 = store.put(transition(v0, "VALIDATE_UNPROBED", actor="engine", step=2,
                              finding=_draft()))  # type: ignore[arg-type]
    with pytest.raises(ValueError):            # only attempts betray the stale copy here
        store.put(transition(v0, "VALIDATE_UNPROBED", actor="engine", step=3,
                             finding=_draft()))  # type: ignore[arg-type]
    assert store.items("cp_1") == [v1]


def test_edge_from_a_status_the_item_is_not_in_is_refused(store: CampaignStore) -> None:
    # stored: to_hunt WITH a finding_id, so only the source-status check can refuse
    a = store.put(replace(_new_item(store), finding_id="fd_1"), create=True)
    forged = replace(a, ts="", attempts=1, feedback=("f",), finding_id=None, last=Transition(
        src="to_validate", dst="to_hunt", event="VALIDATE_REJECTED",
        reason="VALIDATE_REJECTED", actor="engine", step=1))
    with pytest.raises(ValueError):            # legal edge + effects, wrong source status
        store.put(forged)


def test_store_refuses_an_approver_forged_past_the_model(store: CampaignStore) -> None:
    a = store.put(_new_item(store, approved_by=None), create=True)
    forged = replace(a, ts="")
    object.__setattr__(forged, "approved_by", "root")              # bypasses __post_init__
    with pytest.raises(ValueError):
        store.put(forged)


# --- BLOCK B + advisories ----------------------------------------------------------------

def test_decided_checkpoint_cannot_be_rewritten_as_decided(store: CampaignStore) -> None:
    ck = store.put_checkpoint(Checkpoint(id=store.new_id("ck"), ts="", campaign_id="cp_1",
                                         gate="before_hunt", state="pending",
                                         item_ids=("wi_a", "wi_b")))
    decided = store.put_checkpoint(replace(ck, ts="", state="decided", approved_ids=("wi_a",),
                                           rejected_ids=("wi_b",), decided_ts="z"))
    with pytest.raises(ValueError):
        store.put_checkpoint(replace(decided, ts="", approved_ids=("wi_b",),
                                     rejected_ids=("wi_a",)))
    assert store.checkpoints("cp_1") == [decided]


def test_transition_cannot_swap_the_finding(store: CampaignStore) -> None:
    v = _stored(store, "to_validate")
    t = transition(v, "VALIDATE_UNPROBED", actor="engine", step=2,
                   finding=_draft())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.put(replace(t, finding_id="fd_other"))


@pytest.mark.parametrize(("event", "kwargs"), [
    ("HUNT_NEGATIVE", {"feedback": "f"}), ("WITHDRAWN", {"reason": "SCOPE_REVOKED"}),
])
def test_transition_cannot_change_the_approval(
    store: CampaignStore, event: str, kwargs: dict[str, object]
) -> None:
    a = store.put(_new_item(store), create=True)
    t = transition(a, event, actor="engine", step=1, **kwargs)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.put(replace(t, approved_by="human"))


def test_hunt_positive_must_set_the_finding(store: CampaignStore) -> None:
    a = store.put(_new_item(store), create=True)
    t = transition(a, "HUNT_POSITIVE", actor="engine", step=1,
                   finding=_draft())  # type: ignore[arg-type]
    assert t.finding_id == "fd_1"
    with pytest.raises(ValueError):
        store.put(replace(t, finding_id=None))


def test_forged_dispatch_on_an_unapproved_item_is_refused(store: CampaignStore) -> None:
    a = store.put(_new_item(store, approved_by=None), create=True)
    forged = replace(a, ts="", status="to_validate", finding_id="fd_1", last=Transition(
        src="to_hunt", dst="to_validate", event="HUNT_POSITIVE", reason="HUNT_POSITIVE",
        actor="engine", step=1))
    with pytest.raises(ValueError):
        store.put(forged)


def test_confirmation_needs_a_current_finding(store: CampaignStore) -> None:
    v = store.put(replace(_new_item(store), status="to_validate", last=Transition(
        src=None, dst="to_validate", event="CREATED", reason="CREATED", actor="engine",
        step=0)), create=True)                                    # finding_id is None
    forged = replace(v, ts="", status="confirmed", last=Transition(
        src="to_validate", dst="confirmed", event="VALIDATE_CONFIRMED",
        reason="VALIDATE_CONFIRMED", actor="engine", step=1))
    with pytest.raises(ValueError):
        store.put(forged)


def test_non_exhausted_transition_reason_is_the_event(store: CampaignStore) -> None:
    a = store.put(_new_item(store), create=True)                  # max_attempts=2
    t = transition(a, "HUNT_NEGATIVE", actor="engine", step=1, feedback="f")
    assert t.status == "to_hunt" and t.last is not None
    with pytest.raises(ValueError):                               # cosmetic EXHAUSTED_*
        store.put(replace(t, last=replace(t.last, reason="EXHAUSTED_NEGATIVE")))
    w = transition(a, "HUMAN_DISCARD", actor="human", step=1)
    assert w.last is not None
    with pytest.raises(ValueError):
        store.put(replace(w, last=replace(w.last, reason="EXHAUSTED_NEGATIVE")))


# --- review hardening: a same-state approval IS a decided checkpoint ---------------------

@pytest.mark.parametrize("approver", ["scope", "import", "auto:no-gate", "human"])
def test_same_state_approval_must_be_a_checkpoint_id(store: CampaignStore, approver: str) -> None:
    a = store.put(_new_item(store, approved_by=None), create=True)
    with pytest.raises(ValueError):          # admission/requeue approvers never come this way
        store.put(replace(a, ts="", approved_by=approver))
    assert store.items("cp_1") == [a]


def test_same_state_approval_needs_a_decided_checkpoint_approving_the_item(
    store: CampaignStore,
) -> None:
    a = store.put(_new_item(store, approved_by=None), create=True)
    b = store.put(_new_item(store, "k:b", approved_by=None), create=True)
    with pytest.raises(ValueError, match="no decided checkpoint"):       # no checkpoint at all
        store.put(replace(a, ts="", approved_by="ck_1"))
    store.put_checkpoint(Checkpoint(id="ck_1", ts="", campaign_id="cp_1", gate="before_hunt",
                                    state="pending", item_ids=(a.id, b.id)))
    with pytest.raises(ValueError, match="no decided checkpoint"):       # still pending
        store.put(replace(a, ts="", approved_by="ck_1"))
    store.put_checkpoint(Checkpoint(id="ck_1", ts="", campaign_id="cp_1", gate="before_hunt",
                                    state="decided", item_ids=(a.id, b.id),
                                    approved_ids=(b.id,), rejected_ids=(a.id,),
                                    decided_ts="z"))
    with pytest.raises(ValueError, match="no decided checkpoint"):       # a was REJECTED
        store.put(replace(a, ts="", approved_by="ck_1"))
    _decided(store, "ck_other", a.id, campaign="cp_2")
    with pytest.raises(ValueError, match="no decided checkpoint"):       # other campaign
        store.put(replace(a, ts="", approved_by="ck_other"))
    assert store.put(replace(b, ts="", approved_by="ck_1")).approved_by == "ck_1"
    assert {i.id: i.approved_by for i in store.items("cp_1")} == {a.id: None, b.id: "ck_1"}


def test_check_successor_first_approval_is_a_ck_id_only() -> None:
    from bughunter.campaign.transitions import check_successor

    item = WorkItem(id="wi_1", ts="", campaign_id="cp_1", kind="endpoint", key="k",
                    ref_id="ep_1", family="idor", status="to_hunt", source="config",
                    last=Transition(src=None, dst="to_hunt", event="CREATED", reason="CREATED",
                                    actor="engine", step=0))
    check_successor(item, replace(item, approved_by="ck_1"))
    for approver in ("scope", "import", "auto:no-gate", "human"):
        with pytest.raises(ValueError):
            check_successor(item, replace(item, approved_by=approver))


def test_approved_by_is_never_rewritten_by_replace_outside_transitions() -> None:
    """Only transitions.py may ``replace(..., approved_by=...)``: elsewhere an approval is
    produced by with_approval / transition() (or set at creation by admission)."""
    import ast

    import bughunter

    root = Path(bughunter.__file__).parent
    offenders: set[str] = set()
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else (
                func.id if isinstance(func, ast.Name) else "")
            if name == "replace" and any(k.arg == "approved_by" or k.arg is None
                                         for k in node.keywords):
                offenders.add(rel)
    assert offenders <= {"campaign/transitions.py"}, offenders
    assert "campaign/transitions.py" in offenders            # the scan does see real uses


def test_torn_flag_comes_from_the_bytes_that_were_parsed(
    store: CampaignStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A writer finishing its append between two reads must not make the reader parse a
    torn line as if it were complete: one read decides both the records and the torn flag."""
    a = store.put(_new_item(store), create=True)
    whole = store.campaign_path.read_bytes()
    line = json.dumps(replace(a, id="wi_late", key="k:late").to_record(), sort_keys=True)
    torn, complete = whole + line[:20].encode(), whole + (line + "\n").encode()
    store.campaign_path.write_bytes(torn)
    real, reads = Path.read_bytes, [0]

    def racing(self: Path) -> bytes:
        if self == store.campaign_path:
            reads[0] += 1
            return torn if reads[0] == 1 else complete       # the append lands meanwhile
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", racing)
    assert store.items("cp_1") == [a]
