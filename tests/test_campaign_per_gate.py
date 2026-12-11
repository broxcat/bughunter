"""S4-8 — opt-in per-gate checkpoints (PLAN §S4.16.5 as re-read in v1.22.11, I84, D5).

* model: ``gating`` is FROZEN at ``campaign run``, OMITTED from ``to_record`` at its default
  ("campaign": ``campaign.json`` byte-identical), ALWAYS in ``full_record``; ``from_record``
  refuses a non-str (``TypeError``) and an unknown value (``ValueError``);
* store: ``per_gate`` => one pending checkpoint per (campaign, gate), another gate accepted;
  default => one per campaign (unchanged); ``pending_checkpoints`` sorted by id;
  ``pending_checkpoint`` refuses to pick one of several;
* engine: the PURE rules ``has_dispatchable`` / ``openable_gates`` / ``must_wait`` (exact,
  with the verticals' ``mutating``) against an independent oracle, and ``may_progress``
  (over-approximation, never below the exact rules); the engine runs approved items while a
  gate is pending, never dispatches a held item, never re-opens a pending gate, never opens
  ``before_report`` while anything is pending, ``must_wait`` => 10 with nothing written, and
  NO checkpoint is ever decided except by the test playing the human;
* CLI: ``--gating`` (run; hidden on resume), ``resume --gating`` drift => 2, ``--unattended``
  refuses it, ``campaign review`` without an id and several pendings => 2 (never a silent
  pick), ``campaign status`` (smallest id + ``pending_checkpoints`` only for per_gate),
  unattended step 3 (``may_progress``);
* runner: ``read_view`` (every pending, gating, dispatchable), ``fingerprint`` unchanged
  without ``per_gate``, eligibility (per_gate + dispatchable => launched; campaign + pending
  => never), one ``checkpoint_pending`` per pending, one review entry per pending.

Hermetic: scripted fake verticals / recon / model, ``httpx.MockTransport``, injected clocks,
sockets refused, placeholder hosts under ``*.example``.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import socket
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import httpx
import pytest

import bughunter.orchestrator.recon_pipeline as recon_pipeline
from _campaign_fakes import (
    ASSETS,
    HOST,
    Clock,
    FakeDeps,
    FakeRecon,
    FakeVertical,
    SpyGuard,
    World,
    add_draft,
)
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_USAGE,
    CampaignConfig,
    CampaignEnv,
    CampaignMeta,
    CampaignStore,
    Checkpoint,
    Gate,
    WorkItem,
    admit_asset,
    decide,
    new_campaign,
    open_checkpoint,
)
from bughunter.campaign.engine import (
    has_dispatchable,
    may_progress,
    must_wait,
    openable_gates,
)
from bughunter.campaign.model import GATINGS, validate_config
from bughunter.llm import CompletionResult
from bughunter.memory import Endpoint, Memory
from bughunter.runner import plan as plan_mod
from bughunter.runner import views as views_mod
from bughunter.runner.config import parse_runner_config
from bughunter.runner.plan import CampaignView, Snapshot, TargetState, on_exit, plan_tick
from bughunter.runner.supervisor import run_runner
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult

DISCOVERED = "https://app.shop.example/x/1"
ALL_GATES: frozenset[Gate] = frozenset({"after_recon", "before_hunt", "before_report"})
LOCK_FILE = ".campaign.lock"
PRE_S4_8_CONFIG_KEYS = {"gates", "max_attempts", "max_iterations", "max_items", "families",
                        "surface", "skip_recon", "retest", "enable_mutation", "enable_timing",
                        "enable_second_order", "max_steps"}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in an S4-8 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# --- helpers ---------------------------------------------------------------------------------

def per_gate(**kw: Any) -> CampaignConfig:
    return CampaignConfig(surface=False, gating="per_gate", **kw)


def make_world(root: Path, verticals: Sequence[Any], *, config_: CampaignConfig,
               target: str = "t", found: dict[str, list[str]] | None = None) -> World:
    """``_campaign_fakes.world`` with a chosen target name (state/<target>/)."""
    clock = Clock()
    target_dir = root / f"bughunter_{target}"
    store = CampaignStore(target_dir, clock=clock)
    memory = Memory(target_dir, clock=clock)
    log: list[tuple[str, str]] = []
    guard = SpyGuard(ASSETS, log)
    recon = FakeRecon(memory, dict(found or {}))
    scope = Scope(assets=[detect_scope_asset(a) for a in ASSETS], exclusions=[])

    def deps(phase: Any) -> Any:
        return FakeDeps(guard, str(phase), memory)

    env = CampaignEnv(scope=scope, guard=guard, memory=memory, store=store,
                      verticals=list(verticals), deps_for=cast(Any, deps), recon=recon,
                      report_dir=target_dir / "reports")
    with store.lock():
        new_campaign(store, target, config_, card_id="card-x")
    return World(env, store, memory, recon, guard, log)


def two_pending_world(root: Path, *, target: str = "t",
                      gating: str = "per_gate") -> tuple[World, FakeVertical]:
    """First run of a three-gate campaign whose scope recon discovers one asset and whose
    vertical seeds one lead: per_gate opens after_recon AND before_hunt in one idle."""
    v = FakeVertical("idor", hunts={"/a": ["positive"]})
    cfg = CampaignConfig(surface=False, gating=cast(Any, gating))
    w = make_world(root, [v], config_=cfg, target=target,
                   found={"shop.example": [DISCOVERED]})
    return w, v


def human_decides(w: World, ck_id: str, **kw: Any) -> Checkpoint:
    """The HUMAN decision (the test plays the human; nothing else ever decides)."""
    with w.store.lock():
        return decide(w.store, w.meta(), ck_id, **(kw or {"approve": "all"}))


def tree(root: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in [*dirnames, *filenames]:
            if name == LOCK_FILE:
                continue
            full = Path(dirpath, name)
            out[full.relative_to(root).as_posix()] = None if full.is_dir() else full.read_bytes()
    return out


def ck_lines(w: World) -> list[dict[str, Any]]:
    path = w.store.checkpoints_path
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def engine_run(w: World) -> Any:
    """One engine run; asserts the engine itself never wrote a DECIDED checkpoint."""
    before = len(ck_lines(w))
    result = w.run()
    assert all(rec["state"] == "pending" for rec in ck_lines(w)[before:])
    return result


def by_gate(w: World) -> dict[str, list[Checkpoint]]:
    out: dict[str, list[Checkpoint]] = {}
    for ck in w.store.checkpoints(w.meta().id):
        out.setdefault(ck.gate, []).append(ck)
    return out


# --- model -----------------------------------------------------------------------------------

def test_gating_literal_and_constants() -> None:
    assert GATINGS == ("campaign", "per_gate")
    assert CampaignConfig().gating == "campaign"
    from dataclasses import fields

    assert [f.name for f in fields(CampaignConfig)][-1] == "gating"     # added LAST


def test_default_to_record_omits_gating_full_record_always_has_it() -> None:
    default = CampaignConfig()
    assert set(default.to_record()) == PRE_S4_8_CONFIG_KEYS
    assert "gating" not in default.to_record()
    assert default.full_record() == {**default.to_record(), "gating": "campaign"}
    pg = CampaignConfig(gating="per_gate")
    assert pg.to_record()["gating"] == "per_gate"
    assert pg.full_record() == pg.to_record()
    assert list(pg.to_record())[-1] == "gating"


@pytest.mark.parametrize("cfg", [CampaignConfig(), CampaignConfig(gating="per_gate"),
                                 per_gate(gates=frozenset({"before_hunt"}), max_steps=3)])
def test_from_record_round_trips_both_records(cfg: CampaignConfig) -> None:
    assert CampaignConfig.from_record(cfg.to_record()) == cfg
    assert CampaignConfig.from_record(cfg.full_record()) == cfg


def test_from_record_absent_gating_is_campaign() -> None:
    assert CampaignConfig.from_record({}).gating == "campaign"
    assert CampaignConfig.from_record({"gating": "campaign"}) == CampaignConfig()


@pytest.mark.parametrize("bad", [1, True, None, ["per_gate"], {"per_gate": 1}, 0.0, b"per_gate"])
def test_from_record_non_str_gating_is_a_type_error(bad: object) -> None:
    with pytest.raises(TypeError, match="gating"):
        CampaignConfig.from_record({"gating": bad})


@pytest.mark.parametrize("bad", ["", "PER_GATE", "per-gate", "gate", "per_gate ", " campaign",
                                 "per_item", "campaign\x00", "pér_gate"])
def test_from_record_unknown_gating_is_a_value_error(bad: str) -> None:
    with pytest.raises(ValueError, match=r"unknown gating: .* \(one of campaign, per_gate\)"):
        CampaignConfig.from_record({"gating": bad})


def test_unknown_config_keys_are_still_refused() -> None:
    with pytest.raises(ValueError, match="unknown config key"):
        CampaignConfig.from_record({"gating_mode": "per_gate"})


def test_validate_config_refuses_a_hand_built_unknown_gating() -> None:
    with pytest.raises(ValueError, match="gating"):
        validate_config(CampaignConfig(gating=cast(Any, "per_item")))
    validate_config(CampaignConfig(gating="per_gate"))


def test_campaign_json_of_a_default_campaign_has_no_gating_key(tmp_path: Path) -> None:
    store = CampaignStore(tmp_path / "bughunter_t", clock=Clock())
    with store.lock():
        meta = new_campaign(store, "t", CampaignConfig(surface=False), card_id="c")
    raw = store.meta_path.read_bytes()
    assert b"gating" not in raw
    assert set(json.loads(raw)["config"]) == PRE_S4_8_CONFIG_KEYS
    assert store.load_meta() == meta and meta.config.gating == "campaign"


def test_campaign_json_of_a_per_gate_campaign_freezes_it(tmp_path: Path) -> None:
    store = CampaignStore(tmp_path / "bughunter_t", clock=Clock())
    with store.lock():
        meta = new_campaign(store, "t", per_gate(), card_id="c")
    assert json.loads(store.meta_path.read_bytes())["config"]["gating"] == "per_gate"
    loaded = store.load_meta()
    assert loaded is not None and loaded.config.gating == "per_gate"
    assert CampaignMeta.from_record(meta.to_record()) == meta


# --- store -----------------------------------------------------------------------------------

def _ck(store: CampaignStore, gate: Gate, items: tuple[str, ...] = ("wi_a",),
        campaign: str = "cp_1") -> Checkpoint:
    return Checkpoint(id=store.new_id("ck"), ts="", campaign_id=campaign, gate=gate,
                      state="pending", item_ids=items)


@pytest.fixture
def store(tmp_path: Path) -> Any:
    s = CampaignStore(tmp_path / "t", clock=Clock())
    with s.lock():
        yield s


@pytest.mark.parametrize("gate", ["after_recon", "before_hunt", "before_report"])
def test_per_gate_refuses_a_second_pending_of_the_same_gate(store: CampaignStore,
                                                            gate: Gate) -> None:
    first = store.put_checkpoint(_ck(store, gate), per_gate=True)
    before = store.checkpoints_path.read_bytes()
    with pytest.raises(ValueError, match="another checkpoint is already pending for this gate"):
        store.put_checkpoint(_ck(store, gate, ("wi_b",)), per_gate=True)
    assert store.checkpoints_path.read_bytes() == before            # nothing appended
    assert store.pending_checkpoints("cp_1") == [first]


def test_per_gate_accepts_a_pending_of_another_gate(store: CampaignStore) -> None:
    a = store.put_checkpoint(_ck(store, "after_recon"), per_gate=True)
    b = store.put_checkpoint(_ck(store, "before_hunt", ("wi_b",)), per_gate=True)
    c = store.put_checkpoint(_ck(store, "before_report", ("wi_c",)), per_gate=True)
    assert store.pending_checkpoints("cp_1") == sorted([a, b, c], key=lambda k: k.id)
    with pytest.raises(ValueError, match="several checkpoints are pending for this campaign; "
                                         "use pending_checkpoints"):
        store.pending_checkpoint("cp_1")


def test_per_gate_rule_is_per_campaign(store: CampaignStore) -> None:
    store.put_checkpoint(_ck(store, "before_hunt"), per_gate=True)
    other = store.put_checkpoint(_ck(store, "before_hunt", campaign="cp_2"), per_gate=True)
    assert store.pending_checkpoint("cp_2") == other


def test_per_gate_a_decided_checkpoint_frees_its_gate(store: CampaignStore) -> None:
    a = store.put_checkpoint(_ck(store, "before_hunt"), per_gate=True)
    store.put_checkpoint(_ck(store, "after_recon", ("wi_r",)), per_gate=True)
    store.put_checkpoint(replace(a, ts="", state="decided", approved_ids=a.item_ids,
                                 decided_ts="z"))                      # decided: no pending rule
    again = store.put_checkpoint(_ck(store, "before_hunt", ("wi_b",)), per_gate=True)
    assert again in store.pending_checkpoints("cp_1")
    assert len(store.pending_checkpoints("cp_1")) == 2


def test_per_gate_re_put_of_the_same_pending_is_not_a_second_one(store: CampaignStore) -> None:
    a = store.put_checkpoint(_ck(store, "before_hunt"), per_gate=True)
    store.put_checkpoint(replace(a, ts=""), per_gate=True)
    assert store.pending_checkpoints("cp_1") == [replace(a, ts=store.checkpoints("cp_1")[0].ts)]


@pytest.mark.parametrize("second", ["after_recon", "before_hunt", "before_report"])
def test_default_store_rule_is_one_pending_per_campaign(store: CampaignStore,
                                                        second: Gate) -> None:
    store.put_checkpoint(_ck(store, "before_hunt"))
    with pytest.raises(ValueError, match="already pending for this campaign"):
        store.put_checkpoint(_ck(store, second, ("wi_b",)))
    with pytest.raises(ValueError, match="already pending for this campaign"):
        store.put_checkpoint(_ck(store, second, ("wi_b",)), per_gate=False)


def test_pending_checkpoint_unchanged_for_zero_or_one(store: CampaignStore) -> None:
    assert store.pending_checkpoint("cp_1") is None and store.pending_checkpoints("cp_1") == []
    a = store.put_checkpoint(_ck(store, "after_recon"), per_gate=True)
    assert store.pending_checkpoint("cp_1") == a
    assert store.pending_checkpoints("cp_1") == [a]


def test_open_checkpoint_follows_the_frozen_gating(tmp_path: Path) -> None:
    for gating, opens_two in (("per_gate", True), ("campaign", False)):
        root = tmp_path / gating
        store = CampaignStore(root / "bughunter_t", clock=Clock())
        guard = SpyGuard(ASSETS, [])
        with store.lock():
            meta = new_campaign(store, "t", CampaignConfig(surface=False,
                                                           gating=cast(Any, gating)),
                                card_id="c")
            a = admit_asset(store, guard, meta, "https://app.shop.example/", source="recon",
                            approved_by=None).item
            b = admit_asset(store, guard, meta, "https://api.shop.example/", source="recon",
                            approved_by=None).item
            assert a is not None and b is not None
            open_checkpoint(store, meta, "after_recon", [a.id])
            rule = "for this gate" if opens_two else "for this campaign"  # per_gate= passed
            with pytest.raises(ValueError, match=f"already pending {rule}"):  # same gate: never
                open_checkpoint(store, meta, "after_recon", [b.id])
            ck = Checkpoint(id=store.new_id("ck"), ts="", campaign_id=meta.id,
                            gate="before_report", state="pending", item_ids=("wi_z",))
            if opens_two:
                store.put_checkpoint(ck, per_gate=True)
                assert len(store.pending_checkpoints(meta.id)) == 2
            else:
                with pytest.raises(ValueError, match="for this campaign"):
                    store.put_checkpoint(ck)


# --- engine: pure rules ----------------------------------------------------------------------

def wi(n: int, status: str, approved: str | None = None) -> WorkItem:
    if status in ("to_recon", "done") or status.startswith("asset:"):
        status = status.removeprefix("asset:")
        key = f"https://h{n}.shop.example/"
        return WorkItem(id=f"wi_{n:02d}", ts="", campaign_id="cp_x", kind="asset", key=key,
                        ref_id=key, family=None, status=cast(Any, status),
                        approved_by=approved, source="recon")
    return WorkItem(id=f"wi_{n:02d}", ts="", campaign_id="cp_x", kind="endpoint",
                    key=f"idor:GET:/p{n}:p", ref_id=f"ep_{n}", family="idor",
                    status=cast(Any, status), approved_by=approved, source="config",
                    priority=10 - n)


def pck(n: int, gate: Gate, *items: WorkItem) -> Checkpoint:
    return Checkpoint(id=f"ck_{n:02d}", ts="", campaign_id="cp_x", gate=gate, state="pending",
                      item_ids=tuple(i.id for i in items))


def never(_item: WorkItem) -> bool:
    return False


def always(_item: WorkItem) -> bool:
    return True


def oracle_dispatch(items: list[WorkItem], mutating: Callable[[WorkItem], bool]) -> bool:
    """§S1.9 4c, written independently: approved to_recon, to_validate (approved or not
    mutating), approved to_hunt."""
    for i in items:
        if i.status == "to_recon" and i.approved_by:
            return True
        if i.status == "to_validate" and (i.approved_by is not None or not mutating(i)):
            return True
        if i.status == "to_hunt" and i.approved_by:
            return True
    return False


def oracle_gates(items: list[WorkItem], pendings: Sequence[Checkpoint], gates: frozenset[Gate],
                 mutating: Callable[[WorkItem], bool]) -> tuple[Gate, ...]:
    held = {x for c in pendings for x in c.item_ids}
    pending_gates = {c.gate for c in pendings}
    recon = [i for i in items if i.status == "to_recon" and i.approved_by is None
             and i.id not in held]
    hunt = [i for i in items if i.approved_by is None and i.id not in held
            and (i.status == "to_hunt" or (i.status == "to_validate" and mutating(i)))]
    out: list[Gate] = []
    if "after_recon" in gates and "after_recon" not in pending_gates and recon:
        out.append("after_recon")
    if "before_hunt" in gates and "before_hunt" not in pending_gates and hunt:
        out.append("before_hunt")
    return tuple(out)


SPECS: list[tuple[str, str | None]] = [
    ("to_recon", None), ("to_recon", "scope"), ("asset:done", None),
    ("to_hunt", None), ("to_hunt", "ck_01"), ("to_validate", None), ("to_validate", "ck_01"),
    ("confirmed", "ck_01"), ("needs_human", None), ("discarded", None),
]


def _universe(
    reachable: Callable[[WorkItem], bool] | None = None,
) -> list[tuple[list[WorkItem], list[Checkpoint]]]:
    """Every pair of item specs, with every pending layout a checkpoint can hold (an
    unapproved to_recon held by after_recon, an unapproved to_hunt/to_validate held by
    before_hunt, a confirmed held by before_report). ``reachable`` (a vertical's frozen
    ``mutating``): only the layouts the ENGINE can open — it holds an unapproved
    ``to_validate`` in before_hunt only when its vertical is mutating (``idle``)."""
    out: list[tuple[list[WorkItem], list[Checkpoint]]] = []
    for (s1, a1), (s2, a2) in itertools.product(SPECS, repeat=2):
        items = [wi(1, s1, a1), wi(2, s2, a2)]
        holdable: list[tuple[Gate, WorkItem]] = []
        for item in items:
            if item.approved_by is None and item.status == "to_recon":
                holdable.append(("after_recon", item))
            elif item.approved_by is None and (item.status == "to_hunt" or (
                    item.status == "to_validate" and (reachable is None or reachable(item)))):
                holdable.append(("before_hunt", item))
            elif item.status == "confirmed":
                holdable.append(("before_report", item))
        for k in range(len(holdable) + 1):
            for chosen in itertools.combinations(holdable, k):
                groups: dict[Gate, list[WorkItem]] = {}
                for gate, item in chosen:
                    groups.setdefault(gate, []).append(item)
                cks = [pck(n, gate, *its) for n, (gate, its) in enumerate(sorted(groups.items()))]
                out.append((items, cks))
                if not cks:   # a pending of an unrelated gate, holding nothing waiting
                    out.append((items, [pck(9, "before_report", wi(9, "confirmed", "ck_09"))]))
    return out


UNIVERSE = _universe()


@pytest.mark.parametrize("mutating", [never, always], ids=["plain", "mutating"])
@pytest.mark.parametrize("gates", [ALL_GATES, frozenset({"before_hunt"}),
                                   frozenset({"after_recon"}), frozenset()],
                         ids=["all", "before_hunt", "after_recon", "none"])
def test_exact_rules_match_the_independent_oracle(
    mutating: Callable[[WorkItem], bool], gates: frozenset[Gate]
) -> None:
    assert len(UNIVERSE) > 150
    for items, pendings in UNIVERSE:
        dispatch = has_dispatchable(items, mutating=mutating)
        opened = openable_gates(items, pendings, gates, mutating=mutating)
        assert dispatch is oracle_dispatch(items, mutating), (items, pendings)
        assert opened == oracle_gates(items, pendings, gates, mutating), (items, pendings)
        assert "before_report" not in opened
        held = {x for c in pendings for x in c.item_ids}
        free = [i for i in items if i.id not in held]
        free_dispatch = has_dispatchable(items, mutating=mutating, pendings=pendings)
        assert free_dispatch is oracle_dispatch(free, mutating), (items, pendings)
        assert must_wait(items, pendings, gates, mutating=mutating) is (
            bool(pendings) and not free_dispatch and not opened)


@pytest.mark.parametrize("mutating", [never, always], ids=["plain", "mutating"])
def test_may_progress_never_under_approximates_the_engine(
    mutating: Callable[[WorkItem], bool]
) -> None:
    """hyp. 245: the runner/step-3 rule may launch for nothing, never block — over every
    layout a checkpoint can hold (held items are never dispatched, review N4), and over
    the layouts the engine itself opens."""
    cases = [*UNIVERSE, *_universe(mutating)]
    assert len(cases) > 250
    for (items, pendings), gates in itertools.product(
            cases, (ALL_GATES, frozenset({"before_hunt"}), frozenset())):
        if has_dispatchable(items, mutating=mutating, pendings=pendings) or openable_gates(
                items, pendings, gates, mutating=mutating):
            assert may_progress(items, pendings), (items, pendings, gates)


@pytest.mark.parametrize(("status", "approved", "expected"), [
    ("to_recon", None, True), ("to_recon", "scope", True), ("to_hunt", None, True),
    ("to_hunt", "ck_1", True), ("to_validate", None, True), ("to_validate", "ck_1", True),
    ("asset:done", None, False), ("confirmed", "ck_1", False), ("needs_human", None, False),
    ("discarded", None, False), ("asset:needs_human", None, False),
])
def test_may_progress_table(status: str, approved: str | None, expected: bool) -> None:
    item = wi(1, status, approved)
    assert may_progress([item], []) is expected
    assert may_progress([item], [pck(1, "before_hunt", item)]) is False      # held
    assert may_progress([item], [pck(1, "before_report", wi(5, "confirmed", "ck_05"))]) is expected


def test_may_progress_is_an_over_approximation_of_must_wait() -> None:
    """The accepted case: a free unapproved lead while before_hunt is already pending — the
    engine waits (10), the runner may launch once for nothing."""
    held, free = wi(1, "to_hunt"), wi(2, "to_hunt")
    pendings = [pck(1, "before_hunt", held)]
    assert must_wait([held, free], pendings, ALL_GATES, mutating=never)
    assert may_progress([held, free], pendings)


def test_has_dispatchable_follows_mutating() -> None:
    unapproved_replay = [wi(1, "to_validate")]
    assert has_dispatchable(unapproved_replay, mutating=never)
    assert not has_dispatchable(unapproved_replay, mutating=always)      # I19: needs approval
    assert has_dispatchable([wi(1, "to_validate", "ck_1")], mutating=always)
    assert openable_gates(unapproved_replay, [], ALL_GATES, mutating=always) == ("before_hunt",)
    assert openable_gates(unapproved_replay, [], ALL_GATES, mutating=never) == ()


def test_openable_gates_order_and_exclusions() -> None:
    recon, lead, done = wi(1, "to_recon"), wi(2, "to_hunt"), wi(3, "confirmed", "ck_x")
    items = [lead, recon, done]
    assert openable_gates(items, [], ALL_GATES, mutating=never) == ("after_recon", "before_hunt")
    assert openable_gates(items, [pck(1, "after_recon", recon)], ALL_GATES,
                          mutating=never) == ("before_hunt",)
    assert openable_gates(items, [pck(1, "before_hunt", lead)], ALL_GATES,
                          mutating=never) == ("after_recon",)
    # a pending of the SAME gate blocks it even if it holds other items (never re-opened)
    other = wi(4, "to_hunt")
    assert openable_gates([*items, other], [pck(1, "before_hunt", other)], ALL_GATES,
                          mutating=never) == ("after_recon",)
    # an item held by ANY pending is never re-gated
    assert openable_gates([lead], [pck(1, "before_report", lead)], ALL_GATES,
                          mutating=never) == ()
    assert openable_gates(items, [], frozenset({"before_report"}), mutating=never) == ()


# --- engine: runs --------------------------------------------------------------------------

def test_per_gate_opens_both_gates_in_one_idle(tmp_path: Path) -> None:
    w, v = two_pending_world(tmp_path)
    r = engine_run(w)
    pend = w.store.pending_checkpoints(w.meta().id)
    assert (r.exit_code, r.state) == (EXIT_CHECKPOINT, "paused")
    assert [c.gate for c in pend] == ["after_recon", "before_hunt"]
    assert r.pending_checkpoint == pend[0].id == min(c.id for c in pend)
    assert w.meta().last_exit == EXIT_CHECKPOINT and w.meta().state == "paused"
    assert v.hunt_calls == [] and w.recon.calls == ["shop.example", "*.shop.example"]
    with pytest.raises(ValueError, match="several checkpoints"):
        w.store.pending_checkpoint(w.meta().id)


def test_default_campaign_gating_opens_one_gate_only(tmp_path: Path) -> None:
    w, _ = two_pending_world(tmp_path, gating="campaign")
    r = engine_run(w)
    pend = w.store.pending_checkpoints(w.meta().id)
    assert r.exit_code == EXIT_CHECKPOINT and [c.gate for c in pend] == ["after_recon"]
    assert b"gating" not in w.store.meta_path.read_bytes()


def test_must_wait_is_10_with_nothing_written(tmp_path: Path) -> None:
    w, v = two_pending_world(tmp_path)
    first = engine_run(w)
    before, calls = tree(tmp_path / "t"), list(w.recon.calls)
    for _ in range(3):
        again = engine_run(w)
        assert (again.exit_code, again.state, again.pending_checkpoint) == (
            EXIT_CHECKPOINT, "paused", first.pending_checkpoint)
        assert again.iterations == first.iterations
    assert tree(tmp_path / "t") == before                        # byte for byte
    assert w.recon.calls == calls and v.hunt_calls == []


def test_approved_items_run_while_a_gate_is_pending(tmp_path: Path) -> None:
    w, v = two_pending_world(tmp_path)
    engine_run(w)
    recon_ck, hunt_ck = w.store.pending_checkpoints(w.meta().id)
    held_asset = recon_ck.item_ids[0]
    human_decides(w, hunt_ck.id)                                  # before_hunt only
    r = engine_run(w)
    assert [p for p, _ in v.hunt_calls] == ["/a"] and len(v.validate_calls) == 1
    assert w.item("idor:").status == "confirmed"
    # the held asset was never dispatched, its gate not re-opened, before_report never opened
    assert "https://app.shop.example/" not in w.recon.calls
    assert next(i for i in w.items() if i.id == held_asset).status == "to_recon"
    gates = by_gate(w)
    assert len(gates["after_recon"]) == 1 and "before_report" not in gates
    assert (r.exit_code, r.state, r.pending_checkpoint) == (EXIT_CHECKPOINT, "paused",
                                                            recon_ck.id)
    assert w.store.pending_checkpoints(w.meta().id) == [recon_ck]
    assert r.report_paths == () and not (tmp_path / "bughunter_t" / "reports").exists()

    human_decides(w, recon_ck.id)                                 # then after_recon
    r2 = engine_run(w)
    assert w.recon.calls[-1] == "https://app.shop.example/"
    (report_ck,) = w.store.pending_checkpoints(w.meta().id)
    assert report_ck.gate == "before_report" and r2.pending_checkpoint == report_ck.id
    human_decides(w, report_ck.id)
    r3 = engine_run(w)
    assert (r3.exit_code, r3.state) == (EXIT_DONE, "done") and len(r3.report_paths) == 2
    decided = [c for c in w.store.checkpoints(w.meta().id) if c.state == "decided"]
    assert sorted(c.id for c in decided) == sorted([hunt_ck.id, recon_ck.id, report_ck.id])


def test_a_pending_gate_is_not_reopened_new_items_wait_for_the_next_one(tmp_path: Path) -> None:
    w, v = two_pending_world(tmp_path)
    engine_run(w)
    recon_ck, hunt_ck = w.store.pending_checkpoints(w.meta().id)
    human_decides(w, recon_ck.id)                                 # after_recon only
    v.paths = ("/a", "/b")                                        # a new lead appears
    r = engine_run(w)
    assert w.recon.calls[-1] == "https://app.shop.example/"      # approved recon ran
    new = w.item(":/b:")
    assert new.status == "to_hunt" and new.approved_by is None
    assert len(by_gate(w)["before_hunt"]) == 1                    # NOT re-opened
    assert all(new.id not in c.item_ids for c in w.store.checkpoints(w.meta().id))
    assert r.exit_code == EXIT_CHECKPOINT and r.pending_checkpoint == hunt_ck.id
    assert v.hunt_calls == []                                     # nothing unapproved hunted

    human_decides(w, hunt_ck.id)
    r2 = engine_run(w)
    assert [p for p, _ in v.hunt_calls] == ["/a"]                 # /b still unapproved
    (again,) = w.store.pending_checkpoints(w.meta().id)
    assert again.gate == "before_hunt" and again.item_ids == (new.id,)
    assert r2.pending_checkpoint == again.id
    assert "before_report" not in by_gate(w)


def test_rejecting_a_gate_runs_nothing_from_it(tmp_path: Path) -> None:
    w, v = two_pending_world(tmp_path)
    engine_run(w)
    recon_ck, hunt_ck = w.store.pending_checkpoints(w.meta().id)
    human_decides(w, hunt_ck.id, reject="all")
    r = engine_run(w)                                             # must_wait: nothing to do
    assert v.hunt_calls == [] and r.pending_checkpoint == recon_ck.id
    assert w.item("idor:").status == "discarded"


# --- CLI -------------------------------------------------------------------------------------

TARGET = HOST
CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")


class _Brain:
    def __init__(self) -> None:
        self.calls = 0

    def complete(self, req: Any) -> CompletionResult:
        self.calls += 1
        return CompletionResult(
            text=json.dumps({"thought": "rank", "action": {"tool": "final",
                                                           "args": {"ranking": []}}}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None)


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


class _Katana:
    """Only ``katana``: crawling the apex finds one placeholder URL on another host."""

    def available(self, tool: str) -> bool:
        return tool == "katana"

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0, env: Mapping[str, str] | None = None,
            cwd: str | None = None) -> CommandResult:
        url = argv[argv.index("-u") + 1]
        out = DISCOVERED + "\n" if url == "https://shop.example/" else ""
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


@pytest.fixture
def cli_rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeVertical:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.chdir(tmp_path)
    v = FakeVertical("idor", hunts={"/a": ["positive"]})
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(404)

    transport = httpx.MockTransport(handle)
    brain = _Brain()
    monkeypatch.setattr(cli, "make_provider", lambda card: brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    monkeypatch.setattr(config, "build_guard", lambda scope, target, **_k: ScopeGuard(
        scope.assets, ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100)))
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", _Katana)
    monkeypatch.setattr(cli, "build_verticals", lambda accounts, **kw: [v])
    scope = config.scope_path(TARGET)
    scope.parent.mkdir(parents=True, exist_ok=True)
    scope.write_text(json.dumps({"assets": list(ASSETS), "exclusions": []}), encoding="utf-8")
    return v


def campaign(*args: str, model: bool = True) -> int:
    return cli.main([*(["--model", CARD] if model else []), "campaign", *args])


def cstore() -> CampaignStore:
    return CampaignStore(config.target_dir(TARGET))


def cmeta() -> CampaignMeta:
    meta = cstore().load_meta()
    assert meta is not None
    return meta


def state_files(*, skip_lock: bool = True) -> dict[str, bytes]:
    root = config.runner_state_root()
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and not (skip_lock and p.name == LOCK_FILE)}


def test_cli_run_default_writes_no_gating_per_gate_freezes_it(cli_rig: FakeVertical) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    raw = (config.target_dir(TARGET) / "campaign.json").read_bytes()
    assert b"gating" not in raw and set(json.loads(raw)["config"]) == PRE_S4_8_CONFIG_KEYS
    assert campaign("run", TARGET, "--new", "--skip-recon", "--no-surface",
                    "--gating", "per_gate") == EXIT_CHECKPOINT
    assert json.loads((config.target_dir(TARGET) / "campaign.json").read_bytes())[
        "config"]["gating"] == "per_gate"
    assert campaign("run", TARGET, "--new", "--skip-recon", "--no-surface",
                    "--gating", "campaign") == EXIT_CHECKPOINT
    assert b"gating" not in (config.target_dir(TARGET) / "campaign.json").read_bytes()


def test_cli_gating_choices_are_enforced(cli_rig: FakeVertical) -> None:
    with pytest.raises(SystemExit) as exc:
        campaign("run", TARGET, "--gating", "per_item")
    assert exc.value.code == 2
    assert not (config.target_dir(TARGET) / "campaign.json").exists()


@pytest.mark.parametrize(("frozen", "given", "code"), [
    ("campaign", "per_gate", EXIT_USAGE), ("per_gate", "campaign", EXIT_USAGE),
    ("campaign", "campaign", EXIT_CHECKPOINT), ("per_gate", "per_gate", EXIT_CHECKPOINT),
])
def test_cli_resume_gating_drift_is_refused(cli_rig: FakeVertical, frozen: str, given: str,
                                            code: int,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface",
                    "--gating", frozen) == EXIT_CHECKPOINT
    before = state_files()
    capsys.readouterr()
    assert campaign("resume", TARGET, "--gating", given) == code
    if code == EXIT_USAGE:
        assert state_files() == before
        err = capsys.readouterr().err
        assert f"--gating={given!r} (frozen: {frozen!r})" in err


def test_cli_unattended_refuses_the_gating_flag(cli_rig: FakeVertical,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    before = state_files(skip_lock=False)
    capsys.readouterr()
    assert campaign("resume", TARGET, "--unattended", "--gating", "campaign") == EXIT_USAGE
    assert "--gating" in capsys.readouterr().err
    assert state_files(skip_lock=False) == before


def test_cli_config_flags_end_with_gating() -> None:
    assert cli._CONFIG_FLAGS[-1] == "gating"
    assert cli._CONFIG_FLAGS[:-1] == (
        "gates", "max_attempts", "max_iterations", "max_items", "families", "surface",
        "skip_recon", "retest", "max_steps", "enable_mutation", "enable_timing",
        "enable_second_order")


def test_cli_help_shows_gating_on_run_hides_it_on_resume(
    capsys: pytest.CaptureFixture[str]
) -> None:
    for sub, shown in (("run", True), ("resume", False)):
        with pytest.raises(SystemExit):
            cli.main(["campaign", sub, "--help"])
        assert ("--gating" in capsys.readouterr().out) is shown


def _two_pending_cli(capsys: pytest.CaptureFixture[str]) -> list[Checkpoint]:
    assert campaign("run", TARGET, "--no-surface", "--gating", "per_gate") == EXIT_CHECKPOINT
    pend = cstore().pending_checkpoints(cmeta().id)
    assert [c.gate for c in pend] == ["after_recon", "before_hunt"]
    out = capsys.readouterr().out
    for ck in pend:                                               # one line per pending
        assert f"checkpoint {ck.id} ({ck.gate}, 1 item(s)) is pending" in out
    assert "campaign review shop.example <ck_id>" in out
    return pend


def test_cli_review_without_id_and_two_pendings_is_2(
    cli_rig: FakeVertical, capsys: pytest.CaptureFixture[str]
) -> None:
    pend = _two_pending_cli(capsys)
    before = state_files(skip_lock=False)
    for extra in ((), ("--json",)):
        assert campaign("review", TARGET, *extra, model=False) == EXIT_USAGE
        cap = capsys.readouterr()
        assert cap.out == ""                                      # nothing rendered
        assert (f"several checkpoints are pending ({pend[0].id}, {pend[1].id}): pass one — "
                f"bughunter campaign review {TARGET} <ck_id>") in cap.err
    for ck in pend:
        assert campaign("review", TARGET, ck.id, "--json", model=False) == EXIT_DONE
        assert json.loads(capsys.readouterr().out)["checkpoint"] == ck.id
    assert state_files(skip_lock=False) == before                 # read-only
    assert cstore().pending_checkpoints(cmeta().id) == pend       # nothing decided


def test_cli_review_without_id_and_one_pending_per_gate_is_unchanged(
    cli_rig: FakeVertical, capsys: pytest.CaptureFixture[str]
) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface",
                    "--gating", "per_gate") == EXIT_CHECKPOINT
    (ck,) = cstore().pending_checkpoints(cmeta().id)
    capsys.readouterr()
    assert campaign("review", TARGET, "--json", model=False) == EXIT_DONE
    assert json.loads(capsys.readouterr().out)["checkpoint"] == ck.id


def test_cli_status_lists_every_pending_for_per_gate(
    cli_rig: FakeVertical, capsys: pytest.CaptureFixture[str]
) -> None:
    pend = _two_pending_cli(capsys)
    assert campaign("status", TARGET, "--json", model=False) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert payload["pending_checkpoint"] == {"id": pend[0].id, "gate": "after_recon",
                                             "items": 1}
    assert payload["pending_checkpoints"] == [
        {"id": c.id, "gate": c.gate, "items": 1} for c in pend]
    assert payload["config"]["gating"] == "per_gate"
    assert campaign("status", TARGET, model=False) == EXIT_DONE
    lines = [x for x in capsys.readouterr().out.splitlines() if "pending checkpoint:" in x]
    assert lines == [f"  pending checkpoint: {c.id} ({c.gate}, 1 item(s)) — bughunter "
                     f"campaign review {TARGET} {c.id}" for c in pend]


def test_cli_status_of_a_default_campaign_has_no_pending_checkpoints_key(
    cli_rig: FakeVertical, capsys: pytest.CaptureFixture[str]
) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    capsys.readouterr()
    assert campaign("status", TARGET, "--json", model=False) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert "pending_checkpoints" not in payload and "gating" not in payload["config"]
    assert payload["pending_checkpoint"]["gate"] == "before_hunt"


def test_cli_per_gate_end_to_end_runs_approved_work_while_a_gate_waits(
    cli_rig: FakeVertical, capsys: pytest.CaptureFixture[str]
) -> None:
    v = cli_rig
    recon_ck, hunt_ck = _two_pending_cli(capsys)
    assert campaign("approve", TARGET, hunt_ck.id, "--all", model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT
    assert [p for p, _ in v.hunt_calls] == ["/a"]
    assert cstore().pending_checkpoints(cmeta().id) == [recon_ck]     # before_report waits
    assert campaign("approve", TARGET, recon_ck.id, "--all", model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT
    (report_ck,) = cstore().pending_checkpoints(cmeta().id)
    assert report_ck.gate == "before_report"
    assert campaign("approve", TARGET, report_ck.id, "--all", model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_DONE


# --- unattended step 3 -------------------------------------------------------------------------

@pytest.fixture
def urig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    from _unattended_rig import make_rig

    return make_rig(tmp_path, monkeypatch)


def test_unattended_per_gate_waits_when_nothing_may_progress(
    urig: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from _unattended_rig import RUN_FLAGS, changed, runner_files

    assert urig.run(*RUN_FLAGS, "--gating", "per_gate") == EXIT_CHECKPOINT
    (ck,) = urig.store().pending_checkpoints(urig.meta().id)
    before = urig.tree()
    capsys.readouterr()
    for _ in range(2):
        assert urig.unattended() == EXIT_CHECKPOINT
    assert changed(before, urig.tree()) <= {f"bughunter_{HOST}/{LOCK_FILE}"}
    assert runner_files(urig.state) == []                         # no journal, no meter
    out = capsys.readouterr().out
    assert f"checkpoint {ck.id} (before_hunt" in out and "waits for a human" in out
    assert urig.brain.requests == []
    assert urig.store().pending_checkpoints(urig.meta().id) == [ck]


def test_unattended_per_gate_resumes_when_work_is_outside_the_pending(urig: Any) -> None:
    from _unattended_rig import RUN_FLAGS

    assert urig.run(*RUN_FLAGS, "--gating", "per_gate") == EXIT_CHECKPOINT
    (ck,) = urig.store().pending_checkpoints(urig.meta().id)
    store, meta = urig.store(), urig.meta()
    guard = SpyGuard((HOST,), [])
    with store.lock():                                            # an approved scope asset
        adm = admit_asset(store, guard, meta, HOST, source="scope", approved_by="scope")
    assert adm.item is not None
    cards = urig.tdir / "campaign_cards.jsonl"
    n_cards = len(cards.read_text(encoding="utf-8").splitlines())
    assert urig.unattended() == EXIT_CHECKPOINT                   # ran, then paused again
    assert len(cards.read_text(encoding="utf-8").splitlines()) == n_cards + 1
    assert urig.meta().iterations == meta.iterations + 1          # the recon was dispatched
    after = urig.store().checkpoints(urig.meta().id)
    assert [c for c in after if c.state == "decided"] == []       # never decided
    assert urig.store().pending_checkpoints(urig.meta().id) == [ck]


def test_unattended_campaign_gating_with_free_work_still_waits(urig: Any) -> None:
    from _unattended_rig import RUN_FLAGS

    assert urig.run(*RUN_FLAGS) == EXIT_CHECKPOINT
    store, meta = urig.store(), urig.meta()
    with store.lock():
        admit_asset(store, SpyGuard((HOST,), []), meta, HOST, source="scope",
                    approved_by="scope")
    before = urig.tree()
    assert urig.unattended() == EXIT_CHECKPOINT
    assert set(urig.tree()) == set(before) and urig.meta().iterations == meta.iterations


# --- runner ------------------------------------------------------------------------------------

def _old_fingerprint(iterations: int, counts: dict[str, int],
                     pending: tuple[str, str, int] | None, decided: int, cap: int) -> str:
    doc = json.dumps([iterations, sorted(counts.items()), list(pending) if pending else None,
                      decided, cap], sort_keys=True)
    return hashlib.sha256(doc.encode("utf-8")).hexdigest()[:32]


def test_fingerprint_is_unchanged_without_per_gate() -> None:
    p1, p2 = ("ck_1", "after_recon", 1), ("ck_2", "before_hunt", 2)
    counts = {"to_hunt": 2, "to_recon": 1}
    old = _old_fingerprint(4, counts, p1, 3, 200)
    assert views_mod.fingerprint(4, counts, p1, 3, 200) == old
    assert views_mod.fingerprint(4, counts, p1, 3, 200, pendings=(p1, p2)) == old
    new = views_mod.fingerprint(4, counts, p1, 3, 200, per_gate=True, pendings=(p1, p2))
    doc = json.dumps([4, sorted(counts.items()), list(p1), 3, 200, [list(p1), list(p2)]],
                     sort_keys=True)
    assert new == hashlib.sha256(doc.encode("utf-8")).hexdigest()[:32] != old
    assert new != views_mod.fingerprint(4, counts, p1, 3, 200, per_gate=True, pendings=(p1,))


def test_read_view_fills_every_pending_gating_and_dispatchable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    w, _ = two_pending_world(tmp_path, target=HOST)
    engine_run(w)
    recon_ck, hunt_ck = w.store.pending_checkpoints(w.meta().id)
    before = tree(tmp_path)
    view = views_mod.read_view(HOST)
    assert views_mod.pending_checkpoints(HOST) == [recon_ck, hunt_ck]
    assert tree(tmp_path) == before                               # read-only
    assert view.readable and view.gating == "per_gate"
    assert view.pendings == ((recon_ck.id, "after_recon", 1), (hunt_ck.id, "before_hunt", 1))
    assert view.pending == view.pendings[0]
    assert view.dispatchable is False                             # every free item is held
    human_decides(w, hunt_ck.id)
    view2 = views_mod.read_view(HOST)
    assert view2.dispatchable is True and view2.pendings == (view.pendings[0],)
    assert view2.fingerprint != view.fingerprint
    assert views_mod.pending_checkpoints("nothing.example") == []
    assert not (tmp_path / "nothing.example").exists()


def test_read_view_of_a_default_campaign_keeps_the_old_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    w, _ = two_pending_world(tmp_path, target=HOST, gating="campaign")
    engine_run(w)
    (ck,) = w.store.pending_checkpoints(w.meta().id)
    view = views_mod.read_view(HOST)
    counts: dict[str, int] = {}
    for item in w.items():
        counts[item.status] = counts.get(item.status, 0) + 1
    meta = w.meta()
    assert view.gating == "campaign" and view.pendings == ((ck.id, "after_recon", 1),)
    assert view.fingerprint == _old_fingerprint(meta.iterations, counts,
                                                (ck.id, "after_recon", 1), 0,
                                                meta.config.max_iterations)
    assert view.dispatchable is True                              # a free unapproved lead


NOW = 1_700_000_000.0


def rcfg() -> Any:
    return parse_runner_config({
        "version": 1, "runner_label": "r", "dispatch_reserve": 6, "recon_reserve": 30,
        "targets": [{"target": "a.example", "model": "c.yaml"}]}, source=Path("/etc/r.yaml"))


def rview(**over: Any) -> CampaignView:
    base = CampaignView(target="a.example", campaign_id="cp_1", state="paused", last_exit=10,
                        iterations=3, max_iterations=200, gates=ALL_GATES, pending=None,
                        needs_human=0, confirmed=0, readable=True, fingerprint="fp-2")
    return replace(base, **over)


def rsnap(view: CampaignView, st: TargetState | None = None) -> Snapshot:
    return Snapshot(now=NOW, views={"a.example": view},
                    targets={"a.example": st or TargetState()}, running=frozenset(),
                    kill=None, halted=None, stop=False, headroom={"a.example": 1200},
                    in_window={"a.example": True}, budget_ok=True)


P1, P2 = ("ck_1", "after_recon", 1), ("ck_2", "before_hunt", 2)


@pytest.mark.parametrize(("over", "spawned"), [
    ({"gating": "per_gate", "pending": P1, "pendings": (P1, P2), "dispatchable": True}, True),
    ({"gating": "per_gate", "pending": P1, "pendings": (P1,), "dispatchable": True}, True),
    ({"gating": "per_gate", "pending": P1, "pendings": (P1, P2), "dispatchable": False}, False),
    ({"gating": "campaign", "pending": P1, "pendings": (P1,), "dispatchable": True}, False),
    ({"gating": "campaign", "pending": P1, "pendings": (P1,), "dispatchable": False}, False),
    ({"gating": "per_gate", "pending": None, "dispatchable": False}, True),
    ({"gating": "campaign", "pending": None, "dispatchable": False}, True),
], ids=["pg-two-dispatchable", "pg-one-dispatchable", "pg-no-work", "campaign-work",
        "campaign-no-work", "pg-no-pending", "campaign-no-pending"])
def test_runner_eligibility(over: dict[str, Any], spawned: bool) -> None:
    plan = plan_tick(rcfg(), rsnap(rview(**over)))
    assert (plan.spawn == ("a.example",)) is spawned


def test_runner_per_gate_still_honours_every_other_rule() -> None:
    v = rview(gating="per_gate", pending=P1, pendings=(P1, P2), dispatchable=True)
    for st in (TargetState(suspended="errors"), TargetState(next_eligible_ts=NOW + 1),
               TargetState(last_exit=10, wait_fingerprint="fp-2")):
        assert plan_tick(rcfg(), rsnap(v, st)).spawn == ()
    assert plan_tick(rcfg(), rsnap(replace(v, gates=frozenset({"before_hunt"})))).spawn == ()


def test_runner_emits_one_checkpoint_pending_per_pending() -> None:
    v = rview(gating="per_gate", pending=P1, pendings=(P1, P2), dispatchable=False)
    plan = plan_tick(rcfg(), rsnap(v))
    events = [e for e in plan.events if e.event == "checkpoint_pending"]
    assert [(e.checkpoint_id, e.gate, e.counts, e.dedup) for e in events] == [
        ("ck_1", "after_recon", {"items": 1}, "ck:ck_1"),
        ("ck_2", "before_hunt", {"items": 2}, "ck:ck_2")]
    _, evs = on_exit(rcfg(), "a.example", 10, v, TargetState(), NOW)
    assert [e.dedup for e in evs] == ["ck:ck_1", "ck:ck_2"]
    # the default single pending: one event, exactly as before
    one = rview(pending=P1)
    assert [e.dedup for e in plan_mod._pending_event("a.example", one, NOW)] == ["ck:ck_1"]
    assert plan_mod._pending_event("a.example", rview(), NOW) == ()


def test_review_queue_has_one_entry_per_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    w, _ = two_pending_world(tmp_path, target=HOST)
    engine_run(w)
    pend = w.store.pending_checkpoints(w.meta().id)
    cfg = parse_runner_config({"version": 1, "runner_label": "r",
                               "targets": [{"target": HOST, "alias": "t1", "model": "c.yaml"}]},
                              source=Path("/etc/r.yaml"))
    now = 1_800_000_000.0                                         # after every stamp
    entries = [e for e in views_mod.review_queue(cfg, {}, now) if e.kind == "checkpoint"]
    assert [(e.checkpoint_id, e.gate, e.items) for e in entries] == [
        (c.id, c.gate, 1) for c in pend]
    assert all(e.age_s is not None and e.age_s >= 0 for e in entries)
    for e, c in zip(entries, pend, strict=True):
        assert e.commands[0] == f"bughunter campaign review {HOST} {c.id}"   # id needed
        assert e.commands[2] == f"bughunter campaign reject {HOST} {c.id}"
    human_decides(w, pend[1].id)                                  # one pending left
    (single,) = [e for e in views_mod.review_queue(cfg, {}, now) if e.kind == "checkpoint"]
    assert single.checkpoint_id == pend[0].id
    assert single.commands[0] == f"bughunter campaign review {HOST}"   # unchanged


def test_review_queue_single_pending_of_a_default_campaign_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    w, _ = two_pending_world(tmp_path, target=HOST, gating="campaign")
    engine_run(w)
    (ck,) = w.store.pending_checkpoints(w.meta().id)
    cfg = parse_runner_config({"version": 1, "runner_label": "r",
                               "targets": [{"target": HOST, "alias": "t1", "model": "c.yaml"}]},
                              source=Path("/etc/r.yaml"))
    (entry,) = [e for e in views_mod.review_queue(cfg, {}, 1_800_000_000.0)
                if e.kind == "checkpoint"]
    assert entry.commands == (
        f"bughunter campaign review {HOST}",
        f"bughunter campaign approve {HOST} {ck.id} --all | --only #1[,#2…] | --reject #n[,…]",
        f"bughunter campaign reject {HOST} {ck.id}")


def test_runner_launches_a_per_gate_campaign_with_work_never_a_campaign_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from _runner_rig import make_rig, no_popen

    no_popen(monkeypatch)
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (0.0, 10, {}))
    for target, gating in (("a.example", "per_gate"), ("b.example", "campaign")):
        tdir = rig.state / f"bughunter_{target}"
        tdir.mkdir(parents=True)
        (tdir / "scope.json").write_text(json.dumps({"assets": [target], "exclusions": []}),
                                         encoding="utf-8")
        w, _ = two_pending_world(rig.state, target=target, gating=gating)
        engine_run(w)
        if gating == "per_gate":
            (_, hunt_ck) = w.store.pending_checkpoints(w.meta().id)
            human_decides(w, hunt_ck.id)          # the human acted on ONE gate
    cks = {t: (rig.state / f"bughunter_{t}" / "checkpoints.jsonl").read_bytes()
           for t in ("a.example", "b.example")}
    views = {t: views_mod.read_view(t) for t in ("a.example", "b.example")}
    assert views["a.example"].pending is not None and views["a.example"].dispatchable
    assert views["b.example"].pending is not None and views["b.example"].dispatchable
    cfg = rig.config(["a.example", "b.example"], max_concurrent_campaigns=2)
    assert run_runner(cfg, rig.deps(), once=True) == 0
    assert rig.spawner.launches("a.example") == 1
    assert rig.spawner.launches("b.example") == 0
    for t, raw in cks.items():                                    # never decided by the runner
        assert (rig.state / f"bughunter_{t}" / "checkpoints.jsonl").read_bytes() == raw


# --- v1.22.13: a human decision on ONE gate is never consumed by the « first seen » block ------

def test_plan_tick_after_exit_10_and_a_human_decision_on_one_gate_spawns() -> None:
    cfg = rcfg()
    v1 = rview(gating="per_gate", pending=P1, pendings=(P1, P2), dispatchable=False,
               fingerprint="F1")
    st, evs = on_exit(cfg, "a.example", 10, v1, TargetState(), NOW)
    assert st.wait_fingerprint == "F1" and [e.dedup for e in evs] == ["ck:ck_1", "ck:ck_2"]
    assert plan_tick(cfg, rsnap(v1, st)).spawn == ()               # no human action yet
    v2 = replace(v1, fingerprint="F2", pendings=(P1,), dispatchable=True)   # ck_2 approved
    plan = plan_tick(cfg, rsnap(v2, st))
    assert plan.spawn == ("a.example",)
    assert plan.targets["a.example"].wait_fingerprint == "F1"      # the action not consumed
    assert [e for e in plan.events if e.event == "checkpoint_pending"] == []
    # the child exits 10 (nothing changed): reported by on_exit, then no relaunch
    st3, evs3 = on_exit(cfg, "a.example", 10, v2, plan.targets["a.example"], NOW + 1)
    assert [e.dedup for e in evs3] == ["ck:ck_1"]
    again = plan_tick(cfg, replace(rsnap(v2, st3), now=NOW + 2))
    assert again.spawn == ()
    # a per_gate view WITHOUT work outside its pendings is still remembered and reported
    v4 = replace(v2, fingerprint="F4", dispatchable=False)
    seen = plan_tick(cfg, rsnap(v4, st3))
    assert seen.spawn == () and seen.targets["a.example"].wait_fingerprint == "F4"
    assert [e.dedup for e in seen.events] == ["ck:ck_1"]


def test_runner_resumes_a_per_gate_campaign_after_a_human_decides_one_of_two_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Persisted runner state: the child exited 10 with two pending checkpoints; the human
    approves before_hunt (work outside after_recon) => the next tick launches ONCE; a second
    tick without a human action does not relaunch; nothing is ever decided by the runner."""
    from _runner_rig import make_rig, no_popen
    from bughunter.runner.state import RunnerState, load_runner_state, save_runner_state

    no_popen(monkeypatch)
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (0.0, 10, {}))
    target = "a.example"
    tdir = rig.state / f"bughunter_{target}"
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [target], "exclusions": []}),
                                     encoding="utf-8")
    w, _ = two_pending_world(rig.state, target=target)
    engine_run(w)
    recon_ck, hunt_ck = w.store.pending_checkpoints(w.meta().id)
    cfg = rig.config([target])
    view = views_mod.read_view(target)
    assert view.pendings and not view.dispatchable
    st, _ = on_exit(cfg, target, 10, view, TargetState(), rig.clock.now)
    save_runner_state(rig.state, RunnerState(targets={target: st}))   # exit 10 persisted

    assert run_runner(cfg, rig.deps(), once=True) == 0
    assert rig.spawner.launches(target) == 0                        # nothing new
    human_decides(w, hunt_ck.id)                                    # the human acts
    assert run_runner(cfg, rig.deps(), once=True) == 0
    assert rig.spawner.launches(target) == 1                        # resumed once
    persisted = load_runner_state(rig.state)
    assert persisted is not None and persisted.targets[target].last_exit == 10
    ck_bytes = w.store.checkpoints_path.read_bytes()
    for _ in range(2):                                              # no human action
        assert run_runner(cfg, rig.deps(), once=True) == 0
    assert rig.spawner.launches(target) == 1
    assert w.store.checkpoints_path.read_bytes() == ck_bytes        # never decided
    assert w.store.pending_checkpoints(w.meta().id) == [recon_ck]
    assert f"ck:{recon_ck.id}" in (load_runner_state(rig.state) or RunnerState()).notified


# --- review fixes (B1, B2, N1, N2, N4) ------------------------------------------------------

def _count_save_meta(monkeypatch: pytest.MonkeyPatch, w: World) -> list[CampaignMeta]:
    calls: list[CampaignMeta] = []
    real = w.store.save_meta

    def spy(meta: CampaignMeta) -> None:
        calls.append(meta)
        real(meta)

    monkeypatch.setattr(w.store, "save_meta", spy)
    return calls


def test_must_wait_writes_nothing_even_when_the_loop_would(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B1: a new lead would be SEEDED if the loop ran; must_wait returns 10 before any write
    (zero save_meta, identical tree)."""
    w, v = two_pending_world(tmp_path)
    engine_run(w)
    recon_ck, hunt_ck = w.store.pending_checkpoints(w.meta().id)
    human_decides(w, recon_ck.id, reject="all")
    first = engine_run(w)                              # before_hunt pending, nothing free
    assert first.exit_code == EXIT_CHECKPOINT and first.pending_checkpoint == hunt_ck.id
    calls = _count_save_meta(monkeypatch, w)
    v.paths = ("/a", "/b")                             # the loop would admit a new lead
    before, n_items = tree(tmp_path / "t"), len(w.items())
    again = engine_run(w)
    assert (again.exit_code, again.state, again.pending_checkpoint) == (
        EXIT_CHECKPOINT, "paused", hunt_ck.id)
    assert calls == []
    assert tree(tmp_path / "t") == before and len(w.items()) == n_items
    assert v.hunt_calls == [] and v.validate_calls == []


def _held_replay_world(root: Path, *, discovered: bool) -> tuple[World, FakeVertical]:
    """A per_gate campaign whose lead starts as a MUTATING replay (``to_validate``, imported
    draft): its before_hunt checkpoint holds it unapproved."""
    v = FakeVertical("idor", mutating=True)
    w = make_world(root, [v], config_=per_gate(),
                   found={"shop.example": [DISCOVERED]} if discovered else None)
    ep = w.memory.add_endpoint(Endpoint(
        id=w.memory.new_id("ep"), ts="", method="GET", url=f"https://{HOST}/a", host=HOST,
        path="/a", params=[{"name": "p", "in": "query"}], auth=True, source="fake:idor",
        tested_for=["idor"]))
    add_draft(w.memory, ep.id, "idor")
    first = engine_run(w)
    replay = w.item("idor:")
    assert first.exit_code == EXIT_CHECKPOINT
    assert replay.status == "to_validate" and replay.approved_by is None
    hunt = by_gate(w)["before_hunt"]
    assert len(hunt) == 1 and hunt[0].item_ids == (replay.id,)
    return w, v


def test_a_held_replay_is_never_dispatched_when_mutating_flips_must_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N4 (must_wait): the held to_validate stays held even if its vertical is no longer
    mutating: nothing free => 10, nothing written, no validate."""
    w, v = _held_replay_world(tmp_path, discovered=False)
    v.mutating = False
    calls = _count_save_meta(monkeypatch, w)
    before = tree(tmp_path / "t")
    r = engine_run(w)
    assert r.exit_code == EXIT_CHECKPOINT and v.validate_calls == []
    assert calls == [] and tree(tmp_path / "t") == before


def test_a_held_replay_is_never_selected_when_mutating_flips_loop(tmp_path: Path) -> None:
    """N4 (selection): the engine runs (an approved recon) but never selects the held
    replay; it stays held, unapproved, and the run pauses on its checkpoint."""
    w, v = _held_replay_world(tmp_path, discovered=True)
    recon_ck, hunt_ck = w.store.pending_checkpoints(w.meta().id)
    assert recon_ck.gate == "after_recon"
    human_decides(w, recon_ck.id)
    v.mutating = False
    r = engine_run(w)
    assert w.recon.calls[-1] == "https://app.shop.example/"      # the free work ran
    assert v.validate_calls == []                                 # the held replay did not
    replay = w.item("idor:")
    assert replay.status == "to_validate" and replay.approved_by is None
    assert (r.exit_code, r.pending_checkpoint) == (EXIT_CHECKPOINT, hunt_ck.id)


def test_has_dispatchable_excludes_held_items() -> None:
    replay = wi(1, "to_validate")
    assert has_dispatchable([replay], mutating=never)
    assert not has_dispatchable([replay], mutating=never,
                                pendings=[pck(1, "before_hunt", replay)])
    assert must_wait([replay], [pck(1, "before_hunt", replay)], ALL_GATES, mutating=never)


def test_cli_status_with_one_pending_per_gate_names_no_id(
    cli_rig: FakeVertical, capsys: pytest.CaptureFixture[str]
) -> None:
    """N1: the id is appended to the review hint only when several are pending."""
    assert campaign("run", TARGET, "--skip-recon", "--no-surface",
                    "--gating", "per_gate") == EXIT_CHECKPOINT
    (ck,) = cstore().pending_checkpoints(cmeta().id)
    capsys.readouterr()
    assert campaign("status", TARGET, model=False) == EXIT_DONE
    lines = [x for x in capsys.readouterr().out.splitlines() if "pending checkpoint:" in x]
    assert lines == [f"  pending checkpoint: {ck.id} (before_hunt, 1 item(s)) — bughunter "
                     f"campaign review {TARGET}"]


def test_unattended_hint_names_the_id_only_with_several_pendings(
    urig: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """N2: unattended step 3 with several pending checkpoints hints `review <t> <ck_id>`;
    a single pending keeps the historic hint."""
    from _unattended_rig import RUN_FLAGS, changed

    assert urig.run(*RUN_FLAGS, "--gating", "per_gate") == EXIT_CHECKPOINT
    capsys.readouterr()
    assert urig.unattended() == EXIT_CHECKPOINT
    out = capsys.readouterr().out
    assert f"  next: bughunter campaign review {HOST}\n" in out and "<ck_id>" not in out
    store, meta = urig.store(), urig.meta()
    with store.lock():                                 # a second gate, the human's queue
        adm = admit_asset(store, SpyGuard((HOST,), []), meta, f"https://{HOST}/",
                          source="recon", approved_by=None)
        assert adm.item is not None
        open_checkpoint(store, meta, "after_recon", [adm.item.id])
    pend = urig.store().pending_checkpoints(meta.id)
    assert len(pend) == 2
    before = urig.tree()
    assert urig.unattended() == EXIT_CHECKPOINT
    out = capsys.readouterr().out
    assert f"checkpoint {pend[0].id} ({pend[0].gate}" in out
    assert f"  next: bughunter campaign review {HOST} <ck_id>\n" in out
    assert changed(before, urig.tree()) <= {f"bughunter_{HOST}/{LOCK_FILE}"}


def test_cli_withdrawn_held_item_approve_is_2_reject_continues(
    cli_rig: FakeVertical, capsys: pytest.CaptureFixture[str]
) -> None:
    """The accepted edge case (runbook §6): the engine withdraws an item a pending
    checkpoint holds; approving it is 2 with nothing decided; rejecting it continues."""
    recon_ck, hunt_ck = _two_pending_cli(capsys)
    config.scope_path(TARGET).write_text(json.dumps({"assets": [HOST], "exclusions": []}),
                                         encoding="utf-8")       # the wildcard is revoked
    assert campaign("approve", TARGET, hunt_ck.id, "--all", model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT
    held = next(i for i in cstore().items(cmeta().id) if i.id == recon_ck.item_ids[0])
    assert held.status == "discarded"                            # withdrawn meanwhile
    ck_file = cstore().checkpoints_path
    before = ck_file.read_bytes()
    capsys.readouterr()
    assert campaign("approve", TARGET, recon_ck.id, "--all", model=False) == EXIT_USAGE
    assert "nothing was decided" in capsys.readouterr().err
    assert ck_file.read_bytes() == before
    assert cstore().pending_checkpoints(cmeta().id) == [recon_ck]
    assert campaign("reject", TARGET, recon_ck.id, model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT          # continues: the report gate
    (report_ck,) = cstore().pending_checkpoints(cmeta().id)
    assert report_ck.gate == "before_report"


def test_runbook_documents_the_per_gate_edge_case() -> None:
    runbook = (Path(__file__).resolve().parents[1] / "packaging" / "systemd"
               / "README.md").read_text(encoding="utf-8")
    text = " ".join(runbook.split())
    for phrase in (
        "campaign run --gating per_gate",
        "the runner keeps resuming a per_gate campaign that has work outside the pending gates",
        "it may withdraw an item that a pending checkpoint holds (scope revoked, config "
        "removed): approving that checkpoint then fails (exit 2, nothing decided)",
        "reject it (`campaign reject <t> <ck_id>`) and the campaign continues",
        "nothing is ever approved implicitly",
    ):
        assert phrase in text, phrase
