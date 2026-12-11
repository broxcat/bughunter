"""S4-9b — the opt-in read-only MCP tool ``runner_status`` (PLAN §S4.18.4, I105–I108).

* I105 — closed schema: ``validate_public_status`` refuses any key, string or type outside the
  whitelist and runs before EVERY reply; each field comes from the frozen source and is ``null``
  exactly when the contract says so;
* I106 — canaries planted in every text field of every readable file, in target names, variables
  and exception messages never reach ``tools/list`` nor the reply;
* I107 — read-only: no write, no lock, no creation, never blocked by a FIFO, a link, a directory
  or a huge file, works while the runner's locks are held;
* I108 — off without the explicit flag, bounded, fixed reply on any failure.

Hermetic: ``tmp_path`` state, injected clocks, sockets and processes refused; an alarm turns a
blocked read into a failure (the suite can never hang).
"""

from __future__ import annotations

import ast
import builtins
import copy
import fcntl
import io
import json
import os
import signal
import threading
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from enum import IntEnum
from pathlib import Path
from typing import Any, get_args

import pytest

from _runner_rig import CARD, T0, Rig, make_rig, no_network, no_popen, tree
from bughunter import cli, config
from bughunter.campaign import (
    CampaignConfig,
    CampaignMeta,
    CampaignState,
    CampaignStore,
    Checkpoint,
    WorkItem,
)
from bughunter.mcp import InMemoryTransport, McpRuntime, McpServer, build_registry
from bughunter.mcp.doctor import build_mcp_report
from bughunter.mcp.tools import RUNNER_STATUS_UNAVAILABLE, McpTool, runner_status_tool
from bughunter.runner import public_status as ps
from bughunter.runner.config import RunnerConfig, RunnerConfigError
from bughunter.runner.plan import SUSPENSIONS, TargetState
from bughunter.runner.public_status import (
    KNOWN_EXITS,
    PublicStatusSource,
    alias_names_target,
    public_status,
    render_public_status,
    validate_public_status,
)
from bughunter.runner.state import (
    RunnerLock,
    RunnerState,
    runner_state_path,
    save_runner_state,
    state_lock,
)
from bughunter.runner.views import read_view
from bughunter.security import (
    CostMeter,
    Halt,
    HourlyCap,
    TokenMeter,
    cost_meter_path,
    hourly_cap_path,
    token_meter_path,
)

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
MINUTE = int(T0 // 60)
NAMES = ("a.example", "b.example", "c.example", "d.example", "e.example")
UNAVAILABLE = '{"error":"unavailable","v":1}'
HANG_S = 30.0


class Hung(BaseException):
    """The alarm fired: something blocked (a BaseException: nothing swallows it)."""


def _alarm(_signum: int, _frame: object) -> None:
    raise Hung("blocked")


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    no_network(monkeypatch)
    no_popen(monkeypatch)
    previous = signal.signal(signal.SIGALRM, _alarm)
    signal.setitimer(signal.ITIMER_REAL, HANG_S)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return make_rig(tmp_path, monkeypatch)


# --- the world ---------------------------------------------------------------------------------

def iso(ts: float) -> str:
    from datetime import UTC, datetime

    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


def dump(path: Path, *docs: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(d) + "\n" for d in docs), encoding="utf-8")
    return path


def item(wid: str, status: Any, cid: str = "cp_1") -> dict[str, Any]:
    return WorkItem(id=wid, ts="", campaign_id=cid, kind="asset", key=f"k-{wid}",
                    ref_id=f"k-{wid}", family=None, status=status, source="recon").to_record()


def checkpoint(ck: str, gate: Any, ts: str, items: Iterable[str] = ("wi_1",),
               cid: str = "cp_1") -> dict[str, Any]:
    return Checkpoint(id=ck, ts=ts, campaign_id=cid, gate=gate, state="pending",
                      item_ids=tuple(items)).to_record()


def campaign(state: Path, target: str, *, st: Any = "paused", last_exit: int | None = None,
             iterations: int = 0, gating: Any = "campaign", items: Iterable[Any] = (),
             cks: Iterable[Any] = (), max_iterations: int = 200) -> Path:
    tdir = state / f"bughunter_{config.safe_target_name(target)}"
    meta = CampaignMeta(id="cp_1", target=target, created_ts="2023-11-14T00:00:00.000Z",
                        config=CampaignConfig(gating=gating, surface=False,
                                              max_iterations=max_iterations),
                        state=st, iterations=iterations, card_id="card-x", last_exit=last_exit)
    dump(tdir / "campaign.json", meta.to_record())
    dump(tdir / "campaign.jsonl", *items)
    dump(tdir / "checkpoints.jsonl", *cks)
    return tdir


def budget(**over: Any) -> dict[str, Any]:
    return {"tokens_per_24h": 100000, "llm_calls_per_24h": 100, "cost_per_24h": "5.00",
            "cost_currency": "EUR", **over}


def full_world(rig: Rig) -> RunnerConfig:
    """Every source holds something; every target differs."""
    root, rd = rig.state, rig.runner_dir()
    campaign(root, "a.example", last_exit=10, iterations=4, gating="per_gate", items=[
        item("wi_1", "needs_human"), item("wi_2", "needs_human"), item("wi_3", "to_recon")],
        cks=[checkpoint("ck_1", "after_recon", iso(T0 - 100)),
             checkpoint("ck_2", "before_hunt", iso(T0 - 5000.5), ["wi_1", "wi_2", "wi_3"]),
             checkpoint("ck_3", "before_hunt", iso(T0 - 50))])
    campaign(root, "b.example", st="done", last_exit=0, iterations=9, max_iterations=9,
             items=[item("wi_1", "needs_human")])
    campaign(root, "c.example", st="error", last_exit=1)
    campaign(root, "d.example", st="capped", last_exit=12)
    cfg = rig.config(NAMES, budget=budget())
    save_runner_state(root, RunnerState(
        label="vps-test", pid=4242, started_ts=T0 - 500, heartbeat_ts=T0 - 25.9, targets={
            "a.example": TargetState(last_exit=10,
                                     wait_fingerprint=read_view("a.example").fingerprint),
            "b.example": TargetState(last_exit=2, suspended="usage", consecutive_errors=3,
                                     next_eligible_ts=T0 + 90.7),
            "c.example": TargetState(last_exit=12, wait_fingerprint="other"),
            "ghost.example": TargetState(last_exit=12, suspended="errors")},
        notified=["ck:ck_1"], running=["b.example", "ghost.example"]))
    dump(token_meter_path(root), {"v": 1, "buckets": {str(MINUTE): [1000, 10, 3]}})
    dump(cost_meter_path(root), {"v": 1, "currency": "EUR", "buckets": {
        str(MINUTE): [1_500_000, 2, 0]}, "open": {"0" * 32: [MINUTE, 700_001]}})
    dump(hourly_cap_path(root, "a.example"), {"v": 1, "events": [T0 - 1 - n for n in range(7)]})
    dump(hourly_cap_path(root, "b.example"), {"v": 1, "events": [T0 - 1] * 1300})
    (root / "bughunter_b.example" / "KILL").write_text("{}", encoding="utf-8")
    (root / "bughunter_c.example" / "KILL_LLM").write_text("{}", encoding="utf-8")
    assert rd.is_dir()
    return cfg


def entry(alias: str, **over: Any) -> dict[str, Any]:
    return {"alias": alias, "requests_per_hour": 1200, "readable": True,
            "campaign_state": "paused", "iterations": 0, "max_iterations": 200,
            "needs_human": 0, "last_exit": None,
            "pending": {"after_recon": 0, "before_hunt": 0, "before_report": 0},
            "requests_margin": 1200, "kill": False, "llm_stop": False, "running": False,
            "suspended": None, "consecutive_errors": 0, "next_eligible_ts": 0,
            "waiting_on_human": False, **over}


FULL: dict[str, Any] = {
    "v": 1, "generated_ts": int(T0), "targets_total": 5, "targets_omitted": 0,
    "runner": {"state": "alive", "heartbeat_age_s": 25, "running": 1, "memory_halt": False},
    "halts": {"kill_global": False, "llm_stop_global": False, "budget_halt": False,
              "stop_requested": False},
    "budget": {"tokens": {"state": "ok", "used": 1000, "max": 100000, "margin": 99000},
               "calls": {"used": 10, "max": 100, "margin": 90, "estimated": 3},
               "cost": {"state": "ok", "used_micro": 3, "cap_micro": 5_000_000,
                        "margin_micro": 4_999_997, "currency": "EUR"}},
    "review": {"checkpoints": 3, "needs_human": 3, "capped": 2, "suspended": 1,
               "oldest_checkpoint_age_s": 5000},
    "targets": [
        entry("t1", last_exit=10, iterations=4, needs_human=2, requests_margin=1193,
              pending={"after_recon": 1, "before_hunt": 2, "before_report": 0},
              waiting_on_human=True),
        entry("t2", campaign_state="done", last_exit=0, iterations=9, max_iterations=9,
              needs_human=1, requests_margin=0, kill=True, running=True, suspended="usage",
              consecutive_errors=3, next_eligible_ts=int(T0) + 90),
        entry("t3", campaign_state="error", last_exit=1, llm_stop=True),
        entry("t4", campaign_state="capped", last_exit=12),
        entry("t5", readable=False, campaign_state=None, iterations=None, max_iterations=None,
              needs_human=None, pending=None, waiting_on_human=None)],
}


def build(rig: Rig, cfg: RunnerConfig) -> dict[str, Any]:
    doc = public_status(cfg, state_root=rig.state, now=rig.clock())
    validate_public_status(doc, frozenset(t.alias for t in cfg.targets))
    assert json.loads(render_public_status(doc)) == doc
    return doc


def put(doc: dict[str, Any], path: str, value: object) -> dict[str, Any]:
    """A deep copy of ``doc`` with ``a.b.0.c`` set."""
    out = copy.deepcopy(doc)
    node: Any = out
    *parents, last = path.split(".")
    for part in parents:
        node = node[int(part) if isinstance(node, list) else part]
    node[int(last) if isinstance(node, list) else last] = value
    return out


def get(doc: Any, path: str) -> Any:
    for part in path.split("."):
        doc = doc[int(part) if isinstance(doc, list) else part]
    return doc


def patched(doc: dict[str, Any], changes: dict[str, object]) -> dict[str, Any]:
    for path, value in changes.items():
        doc = put(doc, path, value)
    return doc


NO_STATE: dict[str, object] = {        # runner.json ABSENT: its contributions are a certain 0
    "runner.state": "never",
    "runner.running": None, "runner.memory_halt": None, "runner.heartbeat_age_s": None,
    "review.capped": 1, "review.suspended": 0,
    **{f"targets.{i}.{key}": None for i in range(5) for key in (
        "running", "suspended", "consecutive_errors", "next_eligible_ts", "waiting_on_human")}}
BAD_STATE: dict[str, object] = {       # runner.json UNREADABLE: the totals it feeds are unknown
    **NO_STATE, "runner.state": "unreadable", "review.capped": None, "review.suspended": None}
NO_METER: dict[str, object] = {
    "budget.tokens.state": "unreadable", "budget.tokens.used": None,
    "budget.tokens.margin": None, "budget.calls.used": None, "budget.calls.margin": None,
    "budget.calls.estimated": None}
NO_COST: dict[str, object] = {
    "budget.cost.state": "unreadable", "budget.cost.used_micro": None,
    "budget.cost.margin_micro": None}
NO_CAMPAIGN_A: dict[str, object] = {
    "targets.0.readable": False, "targets.0.campaign_state": None, "targets.0.iterations": None,
    "targets.0.max_iterations": None, "targets.0.needs_human": None, "targets.0.last_exit": None,
    "targets.0.pending": None, "targets.0.waiting_on_human": None,
    "review.checkpoints": None, "review.needs_human": None, "review.capped": None,
    "review.oldest_checkpoint_age_s": None}


# --- I105: the source of every field -----------------------------------------------------------

def test_every_field_of_a_full_world(rig: Rig) -> None:
    assert build(rig, full_world(rig)) == FULL


def test_a_blank_state_reads_never_and_nulls(rig: Rig) -> None:
    cfg = rig.config(["a.example"])
    unread = entry("t1", readable=False, campaign_state=None, iterations=None,
                   max_iterations=None, needs_human=None, pending=None, running=None,
                   consecutive_errors=None, next_eligible_ts=None, waiting_on_human=None)
    assert build(rig, cfg) == {
        **FULL, "targets_total": 1, "targets": [unread],
        "runner": {"state": "never", "heartbeat_age_s": None, "running": None,
                   "memory_halt": None},
        "budget": {"tokens": {"state": "ok", "used": 0, "max": 100000, "margin": 100000},
                   "calls": {"used": 0, "max": 100, "margin": 100, "estimated": 0},
                   "cost": None},
        "review": {"checkpoints": 0, "needs_human": 0, "capped": 0, "suspended": 0,
                   "oldest_checkpoint_age_s": None}}
    assert not rig.state.exists()                      # nothing was created


def runner_doc(rig: Rig, **over: Any) -> None:
    doc = rig.runner_json()
    doc.update(over)
    dump(runner_state_path(rig.state), doc)


@pytest.mark.parametrize(("heartbeat", "expected"), [
    (T0, ("alive", 0)), (T0 + 400, ("alive", 0)), (T0 - 30, ("alive", 30)),
    (T0 - 30.01, ("stale", 30)), (T0 - 86400.9, ("stale", 86400)), (0.0, ("never", None)),
    (-1e300, ("stale", None)), (T0 - 2.0**53, ("stale", 2**53))])
def test_runner_state_and_heartbeat_age(rig: Rig, heartbeat: float,
                                        expected: tuple[str, int | None]) -> None:
    cfg = full_world(rig)
    runner_doc(rig, heartbeat_ts=heartbeat)
    doc = build(rig, cfg)
    assert (doc["runner"]["state"], doc["runner"]["heartbeat_age_s"]) == expected
    assert doc["runner"]["running"] == 1 and doc["runner"]["memory_halt"] is False


def test_memory_halt_and_the_running_count_of_configured_targets_only(rig: Rig) -> None:
    cfg = full_world(rig)
    runner_doc(rig, memory_halt=True, running=["ghost.example", "x", "a.example", "c.example"])
    assert build(rig, cfg) == patched(FULL, {
        "runner.memory_halt": True, "runner.running": 2, "targets.0.running": True,
        "targets.1.running": False, "targets.2.running": True})


def test_an_absent_runner_json(rig: Rig) -> None:
    cfg = full_world(rig)
    runner_state_path(rig.state).unlink()
    assert build(rig, cfg) == patched(FULL, NO_STATE)


BAD_JSON: dict[str, bytes] = {
    "empty": b"", "torn": b'{"v": 1, "buck', "null": b"null", "list": b"[]", "utf8": b"\xff\xfe",
    "deep": b"[" * 200_000, "number": b"1" * 5000, "other version": b'{"v": 2}',
    "huge number": b'{"v":1,"events":[1' + b"0" * 400 + b"]}",
    "nan": b'{"v":1,"events":[NaN],"buckets":{"1":[NaN,0,0]}}'}


@pytest.mark.parametrize("name", sorted(BAD_JSON))
def test_an_unreadable_runner_json(rig: Rig, name: str) -> None:
    cfg = full_world(rig)
    runner_state_path(rig.state).write_bytes(BAD_JSON[name])
    assert build(rig, cfg) == patched(FULL, BAD_STATE)


@pytest.mark.parametrize("change", [
    {"heartbeat_ts": 10**400}, {"heartbeat_ts": True}, {"v": 0}, {"targets": {"a.example": {}}},
    {"running": [1]}, {"memory_halt": 1}, {"extra": "x"}, {"pid": "1"}, {"label": None},
    {"targets": {"a.example": {"suspended": "bored"}}}, {"notified": {}}])
def test_an_older_or_foreign_runner_json_is_unreadable(rig: Rig, change: dict[str, Any]) -> None:
    cfg = full_world(rig)
    runner_doc(rig, **change)
    assert build(rig, cfg)["runner"]["state"] == "unreadable"


def test_a_pre_s4_9_runner_json_without_a_field_is_unreadable(rig: Rig) -> None:
    cfg = full_world(rig)
    doc = rig.runner_json()
    del doc["memory_halt"]
    dump(runner_state_path(rig.state), doc)
    assert build(rig, cfg) == patched(FULL, BAD_STATE)


@pytest.mark.parametrize(("flag", "path"), [
    (".runner/KILL", "halts.kill_global"), (".runner/KILL_LLM", "halts.llm_stop_global"),
    (".runner/HALT", "halts.budget_halt"), (".runner/STOP", "halts.stop_requested"),
    ("bughunter_a.example/KILL", "targets.0.kill"),
    ("bughunter_a.example/KILL_LLM", "targets.0.llm_stop")])
@pytest.mark.parametrize("kind", ["file", "dir", "fifo", "dangling", "loop"])
def test_each_flag_sets_exactly_its_boolean(rig: Rig, flag: str, path: str, kind: str) -> None:
    cfg = full_world(rig)
    place(rig.state / flag, kind)
    assert build(rig, cfg) == put(FULL, path, True)


@pytest.mark.parametrize(("var", "path"), [
    ("BUGHUNTER_KILL_FILE", "halts.kill_global"),
    ("BUGHUNTER_LLM_KILL_FILE", "halts.llm_stop_global")])
def test_the_extra_flag_of_a_variable_counts_as_global(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, var: str, path: str) -> None:
    cfg = full_world(rig)
    extra = rig.tmp / "extra-flag"
    monkeypatch.setenv(var, str(extra))
    assert build(rig, cfg) == FULL
    extra.touch()
    assert build(rig, cfg) == put(FULL, path, True)
    extra.unlink()
    monkeypatch.setenv(var, "bad\udcffpath")                 # whatever it is: no exception
    build(rig, cfg)


@pytest.mark.parametrize(("bucket", "changes"), [
    ([99_999, 10, 0], {"budget.tokens.used": 99_999, "budget.tokens.margin": 1}),
    ([100_000, 10, 0], {"budget.tokens.used": 100_000, "budget.tokens.margin": 0,
                        "budget.tokens.state": "exhausted"}),
    ([250_000, 10, 0], {"budget.tokens.used": 250_000, "budget.tokens.margin": 0,
                        "budget.tokens.state": "exhausted"}),
    ([1000, 99, 0], {"budget.calls.used": 99, "budget.calls.margin": 1}),
    ([1000, 100, 0], {"budget.calls.used": 100, "budget.calls.margin": 0,
                      "budget.tokens.state": "exhausted"}),
    ([1000, 170, 0], {"budget.calls.used": 170, "budget.calls.margin": 0,
                      "budget.tokens.state": "exhausted"}),
    ([2**53, 10, 0], {"budget.tokens.used": 2**53, "budget.tokens.margin": 0,
                      "budget.tokens.state": "exhausted"}),
    ([2**53 + 1, 10, 0], {"budget.tokens.used": None, "budget.tokens.margin": 0,
                          "budget.tokens.state": "exhausted"})])
def test_the_model_budget_boundaries(rig: Rig, bucket: list[int],
                                     changes: dict[str, object]) -> None:
    cfg = full_world(rig)
    dump(token_meter_path(rig.state), {"v": 1, "buckets": {str(MINUTE): bucket}})
    assert build(rig, cfg) == patched(FULL, {"budget.calls.estimated": 0, **changes})
    meter = TokenMeter(token_meter_path(rig.state), max_tokens=100_000, max_calls=100,
                       clock=rig.clock)
    assert (build(rig, cfg)["budget"]["tokens"]["state"] == "ok") is meter.admit(1)


@pytest.mark.parametrize("name", sorted(BAD_JSON))
def test_an_unreadable_meter_is_null_never_zero(rig: Rig, name: str) -> None:
    cfg = full_world(rig)
    token_meter_path(rig.state).write_bytes(BAD_JSON[name])
    assert build(rig, cfg) == patched(FULL, NO_METER)


@pytest.mark.parametrize(("used", "reserved", "changes"), [
    (0, 0, {"used_micro": 0, "margin_micro": 5_000_000}),
    (1, 0, {"used_micro": 1, "margin_micro": 4_999_999}),
    (0, 1, {"used_micro": 1, "margin_micro": 4_999_999}),
    (10**6, 10**6, {"used_micro": 2, "margin_micro": 4_999_998}),
    (5 * 10**12 - 2, 1, {"used_micro": 5_000_000, "margin_micro": 0}),
    (5 * 10**12 - 1, 1, {"used_micro": 5_000_000, "margin_micro": 0, "state": "exhausted"}),
    (9 * 10**12, 1, {"used_micro": 9_000_001, "margin_micro": 0, "state": "exhausted"}),
    (10**23, 0, {"used_micro": None, "margin_micro": 0, "state": "exhausted"})])
def test_the_cost_counts_the_reservations_and_rounds_up(
        rig: Rig, used: int, reserved: int, changes: dict[str, object]) -> None:
    cfg = full_world(rig)
    dump(cost_meter_path(rig.state), {"v": 1, "currency": "EUR", "buckets": {
        str(MINUTE): [used, 1, 0]}, "open": {"a" * 32: [MINUTE, reserved]} if reserved else {}})
    assert build(rig, cfg) == patched(FULL, {f"budget.cost.{k}": v for k, v in changes.items()})
    cap = cfg.budget.cost
    assert cap is not None
    meter = CostMeter(cost_meter_path(rig.state), cap=cap.cap, currency="EUR", clock=rig.clock)
    assert (build(rig, cfg)["budget"]["cost"]["state"] == "ok") is meter.admit(1)


@pytest.mark.parametrize("content", [*sorted(BAD_JSON.values()), json.dumps(
    {"v": 1, "currency": "USD", "buckets": {}, "open": {}}).encode()])
def test_an_unreadable_cost_is_null_but_its_cap(rig: Rig, content: bytes) -> None:
    cfg = full_world(rig)
    cost_meter_path(rig.state).write_bytes(content)
    assert build(rig, cfg) == patched(FULL, NO_COST)


def test_without_a_cost_cap_the_object_is_null_and_the_file_not_read(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    full_world(rig)
    cfg = rig.config(NAMES)
    monkeypatch.setattr(ps, "CostMeter", None)
    monkeypatch.setattr(ps, "cost_meter_path", None)
    assert build(rig, cfg) == put(FULL, "budget.cost", None)


@pytest.mark.parametrize("name", sorted(set(BAD_JSON)))
def test_an_unreadable_reqcap_is_null_never_zero(rig: Rig, name: str) -> None:
    cfg = full_world(rig)
    hourly_cap_path(rig.state, "a.example").write_bytes(BAD_JSON[name])
    assert build(rig, cfg) == put(FULL, "targets.0.requests_margin", None)


def test_the_margin_is_the_sliding_hour_of_the_target(rig: Rig) -> None:
    cfg = full_world(rig)
    dump(hourly_cap_path(rig.state, "a.example"),
         {"v": 1, "events": [T0 - 3600, T0 - 3599.5, T0]})
    assert build(rig, cfg) == put(FULL, "targets.0.requests_margin", 1198)
    cap = HourlyCap(hourly_cap_path(rig.state, "a.example"), limit=1200, clock=rig.clock)
    assert cap.headroom() == 1198


@pytest.mark.parametrize("target", ["*.z.example", "https://z.example/app?q=1", "z example"])
def test_the_paths_are_those_of_the_safe_target_name(rig: Rig, target: str) -> None:
    cfg = rig.config([target])
    safe = config.safe_target_name(target)
    assert safe != target
    campaign(rig.state, target, st="blocked")
    dump(hourly_cap_path(rig.state, safe), {"v": 1, "events": [T0, T0]})
    (rig.state / f"bughunter_{safe}" / "KILL").touch()
    (shown,) = build(rig, cfg)["targets"]
    assert (shown["campaign_state"], shown["requests_margin"], shown["kill"]) == (
        "blocked", 1198, True)


@pytest.mark.parametrize("state", get_args(CampaignState))
def test_every_campaign_state_is_shown(rig: Rig, state: str) -> None:
    cfg = full_world(rig)
    campaign(rig.state, "c.example", st=state)
    doc = build(rig, cfg)
    assert doc["targets"][2]["campaign_state"] == state
    assert doc["review"]["capped"] == 2                       # t3 counts once, t4 by its state


@pytest.mark.parametrize("code", [*range(-2, 25), 99, 130, 137, 10**20])
def test_last_exit_is_the_campaigns_and_closed(rig: Rig, code: int) -> None:
    cfg = full_world(rig)
    campaign(rig.state, "c.example", st="error", last_exit=code)
    runner_doc(rig, targets={**rig.runner_json()["targets"], "c.example": {
        **rig.runner_json()["targets"]["c.example"], "last_exit": 16}})
    shown = build(rig, cfg)["targets"][2]["last_exit"]
    assert shown == (code if code in KNOWN_EXITS else None)
    assert frozenset({0, 1, 2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 130}) == KNOWN_EXITS


def test_out_of_domain_numbers_are_null(rig: Rig) -> None:
    cfg = full_world(rig)
    campaign(rig.state, "c.example", st="error", iterations=2**53 + 1,
             max_iterations=2**53 + 1)
    raw = rig.runner_json()["targets"]
    runner_doc(rig, targets={**raw, "c.example": {
        **raw["c.example"], "consecutive_errors": 2**53 + 1, "next_eligible_ts": 1e300},
        "a.example": {**raw["a.example"], "next_eligible_ts": -5.0, "consecutive_errors": 2**53}})
    assert build(rig, cfg) == patched(FULL, {
        "targets.2.iterations": None, "targets.2.max_iterations": None, "targets.2.last_exit": None,
        "targets.2.consecutive_errors": None, "targets.2.next_eligible_ts": None,
        "targets.0.next_eligible_ts": None, "targets.0.consecutive_errors": 2**53})


def test_absurd_configured_maxima_are_null(rig: Rig) -> None:
    full_world(rig)
    huge = 2**53 + 1
    cfg = rig.config(NAMES, budget=budget(tokens_per_24h=huge, llm_calls_per_24h=huge),
                     target_over={0: {"requests_per_hour": huge}})
    assert build(rig, cfg) == patched(FULL, {
        "budget.tokens.max": None, "budget.calls.max": None, "budget.tokens.margin": huge - 1000,
        "budget.calls.margin": huge - 10, "targets.0.requests_per_hour": None,
        "targets.0.requests_margin": huge - 7})


@pytest.mark.parametrize("last_exit", [None, 0, 2, 10, 11, 12, 13, 19, 130])
@pytest.mark.parametrize("same", [True, False])
def test_waiting_on_human(rig: Rig, last_exit: int | None, same: bool) -> None:
    cfg = full_world(rig)
    raw = rig.runner_json()["targets"]
    fp = read_view("d.example").fingerprint
    runner_doc(rig, targets={**raw, "d.example": {
        **raw["c.example"], "last_exit": last_exit, "wait_fingerprint": fp if same else "no"}})
    doc = build(rig, cfg)
    assert doc["targets"][3]["waiting_on_human"] is (same and last_exit in (10, 11, 12))


@pytest.mark.parametrize("suspension", sorted(SUSPENSIONS))
def test_every_suspension_is_shown_and_counted_once(rig: Rig, suspension: str) -> None:
    cfg = full_world(rig)
    raw = rig.runner_json()["targets"]
    runner_doc(rig, targets={**raw, "a.example": {**raw["a.example"], "suspended": suspension}})
    assert build(rig, cfg) == patched(FULL, {"targets.0.suspended": suspension,
                                             "review.suspended": 2})


def test_a_target_the_runner_does_not_know_yet_has_default_values(rig: Rig) -> None:
    cfg = full_world(rig)
    runner_doc(rig, targets={})
    assert build(rig, cfg) == patched(FULL, {
        "review.capped": 1, "review.suspended": 0, "targets.0.waiting_on_human": False,
        "targets.1.suspended": None, "targets.1.consecutive_errors": 0,
        "targets.1.next_eligible_ts": 0})


@pytest.mark.parametrize(("stamps", "age"), [
    ([""], None), (["not a date"], None), (["not a date", iso(T0 - 7.9)], None),
    ([iso(T0 - 7.9), "", iso(T0 - 5)], None), ([iso(T0 - 7.9)], 7), ([], None),
    ([iso(T0 + 90)], 0), (["9999-12-31T23:59:59Z"], 0), (["0001-01-01T00:00:00"], None),
    ([iso(T0 - 3), iso(T0 - 9), iso(T0 - 4)], 9)])
def test_the_oldest_checkpoint_age(rig: Rig, stamps: list[str], age: int | None) -> None:
    cfg = full_world(rig)
    dump(rig.state / "bughunter_a.example" / "checkpoints.jsonl",
         *[checkpoint(f"ck_{n}", "before_hunt", ts) for n, ts in enumerate(stamps)])
    doc = build(rig, cfg)
    if stamps == ["0001-01-01T00:00:00"]:                     # platform-dependent: an age or none
        assert doc["review"]["oldest_checkpoint_age_s"] is None or (
            doc["review"]["oldest_checkpoint_age_s"] > 6 * 10**10)
    else:
        assert doc["review"]["oldest_checkpoint_age_s"] == age
    assert doc["review"]["checkpoints"] == len(stamps)     # the other totals are not affected
    assert doc["review"]["needs_human"] == 3 and doc["review"]["capped"] == 2
    assert doc["targets"][0]["pending"]["before_hunt"] == len(stamps)


def test_decided_checkpoints_and_other_campaigns_do_not_count(rig: Rig) -> None:
    cfg = full_world(rig)
    decided = Checkpoint(id="ck_2", ts=iso(T0), campaign_id="cp_1", gate="before_hunt",
                         state="decided", item_ids=("wi_1",), approved_ids=("wi_1",),
                         decided_ts=iso(T0)).to_record()
    path = rig.state / "bughunter_a.example" / "checkpoints.jsonl"
    dump(path, checkpoint("ck_1", "after_recon", iso(T0 - 100)), decided,
         checkpoint("ck_9", "before_report", iso(T0 - 900), cid="cp_other"))
    doc = build(rig, cfg)
    assert doc["targets"][0]["pending"] == {"after_recon": 1, "before_hunt": 0,
                                            "before_report": 0}
    assert doc["review"]["oldest_checkpoint_age_s"] == 100


CAMPAIGN_FILES = ("campaign.json", "campaign.jsonl", "checkpoints.jsonl")


@pytest.mark.parametrize("name", CAMPAIGN_FILES)
@pytest.mark.parametrize("bad", ["torn middle", "list", "utf8", "deep", "foreign"])
def test_an_unreadable_campaign_nulls_its_target_only(rig: Rig, name: str, bad: str) -> None:
    cfg = full_world(rig)
    path = rig.state / "bughunter_a.example" / name
    content = {"torn middle": b'{"id":"x\n{}\n', "list": b"[]\n{}\n", "utf8": b"\xff\n{}\n",
               "deep": b"[" * 200_000 + b"\n", "foreign": b'{"type":"work_item","id":"w"}\n'
               b'{"type":"checkpoint","id":"c"}\n'}[bad]
    path.write_bytes(content)
    doc = build(rig, cfg)
    if bad == "deep" and name != "campaign.json":
        # a torn LAST line of a ledger is skipped (the engine's own rule): nothing to read
        assert doc["targets"][1:] == FULL["targets"][1:]
        return
    assert doc == patched(FULL, NO_CAMPAIGN_A)


@pytest.mark.parametrize("config_value", [[], "x", None, {"unknown": 1}, {"gates": "all"}, 3])
def test_a_foreign_campaign_config_is_unreadable_not_fatal(rig: Rig, config_value: object) -> None:
    cfg = full_world(rig)
    path = rig.state / "bughunter_a.example" / "campaign.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    dump(path, {**doc, "config": config_value})
    expected = (patched(FULL, NO_CAMPAIGN_A))
    assert build(rig, cfg) == expected


def test_an_older_campaign_document_is_readable(rig: Rig) -> None:
    """Pre-S1.5/S2/S4-8 files: no lead_key_version, routing nor gating, sparse config."""
    cfg = full_world(rig)
    dump(rig.state / "bughunter_c.example" / "campaign.json", {
        "id": "cp_1", "target": "c.example", "created_ts": "x", "state": "blocked",
        "config": {"gates": ["before_hunt"]}})
    dump(rig.state / "bughunter_c.example" / "campaign.jsonl", {
        "type": "work_item", "id": "wi_1", "campaign_id": "cp_1", "kind": "asset", "key": "k",
        "ref_id": "k", "status": "needs_human", "source": "scope"})
    (rig.state / "bughunter_c.example" / "checkpoints.jsonl").unlink()
    assert build(rig, cfg) == patched(FULL, {
        "targets.2.campaign_state": "blocked", "targets.2.last_exit": None,
        "targets.2.needs_human": 1, "review.needs_human": 4})


@pytest.mark.parametrize("exc", [RecursionError("deep"), MemoryError(), AttributeError("x"),
                                 RuntimeError("x"), OverflowError("x"), UnicodeError("x")])
@pytest.mark.parametrize("reader", ["read_view", "pending_checkpoints"])
def test_any_exception_of_a_campaign_reader_is_unreadable_for_that_target(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, reader: str, exc: Exception) -> None:
    cfg = full_world(rig)
    real = getattr(ps, reader)

    def boom(target: str) -> Any:
        if target == "a.example":
            raise exc
        return real(target)

    monkeypatch.setattr(ps, reader, boom)
    assert build(rig, cfg) == patched(FULL, NO_CAMPAIGN_A)


def test_the_meters_are_read_once_per_reply(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = full_world(rig)
    calls: list[str] = []
    for cls in (TokenMeter, CostMeter):
        real = cls.usage
        monkeypatch.setattr(cls, "usage", lambda self, real=real, n=cls.__name__: (
            calls.append(n), real(self))[1])
    build(rig, cfg)
    assert calls == ["TokenMeter", "CostMeter"]


# --- I105: the totals (v1.25.9) -----------------------------------------------------------------

REVIEW = FULL["review"]
CAMPAIGN_NULLS = {"checkpoints": None, "needs_human": None, "capped": None,
                  "oldest_checkpoint_age_s": None}
STATE_NULLS = {"capped": None, "suspended": None}
BREAKAGES = ("fifo", "dir", "link", "dangling", "loop", "huge", "invalid", "deep", "eacces")


def wide_world(rig: Rig) -> RunnerConfig:
    """:func:`full_world` plus 35 targets: the last one (the 40th) is never listed."""
    full_world(rig)
    campaign(rig.state, "x39.example", items=[item("wi_1", "needs_human")],
             cks=[checkpoint("ck_1", "before_report", iso(T0 - 9000))])
    return rig.config([*NAMES, *(f"x{i}.example" for i in range(5, 40))], budget=budget())


WIDE_REVIEW = {**REVIEW, "checkpoints": 4, "needs_human": 4, "oldest_checkpoint_age_s": 9000}


def break_file(monkeypatch: pytest.MonkeyPatch, path: Path, how: str) -> None:
    if how == "invalid":
        path.write_bytes(b"[]\n{}\n")
    elif how == "deep":
        path.write_bytes(b"[" * 200_000 + b"\n{}\n")
    elif how == "eacces":
        real = os.lstat

        def lstat(p: Any, *a: Any, **k: Any) -> os.stat_result:
            if os.fspath(p) == str(path):
                raise PermissionError(13, "denied")
            return real(p, *a, **k)

        monkeypatch.setattr(os, "lstat", lstat)
    else:
        place(path, how)


def test_the_totals_cover_the_omitted_targets(rig: Rig) -> None:
    doc = build(rig, wide_world(rig))
    assert doc["review"] == WIDE_REVIEW and doc["targets_omitted"] == 8
    assert "t40" not in {t["alias"] for t in doc["targets"]}


@pytest.mark.parametrize("how", BREAKAGES)
@pytest.mark.parametrize("name", ["campaign.json", "campaign.jsonl", "checkpoints.jsonl"])
@pytest.mark.parametrize("target", ["a.example", "x39.example"])
def test_one_unreadable_campaign_nulls_its_totals_and_no_other(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, target: str, name: str, how: str) -> None:
    cfg = wide_world(rig)
    break_file(monkeypatch, rig.state / f"bughunter_{target}" / name, how)
    doc = build(rig, cfg)
    assert doc["review"] == {**WIDE_REVIEW, **CAMPAIGN_NULLS}
    assert doc["review"]["suspended"] == 1
    assert doc["targets"][1:] == build(rig, wide_world_targets(cfg))["targets"][1:]


def wide_world_targets(cfg: RunnerConfig) -> RunnerConfig:
    """The same config without its last (omitted) target's campaign: same listed entries."""
    return replace(cfg, targets=cfg.targets[:39])


@pytest.mark.parametrize("how", BREAKAGES)
def test_an_unreadable_runner_json_nulls_capped_and_suspended_only(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    cfg = wide_world(rig)
    break_file(monkeypatch, runner_state_path(rig.state), how)
    doc = build(rig, cfg)
    assert doc["runner"]["state"] == "unreadable"
    assert doc["review"] == {**WIDE_REVIEW, **STATE_NULLS}


def test_both_unreadable_null_everything(rig: Rig) -> None:
    cfg = wide_world(rig)
    runner_state_path(rig.state).write_bytes(b"{")
    (rig.state / "bughunter_x39.example" / "campaign.json").write_bytes(b"{")
    assert build(rig, cfg)["review"] == dict.fromkeys(REVIEW)


@pytest.mark.parametrize("rel", [".runner/meter.json", ".runner/cost.json",
                                 ".runner/reqcap/a.example.json"])
def test_the_other_files_never_null_a_total(rig: Rig, rel: str) -> None:
    cfg = wide_world(rig)
    (rig.state / rel).write_bytes(b"{")
    assert build(rig, cfg)["review"] == WIDE_REVIEW


@pytest.mark.parametrize("how", ["no file", "no directory", "dangling directory", "ledgers only"])
@pytest.mark.parametrize("target", ["a.example", "x39.example"])
def test_an_absent_campaign_is_a_certain_zero(rig: Rig, target: str, how: str) -> None:
    cfg = wide_world(rig)
    tdir = rig.state / f"bughunter_{target}"
    if how in ("no file", "ledgers only"):
        (tdir / "campaign.json").unlink()
        if how == "ledgers only":                    # ABSENT whatever else is there
            place(tdir / "campaign.jsonl", "fifo")
    else:
        os.rename(tdir, rig.tmp / "moved")
        if how == "dangling directory":
            tdir.symlink_to(rig.tmp / "absent")
    doc = build(rig, cfg)
    lost = {"a.example": (3, 2, 9000), "x39.example": (1, 1, 5000)}[target]
    assert doc["review"] == {**WIDE_REVIEW, "checkpoints": 4 - lost[0],
                             "needs_human": 4 - lost[1], "oldest_checkpoint_age_s": lost[2]}
    if target == "a.example":
        assert doc["targets"][0]["readable"] is False
        assert doc["targets"][0]["waiting_on_human"] is None


@pytest.mark.parametrize("how", ["state is a file", "loop"])
def test_an_uninspectable_campaign_directory_is_unreadable_not_absent(rig: Rig, how: str) -> None:
    cfg = wide_world(rig)
    tdir = rig.state / "bughunter_x39.example"
    os.rename(tdir, rig.tmp / "moved")
    if how == "loop":
        tdir.symlink_to(tdir.name)
    else:
        tdir.touch()
    assert build(rig, cfg)["review"] == {**WIDE_REVIEW, **CAMPAIGN_NULLS}


def test_a_runner_that_never_ran_is_a_certain_zero(rig: Rig) -> None:
    cfg = wide_world(rig)
    runner_state_path(rig.state).unlink()
    doc = build(rig, cfg)
    assert doc["runner"]["state"] == "never"
    assert doc["review"] == {**WIDE_REVIEW, "capped": 1, "suspended": 0}


def test_an_absent_campaign_still_counts_its_runner_exit_12(rig: Rig) -> None:
    cfg = full_world(rig)
    raw = rig.runner_json()["targets"]
    runner_doc(rig, targets={**raw, "e.example": {**raw["a.example"], "last_exit": 12}})
    assert build(rig, cfg) == put(FULL, "review.capped", 3)


@pytest.mark.parametrize("stamps", [["nope"], ["nope", iso(T0 - 1)], [iso(T0 - 1), ""]])
@pytest.mark.parametrize("target", ["a.example", "x39.example"])
def test_one_pending_without_an_age_nulls_the_oldest_age_only(
        rig: Rig, target: str, stamps: list[str]) -> None:
    cfg = wide_world(rig)
    old = {"a.example": 3, "x39.example": 1}[target]
    dump(rig.state / f"bughunter_{target}" / "checkpoints.jsonl",
         *[checkpoint(f"ck_{n}", "before_hunt", ts) for n, ts in enumerate(stamps)])
    assert build(rig, cfg)["review"] == {
        **WIDE_REVIEW, "checkpoints": 4 - old + len(stamps), "oldest_checkpoint_age_s": None}


@pytest.mark.parametrize("change", ["fewer", "more", "none"])
def test_a_second_read_that_disagrees_nulls_the_oldest_age_only(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    cfg = wide_world(rig)
    real = ps.pending_checkpoints

    def pendings(target: str) -> list[Checkpoint]:
        found = real(target)
        if target != "x39.example":
            return found
        return {"fewer": [], "none": [], "more": [*found, *found]}[change]

    monkeypatch.setattr(ps, "pending_checkpoints", pendings)
    assert build(rig, cfg)["review"] == {**WIDE_REVIEW, "oldest_checkpoint_age_s": None}


def test_no_pending_at_all_has_no_age_and_zero_checkpoints(rig: Rig) -> None:
    cfg = full_world(rig)
    (rig.state / "bughunter_a.example" / "checkpoints.jsonl").unlink()
    review = build(rig, cfg)["review"]
    assert review == {**REVIEW, "checkpoints": 0, "oldest_checkpoint_age_s": None}


@pytest.mark.parametrize(("needs_human", "shown"), [
    (2**52, 2**53), (2**52 + 1, None), (2**60, None)])
def test_a_total_beyond_the_domain_is_null(rig: Rig, monkeypatch: pytest.MonkeyPatch,
                                           needs_human: int, shown: int | None) -> None:
    cfg = full_world(rig)
    real = ps.read_view
    monkeypatch.setattr(ps, "read_view", lambda t: replace(
        real(t), needs_human=needs_human if t in ("a.example", "b.example") else 0))
    doc = build(rig, cfg)
    assert doc["review"] == {**REVIEW, "needs_human": shown}
    assert doc["targets"][0]["needs_human"] == (needs_human if needs_human <= 2**53 else None)


@pytest.mark.parametrize(("pending", "shown"), [(2**53, 2**53), (2**53 + 1, None)])
def test_a_checkpoint_total_beyond_the_domain_is_null(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, pending: int, shown: int | None) -> None:
    class Many(tuple[Any, ...]):
        def __len__(self) -> int:
            return pending

    cfg = full_world(rig)
    real = ps.read_view
    monkeypatch.setattr(ps, "read_view", lambda t: replace(
        real(t), pendings=Many()) if t == "b.example" else replace(real(t), pendings=()))
    assert build(rig, cfg)["review"] == {**REVIEW, "checkpoints": shown,
                                         "oldest_checkpoint_age_s": None}


@pytest.mark.parametrize("key", sorted(REVIEW))
def test_the_validator_accepts_null_totals(key: str) -> None:
    assert accepted(put(FULL, f"review.{key}", None))
    assert accepted({**FULL, "review": dict.fromkeys(REVIEW)})


@pytest.mark.parametrize("last_exit", [10, 11, 12])
@pytest.mark.parametrize("how", ["absent", "invalid"])
def test_waiting_on_human_is_unknown_without_a_readable_campaign(
        rig: Rig, how: str, last_exit: int) -> None:
    """Even with the fingerprint an unreadable view has (the empty one)."""
    cfg = full_world(rig)
    path = rig.state / "bughunter_a.example" / "campaign.json"
    path.unlink()
    if how == "invalid":
        path.write_bytes(b"{")
    raw = rig.runner_json()["targets"]
    runner_doc(rig, targets={**raw, "a.example": {
        **raw["a.example"], "last_exit": last_exit, "wait_fingerprint": ""}})
    assert build(rig, cfg)["targets"][0]["waiting_on_human"] is None


# --- I105: the whitelist -----------------------------------------------------------------------

class _IntEnum(IntEnum):
    ONE = 1


class _Str(str):
    pass


class _Dict(dict):  # type: ignore[type-arg]
    pass


class _List(list):  # type: ignore[type-arg]
    pass


ALIASES = frozenset({"t1", "t2", "t3", "t4", "t5"})
VALUES: list[object] = [
    None, True, False, 0, 1, 2, -1, 2**53, 2**53 + 1, 1.0, 0.0, float("nan"), "", "x", "ok",
    "exhausted", "unreadable", "alive", "stale", "never", "paused", "running", "done", "abandoned",
    "errors", "usage", "cap_state", "journal", "EUR", "eur", "EURO", "EUR\n", "t1", "t6", 10, 3,
    130, 21, [], {}, (), b"ok", _IntEnum.ONE, _Str("ok"), _Str("t1"), _Str("EUR"), _Str("paused"),
    "a.example", "/etc/bughunter", "http://a.example/"]


def _int(v: object) -> bool:
    return type(v) is int and 0 <= v <= 2**53  # type: ignore[operator]


def _exact(*allowed: object) -> Callable[[object], bool]:
    return lambda v: any(type(v) is type(a) and v == a for a in allowed)


def _nullable(check: Callable[[object], bool]) -> Callable[[object], bool]:
    return lambda v: v is None or check(v)


_bool = _exact(True, False)
_STATES = _exact("ok", "exhausted", "unreadable")
# The oracle: written from the PLAN table, independently of the module.
ORACLE: dict[str, Callable[[object], bool]] = {
    "v": _exact(1), "generated_ts": _int,
    "runner.state": _exact("alive", "stale", "never", "unreadable"),
    "runner.heartbeat_age_s": _nullable(_int), "runner.running": _nullable(_int),
    "runner.memory_halt": _nullable(_bool),
    "halts.kill_global": _bool, "halts.llm_stop_global": _bool, "halts.budget_halt": _bool,
    "halts.stop_requested": _bool,
    "budget.tokens.state": _STATES, "budget.cost.state": _STATES,
    **{f"budget.tokens.{k}": _nullable(_int) for k in ("used", "max", "margin")},
    **{f"budget.calls.{k}": _nullable(_int) for k in ("used", "max", "margin", "estimated")},
    **{f"budget.cost.{k}": _nullable(_int) for k in ("used_micro", "cap_micro", "margin_micro")},
    "budget.cost.currency": lambda v: type(v) is str and v == "EUR",
    **{f"review.{k}": _nullable(_int) for k in (
        "checkpoints", "needs_human", "capped", "suspended", "oldest_checkpoint_age_s")},
    "targets.0.alias": _exact("t1"), "targets.0.readable": _bool,
    "targets.0.campaign_state": _nullable(_exact(*get_args(CampaignState))),
    **{f"targets.0.{k}": _nullable(_int) for k in (
        "requests_per_hour", "iterations", "max_iterations", "needs_human", "requests_margin",
        "consecutive_errors", "next_eligible_ts")},
    "targets.0.last_exit": _nullable(_exact(0, 1, 2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
                                            130)),
    **{f"targets.0.pending.{g}": _int for g in ("after_recon", "before_hunt", "before_report")},
    "targets.0.kill": _bool, "targets.0.llm_stop": _bool, "targets.0.running": _nullable(_bool),
    "targets.0.suspended": _nullable(_exact("errors", "usage", "cap_state", "journal")),
    "targets.0.waiting_on_human": _nullable(_bool),
    "targets.0.pending": lambda v: v is None, "budget.cost": lambda v: v is None,
    "targets_total": _exact(5), "targets_omitted": _exact(0),
    "runner": lambda v: False, "halts": lambda v: False, "budget": lambda v: False,
    "review": lambda v: False, "budget.tokens": lambda v: False, "budget.calls": lambda v: False,
    "targets.0": lambda v: False, "targets": lambda v: False,
}


def leaves(node: Any, prefix: str = "") -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from leaves(value, f"{prefix}{key}.")
    elif isinstance(node, list):
        yield from leaves(node[0], f"{prefix}0.")
    else:
        yield prefix.rstrip(".")


def accepted(doc: object, aliases: frozenset[str] = ALIASES) -> bool:
    try:
        validate_public_status(doc, aliases)
    except ValueError as exc:
        assert str(exc) == "public status: unexpected content"      # a fixed text, no value
        return False
    return True


def test_the_oracle_covers_every_leaf() -> None:
    assert set(leaves(FULL)) <= set(ORACLE) and accepted(FULL)


@pytest.mark.parametrize("path", sorted(ORACLE))
def test_the_whitelist_accepts_exactly_the_closed_values(path: str) -> None:
    for value in VALUES:
        assert accepted(put(FULL, path, value)) is ORACLE[path](value), (path, value)


@pytest.mark.parametrize("path", [
    "", "runner", "halts", "budget", "budget.tokens", "budget.calls", "budget.cost", "review",
    "targets.0", "targets.4", "targets.0.pending"])
def test_the_keys_are_exact_everywhere(path: str) -> None:
    node = get(FULL, path) if path else FULL

    def with_node(new: object) -> Any:
        return put(FULL, path, new) if path else new

    for key in ("target", "host", "detail", "x", 1, _Str("detail")):
        assert not accepted(with_node({**node, key: None})), key
        assert not accepted(with_node({**node, key: 0})), key
    for key in node:
        assert not accepted(with_node({k: v for k, v in node.items() if k != key})), key
        assert not accepted(with_node({**{k: v for k, v in node.items() if k != key},
                                       _Str(key): node[key]})), key
    assert not accepted(with_node(_Dict(node)))
    assert accepted(with_node(dict(node)))


def test_the_targets_list_is_bounded_unique_and_counted() -> None:
    first = FULL["targets"][0]
    assert not accepted({**FULL, "targets": _List(FULL["targets"])})
    assert not accepted({**FULL, "targets": tuple(FULL["targets"])})
    assert not accepted({**FULL, "targets": FULL["targets"][:4]})             # counts disagree
    assert accepted({**FULL, "targets": FULL["targets"][:4], "targets_omitted": 1})
    assert not accepted({**FULL, "targets": [first] * 5})                     # a repeated alias
    assert not accepted(FULL, frozenset({"t1", "t2", "t3", "t4"}))            # not configured
    many = [{**first, "alias": f"t{n}"} for n in range(33)]
    names = frozenset(e["alias"] for e in many)
    assert accepted({**FULL, "targets": many[:32], "targets_total": 33,
                     "targets_omitted": 1}, names)
    assert not accepted({**FULL, "targets": many, "targets_total": 33}, names)
    for other in (None, [], "x", 1, _Dict(FULL)):
        assert not accepted(other)


FORBIDDEN_FIELDS = {
    "target": "a.example", "campaign_id": "cp_1", "checkpoint_id": "ck_1", "pid": 4242,
    "runner_label": "vps-test", "confirmed": 1, "fingerprint": "0" * 32, "kill_path": "/x",
    "detail": "x", "runner_state_error": "x", "commands": [], "model": CARD}


@pytest.mark.parametrize("key", sorted(FORBIDDEN_FIELDS))
@pytest.mark.parametrize("where", ["", "runner", "halts", "review", "targets.0"])
def test_a_forbidden_field_never_leaves_the_server(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, key: str, where: str) -> None:
    """The validation runs in PRODUCTION: a document with one more field is not sent."""
    cfg = full_world(rig)
    real = ps.public_status

    def leaky(*a: Any, **k: Any) -> dict[str, Any]:
        doc = real(*a, **k)
        node = get(doc, where) if where else doc
        node[key] = FORBIDDEN_FIELDS[key]
        return doc

    monkeypatch.setattr(ps, "public_status", leaky)
    out = run_tool(PublicStatusSource(cfg, rig.clock, lambda: 0.0))
    assert (out.text, out.is_error) == (UNAVAILABLE, True)


def test_the_validation_runs_before_each_reply_with_the_configured_aliases(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = full_world(rig)
    seen: list[frozenset[str]] = []
    real = ps.validate_public_status

    def spy(doc: object, aliases: frozenset[str]) -> None:
        seen.append(aliases)
        real(doc, aliases)

    monkeypatch.setattr(ps, "validate_public_status", spy)
    mono = [0.0]
    source = PublicStatusSource(cfg, rig.clock, lambda: mono[0])
    for n in range(3):
        mono[0] = n * 100.0
        assert json.loads(source()) == FULL
    assert seen == [ALIASES] * 3


def run_tool(source: Callable[[], str], args: dict[str, Any] | None = None) -> Any:
    tool = runner_status_tool(source)
    return tool.handler(None, args or {})  # type: ignore[arg-type]


# --- I106: canaries ----------------------------------------------------------------------------

MARK = "zq7canary"


class Canaries:
    """Unique strings ``zq7canaryNNNN`` (a host/identifier-safe alphabet)."""

    def __init__(self) -> None:
        self.n = 0

    def __call__(self) -> str:
        self.n += 1
        return f"{MARK}{self.n:04d}"


def assert_clean(text: str) -> None:
    assert MARK not in text.lower(), text
    assert MARK not in text.encode("utf-8").decode("unicode_escape", "replace").lower()


def canary_world(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> tuple[Canaries, Path, str]:
    """Every readable file VALID, with a canary in each of its text fields; canaries in the
    target names, the runner config (aliases excepted) and the variables. Returns the config
    path and the served target's name."""
    c, root, rd = Canaries(), rig.state, rig.runner_dir()
    target, other = f"{c()}.example", f"www.{c()}.example"
    for var in ("BUGHUNTER_HUNTER_USERNAME", "ANTHROPIC_API_KEY", "BUGHUNTER_USER_AGENT",
                "BUGHUNTER_WEBHOOK_URL", "BUGHUNTER_SMTP_USER", "BUGHUNTER_RUNNER_CONFIG"):
        monkeypatch.setenv(var, c())
    monkeypatch.setenv("BUGHUNTER_KILL_FILE", str(rig.tmp / c()))
    monkeypatch.setenv("BUGHUNTER_LLM_KILL_FILE", str(rig.tmp / c()))
    (rig.tmp / c()).mkdir()
    env = [c().upper() for _ in range(4)]
    for name in env:
        monkeypatch.setenv(name, c())
    card = rig.tmp / f"{c()}.yaml"
    card.write_text(Path(CARD).read_text(encoding="utf-8").replace(
        "smoke", c()) + f"# {c()}\n", encoding="utf-8")
    cfg = rig.config([target, other], runner_label=c(), budget=budget(), target_over={
        0: {"model": str(card)}, 1: {"model": str(rig.tmp / c() / "m.yaml")}},
        notify={"channels": ["log", "webhook", "email"],
                "webhook": {"url_env": env[0], "token_env": env[1], "ca_file": f"/{c()}/ca.pem"},
                "email": {"host": f"{c()}.example", "port": 587, "security": "starttls",
                          "sender": f"{c()}@{c()}.example", "username_env": env[2],
                          "password_env": env[3], "recipients": [f"{c()}@{c()}.example"]}})
    for name in (target, other):
        tdir = campaign(root, name, last_exit=10, iterations=2, gating="per_gate")
        cid = c()
        meta = json.loads((tdir / "campaign.json").read_text(encoding="utf-8"))
        meta.update(id=cid, target=c(), created_ts=c(), card_id=c(), reports=[c(), c()],
                    routing={"surface": c(), "hunt": c(), "validate": c()})
        dump(tdir / "campaign.json", meta)
        dump(tdir / "campaign.jsonl", *[
            {**item(c(), status, cid), "ts": c(), "key": (key := c()), "ref_id": key,
             "finding_id": c(), "approved_by": f"ck_{c()}", "feedback": [c(), c()],
             "last": {"src": "to_recon", "dst": status, "event": "RECON_FAILED",
                      "reason": "RECON_FAILED", "actor": "human", "step": 1, "note": c()},
             c(): c()} for status in ("needs_human", "to_recon")],
            {"type": "dropped", "id": f"dr_{c()}", "ts": c(), "campaign_id": cid,
             "candidate": c(), "source": c(), "reason": "BAD_URL", "detail": c()})
        dump(tdir / "checkpoints.jsonl", *[
            {**checkpoint(c(), gate, stamp, [c(), c()], cid), "note": c(), c(): c()}
            for gate, stamp in (("after_recon", iso(T0 - 5)), ("before_hunt", iso(T0 - 4)))])
        for other_file in ("campaign_cards.jsonl", "endpoints.jsonl", "hypotheses.jsonl",
                           "findings.jsonl", "trajectories.jsonl", "surface.json",
                           "requests.jsonl", ".campaign.lock", ".ratelimit", "raw/r1.txt"):
            dump(tdir / other_file, {"id": c(), "title": c(), "url": f"https://{c()}/", c(): c()})
        dump(tdir / "scope.json", {"assets": [name, f"{c()}.example"],
                                   "exclusions": [f"{c()}.example"]})
        dump(tdir / "accounts.json", {"identities": {c(): {"Authorization": c()}}, c(): c()})
        for flag in ("KILL", "KILL_LLM"):
            dump(tdir / flag, {"reason": c(), "ts": c()})
        dump(hourly_cap_path(root, config.safe_target_name(name)), {"v": 1, "events": [T0 - 1]})
        dump(rd / "requests" / f"{config.safe_target_name(name)}.jsonl", {"url": c(), c(): c()})
    save_runner_state(root, RunnerState(
        label=c(), pid=4242, started_ts=T0, heartbeat_ts=T0 - 1, targets={
            target: TargetState(last_exit=10, wait_fingerprint=c()),
            other: TargetState(suspended="journal", wait_fingerprint=c()), c(): TargetState()},
        notified=[c(), c()], running=[target, c()]))
    for name in ("events.jsonl", "events.jsonl.1"):
        dump(rd / name, {"v": 1, "event": c(), "target": c(), "detail": c(), c(): c()})
    for flag in ("KILL", "KILL_LLM", "HALT", "STOP", "runner.lock", "state.lock", "meter.lock"):
        dump(rd / flag, {"kind": c(), "reason": c(), c(): c()})
    dump(token_meter_path(root), {"v": 1, "buckets": {str(MINUTE): [5, 1, 0]}})
    dump(cost_meter_path(root), {"v": 1, "currency": "EUR", "buckets": {}, "open": {}})
    assert cfg.targets[0].target == target and c.n > 150
    return c, cfg.source, target


def rpc(method: str, params: dict[str, Any] | None = None, rid: int = 1) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "method": method,
            **({} if params is None else {"params": params})}


CALL = rpc("tools/call", {"name": "runner_status", "arguments": {}}, 3)
TALK = [rpc("tools/list", rid=2), CALL]


def serve(monkeypatch: pytest.MonkeyPatch, rig: Rig, target: str, *extra: str,
          talk: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """The REAL ``bughunter mcp serve`` over an in-memory transport: the messages it sent."""
    transports: list[InMemoryTransport] = []

    def transport() -> InMemoryTransport:
        transports.append(InMemoryTransport(list(TALK if talk is None else talk)))
        return transports[-1]

    monkeypatch.setattr(cli, "StdioTransport", transport)
    monkeypatch.setattr(cli, "_runner_now", rig.clock)
    assert cli.main(["mcp", "serve", target, *extra]) == 0
    return transports[0].sent


def reply_text(message: dict[str, Any]) -> str:
    (content,) = message["result"]["content"]
    assert set(message["result"]) == {"content", "isError"}          # no structuredContent
    assert content["type"] == "text"
    text = content["text"]
    assert isinstance(text, str)
    return text


def with_scope(rig: Rig, target: str = "a.example") -> None:
    dump(rig.state / f"bughunter_{config.safe_target_name(target)}" / "scope.json",
         {"assets": [target], "exclusions": []})
    config.resolve_scope(target, create=False)   # S5: its scope.md view, as any command makes it


def test_no_canary_reaches_the_client_from_valid_files(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    _c, path, target = canary_world(rig, monkeypatch)
    sent = serve(monkeypatch, rig, target, "--runner-config", str(path))
    assert_clean(json.dumps(sent))
    assert "runner_status" in json.dumps(sent[0])
    doc = json.loads(reply_text(sent[1]))
    assert sent[1]["result"]["isError"] is False
    # not vacuous: the files were read, and what they say is there as numbers and flags
    assert doc["halts"] == {"kill_global": True, "llm_stop_global": True, "budget_halt": True,
                            "stop_requested": True}
    assert [t["alias"] for t in doc["targets"]] == ["t1", "t2"]
    assert all(t["readable"] and t["kill"] and t["llm_stop"] and t["needs_human"] == 1
               and t["pending"] == {"after_recon": 1, "before_hunt": 1, "before_report": 0}
               and t["requests_margin"] == 1199 for t in doc["targets"])
    assert doc["runner"] == {"state": "alive", "heartbeat_age_s": 1, "running": 1,
                             "memory_halt": False}
    assert doc["targets"][1]["suspended"] == "journal"
    assert doc["review"]["oldest_checkpoint_age_s"] == 5
    assert doc["budget"]["tokens"]["used"] == 5 and doc["budget"]["cost"]["state"] == "ok"


def _spots(node: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[tuple[Any, ...], bool]]:
    """``(path, is_key)`` of every key and of EVERY leaf (numbers included)."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield (*path, key), True
            yield from _spots(value, (*path, key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _spots(value, (*path, index))
    else:
        yield path, False


def _planted(doc: Any, path: tuple[Any, ...], is_key: bool) -> Any:
    out = copy.deepcopy(doc)
    node = out
    for part in path[:-1]:
        node = node[part]
    if is_key:
        node[f"{MARK}key"] = node.pop(path[-1])
    else:
        node[path[-1]] = f"{MARK}leaf"
    return out


def test_no_canary_in_any_key_or_leaf_of_any_document(rig: Rig) -> None:
    """One plant at a time: every key renamed, every leaf (number, enumeration, id…) replaced,
    in every document that is read."""
    cfg = full_world(rig)
    files = [".runner/runner.json", ".runner/meter.json", ".runner/cost.json",
             ".runner/reqcap/a.example.json", *(f"bughunter_a.example/{n}" for n in CAMPAIGN_FILES)]
    planted = replies = 0
    for rel in files:
        path = rig.state / rel
        before = path.read_bytes()
        records = ([json.loads(x) for x in before.splitlines()] if rel.endswith("jsonl")
                   else [json.loads(before)])
        for index, record in enumerate(records):
            for spot, is_key in _spots(record):
                docs = list(records)
                docs[index] = _planted(record, spot, is_key)
                dump(path, *docs)
                out = run_tool(PublicStatusSource(cfg, rig.clock, lambda: 0.0))
                assert_clean(out.text)
                assert out.is_error is False, (rel, spot)           # never fatal either
                planted += 1
                replies += json.loads(out.text) != FULL
        path.write_bytes(before)
    assert planted > 200 and replies > 100              # real plants, and most were noticed
    assert build(rig, cfg) == FULL


@pytest.mark.parametrize("exc", [
    OSError(13, "Permission denied", f"/var/{MARK}/state"), RuntimeError(f"{MARK} boom"),
    KeyError(MARK), ValueError(f"Bearer {MARK}"), RecursionError(MARK), MemoryError(MARK),
    UnicodeDecodeError("utf-8", MARK.encode(), 0, 1, MARK), AssertionError(MARK)])
@pytest.mark.parametrize("seam", [
    "load_runner_state", "read_view", "pending_checkpoints", "TokenMeter", "CostMeter",
    "HourlyCap", "KillSwitch", "budget_halt_engaged", "stop_requested", "public_status",
    "validate_public_status", "render_public_status", "runner_state_path", "token_meter_path",
    "cost_meter_path", "hourly_cap_path", "unreadable_view"])
def test_no_exception_message_reaches_the_client(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, seam: str, exc: Exception) -> None:
    cfg = full_world(rig)
    with_scope(rig)

    def boom(*_a: object, **_k: object) -> Any:
        raise exc

    monkeypatch.setattr(ps, seam, boom)
    sent = serve(monkeypatch, rig, "a.example", "--runner-config", str(cfg.source))
    assert_clean(json.dumps(sent))
    text = reply_text(sent[1])
    if sent[1]["result"]["isError"]:
        assert text == UNAVAILABLE
    else:
        validate_public_status(json.loads(text), ALIASES)


@pytest.mark.parametrize("var", ["BUGHUNTER_STATE_DIR", "BUGHUNTER_KILL_FILE",
                                 "BUGHUNTER_LLM_KILL_FILE"])
@pytest.mark.parametrize("value", [f"/nonexistent/{MARK}", f"{MARK}/\udcff", "x" * 5000 + MARK])
def test_a_hostile_variable_never_shows(rig: Rig, monkeypatch: pytest.MonkeyPatch, var: str,
                                        value: str) -> None:
    cfg = full_world(rig)
    source = PublicStatusSource(cfg, rig.clock, lambda: 0.0)
    monkeypatch.setenv(var, value)
    assert_clean(run_tool(source).text)


def test_the_tool_definition_is_constant_and_flagged_read_only(rig: Rig) -> None:
    a = runner_status_tool(lambda: "a")
    b = runner_status_tool(PublicStatusSource(full_world(rig), rig.clock, lambda: 0.0))
    assert (a.name, a.description, a.input_schema) == (b.name, b.description, b.input_schema)
    assert a.name == "runner_status" and a.description.isascii()
    assert a.input_schema == {"type": "object", "properties": {}, "additionalProperties": False}
    assert (a.requires_scope, a.requires_model, a.mutating) == (False, False, False)
    assert a.scope_targets({"url": "http://x/"}) == []
    for name in (*NAMES, "vps-test", "cp_1"):
        assert name not in a.description


# --- I107: read-only ---------------------------------------------------------------------------

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


@dataclass
class Spies:
    ops: list[str] = field(default_factory=list)
    mkdir_existing: list[str] = field(default_factory=list)
    opened: list[str] = field(default_factory=list)

    def install(self, m: pytest.MonkeyPatch) -> None:
        def refuse(name: str) -> Callable[..., Any]:
            def op(*a: Any, **_k: Any) -> Any:
                self.ops.append(f"{name} {a[:2]}")
                raise AssertionError(name)
            return op

        for name in ("makedirs", "unlink", "remove", "rmdir", "truncate", "ftruncate", "replace",
                     "rename", "symlink", "link", "mkfifo", "mknod", "chmod", "utime", "fsync",
                     "write"):
            m.setattr(os, name, refuse(name))
        for name in ("flock", "lockf"):
            m.setattr(fcntl, name, refuse(name))
        real_mkdir, real_os_open, real_open = os.mkdir, os.open, io.open

        def mkdir(path: Any, *a: Any, **k: Any) -> None:
            assert os.path.isdir(path), f"mkdir would create {path}"
            self.mkdir_existing.append(os.fspath(path))
            real_mkdir(path, *a, **k)

        def os_open(path: Any, flags: int, *a: Any, **k: Any) -> int:
            if flags & _WRITE_FLAGS:
                refuse("os.open")(path, flags)
            return real_os_open(path, flags, *a, **k)

        def any_open(file: Any, mode: str = "r", *a: Any, **k: Any) -> Any:
            if any(ch in mode for ch in "wax+"):
                refuse("open")(file, mode)
            self.opened.append(os.fspath(file) if not isinstance(file, int) else str(file))
            return real_open(file, mode, *a, **k)

        m.setattr(os, "mkdir", mkdir)
        m.setattr(os, "open", os_open)
        m.setattr(io, "open", any_open)
        m.setattr(builtins, "open", any_open)


def snapshot(root: Path) -> list[tuple[Any, ...]]:
    """Every entry with its type, inode, size and times (nothing is opened)."""
    out: list[tuple[Any, ...]] = []
    for dirpath, dirs, files in os.walk(root):
        for name in sorted([*dirs, *files]):
            st = os.lstat(os.path.join(dirpath, name))
            out.append((dirpath, name, st.st_mode, st.st_ino, st.st_size, st.st_mtime_ns,
                        st.st_ctime_ns, st.st_nlink))
    return sorted(out)


def corrupt_world(rig: Rig) -> RunnerConfig:
    cfg = full_world(rig)
    for path in (runner_state_path(rig.state), token_meter_path(rig.state),
                 cost_meter_path(rig.state), hourly_cap_path(rig.state, "a.example"),
                 *(rig.state / "bughunter_a.example" / n for n in CAMPAIGN_FILES)):
        path.write_bytes(b'{"torn": ')
    return cfg


WORLDS: dict[str, Callable[[Rig], RunnerConfig]] = {
    "blank": lambda rig: rig.config(NAMES, budget=budget()), "normal": full_world,
    "corrupt": corrupt_world}


@pytest.mark.parametrize("world", sorted(WORLDS))
def test_nothing_is_written_locked_nor_created(rig: Rig, monkeypatch: pytest.MonkeyPatch,
                                               world: str) -> None:
    cfg = WORLDS[world](rig)
    before = snapshot(rig.tmp)
    spies = Spies()
    with monkeypatch.context() as m:
        spies.install(m)
        out = run_tool(PublicStatusSource(cfg, rig.clock, lambda: 0.0))
    assert out.is_error is False and spies.ops == []
    assert snapshot(rig.tmp) == before
    if world == "normal":       # the only tolerated primitive: mkdir of an EXISTING directory
        assert set(spies.mkdir_existing) == {str(rig.state / f"bughunter_{n}") for n in NAMES[:4]}
        assert len(spies.opened) >= 12
    elif world == "blank":
        assert spies.mkdir_existing == [] and not rig.state.exists()


def test_the_write_spies_are_not_vacuous(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    for act in (lambda: (rig.tmp / "x").write_text("x"), lambda: os.replace("a", "b"),
                lambda: os.open(rig.tmp / "y", os.O_RDWR | os.O_CREAT),
                lambda: (rig.tmp / "new").mkdir(), lambda: fcntl.flock(0, fcntl.LOCK_SH)):
        with monkeypatch.context() as m:
            Spies().install(m)
            with pytest.raises(AssertionError):
                act()


STATE_FILES = (".runner/runner.json", ".runner/meter.json", ".runner/cost.json",
               ".runner/reqcap/a.example.json",
               *(f"bughunter_a.example/{n}" for n in CAMPAIGN_FILES))
WHEN_BAD: dict[str, dict[str, object]] = {
    ".runner/runner.json": BAD_STATE,
    ".runner/meter.json": NO_METER, ".runner/cost.json": NO_COST,
    ".runner/reqcap/a.example.json": {"targets.0.requests_margin": None},
    **{f"bughunter_a.example/{n}": NO_CAMPAIGN_A for n in CAMPAIGN_FILES}}


def place(path: Path, kind: str) -> None:
    """Replace ``path`` by something that must never be opened nor followed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    saved = path.with_name("." + path.name + ".saved")
    if path.exists():
        os.rename(path, saved)
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "dir":
        path.mkdir()
    elif kind == "file":
        path.touch()
    elif kind == "link":                # to the VALID document: a link is refused as such
        path.symlink_to(saved)
    elif kind == "dangling":
        path.symlink_to(path.parent / "absent")
    elif kind == "loop":
        path.symlink_to(path.name)
    elif kind == "link to fifo":
        os.mkfifo(path.with_name("pipe"))
        path.symlink_to("pipe")
    elif kind == "device":
        path.symlink_to("/dev/zero")
    elif kind == "huge":                # sparse: one byte over the limit
        with path.open("wb") as fh:
            fh.truncate(ps.PUBLIC_MAX_FILE_BYTES + 1)
    else:
        raise AssertionError(kind)


@pytest.mark.parametrize("kind", ["fifo", "dir", "link", "dangling", "loop", "link to fifo",
                                  "device", "huge"])
@pytest.mark.parametrize("rel", STATE_FILES)
def test_a_special_file_is_unreadable_and_never_blocks(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, rel: str, kind: str) -> None:
    cfg = full_world(rig)
    place(rig.state / rel, kind)
    before = snapshot(rig.tmp)
    spies = Spies()
    with monkeypatch.context() as m:
        spies.install(m)
        doc = build(rig, cfg)
    assert doc == patched(FULL, WHEN_BAD[rel])
    assert str(rig.state / rel) not in spies.opened           # not even opened
    assert snapshot(rig.tmp) == before


@pytest.mark.parametrize("rel", [r for r in STATE_FILES if not r.endswith("jsonl")])
def test_the_size_limit_is_exact(rig: Rig, monkeypatch: pytest.MonkeyPatch, rel: str) -> None:
    """A VALID document padded with blanks: readable at the limit, not one byte above."""
    cfg = full_world(rig)
    assert ps.PUBLIC_MAX_FILE_BYTES == 16 * 1024 * 1024
    path = rig.state / rel
    limit = 2 * max(p.stat().st_size for p in rig.state.rglob("*") if p.is_file())
    monkeypatch.setattr(ps, "PUBLIC_MAX_FILE_BYTES", limit)
    raw = path.read_bytes()
    path.write_bytes(raw + b" " * (limit - len(raw)))
    assert build(rig, cfg) == FULL
    path.write_bytes(raw + b" " * (limit + 1 - len(raw)))
    assert build(rig, cfg) == patched(FULL, WHEN_BAD[rel])


@pytest.mark.parametrize("rel", STATE_FILES)
def test_16_mib_is_read_and_one_more_byte_never_opened(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, rel: str) -> None:
    """Sparse files of the REAL size, on each reader."""
    cfg = full_world(rig)
    path = rig.state / rel
    for size, read in ((16 * 1024 * 1024, True), (16 * 1024 * 1024 + 1, False)):
        with path.open("wb") as fh:
            fh.truncate(size)
        spies = Spies()
        with monkeypatch.context() as m:
            spies.install(m)
            doc = build(rig, cfg)
        assert (str(path) in spies.opened) is read
        if not read or not rel.endswith("jsonl"):       # (NULs in a ledger: a torn last line)
            assert doc == patched(FULL, WHEN_BAD[rel])


@pytest.mark.parametrize("rel", STATE_FILES)
def test_an_uninspectable_file_is_unreadable(rig: Rig, monkeypatch: pytest.MonkeyPatch,
                                             rel: str) -> None:
    cfg = full_world(rig)
    real = os.lstat

    def lstat(path: Any, *a: Any, **k: Any) -> os.stat_result:
        if os.fspath(path) == str(rig.state / rel):
            raise PermissionError(13, "denied", str(path))
        return real(path, *a, **k)

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", lstat)
        assert build(rig, cfg) == patched(FULL, WHEN_BAD[rel])


def test_each_campaign_file_is_checked_again_before_the_second_read(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    """``pending_checkpoints`` re-reads the files: they are inspected again first."""
    cfg = full_world(rig)
    real = ps.read_view

    def view(target: str) -> Any:
        found = real(target)
        path = rig.state / "bughunter_a.example" / "checkpoints.jsonl"
        if target == "a.example" and path.is_file():
            place(path, "fifo")
        return found

    monkeypatch.setattr(ps, "read_view", view)
    doc = build(rig, cfg)
    assert doc == put(FULL, "review.oldest_checkpoint_age_s", None)


@pytest.mark.parametrize(("rel", "kind"), [
    (rel, kind) for rel in (".runner", ".runner/reqcap", "bughunter_a.example")
    for kind in ("fifo", "file", "dangling", "loop")])
def test_a_special_directory_never_blocks(rig: Rig, rel: str, kind: str) -> None:
    cfg = full_world(rig)
    place(rig.state / rel, kind)
    before = snapshot(rig.tmp)
    doc = build(rig, cfg)
    assert snapshot(rig.tmp) == before
    if rel == "bughunter_a.example":
        assert doc["targets"][0]["readable"] is False
    assert doc["targets"][1]["readable"] is True


def test_it_works_while_every_lock_is_held(rig: Rig) -> None:
    cfg = full_world(rig)
    runner = RunnerLock.acquire(rig.state)
    assert runner is not None
    with state_lock(rig.state), CampaignStore(rig.state / "bughunter_a.example").lock(), \
            (rig.runner_dir() / "meter.lock").open("w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        assert build(rig, cfg) == FULL
    runner.release()


@pytest.mark.parametrize("commands", [
    [["kill"]], [["kill", "--llm"]], [["kill", "--target", "a.example"]],
    [["kill"], ["kill", "--llm"], ["kill", "--llm", "--target", "a.example"], ["stop"]]])
def test_it_answers_under_every_stop_and_changes_none(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, commands: list[list[str]]) -> None:
    cfg = full_world(rig)
    with_scope(rig)
    dump(rig.runner_dir() / "HALT", {"kind": "TOKEN_BUDGET", "ts": T0})
    for argv in commands:
        extra = ["--config", str(cfg.source)] if argv[0] == "stop" else []
        assert cli.main(["runner", *argv, *extra]) == 0
    before = tree(rig.state)
    sent = serve(monkeypatch, rig, "a.example", "--runner-config", str(cfg.source),
                 talk=[CALL] * 3)
    assert tree(rig.state) == before
    for message in sent:
        doc = json.loads(reply_text(message))
        flat = [a for argv in commands for a in [argv]]
        assert doc["halts"]["budget_halt"] is True
        assert doc["halts"]["kill_global"] is (["kill"] in flat)
        assert doc["halts"]["llm_stop_global"] is (["kill", "--llm"] in flat)
        assert doc["halts"]["stop_requested"] is (["stop"] in flat)
        assert doc["targets"][0]["kill"] is (["kill", "--target", "a.example"] in flat)
        assert doc["targets"][0]["llm_stop"] is (
            ["kill", "--llm", "--target", "a.example"] in flat)


def test_a_model_card_and_a_network_are_never_needed(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = full_world(rig)
    with_scope(rig)

    def refuse(*_a: object, **_k: object) -> Any:
        raise AssertionError("model or network")

    monkeypatch.setattr(cli, "make_provider", refuse)
    real = McpRuntime

    def runtime(**k: Any) -> McpRuntime:
        return real(**{**k, "http_factory": refuse})

    monkeypatch.setattr(cli, "McpRuntime", runtime)
    sent = serve(monkeypatch, rig, "a.example", "--runner-config", str(cfg.source))
    assert json.loads(reply_text(sent[1])) == FULL


def test_files_replaced_and_torn_while_it_reads(rig: Rig) -> None:
    """A writer replaces (and tears) every file meanwhile: each reply is a valid document."""
    cfg = full_world(rig)
    good = {rel: (rig.state / rel).read_bytes() for rel in STATE_FILES}
    stop = threading.Event()
    rounds = [0]

    def writer() -> None:
        while not stop.is_set():
            for rel, raw in good.items():
                path = rig.state / rel
                tmp = path.with_name(f".{path.name}.w")
                tmp.write_bytes(raw)
                os.replace(tmp, path)
                path.write_bytes(raw[: len(raw) // 2])          # a torn, non-atomic write
                path.unlink()
                path.write_bytes(raw)
            rounds[0] += 1

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    states: set[str] = set()
    try:
        for _ in range(150):
            doc = build(rig, cfg)                               # validated and rendered
            states.add(doc["runner"]["state"])
            assert [t["alias"] for t in doc["targets"]] == ["t1", "t2", "t3", "t4", "t5"]
            assert doc["targets"][1:] == FULL["targets"][1:] or doc["runner"]["state"] != "alive"
    finally:
        stop.set()
        thread.join(10)
    assert not thread.is_alive() and rounds[0] > 0
    for rel, raw in good.items():
        (rig.state / rel).write_bytes(raw)
    assert build(rig, cfg) == FULL


def test_large_readable_files_are_read_whole(rig: Rig) -> None:
    cfg = full_world(rig)
    path = rig.state / "bughunter_a.example" / "campaign.jsonl"
    line = json.dumps(item("wi_1", "needs_human")) + "\n"
    path.write_text(line * 20_000 + json.dumps(item("wi_2", "to_recon")) + "\n",
                    encoding="utf-8")
    assert build(rig, cfg)["targets"][0]["needs_human"] == 1
    dump(hourly_cap_path(rig.state, "a.example"), {"v": 1, "events": [T0] * 200_000})
    assert build(rig, cfg)["targets"][0]["requests_margin"] == 0


# --- I107/I105: the code -----------------------------------------------------------------------

def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _imports(path: Path) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            out |= {f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names}
    return out


def test_ast_mcp_never_imports_the_runner() -> None:
    for path in sorted((SRC / "mcp").rglob("*.py")):
        assert not [n for n in _imports(path) if "runner" in n.lower()], path
        for node in ast.walk(_tree(path)):
            assert not (isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and node.value.startswith("bughunter.runner")), path


def test_ast_the_module_names_no_writer_lock_network_nor_reservation() -> None:
    path = SRC / "runner" / "public_status.py"
    names = {n.id if isinstance(n, ast.Name) else n.attr for n in ast.walk(_tree(path))
             if isinstance(n, ast.Name | ast.Attribute)}
    assert not names & {
        "state_lock", "RunnerLock", "lock", "locked", "flock", "save_runner_state", "write_stop",
        "consume_stop", "atomic_write_text", "append_jsonl", "write_json", "repair_tail", "open",
        "write_text", "write_bytes", "mkdir", "unlink", "replace", "touch", "admit", "reserve",
        "settle", "record", "charge", "try_consume", "CampaignStore", "Memory", "load_dotenv",
        "environ", "getenv", "EventLog", "dispatch_safely", "subprocess", "socket", "httpx",
        "check_llm", "Halt", "print", "logging", "review_queue"}
    assert "check" not in {n.attr for n in ast.walk(_tree(path)) if isinstance(n, ast.Attribute)}
    assert not [n for n in _imports(path) if any(
        bad in n for bad in ("httpx", "socket", "subprocess", "logging", "mcp", "llm", "notify",
                             "channels", "supervisor", "events"))]


def test_ast_the_tool_is_built_only_by_the_cli_helper() -> None:
    sites: dict[str, set[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        for fn in ast.walk(_tree(path)):
            if isinstance(fn, ast.FunctionDef):
                for node in ast.walk(fn):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and (
                            node.func.id in ("runner_status_tool", "PublicStatusSource",
                                             "_mcp_runner_tools")):
                        sites.setdefault(node.func.id, set()).add(
                            f"{path.relative_to(SRC).as_posix()}:{fn.name}")
    assert sites == {
        "runner_status_tool": {"cli.py:_mcp_runner_tools"},
        "PublicStatusSource": {"cli.py:_mcp_runner_tools"},
        "_mcp_runner_tools": {"cli.py:cmd_mcp_serve", "cli.py:cmd_mcp_doctor"}}


# --- I108: off by default ----------------------------------------------------------------------

ALIAS_REFUSAL = ("an alias names a configured target (choose t1, t2\u2026 or a neutral word)")
BASE_TOOLS = ["status", "recon", "http_probe", "idor_probe", "surface", "hunt", "validate",
              "auth_login"]


def _listed(message: dict[str, Any]) -> list[str]:
    return [t["name"] for t in message["result"]["tools"]]


def test_without_the_flag_the_tool_does_not_exist(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = full_world(rig)
    with_scope(rig)
    assert [t.name for t in build_registry()] == BASE_TOOLS
    plain = serve(monkeypatch, rig, "a.example")
    monkeypatch.setenv("BUGHUNTER_RUNNER_CONFIG", str(cfg.source))
    with_env = serve(monkeypatch, rig, "a.example")
    assert json.dumps(plain) == json.dumps(with_env)                  # byte for byte
    assert _listed(plain[0]) == BASE_TOOLS[:-1]
    assert reply_text(plain[1]) == "unknown tool: runner_status"
    flagged = serve(monkeypatch, rig, "a.example", "--runner-config", str(cfg.source))
    assert _listed(flagged[0]) == [*BASE_TOOLS[:-1], "runner_status"]
    assert json.dumps(flagged[0]["result"]["tools"][:-1]) == json.dumps(
        plain[0]["result"]["tools"])                                  # the others unchanged
    assert json.loads(reply_text(flagged[1])) == FULL


def test_without_the_flag_the_server_is_built_exactly_as_before(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = full_world(rig)
    with_scope(rig)
    built: list[tuple[int, dict[str, Any]]] = []
    real = McpServer

    def server(*a: Any, **k: Any) -> McpServer:
        built.append((len(a), k))
        return real(*a, **k)

    monkeypatch.setattr(cli, "McpServer", server)
    serve(monkeypatch, rig, "a.example")
    serve(monkeypatch, rig, "a.example", "--runner-config", str(cfg.source))
    assert built[0] == (1, {})
    assert built[1][0] == 1 and list(built[1][1]) == ["registry"]


def test_the_config_is_read_once_at_start(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = full_world(rig)
    with_scope(rig)
    reads: list[Path] = []
    real = cli.load_runner_config

    def load(path: Path) -> RunnerConfig:
        reads.append(path)
        return real(path)

    monkeypatch.setattr(cli, "load_runner_config", load)
    mono = iter(range(0, 10_000, 100))
    monkeypatch.setattr(cli.time, "monotonic", lambda: float(next(mono)))
    sent = serve(monkeypatch, rig, "a.example", "--runner-config", str(cfg.source),
                 talk=[CALL, CALL, CALL])
    assert [json.loads(reply_text(m)) for m in sent] == [FULL] * 3 and reads == [cfg.source]


@pytest.mark.parametrize("command", ["serve", "doctor"])
@pytest.mark.parametrize("case", ["empty", "blank", "missing", "directory", "yaml", "key",
                                  "alias", "too big"])
def test_an_unusable_runner_config_exits_2_before_anything_is_built(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        command: str, case: str) -> None:
    cfg = full_world(rig)
    with_scope(rig)
    monkeypatch.setenv("BUGHUNTER_RUNNER_CONFIG", str(cfg.source))      # never a fallback
    bad = rig.tmp / "bad.yaml"
    value = {"empty": "", "blank": "  ", "missing": str(rig.tmp / "no"),
             "directory": str(rig.tmp)}.get(case, str(bad))
    raw = cfg.source.read_text(encoding="utf-8")
    bad.write_text({"yaml": "a: [", "key": raw + f"unknown_key: {MARK}\n",
                    "alias": raw.replace("alias: t2", "alias: my-example"),
                    "too big": raw + "#" * 70_000}.get(case, raw), encoding="utf-8")

    def refuse(*_a: object, **_k: object) -> Any:
        raise AssertionError("built")

    monkeypatch.setattr(cli.config, "build_guard", refuse)
    for name in ("McpRuntime", "McpServer", "build_mcp_report", "StdioTransport"):
        monkeypatch.setattr(cli, name, refuse)
    before = tree(rig.state)
    assert cli.main(["mcp", command, "a.example", "--runner-config", value]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("error: ") and MARK not in out.err
    if case == "alias":
        assert out.err == (f"error: targets[1].alias: {ALIAS_REFUSAL}\n")    # key, never value
    assert tree(rig.state) == before


def test_the_flag_comes_before_the_scope_check_and_after_the_routing_refusal(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--routing", "x.yaml", "mcp", "serve", "a.example", "--runner-config",
                     ""]) == 2
    assert "routing is not supported" in capsys.readouterr().err
    assert cli.main(["mcp", "serve", "a.example", "--runner-config", ""]) == 2
    assert "runner config path is empty" in capsys.readouterr().err
    cfg = rig.config(["a.example"])
    assert cli.main(["mcp", "serve", "a.example", "--runner-config", str(cfg.source)]) == 2
    assert "refuses to start without a loaded scope" in capsys.readouterr().err
    assert not rig.state.exists()


def test_the_doctor_lists_it_only_under_the_flag(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = full_world(rig)
    with_scope(rig)
    assert cli.main(["mcp", "doctor", "a.example"]) == 0
    plain = capsys.readouterr().out
    monkeypatch.setenv("BUGHUNTER_RUNNER_CONFIG", str(cfg.source))
    assert cli.main(["mcp", "doctor", "a.example"]) == 0
    assert capsys.readouterr().out == plain and "runner_status" not in plain
    before = tree(rig.state)
    assert cli.main(["mcp", "doctor", "a.example", "--runner-config", str(cfg.source)]) == 0
    flagged = capsys.readouterr().out
    line = "  - runner_status: exposed [no-scope]\n"
    assert flagged.count(line) == 1 and flagged.replace(line, "") == plain
    assert tree(rig.state) == before


def test_the_report_takes_extra_tools_last_and_optionally() -> None:
    import inspect

    parameters = inspect.signature(build_mcp_report).parameters
    assert list(parameters)[-1] == "extra_tools" and parameters["extra_tools"].default == ()

    def report(**k: Any) -> list[str]:
        made = build_mcp_report(target="a.example", scope=None, card=None, enable_mutation=False,
                                models_dir=Path("models"), **k)
        return [t.name for t in made.tools]

    assert report() == BASE_TOOLS
    assert report(extra_tools=[runner_status_tool(lambda: "")]) == [*BASE_TOOLS, "runner_status"]


def test_the_shipped_connectors_do_not_enable_it() -> None:
    root = Path(__file__).resolve().parents[1] / "packaging"
    configs = [p for p in root.rglob("*.json")]
    assert len(configs) >= 3
    for path in configs:
        assert "runner-config" not in path.read_text(encoding="utf-8")


# --- I108: failure, cache, bounds --------------------------------------------------------------

@pytest.mark.parametrize("exc", [
    OSError(2, "No such file", "/var/lib/bughunter/state/a.example"), RuntimeError("a.example"),
    ValueError("x"), RecursionError(), MemoryError(), KeyError("a.example"), StopIteration(),
    AssertionError("x")])
def test_a_failing_source_gives_the_fixed_reply(exc: Exception) -> None:
    def boom() -> str:
        raise exc

    out = run_tool(boom)
    assert (out.text, out.is_error, out.structured) == (UNAVAILABLE, True, None)
    assert RUNNER_STATUS_UNAVAILABLE == UNAVAILABLE == json.dumps(
        {"error": "unavailable", "v": 1}, sort_keys=True, separators=(",", ":"))


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3), Halt("KILL_SWITCH", "x")])
def test_a_base_exception_is_not_swallowed(exc: BaseException) -> None:
    def boom() -> str:
        raise exc

    with pytest.raises(type(exc)):
        run_tool(boom)


@pytest.mark.parametrize("clock", [float("nan"), float("inf"), -1.0, 2.0**60])
def test_an_unusable_clock_is_unavailable(rig: Rig, clock: float) -> None:
    out = run_tool(PublicStatusSource(full_world(rig), lambda: clock, lambda: 0.0))
    assert (out.text, out.is_error) == (UNAVAILABLE, True)


class _Trap(dict):  # type: ignore[type-arg]
    def _no(self, *_a: object, **_k: object) -> Any:
        raise AssertionError("the arguments were read")

    __getitem__ = get = __iter__ = __contains__ = __len__ = keys = items = values = _no
    __bool__ = __str__ = __repr__ = __eq__ = _no  # type: ignore[assignment]
    __hash__ = None  # type: ignore[assignment]


def test_the_arguments_are_ignored(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = full_world(rig)
    tool = runner_status_tool(PublicStatusSource(cfg, rig.clock, lambda: 0.0))
    out = tool.handler(None, _Trap())  # type: ignore[arg-type]
    assert (out.is_error, json.loads(out.text)) == (False, FULL)
    with_scope(rig)
    odd = {"target": "b.example", "path": "../../etc/passwd", "url": "http://evil.example/",
           "v": 2, "x" * 100: None}
    sent = serve(monkeypatch, rig, "a.example", "--runner-config", str(cfg.source), talk=[
        rpc("tools/call", {"name": "runner_status", "arguments": odd}),
        rpc("tools/call", {"name": "runner_status"})])
    assert [json.loads(reply_text(m)) for m in sent] == [FULL, FULL]


class Mono:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def counted(rig: Rig, monkeypatch: pytest.MonkeyPatch
            ) -> tuple[PublicStatusSource, Mono, list[int]]:
    calls: list[int] = []
    cfg, mono = full_world(rig), Mono()
    real = ps.public_status

    def spy(*a: Any, **k: Any) -> dict[str, Any]:
        calls.append(1)
        return real(*a, **k)

    monkeypatch.setattr(ps, "public_status", spy)
    return PublicStatusSource(cfg, rig.clock, mono), mono, calls


def test_the_reply_is_cached_five_seconds(
        rig: Rig, counted: tuple[PublicStatusSource, Mono, list[int]]) -> None:
    source, mono, calls = counted
    first = source()
    dump(rig.runner_dir() / "HALT", {})
    rig.clock.now += 100
    for step in (0.0, 1.0, 3.9, 0.0):
        mono.now += step
        assert source() == first
    assert len(calls) == 1 and ps.PUBLIC_CACHE_S == 5.0
    mono.now = 1005.0                                             # exactly 5 s: expired
    second = json.loads(source())
    assert len(calls) == 2 and second["halts"]["budget_halt"] is True
    assert second["generated_ts"] == int(T0) + 100
    mono.now = 1009.0
    assert json.loads(source()) == second and len(calls) == 2     # a fresh 5 s from the recompute


def test_a_monotonic_clock_that_goes_back_recomputes(
        counted: tuple[PublicStatusSource, Mono, list[int]]) -> None:
    source, mono, calls = counted
    source()
    mono.now -= 0.5
    source()
    assert len(calls) == 2
    mono.now = float("nan")
    source()
    assert len(calls) == 3


def test_a_failure_is_never_cached_and_never_serves_an_old_reply(
        rig: Rig, monkeypatch: pytest.MonkeyPatch,
        counted: tuple[PublicStatusSource, Mono, list[int]]) -> None:
    source, mono, calls = counted
    source()
    mono.now += 10
    with monkeypatch.context() as m:
        m.setattr(ps, "validate_public_status", lambda *_a: (_ for _ in ()).throw(ValueError("x")))
        for _ in range(3):
            assert run_tool(source).text == UNAVAILABLE
        mono.now -= 10                                            # back inside the old 5 s
        assert run_tool(source).text == UNAVAILABLE
    assert len(calls) == 5                                        # tried again each time
    assert json.loads(run_tool(source).text) == FULL              # and it works at once again
    assert len(calls) == 6


def test_the_state_root_is_resolved_at_each_computation(
        rig: Rig, monkeypatch: pytest.MonkeyPatch,
        counted: tuple[PublicStatusSource, Mono, list[int]]) -> None:
    source, mono, _calls = counted
    assert json.loads(source())["runner"]["state"] == "alive"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(rig.tmp / "elsewhere"))
    mono.now += 10
    doc = json.loads(source())
    assert doc["runner"]["state"] == "never" and not doc["targets"][0]["readable"]


def many_targets(rig: Rig, n: int, alias: str = "{0:03d}" + "x" * 29) -> RunnerConfig:
    """``n`` targets at the LARGEST entry: long alias, every number at 2^53."""
    names = [f"h{i}.example" for i in range(n)]
    cfg = rig.config(names, budget=budget(), target_over={
        i: {"alias": alias.format(i), "requests_per_hour": 2**53} for i in range(n)})
    for name in names:
        campaign(rig.state, name, st="abandoned", last_exit=130, iterations=2**53,
                 max_iterations=2**53)
    save_runner_state(rig.state, RunnerState(heartbeat_ts=T0, targets={
        name: TargetState(suspended="cap_state", consecutive_errors=2**53,
                          next_eligible_ts=2.0**53) for name in names}, running=names[::2]))
    return cfg


@pytest.mark.parametrize(("n", "shown"), [(1, 1), (28, 28), (33, None), (256, None)])
def test_the_reply_is_bounded_and_counts_what_it_omits(
        rig: Rig, monkeypatch: pytest.MonkeyPatch, n: int, shown: int | None) -> None:
    cfg = many_targets(rig, n)
    pendings = tuple((f"ck_{i}", gate, 1) for i in range(99)
                     for gate in ("after_recon", "before_hunt", "before_report"))
    real = ps.read_view
    monkeypatch.setattr(ps, "read_view", lambda t: replace(
        real(t), needs_human=10**13, pendings=pendings))
    text = PublicStatusSource(cfg, rig.clock, lambda: 0.0)()
    assert len(text.encode("utf-8")) <= 16384 and text.isascii()
    doc = json.loads(text)
    assert text == json.dumps(doc, sort_keys=True, separators=(",", ":"))     # compact, sorted
    kept = len(doc["targets"])
    assert (doc["targets_total"], doc["targets_omitted"]) == (n, n - kept)
    assert [t["alias"] for t in doc["targets"]] == [t.alias for t in cfg.targets[:kept]]
    validate_public_status(doc, frozenset(t.alias for t in cfg.targets))
    if shown is not None:
        assert kept == shown
    else:
        assert 20 <= kept < 32
        # not one more would fit
        bigger = {**doc, "targets": [*doc["targets"], doc["targets"][-1]],
                  "targets_omitted": n - kept - 1}
        assert len(json.dumps(bigger, sort_keys=True, separators=(",", ":"))) > 16384
    # omitted targets still count in the totals
    assert doc["review"]["suspended"] == n
    assert doc["runner"]["running"] == len(range(0, n, 2))


def test_at_most_32_targets_even_when_small(rig: Rig) -> None:
    names = [f"h{i}.example" for i in range(40)]
    cfg = rig.config(names)
    campaign(rig.state, names[39], items=[item("wi_1", "needs_human")])
    doc = json.loads(PublicStatusSource(cfg, rig.clock, lambda: 0.0)())
    assert (len(doc["targets"]), doc["targets_total"], doc["targets_omitted"]) == (32, 40, 8)
    assert doc["review"]["needs_human"] == 1


def test_rendering_never_cuts_nor_mutates_a_document() -> None:
    doc = copy.deepcopy(FULL)
    assert json.loads(render_public_status(doc)) == FULL == doc
    assert render_public_status({**FULL, "v": "\u00e9"}).isascii()
    with pytest.raises(ValueError, match="too large"):
        render_public_status({**FULL, "v": "x" * 20_000})
    with pytest.raises(ValueError, match="JSON compliant"):
        render_public_status(put(FULL, "generated_ts", float("nan")))
    exact = {**FULL, "v": ""}
    pad = 16384 - len(render_public_status(exact))
    assert len(render_public_status({**exact, "v": "x" * pad})) == 16384
    one_more = json.loads(render_public_status({**exact, "v": "x" * (pad + 1)}))
    assert (len(one_more["targets"]), one_more["targets_omitted"]) == (4, 1)


def test_256_targets_with_special_files_stay_bounded(rig: Rig) -> None:
    cfg = many_targets(rig, 256, "t{0}")
    for tc in cfg.targets[::5]:
        place(rig.state / f"bughunter_{tc.target}" / "campaign.jsonl", "fifo")
    doc = json.loads(PublicStatusSource(cfg, rig.clock, lambda: 0.0)())
    assert doc["targets"][0]["readable"] is False and doc["targets"][1]["readable"] is True


# --- aliases -----------------------------------------------------------------------------------

@pytest.mark.parametrize(("alias", "target", "expected"), [
    ("t1", "acme.example", False), ("acme", "acme.example", True), ("ACME-1", "acme.example", True),
    ("ac-me", "acme.example", True), ("a_c_m_e", "ACME.example", True),
    ("myexample", "acme.example", True), ("prod-acme-eu", "www.acme.io", True),
    ("shop", "t-shop.io", True), ("www", "www.abc.io", False), ("abc", "www.abc.io", False),
    ("abcio", "abc.io", True), ("wwwabcio", "www.abc.io", True), ("abc-io", "abc.io", True),
    ("a-b", "a.b", False), ("ab", "a.b", False), ("abcd", "a.b.c.d", True),
    ("xabcdx", "a.b.c.d", True), ("acm", "acme.example", False), ("acmx", "acme.example", False),
    ("neutral", "acme.example", False), ("x10203", "10.2.0.3", True),
    ("n192", "192.168.1.1", False),
    ("https", "https://acme.io/app", True), ("caf", "café.fr", False), ("t1", "t1.io", False),
    ("t1io", "t1.io", True), ("t", "", False), ("t", "***", False)])
def test_alias_names_target(alias: str, target: str, expected: bool) -> None:
    assert alias_names_target(alias, target) is expected


def test_the_default_aliases_never_name_a_target() -> None:
    for n in range(1, 1000):
        for target in (f"host{n}.acme.example", f"t{n}.example", f"t{n}", f"at{n}b.io"):
            assert not alias_names_target(f"t{n}", target)


@pytest.mark.parametrize(("alias", "target", "expected"), [
    # rule 1: only the exact default form
    ("t999", "t999.io", False), ("T999", "t999.io", True), ("t1000", "t1000.io", True),
    ("t099", "t099.io", True), ("t0999", "t0999.io", True), ("t-999", "t999.io", True),
    ("t999a", "t999.io", True), ("xt999", "t999.io", True), ("t999\n", "t999.io", True),
    # rule 4: a part of the name, final digits aside, 4 characters or more
    ("acme", "acmecorp.com", True), ("corp", "acmecorp.com", True),
    ("acmeco", "acmecorp.com", True), ("acme1", "acmecorp.com", True),
    ("ac-me2", "acmecorp.com", True), ("ACME99", "acmecorp.com", True),
    ("ecor", "acmecorp.com", True), ("pcom", "acmecorp.com", True), ("eco", "acmecorp.com", False),
    ("eco1", "acmecorp.com", False), ("eco123456", "acmecorp.com", False),
    ("acmx1", "acmecorp.com", False), ("1acm", "acmecorp.com", False),
    ("ecom", "acme.com", True), ("prod", "myproduct.io", True), ("acme-red", "acmecorp.com", False),
    ("a1b2", "xa1b2y.io", False), ("a1b2c", "xa1b2cy.io", True), ("a1bc2", "xa1bcy.io", True),
    ("abc123", "xabc123y.io", False),        # final digits removed first: "abc" is too short
    ("12acme", "acmecorp.com", False), ("acme1234567890", "acmecorp.com", True),
    ("acme0", "acmecorp.com", True),         # only FINAL digits, every digit
    ("1234", "x1234y.io", False), ("acme", "h1-prog", False)])
def test_alias_names_target_in_both_directions(alias: str, target: str, expected: bool) -> None:
    assert alias_names_target(alias, target) is expected


def test_the_alias_rule_affects_neither_the_runner_nor_the_notifications(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = rig.config(["acme.example"], target_over={0: {"alias": "acme"}})
    assert cli.main(["runner", "status", "--config", str(cfg.source), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["targets"][0]["alias"] == "acme"
    assert cli.main(["mcp", "doctor", "acme.example", "--runner-config", str(cfg.source)]) == 2
    assert capsys.readouterr().err == f"error: targets[0].alias: {ALIAS_REFUSAL}\n"


def refusal(rig: Rig, capsys: pytest.CaptureFixture[str], command: str, names: list[str],
            aliases: dict[int, str]) -> str | None:
    """The stderr of a refused ``mcp <command> --runner-config`` (``None``: accepted)."""
    cfg = rig.config(names, target_over={i: {"alias": a} for i, a in aliases.items()})
    capsys.readouterr()
    code = cli.main(["mcp", command, names[0], "--runner-config", str(cfg.source)])
    out = capsys.readouterr()
    if command == "doctor" and code == 0:
        return None
    assert code == 2 and out.out == "" and not rig.state.exists()
    return out.err


def positions(*indexes: int) -> str:
    return ", ".join(f"targets[{i}].alias" for i in indexes)


CORPS = [f"corp{n:02d}.example" for n in range(40)]      # no name contains another


@pytest.mark.parametrize("command", ["serve", "doctor"])
@pytest.mark.parametrize(("aliases", "bad"), [
    ({39: "corp39"}, (39,)),                              # its own target, past the 32nd
    ({0: "corp39"}, (0,)), ({39: "x-corp00"}, (39,)),     # another target, omitted or listed
    ({1: "corp00", 0: "corp01"}, (0, 1)),                 # crossed
    ({7: "corp02", 3: "corp03", 30: "the-example"}, (3, 7, 30)),
    ({i: f"corp{i + 1:02d}" for i in range(10)}, tuple(range(10)))])
def test_an_alias_naming_any_configured_target_is_refused_by_positions(
        rig: Rig, capsys: pytest.CaptureFixture[str], command: str, aliases: dict[int, str],
        bad: tuple[int, ...]) -> None:
    err = refusal(rig, capsys, command, CORPS, aliases)
    assert err == f"error: {positions(*bad)}: {ALIAS_REFUSAL}\n"


@pytest.mark.parametrize("n", [11, 12, 40])
def test_at_most_ten_positions_are_listed(rig: Rig, capsys: pytest.CaptureFixture[str],
                                          n: int) -> None:
    err = refusal(rig, capsys, "doctor", CORPS, {i: f"corp{i:02d}" for i in range(n)})
    assert err == f"error: {positions(*range(10))}\u2026: {ALIAS_REFUSAL}\n"


def test_neither_the_alias_nor_any_target_is_in_the_refusal(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    names = [f"{MARK}a.example", f"{MARK}b.example", "z.test"]
    err = refusal(rig, capsys, "doctor", names, {2: f"{MARK}a"})
    assert err == f"error: targets[2].alias: {ALIAS_REFUSAL}\n"
    assert refusal(rig, capsys, "doctor", names, {2: "neutral"}) is None


def test_the_default_aliases_are_accepted_even_facing_their_own_form(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    names = [f"t{n}.example" for n in range(1, 257)]
    assert refusal(rig, capsys, "doctor", names, {}) is None
    assert refusal(rig, capsys, "doctor", names, {7: "xt100"}) == (
        f"error: targets[7].alias: {ALIAS_REFUSAL}\n")


@pytest.mark.parametrize(("aliases", "bad"), [
    ({0: "acme"}, (0,)), ({1: "corp"}, (1,)), ({1: "acmeco", 2: "ac-me2"}, (1, 2)),
    ({0: "neutral", 1: "acme-red", 2: "red"}, ())])
def test_a_part_of_a_compound_name_is_refused(
        rig: Rig, capsys: pytest.CaptureFixture[str], aliases: dict[int, str],
        bad: tuple[int, ...]) -> None:
    err = refusal(rig, capsys, "doctor", ["acmecorp.com", "h1-prog", "z.io"], aliases)
    assert err == (f"error: {positions(*bad)}: {ALIAS_REFUSAL}\n" if bad else None)


def test_the_hosts_of_the_scope_are_not_compared(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    """Documented limit: only the target NAMES are."""
    cfg = rig.config(["h1-prog"], target_over={0: {"alias": "acme"}})
    dump(rig.state / "bughunter_h1-prog" / "scope.json", {"assets": ["acme.com"], "exclusions": []})
    assert cli.main(["mcp", "doctor", "h1-prog", "--runner-config", str(cfg.source)]) == 0


def test_the_source_is_built_with_the_two_frozen_clocks(
        rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import time

    cfg = rig.config(["a.example"])
    made: list[tuple[Any, ...]] = []
    real = PublicStatusSource

    def source(*a: Any, **k: Any) -> PublicStatusSource:
        assert k == {}
        made.append(a)
        return real(*a)

    monkeypatch.setattr(cli, "PublicStatusSource", source)
    (_tool,) = cli._mcp_runner_tools(argparse.Namespace(runner_config=str(cfg.source))) or []
    ((got, clock, monotonic),) = made
    assert got == cfg and clock is cli._runner_now and monotonic is time.monotonic


# --- an unusable config never shows a value (v1.25.10, BLOCK-1) --------------------------------

CANNOT_LOAD = "error: --runner-config: the runner config cannot be loaded\n"
DIGITS = "739158264"
YAML_VALUES = {
    "int": f"!!int {MARK}", "float": f"!!float {MARK}", "bool": f"!!bool {MARK}",
    "date": "7391-58-26", "huge int": DIGITS * 600, "timestamp": f"!!timestamp {MARK}"}
YAML_SPOTS = ["poll_interval_s", "runner_label", "budget", "tokens_per_24h", "targets",
              "target", "alias", "requests_per_hour"]


def raw_config(spot: str, value: str) -> str:
    """A valid config but for the plain YAML ``value`` at ``spot`` (head, budget, target)."""
    keys = {"poll_interval_s": "10", "runner_label": "r", "tokens_per_24h": "100000",
            "target": "a.example", "alias": "t1", "requests_per_hour": "1200", spot: value}
    blocks = {"budget": f"\n  tokens_per_24h: {keys['tokens_per_24h']}",
              "targets": f"\n  - target: {keys['target']}\n    alias: {keys['alias']}\n"
                         f"    model: {CARD}\n"
                         f"    requests_per_hour: {keys['requests_per_hour']}"}
    if spot in blocks:
        blocks[spot] = " " + value
    return (f"version: 1\npoll_interval_s: {keys['poll_interval_s']}\n"
            f"runner_label: {keys['runner_label']}\nbudget:{blocks['budget']}\n"
            f"targets:{blocks['targets']}\n")


@pytest.fixture
def nothing_built(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> Rig:
    with_scope(rig)

    def refuse(*_a: object, **_k: object) -> Any:
        raise AssertionError("built")

    monkeypatch.setattr(cli.config, "build_guard", refuse)
    for name in ("McpRuntime", "McpServer", "build_mcp_report", "StdioTransport"):
        monkeypatch.setattr(cli, name, refuse)
    return rig


def refused_config(rig: Rig, capsys: pytest.CaptureFixture[str], command: str, path: str) -> str:
    before = tree(rig.state)
    capsys.readouterr()
    assert cli.main(["mcp", command, "a.example", "--runner-config", path]) == 2
    out = capsys.readouterr()
    assert out.out == "" and tree(rig.state) == before
    for text in (MARK, DIGITS, "7391", "Traceback", "Error", "File "):
        assert text not in out.err, text
    return out.err


def test_the_raw_config_is_valid_without_a_bad_value(
        rig: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    path = rig.tmp / "raw"
    path.write_text(raw_config("alias", "t1"), encoding="utf-8")
    assert cli.main(["mcp", "doctor", "a.example", "--runner-config", str(path)]) == 0


@pytest.mark.parametrize("command", ["serve", "doctor"])
@pytest.mark.parametrize("spot", YAML_SPOTS)
@pytest.mark.parametrize("case", sorted(YAML_VALUES))
def test_a_value_yaml_cannot_convert_gives_the_fixed_text(
        nothing_built: Rig, capsys: pytest.CaptureFixture[str], command: str, spot: str,
        case: str) -> None:
    path = nothing_built.tmp / "raw"
    path.write_text(raw_config(spot, YAML_VALUES[case]), encoding="utf-8")
    assert refused_config(nothing_built, capsys, command, str(path)) == CANNOT_LOAD


@pytest.mark.parametrize("command", ["serve", "doctor"])
@pytest.mark.parametrize("spot", YAML_SPOTS)
@pytest.mark.parametrize("value", [f"!!binary {MARK}\u00e9", f"!!python/name:{MARK}",
                                   f"!{MARK} x", f"!!binary {MARK}="])
def test_the_other_yaml_tags_still_name_no_value(
        nothing_built: Rig, capsys: pytest.CaptureFixture[str], command: str, spot: str,
        value: str) -> None:
    path = nothing_built.tmp / "raw"
    path.write_text(raw_config(spot, value), encoding="utf-8")
    err = refused_config(nothing_built, capsys, command, str(path))
    assert err == CANNOT_LOAD or err.startswith("error: ")


@pytest.mark.parametrize("command", ["serve", "doctor"])
def test_a_path_that_cannot_even_be_opened_gives_the_fixed_text(
        nothing_built: Rig, capsys: pytest.CaptureFixture[str], command: str) -> None:
    assert refused_config(nothing_built, capsys, command, f"{MARK}\0x") == CANNOT_LOAD


@pytest.mark.parametrize("command", ["serve", "doctor"])
@pytest.mark.parametrize("seam", ["resolve_runner_config_path", "load_runner_config",
                                  "alias_names_target", "PublicStatusSource",
                                  "runner_status_tool"])
@pytest.mark.parametrize("exc", [
    ValueError(MARK), OSError(13, MARK, MARK), KeyError(MARK), RecursionError(MARK),
    MemoryError(MARK), AssertionError(MARK), UnicodeError(MARK), StopIteration(MARK)])
def test_any_other_exception_gives_the_fixed_text(
        nothing_built: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        command: str, seam: str, exc: Exception) -> None:
    cfg = nothing_built.config(["a.example"])

    def boom(*_a: object, **_k: object) -> Any:
        raise exc

    monkeypatch.setattr(cli, seam, boom)
    assert refused_config(nothing_built, capsys, command, str(cfg.source)) == CANNOT_LOAD


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(5)])
@pytest.mark.parametrize("seam", ["resolve_runner_config_path", "load_runner_config",
                                  "alias_names_target", "PublicStatusSource"])
def test_an_interruption_passes_through(
        nothing_built: Rig, monkeypatch: pytest.MonkeyPatch, seam: str, exc: BaseException
        ) -> None:
    cfg = nothing_built.config(["a.example"])

    def boom(*_a: object, **_k: object) -> Any:
        raise exc

    monkeypatch.setattr(cli, seam, boom)
    with pytest.raises(type(exc)):
        cli.main(["mcp", "doctor", "a.example", "--runner-config", str(cfg.source)])


def test_a_runner_config_error_keeps_its_own_text(
        nothing_built: Rig, capsys: pytest.CaptureFixture[str]) -> None:
    path = nothing_built.tmp / "raw"
    path.write_text(raw_config("poll_interval_s", f"'{MARK}'"), encoding="utf-8")
    assert refused_config(nothing_built, capsys, "doctor", str(path)) == (
        "error: poll_interval_s must be a number of seconds > 0\n")


def test_the_helper_returns_none_one_tool_or_nothing(rig: Rig) -> None:
    import argparse

    cfg = rig.config(["a.example"])
    assert cli._mcp_runner_tools(argparse.Namespace(runner_config=None)) == []
    assert cli._mcp_runner_tools(argparse.Namespace(runner_config="")) is None
    (tool,) = cli._mcp_runner_tools(argparse.Namespace(runner_config=str(cfg.source))) or []
    assert isinstance(tool, McpTool) and tool.name == "runner_status"
    with pytest.raises(RunnerConfigError):
        cli.resolve_runner_config_path("")


def test_the_module_constants_are_the_frozen_ones() -> None:
    assert (ps.PUBLIC_STATUS_VERSION, ps.PUBLIC_MAX_TARGETS, ps.PUBLIC_MAX_BYTES,
            ps.PUBLIC_MAX_FILE_BYTES, ps.PUBLIC_CACHE_S) == (1, 32, 16384, 16777216, 5.0)
    assert list(TargetState.__dataclass_fields__) == [
        "last_exit", "consecutive_errors", "next_eligible_ts", "suspended", "wait_fingerprint",
        "last_run_ts", "kill_noted"]                                          # F11: unchanged
