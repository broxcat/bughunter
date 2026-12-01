"""S4-2 — global token budget (PLAN « Incrément S4 » §S4.4.2, §S4.4.4, §S4.4.5, I66).

* ``TokenMeter``: per-minute buckets under ``state/.runner/meter.json``, shared by every
  process, a bucket counting until its END leaves the rolling 24 h; ``admit`` checks the
  worst-case reserve and one more call, consumes nothing; atomic, fail closed.
* ``HaltingProvider`` (unattended): admit BEFORE the call with ``kv_cache_budget_tokens +
  max_output_tokens`` (card fields only) else ``Halt(TOKEN_BUDGET)`` and zero inner call;
  after the call, server usage booked — absent from ``raw`` ⇒ the reserve, ``estimated``.
* End to end: the budget reached ⇒ exit 16 ``paused``, zero model call afterwards (also on
  the next resume: pre-flight 16, nothing written). No automatic release exists in the child
  (the runner's ``HALT`` / ``runner release --budget`` are S4-3).

Hermetic: frozen clocks, ``tmp_path`` only, sockets refused.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from _unattended_rig import CARD, FROZEN, RESERVE, Clock, make_rig, no_network
from bughunter import cli
from bughunter.llm import CompletionRequest, CompletionResult, load_model_card
from bughunter.llm.halting import HaltingProvider, reserve_tokens
from bughunter.security import (
    Halt,
    HaltSource,
    KillSwitch,
    MeterUsage,
    TokenMeter,
    token_meter_path,
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from no_network(monkeypatch)


def meter(tmp_path: Path, clock: Clock, *, max_tokens: int = 1000,
          max_calls: int = 10) -> TokenMeter:
    return TokenMeter(token_meter_path(tmp_path / "state"), max_tokens=max_tokens,
                      max_calls=max_calls, clock=clock)


# --- the primitive -----------------------------------------------------------------------------

def test_path_and_construction_touch_nothing(tmp_path: Path) -> None:
    m = meter(tmp_path, Clock())
    assert m.path == tmp_path / "state" / ".runner" / "meter.json"
    assert m.usage() == MeterUsage(tokens=0, calls=0, estimated_calls=0, window_s=86400.0)
    assert m.admit(1000) and not m.admit(1001)
    assert not (tmp_path / "state").exists()


def test_shared_by_two_processes_and_seen_after_a_restart(tmp_path: Path) -> None:
    clock = Clock()
    a, b = meter(tmp_path, clock), meter(tmp_path, clock)
    a.record(100, 20, estimated=False)
    b.record(30, 0, estimated=True)
    assert meter(tmp_path, clock).usage() == MeterUsage(150, 2, 1, 86400.0)


def test_admit_checks_the_reserve_and_one_more_call_and_consumes_nothing(tmp_path: Path) -> None:
    clock = Clock()
    m = meter(tmp_path, clock, max_tokens=1000, max_calls=3)
    m.record(400, 100, estimated=False)
    before = m.path.read_bytes()
    assert m.admit(500) and not m.admit(501)              # 500 + 500 <= 1000 < 500 + 501
    assert m.path.read_bytes() == before                  # admit never writes
    m.record(0, 0, estimated=False)
    assert m.admit(0)                                      # 2 calls + 1 <= 3
    m.record(0, 0, estimated=False)
    assert not m.admit(0)                                  # 3 calls + 1 > 3


def test_buckets_expire_when_their_end_leaves_the_window(tmp_path: Path) -> None:
    clock = Clock(FROZEN)                                  # FROZEN = minute M + 20 s
    m = meter(tmp_path, clock)
    m.record(7, 3, estimated=False)
    minute = int(FROZEN // 60)
    data = json.loads(m.path.read_text(encoding="utf-8"))
    assert data == {"v": 1, "buckets": {str(minute): [10, 1, 0]}}
    end = (minute + 1) * 60
    clock.now = end + 86400 - 0.001                        # its end is still inside
    assert m.usage().tokens == 10
    clock.now = end + 86400                                # conservative: only now it leaves
    assert m.usage() == MeterUsage(0, 0, 0, 86400.0)
    m.record(1, 1, estimated=True)                         # a write prunes expired buckets
    assert list(json.loads(m.path.read_text(encoding="utf-8"))["buckets"]) == [
        str(int(clock.now // 60))]


@pytest.mark.parametrize("bad", [-1, True, 1.5, "3"])
def test_bad_numbers_are_refused(tmp_path: Path, bad: Any) -> None:
    m = meter(tmp_path, Clock())
    with pytest.raises(ValueError):
        m.record(bad, 0, estimated=False)
    with pytest.raises(ValueError):
        m.admit(bad)
    assert not m.path.exists()
    if bad != -1:
        with pytest.raises(ValueError):
            TokenMeter(m.path, max_tokens=bad, max_calls=1)
    with pytest.raises(ValueError):
        TokenMeter(m.path, max_tokens=1, max_calls=0)


_BAD_FILES: list[bytes] = [
    b"", b"null", b"{}", b"[]", b'{"v":1}', b'{"v":2,"buckets":{}}', b'{"v":1,"buckets":[]}',
    b'{"v":1,"buckets":{"x":[1,1,0]}}', b'{"v":1,"buckets":{"01":[1,1,0]}}',
    b'{"v":1,"buckets":{"5":[1,1]}}', b'{"v":1,"buckets":{"5":[1,-1,0]}}',
    b'{"v":1,"buckets":{"5":[1.5,1,0]}}', b'{"v":1,"buckets":{"5":[true,1,0]}}',
    b'{"v":1,"buckets":{"5":"x"}}', b'{"v":1,"buckets":{},"x":0}', b"\xff\xfe",
]


@pytest.mark.parametrize("raw", _BAD_FILES)
def test_an_unreadable_meter_fails_closed(tmp_path: Path, raw: bytes) -> None:
    m = meter(tmp_path, Clock())
    m.path.parent.mkdir(parents=True)
    m.path.write_bytes(raw)
    for op in (m.usage, lambda: m.admit(0), lambda: m.record(1, 1, estimated=False)):
        with pytest.raises(ValueError):
            op()
    assert m.path.read_bytes() == raw


def test_a_failed_replace_keeps_the_old_meter(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    m = meter(tmp_path, Clock())
    m.record(5, 5, estimated=False)
    before = m.path.read_bytes()

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", boom)
        with pytest.raises(OSError):
            m.record(1, 1, estimated=False)
    assert m.path.read_bytes() == before
    assert sorted(p.name for p in m.path.parent.iterdir()) == ["meter.json", "meter.lock"]


# --- HaltingProvider ---------------------------------------------------------------------------

class Inner:
    def __init__(self, raw: dict[str, Any] | None = None, fail: bool = False) -> None:
        self.calls = 0
        self.raw = {} if raw is None else raw
        self.fail = fail

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        if self.fail:
            raise RuntimeError("endpoint down")
        return CompletionResult(text="{}", prompt_tokens=11, completion_tokens=4,
                                finish_reason="stop", tool_calls=None, raw=self.raw)


def _req() -> CompletionRequest:
    return CompletionRequest(messages=[], max_tokens=8, stop=[], temperature=0.0, top_p=1.0)


def provider(tmp_path: Path, inner: Inner, m: TokenMeter | None) -> HaltingProvider:
    card = load_model_card(CARD)
    return HaltingProvider(inner, HaltSource(kill=KillSwitch((tmp_path / "KILL",)), meter=m),
                           card=card)


def test_the_reserve_comes_from_the_card_fields_only() -> None:
    card = load_model_card(CARD)
    assert reserve_tokens(card) == card.kv_cache_budget_tokens + card.max_output_tokens
    assert reserve_tokens(card) == RESERVE


def test_admission_is_checked_before_the_call_with_the_worst_case(tmp_path: Path) -> None:
    clock = Clock()
    m = meter(tmp_path, clock, max_tokens=RESERVE - 1)
    inner = Inner()
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, m).complete(_req())
    assert info.value.kind == "TOKEN_BUDGET" and inner.calls == 0
    assert not m.path.exists()                             # a refused call books nothing
    exact = meter(tmp_path, clock, max_tokens=RESERVE)
    provider(tmp_path, inner, exact).complete(_req())      # reserve == budget: admitted
    assert inner.calls == 1


def test_reported_usage_is_booked_exactly(tmp_path: Path) -> None:
    m = meter(tmp_path, Clock(), max_tokens=10**6)
    inner = Inner(raw={"usage": {"prompt_tokens": 11, "completion_tokens": 4}})
    provider(tmp_path, inner, m).complete(_req())
    assert m.usage() == MeterUsage(15, 1, 0, 86400.0)


@pytest.mark.parametrize("raw", [
    {}, {"usage": None}, {"usage": {}}, {"usage": []}, {"choices": []},
    {"usage": {"total_tokens": 15}},
    {"usage": {"prompt_tokens": 10}},                                  # prompt only
    {"usage": {"completion_tokens": 10}},                              # completion only
    {"usage": {"prompt_tokens": 0, "completion_tokens": 0}},           # zeros
    {"usage": {"prompt_tokens": 0, "completion_tokens": 5}},           # zero prompt
    {"usage": {"prompt_tokens": -3, "completion_tokens": 5}},          # negatives
    {"usage": {"prompt_tokens": 7, "completion_tokens": -1}},
    {"usage": {"prompt_tokens": True, "completion_tokens": 5}},        # bools
    {"usage": {"prompt_tokens": 7, "completion_tokens": False}},
    {"usage": {"prompt_tokens": 7.0, "completion_tokens": 5}},         # floats
    {"usage": {"prompt_tokens": 7, "completion_tokens": 5.5}},
    {"usage": {"prompt_tokens": "7", "completion_tokens": 5}},         # strings
    {"usage": {"prompt_tokens": None, "completion_tokens": None}},
])
def test_absent_usage_books_the_reserve_as_estimated(tmp_path: Path, raw: dict[str, Any]) -> None:
    m = meter(tmp_path, Clock(), max_tokens=10**6)
    provider(tmp_path, Inner(raw=raw), m).complete(_req())
    assert m.usage() == MeterUsage(RESERVE, 1, 1, 86400.0)  # never less (≠ provider's 0)


@pytest.mark.parametrize(("prompt", "completion"), [(1, 0), (11, 4), (10**6, 3)])
def test_complete_usage_is_booked_as_reported(tmp_path: Path, prompt: int,
                                              completion: int) -> None:
    m = meter(tmp_path, Clock(), max_tokens=10**9)
    raw = {"usage": {"prompt_tokens": prompt, "completion_tokens": completion}}
    provider(tmp_path, Inner(raw=raw), m).complete(_req())
    assert m.usage() == MeterUsage(prompt + completion, 1, 0, 86400.0)


def test_a_call_that_raises_is_booked_at_its_worst_case(tmp_path: Path) -> None:
    m = meter(tmp_path, Clock(), max_tokens=10**6)
    with pytest.raises(RuntimeError):
        provider(tmp_path, Inner(fail=True), m).complete(_req())
    assert m.usage() == MeterUsage(RESERVE, 1, 1, 86400.0)


class Interrupted(Inner):
    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        raise KeyboardInterrupt


def test_a_base_exception_mid_call_is_booked_then_reraised(tmp_path: Path) -> None:
    m = meter(tmp_path, Clock(), max_tokens=10**6)
    with pytest.raises(KeyboardInterrupt):
        provider(tmp_path, Interrupted(), m).complete(_req())
    assert m.usage() == MeterUsage(RESERVE, 1, 1, 86400.0)


@pytest.mark.parametrize("inner", [Interrupted(), Inner(fail=True)])
def test_a_booking_failure_never_masks_the_calls_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inner: Inner
) -> None:
    m = meter(tmp_path, Clock(), max_tokens=10**6)

    def broken(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(m, "record", broken)
    expected = KeyboardInterrupt if isinstance(inner, Interrupted) else RuntimeError
    with pytest.raises(expected):
        provider(tmp_path, inner, m).complete(_req())


def test_a_booking_failure_after_a_good_call_halts(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    m = meter(tmp_path, Clock(), max_tokens=10**6)

    def broken(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(m, "record", broken)
    with pytest.raises(Halt) as info:
        provider(tmp_path, Inner(), m).complete(_req())
    assert info.value.kind == "TOKEN_BUDGET"


def test_calls_cap_and_kill_come_first(tmp_path: Path) -> None:
    clock = Clock()
    m = meter(tmp_path, clock, max_tokens=10**6, max_calls=1)
    inner = Inner()
    p = provider(tmp_path, inner, m)
    p.complete(_req())
    with pytest.raises(Halt) as info:
        p.complete(_req())
    assert info.value.kind == "TOKEN_BUDGET" and inner.calls == 1
    (tmp_path / "KILL").write_text("", encoding="utf-8")
    with pytest.raises(Halt) as killed:
        p.complete(_req())
    assert killed.value.kind == "KILL_SWITCH"


def test_an_unreadable_meter_halts_with_zero_calls(tmp_path: Path) -> None:
    m = meter(tmp_path, Clock())
    m.path.parent.mkdir(parents=True)
    m.path.write_bytes(b"{broken")
    inner = Inner()
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, m).complete(_req())
    assert info.value.kind == "TOKEN_BUDGET" and inner.calls == 0


def test_without_a_meter_the_request_is_handed_over_unchanged(tmp_path: Path) -> None:
    inner = Inner()
    result = provider(tmp_path, inner, None).complete(_req())
    assert inner.calls == 1 and result.prompt_tokens == 11
    assert not (tmp_path / "state").exists()


# --- end to end ---------------------------------------------------------------------------------

def test_budget_reached_mid_subtask_pauses_16_then_no_more_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    # the scripted model reports no usage: each call books the reserve; 2 × RESERVE - 1
    # admits the first call only (the second of the same subtask is refused)
    cfg = rig.config(budget={"tokens_per_24h": 2 * RESERVE - 1, "llm_calls_per_24h": 100})
    capsys.readouterr()
    assert rig.unattended(cfg=cfg) == 16
    out = capsys.readouterr().out
    assert "exit=16" in out and "runner release --budget" in out
    assert len(rig.brain.requests) == 1
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 16, 1)
    (item,) = rig.items()
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    used = TokenMeter(rig.state / ".runner" / "meter.json", max_tokens=1, max_calls=1,
                      clock=rig.clock).usage()
    assert (used.tokens, used.calls, used.estimated_calls) == (RESERVE, 1, 1)
    # nothing releases it automatically: the next resume stops in pre-flight, nothing written
    before = rig.tree()
    rig.clock.advance(3600)
    assert rig.unattended(cfg=cfg) == 16
    assert rig.tree() == before and len(rig.brain.requests) == 1
    assert cli.main(["campaign", "status", rig.meta().target]) == 0
    assert "last stop: global token budget" in capsys.readouterr().out


def test_the_calls_budget_is_global_across_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    # another target's child already spent the 24 h call budget in the same state root
    TokenMeter(rig.state / ".runner" / "meter.json", max_tokens=10**9, max_calls=10,
               clock=rig.clock).record(1, 1, estimated=False)
    cfg = rig.config(budget={"tokens_per_24h": 10**9, "llm_calls_per_24h": 1})
    assert rig.unattended(cfg=cfg) == 16
    assert rig.brain.requests == [] and rig.meta().iterations == 0


def test_dispatch_check_admits_the_worst_case_before_the_counter_moves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    cfg = rig.config(budget={"tokens_per_24h": 10 * RESERVE, "llm_calls_per_24h": 100})
    real = cli._unattended_preflight

    def preflight(u: Any, scope: Any, target: str) -> None:  # spent after the pre-flight
        real(u, scope, target)
        TokenMeter(rig.state / ".runner" / "meter.json", max_tokens=1, max_calls=1,
                   clock=rig.clock).record(10 * RESERVE, 0, estimated=False)

    monkeypatch.setattr(cli, "_unattended_preflight", preflight)
    assert rig.unattended(cfg=cfg) == 16
    meta = rig.meta()
    assert (meta.last_exit, meta.iterations) == (16, 0) and rig.brain.requests == []
