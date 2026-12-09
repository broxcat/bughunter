"""S4-9a — the write-ahead cost meter (PLAN §S4.18.2, I95, I96, I99).

* ``CostMeter``: reservation and cap check in ONE critical section (flock), persisted before
  the call; settled after; a bucket OR a reservation counts until the END of its minute leaves
  the rolling 24 h; strict document, fail closed; constructing one touches nothing;
* ``HaltingProvider``: halts -> token admission -> reservation -> call -> token booking ->
  settlement. Refused / unwritable / untariffed => ``Halt(COST_BUDGET)``, zero call. Never
  under-counted: partial usage, any exception, a crash, a failed settlement.
* Paths the plan lists as unproven: settle failure, two concurrent processes, crash between
  reserve and settle (a real SIGKILL too), corrupt file, clock going back, window expiry,
  usage above the reservation, ``KeyboardInterrupt``/``Halt`` inside the call, ENOSPC.

Hermetic: injected clocks and ids, fake inner provider, ``tmp_path`` only, sockets refused;
the few real child processes (``_cost_child.py``) use no network, no model and no sleep.
"""

from __future__ import annotations

import errno
import json
import os
import random
import signal
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from _unattended_rig import CARD, FROZEN, Clock, no_network
from bughunter.llm import (
    ChatMessage,
    CompletionRequest,
    CompletionResult,
    get_template,
    halting,
    load_model_card,
)
from bughunter.llm.cost import (
    FRAMING_TOKENS,
    FRAMING_TOKENS_PER_MESSAGE,
    call_reserve,
    prompt_bytes,
    reserve_cost,
    settled_cost,
)
from bughunter.llm.halting import HaltingProvider
from bughunter.llm.model_card import ModelCard, Tariff
from bughunter.memory import durable
from bughunter.security import (
    HALT_EXIT,
    CostMeter,
    CostUsage,
    Halt,
    HaltSource,
    KillSwitch,
    StopFlag,
    TokenMeter,
    capstore,
    cost_meter_path,
    token_meter_path,
)
from bughunter.security import cost as cost_mod
from bughunter.security.cost import PICO_BOUND
from test_cost_tariff import TARIFF, card_file

REPO = Path(__file__).resolve().parents[1]
CHILD = Path(__file__).resolve().parent / "_cost_child.py"
IN, OUT = 250_000, 1_000_000                     # test_cost_tariff.TARIFF, micro per Mtok
CARD_RESERVE = 6000 * IN + 1024 * OUT            # smoke card's bounds, pico-units
RESERVE = (6000 + 1024) * IN + 1024 * OUT        # call_reserve of the empty _req(): + framing
MINUTE = int(FROZEN // 60)
DAY = 86400
CAP = 10 * RESERVE
RID = "0" * 32


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from no_network(monkeypatch)


def ids() -> Callable[[], str]:
    """Deterministic reservation ids."""
    n = iter(range(10**6))
    return lambda: f"{next(n):032x}"


def meter(tmp_path: Path, clock: Clock | None = None, *, cap: int = CAP,
          currency: str = "EUR", new_id: Callable[[], str] | None = None) -> CostMeter:
    return CostMeter(cost_meter_path(tmp_path / "state"), cap=cap, currency=currency,
                     clock=clock or Clock(), new_id=new_id or ids())


def doc(m: CostMeter) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(m.path.read_text(encoding="utf-8"))
    return data


def names(m: CostMeter) -> list[str]:
    return sorted(p.name for p in m.path.parent.iterdir())


def put(m: CostMeter, raw: bytes) -> None:
    m.path.parent.mkdir(parents=True, exist_ok=True)
    m.path.write_bytes(raw)


# --- the primitive ----------------------------------------------------------------------------

def test_path_and_construction_touch_nothing(tmp_path: Path) -> None:
    m = meter(tmp_path)
    assert m.path == tmp_path / "state" / ".runner" / "cost.json"
    assert m.usage() == CostUsage(0, 0, 0, 0) and m.admit(CAP) and not m.admit(CAP + 1)
    assert not (tmp_path / "state").exists()               # reads create nothing
    assert m.window_s == DAY


@pytest.mark.parametrize("over", [
    {"cap": 0}, {"cap": -1}, {"cap": True}, {"cap": 1.0}, {"cap": 10**24}, {"currency": "eur"},
    {"currency": ""}, {"currency": None}])
def test_a_bad_meter_is_refused(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        meter(tmp_path, **over)
    for window in (0, -1, 1.5, True):
        with pytest.raises(ValueError):
            CostMeter(tmp_path / "c.json", cap=1, currency="EUR",
                      window_s=window)  # type: ignore[arg-type]


def test_reserve_then_settle_has_the_exact_documented_document(tmp_path: Path) -> None:
    m = meter(tmp_path)
    rid = m.reserve(700)
    assert rid == RID
    assert doc(m) == {"v": 1, "currency": "EUR", "buckets": {},
                      "open": {RID: [MINUTE, 700]}}
    assert m.usage() == CostUsage(used=0, reserved=700, calls=0, estimated_calls=0)
    m.settle(rid, 500, estimated=False)
    assert doc(m) == {"v": 1, "currency": "EUR", "buckets": {str(MINUTE): [500, 1, 0]},
                      "open": {}}
    second = m.reserve(10)
    assert second is not None
    m.settle(second, 10, estimated=True)
    assert doc(m)["buckets"] == {str(MINUTE): [510, 2, 1]}
    assert m.usage() == CostUsage(510, 0, 2, 1)
    assert names(m) == ["cost.json", "cost.lock"]          # no temporary file left


def test_the_cap_counts_settled_and_reserved_and_a_refusal_writes_nothing(
        tmp_path: Path) -> None:
    m = meter(tmp_path, cap=1000)
    first = m.reserve(600)
    assert first is not None
    before = m.path.read_bytes()
    assert m.reserve(401) is None and not m.admit(401)     # the reservation counts
    assert m.path.read_bytes() == before
    assert m.admit(400) and m.reserve(400) is not None     # exactly the cap
    assert m.reserve(1) is None and m.reserve(0) is not None
    m.settle(first, 600, estimated=False)
    assert m.reserve(1) is None                            # the settled spend counts
    assert m.usage().used + m.usage().reserved == 1000


def test_a_refused_first_reservation_creates_no_document(tmp_path: Path) -> None:
    m = meter(tmp_path, cap=1)
    assert m.reserve(2) is None and not m.path.exists()


def test_admit_reads_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    m = meter(tmp_path)
    m.reserve(5)

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("a read took the lock or wrote")

    monkeypatch.setattr(capstore, "locked", boom)
    monkeypatch.setattr(capstore, "write_json", boom)
    assert m.admit(1) is True and m.usage().reserved == 5


def test_settling_more_than_reserved_counts_exactly_and_stops_the_next(tmp_path: Path) -> None:
    m = meter(tmp_path, cap=1000)
    rid = m.reserve(100)
    assert rid is not None
    m.settle(rid, 1001, estimated=False)                   # above the reservation AND the cap
    assert m.usage().used == 1001
    assert m.reserve(0) is None and not m.admit(0)


def test_an_unknown_id_is_booked_all_the_same(tmp_path: Path) -> None:
    m = meter(tmp_path)
    m.settle("f" * 32, 40, estimated=True)                 # e.g. cost.json removed meanwhile
    assert m.usage() == CostUsage(40, 0, 1, 1)
    rid = m.reserve(7)
    assert rid is not None
    m.settle(rid, 7, estimated=False)
    m.settle(rid, 7, estimated=False)                      # settled twice: counted twice
    assert m.usage() == CostUsage(54, 0, 3, 1)


@pytest.mark.parametrize("bad", [-1, True, 1.0, "1", None, 10**24])
def test_amounts_are_plain_bounded_integers(tmp_path: Path, bad: Any) -> None:
    m = meter(tmp_path)
    for op in (lambda: m.admit(bad), lambda: m.reserve(bad),
               lambda: m.settle(RID, bad, estimated=False)):
        with pytest.raises(ValueError):
            op()
    assert not m.path.exists()


def test_a_bucket_never_grows_into_an_unreadable_document(tmp_path: Path) -> None:
    m = meter(tmp_path)
    m.settle(RID, 10**24 - 1, estimated=False)
    before = m.path.read_bytes()
    with pytest.raises(ValueError):
        m.settle(RID, 1, estimated=False)
    assert m.path.read_bytes() == before and m.usage().used == 10**24 - 1


@pytest.mark.parametrize("bad", ["", "x" * 32, "A" * 32, "0" * 31, "0" * 33, RID])
def test_an_unusable_reservation_id_is_refused_and_nothing_is_lost(
        tmp_path: Path, bad: str) -> None:
    m = meter(tmp_path, new_id=iter([RID, bad]).__next__)
    assert m.reserve(9) == RID
    before = m.path.read_bytes()
    with pytest.raises(ValueError, match="reservation id"):   # RID again: never overwritten
        m.reserve(4)
    assert m.path.read_bytes() == before and m.usage().reserved == 9


def test_default_ids_are_32_hex_and_distinct(tmp_path: Path) -> None:
    m = CostMeter(tmp_path / "cost.json", cap=100, currency="EUR", clock=Clock())
    got = {m.reserve(1) for _ in range(20)}
    assert len(got) == 20 and all(r is not None and len(r) == 32 for r in got)


# --- window -----------------------------------------------------------------------------------

def test_buckets_and_reservations_expire_when_the_end_of_their_minute_leaves(
        tmp_path: Path) -> None:
    clock = Clock(MINUTE * 60 + 59.0)
    m = meter(tmp_path, clock, cap=100)
    rid = m.reserve(40)
    assert rid is not None
    m.settle(rid, 40, estimated=False)
    assert m.reserve(60) is not None
    clock.now = (MINUTE + 1) * 60 + DAY - 0.5              # its minute's END still inside
    assert m.usage() == CostUsage(40, 60, 1, 0) and m.reserve(1) is None
    clock.now = float((MINUTE + 1) * 60 + DAY)             # END == horizon: out
    assert m.usage() == CostUsage(0, 0, 0, 0) and m.admit(100)
    assert m.reserve(100) is not None
    assert doc(m)["buckets"] == {} and len(doc(m)["open"]) == 1   # pruned at the write


def test_a_lost_reservation_survives_restarts_until_the_window_ends(tmp_path: Path) -> None:
    clock = Clock()
    assert meter(tmp_path, clock, cap=100).reserve(100) is not None     # crash: no settle
    for hours in (1, 12, 23):
        clock.now = FROZEN + hours * 3600
        again = meter(tmp_path, clock, cap=100)                          # a fresh process
        assert again.usage().reserved == 100 and again.reserve(1) is None
    clock.now = FROZEN + DAY + 60
    assert meter(tmp_path, clock, cap=100).reserve(100) is not None


def test_a_reservation_that_expired_in_flight_is_still_booked(tmp_path: Path) -> None:
    clock = Clock()
    m = meter(tmp_path, clock)
    rid = m.reserve(100)
    assert rid is not None
    clock.advance(2 * DAY)
    m.settle(rid, 70, estimated=False)
    assert m.usage() == CostUsage(70, 0, 1, 0)
    assert list(doc(m)["buckets"]) == [str(MINUTE + 2 * DAY // 60)]


def test_a_settlement_is_booked_at_the_current_minute(tmp_path: Path) -> None:
    clock = Clock()
    m = meter(tmp_path, clock)
    rid = m.reserve(100)
    assert rid is not None
    clock.advance(600)                                     # the call took ten minutes
    m.settle(rid, 70, estimated=False)
    assert doc(m)["buckets"] == {str(MINUTE + 10): [70, 1, 0]}


def test_a_clock_going_backwards_never_frees_room(tmp_path: Path) -> None:
    clock = Clock()
    m = meter(tmp_path, clock, cap=100, new_id=ids())
    rid = m.reserve(60)
    assert rid is not None
    clock.advance(-3600)                                   # an hour back, call in flight
    assert m.usage().reserved == 60 and m.reserve(41) is None
    m.settle(rid, 60, estimated=False)
    assert doc(m)["buckets"] == {str(MINUTE): [60, 1, 0]}  # its life is not shortened
    clock.advance(-10 * DAY)
    assert m.usage().used == 60 and m.reserve(41) is None and m.reserve(40) is not None
    clock.now = FROZEN + DAY - 60                          # back to normal: still counted
    assert m.usage().used == 60


@pytest.mark.parametrize("now", [float("nan"), float("inf"), float("-inf"), -1.0])
def test_an_unusable_clock_fails_closed(tmp_path: Path, now: float) -> None:
    m = meter(tmp_path, Clock(now))
    for op in (m.usage, lambda: m.admit(0), lambda: m.reserve(0),
               lambda: m.settle(RID, 1, estimated=False)):
        with pytest.raises(ValueError, match="clock"):
            op()
    assert not m.path.exists()


# --- fail closed ------------------------------------------------------------------------------

def _doc(**over: Any) -> bytes:
    base: dict[str, Any] = {"v": 1, "currency": "EUR", "buckets": {}, "open": {}}
    base.update(over)
    return json.dumps({k: v for k, v in base.items() if v is not ...}).encode()


_BAD_FILES: list[bytes] = [
    b"", b"null", b"{}", b"[]", b"3", b"{torn", b"\xff\xfe", b'{"v":1}', b"[" * 100_000,
    _doc(v=2), _doc(v=True), _doc(v=1.0), _doc(v="1"), _doc(v=...), _doc(x=0),
    _doc(currency=None), _doc(currency="USD"), _doc(currency="eur"), _doc(currency=...),
    _doc(buckets=[]), _doc(buckets=None), _doc(buckets=...), _doc(open=[]), _doc(open=...),
    *(_doc(buckets={k: [1, 1, 0]}) for k in ("x", "01", "-1", "+1", "1.0", "", " 1", "١",
                                             "1_0", "²", str(10**24))),
    *(_doc(buckets={"5": v}) for v in ([1, 1], [1, 1, 0, 0], [1, -1, 0], [-1, 1, 0],
                                       [1.5, 1, 0], [True, 1, 0], ["1", 1, 0], "x", None,
                                       [10**24, 1, 0], [1, 1, 2], [1, 1, -1])),
    *(_doc(open={k: [1, 1]}) for k in ("", "0" * 31, "0" * 33, "A" * 32, "g" * 32)),
    *(_doc(open={RID: v}) for v in ([1], [1, 1, 1], [-1, 1], [1, -1], [1.0, 1], [1, 1.0],
                                    [True, 1], [1, True], ["1", 1], None, 3, [1, 10**24])),
]


@pytest.mark.parametrize("raw", _BAD_FILES, ids=lambda b: repr(b[:60]))
def test_an_unreadable_document_fails_closed_and_is_left_alone(
        tmp_path: Path, raw: bytes) -> None:
    m = meter(tmp_path)
    put(m, raw)
    for op in (m.usage, lambda: m.admit(0), lambda: m.reserve(0),
               lambda: m.settle(RID, 1, estimated=False)):
        with pytest.raises(ValueError):
            op()
    assert m.path.read_bytes() == raw


def test_a_valid_document_is_accepted(tmp_path: Path) -> None:   # _BAD_FILES is not vacuous
    m = meter(tmp_path)
    put(m, _doc(buckets={str(MINUTE): [5, 2, 1]}, open={RID: [MINUTE, 3]}))
    assert m.usage() == CostUsage(5, 3, 2, 1)


def test_a_directory_at_the_path_fails_closed(tmp_path: Path) -> None:
    m = meter(tmp_path)
    m.path.mkdir(parents=True)
    with pytest.raises(ValueError):
        m.admit(0)
    with pytest.raises((ValueError, OSError)):
        m.reserve(1)


def test_another_currency_is_never_mixed(tmp_path: Path) -> None:
    meter(tmp_path).reserve(5)
    other = meter(tmp_path, currency="USD")
    before = other.path.read_bytes()
    for op in (other.usage, lambda: other.admit(0), lambda: other.reserve(0),
               lambda: other.settle(RID, 1, estimated=False)):
        with pytest.raises(ValueError, match="another currency"):
            op()
    assert other.path.read_bytes() == before


def _enospc(*_a: object, **_k: object) -> None:
    raise OSError(errno.ENOSPC, "No space left on device")


@pytest.mark.parametrize("where", ["replace", "fsync", "write"])
def test_enospc_on_reserve_keeps_the_old_document(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    m = meter(tmp_path)
    assert m.reserve(5) is not None
    before = m.path.read_bytes()
    with monkeypatch.context() as patch:
        if where == "write":
            patch.setattr(capstore, "write_json", _enospc)
        else:
            patch.setattr(durable.os, where, _enospc)
        with pytest.raises(OSError):
            m.reserve(5)
    assert m.path.read_bytes() == before and names(m) == ["cost.json", "cost.lock"]


# --- the files are regular, or absent (v1.25.3) -----------------------------------------------

class Hang(BaseException):
    """The operation blocked (a FIFO was opened). A BaseException: nothing swallows it."""


@contextmanager
def bounded(seconds: float = 5.0) -> Iterator[None]:
    """The block can never hang the suite: SIGALRM interrupts a blocked open / read / flock."""

    def on_alarm(_sig: int, _frame: object) -> None:
        raise Hang(f"blocked for {seconds} s")

    previous = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _plant(path: Path, kind: str) -> Callable[[], bool]:
    """Put something that is not a regular file at ``path``; a check that it is untouched."""
    path.parent.mkdir(parents=True, exist_ok=True)
    target = path.parent / "elsewhere"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "socket":
        os.mknod(path, stat.S_IFSOCK | 0o600)
    elif kind == "directory":
        path.mkdir()
    elif kind == "dangling link":
        path.symlink_to(target)
    elif kind == "link to a directory":
        path.symlink_to(path.parent)
    else:                                                  # a link to a VALID document
        target.write_bytes(_doc())
        path.symlink_to(target)
    before = os.lstat(path)

    def untouched() -> bool:
        after = os.lstat(path)
        content = target.read_bytes() if kind == "link" else None
        return ((after.st_ino, after.st_mode) == (before.st_ino, before.st_mode)
                and content == (_doc() if kind == "link" else None)
                and (kind == "link" or not target.exists()))

    return untouched


KINDS = ["fifo", "socket", "directory", "dangling link", "link to a directory", "link"]


def _ops(m: CostMeter) -> dict[str, Callable[[], object]]:
    return {"usage": m.usage, "admit": lambda: m.admit(0), "reserve": lambda: m.reserve(1),
            "settle": lambda: m.settle(RID, 1, estimated=False)}


@pytest.mark.parametrize("op", ["usage", "admit", "reserve", "settle"])
@pytest.mark.parametrize("kind", KINDS)
def test_a_document_that_is_not_a_regular_file_fails_closed_and_is_never_opened(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, op: str) -> None:
    m = meter(tmp_path)
    untouched = _plant(m.path, kind)

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("the document was opened or written")

    monkeypatch.setattr(capstore, "read_json", boom)
    monkeypatch.setattr(capstore, "write_json", boom)
    with bounded(), pytest.raises(ValueError, match="not a regular file"):
        _ops(m)[op]()
    assert untouched()


@pytest.mark.parametrize("op", ["reserve", "settle"])
@pytest.mark.parametrize("kind", KINDS)
def test_a_lock_that_is_not_a_regular_file_fails_closed_and_is_never_opened(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, op: str) -> None:
    m = meter(tmp_path)
    untouched = _plant(m.path.with_name("cost.lock"), kind)
    monkeypatch.setattr(capstore, "locked", lambda _p: pytest.fail("the lock was opened"))
    with bounded(), pytest.raises(ValueError, match="cost.lock is not a regular file"):
        _ops(m)[op]()
    assert untouched() and not m.path.exists()


@pytest.mark.parametrize("op", ["reserve", "settle"])
@pytest.mark.parametrize("kind", KINDS)
def test_a_temporary_that_is_not_a_regular_file_fails_closed_before_the_write(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, op: str) -> None:
    m = meter(tmp_path)
    assert m.reserve(9) == RID
    before = m.path.read_bytes()
    untouched = _plant(m.path.with_name(".cost.json.tmp"), kind)

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("the temporary was opened")

    monkeypatch.setattr(capstore, "write_json", boom)
    with bounded(), pytest.raises(ValueError, match="cost.json.tmp is not a regular file"):
        _ops(m)[op]()
    assert untouched() and m.path.read_bytes() == before


def test_a_regular_leftover_temporary_is_overwritten(tmp_path: Path) -> None:
    m = meter(tmp_path)
    m.path.parent.mkdir(parents=True)
    m.path.with_name(".cost.json.tmp").write_bytes(b"{torn by a crash")
    assert m.reserve(9) == RID
    assert names(m) == ["cost.json", "cost.lock"] and m.usage().reserved == 9


@pytest.mark.parametrize("exc", [PermissionError("x"), NotADirectoryError("x"), OSError("EIO")],
                         ids=lambda e: type(e).__name__)
def test_any_other_inspection_error_fails_closed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: OSError) -> None:
    m = meter(tmp_path)

    def lstat(_path: Any) -> None:
        raise exc

    monkeypatch.setattr(cost_mod.os, "lstat", lstat)
    for op in _ops(m).values():
        with pytest.raises(ValueError, match="cannot inspect"):
            op()


def _race(m: CostMeter, monkeypatch: pytest.MonkeyPatch, act: Callable[[], object]) -> None:
    """``act`` (another process) runs right AFTER the first lstat of the document."""
    real, done = os.lstat, []

    def lstat(path: Any) -> os.stat_result:
        try:
            return real(path)
        finally:
            if Path(path) == m.path and not done:
                done.append(1)
                act()

    monkeypatch.setattr(cost_mod.os, "lstat", lstat)


def test_a_concurrent_first_write_never_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    m = meter(tmp_path)
    other = meter(tmp_path, new_id=lambda: "f" * 32)
    _race(m, monkeypatch, lambda: other.reserve(40))
    assert m.usage() == CostUsage(0, 0, 0, 0)               # the state at the lstat
    assert m.usage() == CostUsage(0, 40, 0, 0)              # then the new document
    again = meter(tmp_path / "admit")
    _race(again, monkeypatch, lambda: meter(tmp_path / "admit").reserve(CAP))
    assert again.admit(CAP) is True and again.admit(1) is False


def test_a_document_replaced_or_removed_after_the_lstat_never_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    m = meter(tmp_path)
    other = meter(tmp_path, new_id=lambda: "f" * 32)
    assert m.reserve(5) == RID
    _race(m, monkeypatch, lambda: other.reserve(7))
    assert m.usage().reserved == 12
    _race(m, monkeypatch, m.path.unlink)
    assert m.usage() == CostUsage(0, 0, 0, 0)


@pytest.mark.parametrize("name", ["cost.json", "cost.lock", ".cost.json.tmp"])
def test_a_fifo_halts_the_call_without_blocking(
        tmp_path: Path, card: ModelCard, name: str) -> None:
    m, inner = meter(tmp_path), Inner()
    untouched = _plant(m.path.with_name(name), "fifo")
    with bounded(), pytest.raises(Halt) as info:
        provider(tmp_path, inner, card, m).complete(_req())
    assert info.value.kind == "COST_BUDGET" and inner.calls == [] and untouched()


# --- concurrency ------------------------------------------------------------------------------

def test_the_check_and_the_write_are_one_critical_section(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rival takes the whole cap at the instant the lock is acquired: the check must come
    AFTER the acquisition."""
    rival = meter(tmp_path, cap=100, new_id=lambda: "f" * 32)
    m = meter(tmp_path, cap=100)
    real = capstore.locked

    @contextmanager
    def late(path: Path) -> Iterator[None]:
        with monkeypatch.context() as patch:
            patch.setattr(capstore, "locked", real)
            assert rival.reserve(100) is not None
        with real(path):
            yield

    monkeypatch.setattr(capstore, "locked", late)
    assert m.reserve(1) is None
    assert m.usage().reserved == 100


def test_the_lock_is_held_for_every_read_and_write_of_a_mutation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    m = meter(tmp_path)
    log: list[str] = []
    real_locked, real_read, real_write = capstore.locked, capstore.read_json, capstore.write_json
    real_lstat = os.lstat

    @contextmanager
    def locked(path: Path) -> Iterator[None]:
        assert path == m.path.with_name("cost.lock")
        with real_locked(path):
            log.append("lock")
            yield
            log.append("unlock")

    def lstat(path: Any) -> os.stat_result:
        log.append(f"lstat {Path(path).name}")
        return real_lstat(path)

    monkeypatch.setattr(cost_mod.os, "lstat", lstat)
    monkeypatch.setattr(capstore, "locked", locked)
    monkeypatch.setattr(capstore, "read_json",
                        lambda p: (log.append("read"), real_read(p))[1])
    monkeypatch.setattr(capstore, "write_json",
                        lambda p, d: (log.append("write"), real_write(p, d))[1])
    before_write = ["lstat cost.json", "lstat .cost.json.tmp", "write", "unlock"]
    rid = m.reserve(1)                                     # absent: never opened
    assert log == ["lstat cost.lock", "lock", "lstat cost.json", *before_write]
    assert rid is not None
    log.clear()
    m.settle(rid, 1, estimated=False)
    assert log == ["lstat cost.lock", "lock", "lstat cost.json", "read", *before_write]
    log.clear()
    m.usage()
    assert log == ["lstat cost.json", "read"]              # lstat FIRST; no lock


def _child(*argv: str, stdin: int | None = subprocess.DEVNULL) -> subprocess.Popen[str]:
    env = {"PYTHONPATH": str(REPO / "src"), "PYTHONDONTWRITEBYTECODE": "1",
           "PATH": os.environ.get("PATH", "")}
    return subprocess.Popen([sys.executable, "-B", str(CHILD), *argv], env=env, text=True,
                            stdin=stdin, stdout=subprocess.PIPE)


def test_concurrent_processes_never_exceed_the_cap_in_cumulated_reservations(
        tmp_path: Path) -> None:
    root, amount = tmp_path / "state", 7
    cap = 60 * amount + 6                                  # 60 grants, never 61
    children = [_child("hammer", str(root), str(cap), str(amount), str(FROZEN))
                for _ in range(4)]
    granted = [int(c.communicate(timeout=120)[0]) for c in children]
    assert [c.returncode for c in children] == [0] * 4
    assert sum(granted) == 60                              # exactly the cap, no lost update
    m = meter(tmp_path, cap=cap)
    assert m.usage() == CostUsage(0, 60 * amount, 0, 0) and m.reserve(amount) is None


def test_two_meters_on_one_file_see_each_other(tmp_path: Path) -> None:
    clock = Clock()
    a = meter(tmp_path, clock, cap=100, new_id=lambda: "a" * 32)
    b = meter(tmp_path, clock, cap=100, new_id=lambda: "b" * 32)
    ra, rb = a.reserve(60), b.reserve(50)
    assert ra is not None and rb is None
    assert b.reserve(40) is not None and a.reserve(1) is None
    a.settle(ra, 10, estimated=False)                      # frees 50 for either of them
    assert b.usage() == CostUsage(10, 40, 1, 0) and b.admit(50) and not b.admit(51)


# --- HaltingProvider --------------------------------------------------------------------------

class Inner:
    def __init__(self, raw: dict[str, Any] | None = None, *,
                 fail: BaseException | None = None,
                 during: Callable[[], None] | None = None) -> None:
        self.calls: list[CompletionRequest] = []
        self.raw = {} if raw is None else raw
        self.fail, self.during = fail, during

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls.append(req)
        if self.during is not None:
            self.during()
        if self.fail is not None:
            raise self.fail
        return CompletionResult(text="{}", prompt_tokens=11, completion_tokens=4,
                                finish_reason="stop", tool_calls=None, raw=self.raw)


def _usage(prompt: Any, completion: Any) -> dict[str, Any]:
    return {"usage": {"prompt_tokens": prompt, "completion_tokens": completion}}


def _req() -> CompletionRequest:
    return CompletionRequest(messages=[], max_tokens=8, stop=[], temperature=0.0, top_p=1.0)


@pytest.fixture
def card(tmp_path: Path) -> ModelCard:
    return load_model_card(card_file(tmp_path, TARIFF))


def provider(tmp_path: Path, inner: Inner, card: ModelCard, m: CostMeter | None,
             tokens: TokenMeter | None = None,
             stop: StopFlag | None = None) -> HaltingProvider:
    return HaltingProvider(inner, HaltSource(
        kill=KillSwitch((tmp_path / "KILL",)), stop=stop, meter=tokens, cost=m), card=card)


def token_meter(tmp_path: Path, max_tokens: int = 10**9) -> TokenMeter:
    return TokenMeter(token_meter_path(tmp_path / "state"), max_tokens=max_tokens,
                      max_calls=100, clock=Clock())


def test_the_reservation_is_on_disk_during_the_call(tmp_path: Path, card: ModelCard) -> None:
    m = meter(tmp_path)
    seen: list[dict[str, Any]] = []
    inner = Inner(_usage(11, 4), during=lambda: seen.append(doc(m)))
    req = _req()
    result = provider(tmp_path, inner, card, m).complete(req)
    assert inner.calls == [req] and inner.calls[0] is req and result.raw == _usage(11, 4)
    assert (reserve_cost(card), call_reserve(card, req)) == (CARD_RESERVE, RESERVE)
    assert seen == [{"v": 1, "currency": "EUR", "buckets": {}, "open": {RID: [MINUTE, RESERVE]}}]
    assert m.usage() == CostUsage(11 * IN + 4 * OUT, 0, 1, 0)


def test_the_frozen_order_of_a_call(tmp_path: Path, card: ModelCard,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    log: list[str] = []
    m, tokens = meter(tmp_path), token_meter(tmp_path)
    for obj, names_ in ((m, ("reserve", "settle")), (tokens, ("admit", "record"))):
        for name in names_:
            real = getattr(obj, name)

            def spy(*a: Any, _n: str = name, _r: Any = real, **k: Any) -> Any:
                log.append(_n)
                return _r(*a, **k)

            monkeypatch.setattr(obj, name, spy)
    p = provider(tmp_path, Inner(_usage(1, 1), during=lambda: log.append("call")), card, m,
                 tokens)
    monkeypatch.setattr(p.halts, "check", lambda: log.append("check"))
    p.complete(_req())
    assert log == ["check", "admit", "reserve", "call", "record", "settle"]


def test_kill_stop_and_the_token_budget_come_first_and_reserve_nothing(
        tmp_path: Path, card: ModelCard) -> None:
    m, inner = meter(tmp_path, cap=1), Inner()             # the cost cap would refuse too
    stop = StopFlag()
    tokens = token_meter(tmp_path, max_tokens=1)
    p = provider(tmp_path, inner, card, m, tokens, stop)
    with pytest.raises(Halt) as info:
        p.complete(_req())
    assert info.value.kind == "TOKEN_BUDGET"
    stop.request_stop()
    with pytest.raises(Halt) as info:
        p.complete(_req())
    assert info.value.kind == "STOP_REQUESTED"
    (tmp_path / "KILL").touch()
    with pytest.raises(Halt) as info:
        p.complete(_req())
    assert info.value.kind == "KILL_SWITCH"
    assert inner.calls == [] and not (tmp_path / "state").exists()


def test_a_refused_reservation_is_a_cost_halt_and_zero_call(
        tmp_path: Path, card: ModelCard) -> None:
    inner = Inner()
    m = meter(tmp_path, cap=RESERVE - 1)
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, card, m).complete(_req())
    assert (info.value.kind, info.value.detail) == ("COST_BUDGET", "cost cap reached")
    assert HALT_EXIT[info.value.kind] == 20
    assert inner.calls == [] and not m.path.exists()
    exact = meter(tmp_path, cap=RESERVE)
    provider(tmp_path, inner, card, exact).complete(_req())   # reserve == cap: admitted
    assert len(inner.calls) == 1


def test_a_card_without_a_usable_tariff_never_calls(tmp_path: Path, card: ModelCard) -> None:
    m, inner = meter(tmp_path), Inner(_usage(1, 1))
    assert card.tariff is not None
    for bad in (replace(card, tariff=None),
                replace(card, tariff=replace(card.tariff, currency="USD")),
                replace(card, kv_cache_budget_tokens=-1)):
        with pytest.raises(Halt) as info:
            provider(tmp_path, inner, bad, m).complete(_req())
        assert info.value.kind == "COST_BUDGET"
    assert inner.calls == [] and not m.path.exists()


def test_an_explicit_zero_tariff_runs_and_is_counted_zero(
        tmp_path: Path, card: ModelCard) -> None:
    m = meter(tmp_path, cap=1)
    free = replace(card, tariff=Tariff("EUR", 0, 0))
    provider(tmp_path, Inner(_usage(11, 4)), free, m).complete(_req())
    assert m.usage() == CostUsage(0, 0, 1, 0)


@pytest.mark.parametrize("raw", [b"{torn", _doc(currency="USD")])
def test_an_unreadable_document_halts_with_zero_call(
        tmp_path: Path, card: ModelCard, raw: bytes) -> None:
    m, inner = meter(tmp_path), Inner()
    put(m, raw)
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, card, m, token_meter(tmp_path)).complete(_req())
    assert info.value.kind == "COST_BUDGET" and inner.calls == []
    assert m.path.read_bytes() == raw
    assert not token_meter_path(tmp_path / "state").exists()      # no token booked either


def test_enospc_on_reserve_halts_with_zero_call(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch) -> None:
    m, inner = meter(tmp_path), Inner()
    monkeypatch.setattr(durable.os, "replace", _enospc)
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, card, m).complete(_req())
    assert info.value.kind == "COST_BUDGET" and inner.calls == [] and not m.path.exists()
    assert "space" not in info.value.detail and str(tmp_path) not in info.value.detail


def test_a_lock_that_cannot_be_taken_halts_with_zero_call(
        tmp_path: Path, card: ModelCard) -> None:
    m, inner = meter(tmp_path), Inner()
    m.path.with_name("cost.lock").mkdir(parents=True)      # os.open(O_RDWR) => EISDIR
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, card, m).complete(_req())
    assert info.value.kind == "COST_BUDGET" and inner.calls == []


# --- call_reserve (v1.25.3) -------------------------------------------------------------------

TOOLS = [{"type": "function", "function": {"name": "http_get", "description": "é" * 50,
                                           "parameters": {"type": "object"}}}]


def _expected(card: ModelCard, req: CompletionRequest, messages: int, count: int) -> int:
    tools = 0 if req.tools is None else len(json.dumps(req.tools, indent=4))
    prompt = max(card.kv_cache_budget_tokens, messages) + tools + 1024 + 16 * count
    return prompt * IN + max(card.max_output_tokens, req.max_tokens) * OUT


def test_the_framing_constants() -> None:
    assert (FRAMING_TOKENS, FRAMING_TOKENS_PER_MESSAGE) == (1024, 16)


@pytest.mark.parametrize("content", ["", "x" * 100, "x" * 20_000, "é" * 20_000, "𝒳" * 5000,
                                     '"\\\n' * 4000, "\ud800" * 3000],
                         ids=["empty", "short", "ascii", "é", "astral", "escaped", "surrogate"])
def test_the_messages_are_counted_in_bytes_never_below_the_card(
        card: ModelCard, content: str) -> None:
    req = replace(_req(), messages=[ChatMessage("user", content),
                                    ChatMessage("tool", "ok", name="n", tool_call_id="c1")])
    wire = [{"role": "user", "content": content},
            {"role": "tool", "content": "ok", "name": "n", "tool_call_id": "c1"}]
    size = len(json.dumps(wire, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8", "surrogatepass"))
    assert prompt_bytes(card, req) == size
    assert size >= len(content.encode("utf-8", "surrogatepass"))      # never shorter
    assert call_reserve(card, req) == _expected(card, req, size, 2) >= CARD_RESERVE


def test_the_native_tool_schema_is_counted_at_its_longest_form(card: ModelCard) -> None:
    plain = call_reserve(card, _req())
    tools = call_reserve(card, replace(_req(), tools=TOOLS))
    assert tools - plain == len(json.dumps(TOOLS, ensure_ascii=True, indent=4)) * IN
    assert len(json.dumps(TOOLS, indent=4)) > len(json.dumps(TOOLS, ensure_ascii=False))
    assert call_reserve(card, replace(_req(), tools=[])) == plain + 2 * IN


def test_the_larger_output_cap_counts(card: ModelCard) -> None:
    base = call_reserve(card, _req())
    assert call_reserve(card, replace(_req(), max_tokens=1024)) == base
    assert call_reserve(card, replace(_req(), max_tokens=5000)) == base + (5000 - 1024) * OUT
    assert call_reserve(replace(card, max_output_tokens=9000), _req()) == (
        base + (9000 - 1024) * OUT)


def test_each_message_costs_its_framing(card: ModelCard) -> None:
    one = replace(_req(), messages=[ChatMessage("user", "x")])
    nine = replace(_req(), messages=[ChatMessage("user", "x")] * 9)     # both below kv
    assert call_reserve(card, nine) - call_reserve(card, one) == 8 * 16 * IN


def test_the_thinking_directive_is_counted_as_it_leaves(card: ModelCard) -> None:
    off = replace(card, chat_template="qwen3", disable_thinking=True, kv_cache_budget_tokens=1)
    directive = get_template("qwen3").thinking_off().system_directive
    assert directive
    req = replace(_req(), messages=[ChatMessage("user", "x")])
    wire = [{"role": "system", "content": directive}, {"role": "user", "content": "x"}]
    size = len(json.dumps(wire, ensure_ascii=False, separators=(",", ":")).encode())
    assert prompt_bytes(off, req) == size
    assert call_reserve(off, req) == _expected(off, req, size, 2)        # TWO messages leave


@pytest.mark.parametrize("bad", [-1, True, 1.0, "1", None])
@pytest.mark.parametrize("where", ["kv", "card_out", "req_out"])
def test_a_bound_that_is_not_a_whole_number_means_no_call(
        tmp_path: Path, card: ModelCard, where: str, bad: Any) -> None:
    req = replace(_req(), messages=[ChatMessage("user", "x" * 9000)])
    if where == "kv":
        card = replace(card, kv_cache_budget_tokens=bad)
    elif where == "card_out":
        card = replace(card, max_output_tokens=bad)
    else:
        req = replace(req, max_tokens=bad)
    with pytest.raises(ValueError):
        call_reserve(card, req)
    inner, m = Inner(), meter(tmp_path)
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, card, m).complete(req)
    assert info.value.kind == "COST_BUDGET" and inner.calls == [] and not m.path.exists()


@pytest.mark.parametrize("over", [
    {"tools": [{"x": object()}]}, {"messages": [ChatMessage("user", object())]}])  # type: ignore[arg-type]
def test_what_cannot_be_measured_is_not_sent(
        tmp_path: Path, card: ModelCard, over: dict[str, Any]) -> None:
    inner = Inner()
    with pytest.raises(Halt) as info:
        provider(tmp_path, inner, card, meter(tmp_path)).complete(replace(_req(), **over))
    assert info.value.kind == "COST_BUDGET" and inner.calls == []


def test_an_untariffed_card_has_no_call_reserve() -> None:
    with pytest.raises(ValueError, match="no tariff"):
        call_reserve(load_model_card(CARD), _req())


# --- settled_cost: U0–U4, D1–D6, N, U10, U11 (v1.25.4) ----------------------------------------

DEAR = Tariff("EUR", 10, 30)           # output dearer
CHEAP = Tariff("EUR", 30, 10)          # input dearer
BIG = 10**6                            # a reservation above anything declared below


def _settle(usage: Any, *, tariff: Tariff = DEAR, reserve: int = BIG, size: int = 0,
            text: str = "", tool_calls: Any = None, message: Any = None,
            raw: Any = None) -> tuple[int, bool]:
    full: Any = {"usage": usage} if raw is None else raw
    if message is not None:
        full["choices"] = [{"message": message}]
    return settled_cost(tariff, reserve=reserve, prompt_bytes=size, result=CompletionResult(
        text=text, prompt_tokens=7, completion_tokens=7, finish_reason="stop",
        tool_calls=tool_calls, raw=full))


def _u(p: Any = 100, c: Any = 10, **more: Any) -> dict[str, Any]:
    return {"prompt_tokens": p, "completion_tokens": c, **more}


def _details(**kw: Any) -> dict[str, Any]:
    return {f"{k}_tokens_details": v for k, v in kw.items()}


EXACT = 100 * 10 + 10 * 30

U_COHERENT: list[tuple[str, dict[str, Any], int]] = [
    ("U10 plain", _u(), EXACT),
    ("U2 total null", _u(total_tokens=None), EXACT),
    ("U3 total equal", _u(total_tokens=110), EXACT),
    ("U3 excess one", _u(total_tokens=111), EXACT + 30),
    ("U3 hidden reasoning", _u(total_tokens=5110), EXACT + 5000 * 30),
    ("D4 output figure equal", _u(**_details(completion={"reasoning_tokens": 10})), EXACT),
    ("D4 input figure equal", _u(**_details(prompt={"cached_tokens": 100})), EXACT),
    ("D4 sibling figures overlap: the largest, not the sum", _u(**_details(
        completion={"text_tokens": 6, "audio_tokens": 10, "image_tokens": 6},
        prompt={"text_tokens": 60, "cached_tokens": 100, "audio_tokens": 60})), EXACT),
    ("D4 the largest within E, not the sum", _u(total_tokens=160, reasoning_tokens=60,
                                                output_tokens=55), EXACT + 50 * 30),
    ("D2 nulls", _u(cached_tokens=None, completion_tokens_details=None,
                    **_details(prompt={"cached_tokens": None})), EXACT),
    ("D2 keys that name no token", _u(queue_time=0.1, cost=3.5, prompt_time="x", is_byok=True,
                                      num_search_queries=10**12, cost_details={"a": -1e9}),
     EXACT),
    ("D2 empty containers", _u(**_details(completion={}, prompt=[])), EXACT),
    ("D3 a detail that is a number", _u(**_details(completion=10, prompt=100)), EXACT),
    ("openai", _u(total_tokens=110, **_details(
        prompt={"cached_tokens": 64, "audio_tokens": 0},
        completion={"reasoning_tokens": 4, "audio_tokens": 0, "accepted_prediction_tokens": 0,
                    "rejected_prediction_tokens": 0})), EXACT),
    ("vllm", _u(total_tokens=110, prompt_tokens_details=None), EXACT),
    ("groq", _u(total_tokens=110, queue_time=0.03, prompt_time=0.1, total_time=0.2), EXACT),
    ("deepseek", _u(total_tokens=110, prompt_cache_hit_tokens=60, prompt_cache_miss_tokens=40,
                    **_details(completion={"reasoning_tokens": 3})), EXACT),
    ("moonshot", _u(total_tokens=110, **_details(prompt={"cached_tokens": 100})), EXACT),
    ("moonshot top level", _u(total_tokens=110, cached_tokens=100), EXACT),
    ("gateway extra cost fields", _u(total_tokens=110, cost=0.00014, is_byok=False, cost_details={
        "upstream_inference_cost": None}, **_details(prompt={"cached_tokens": 0},
                                                     completion={"reasoning_tokens": 0})), EXACT),
    ("double form", _u(total_tokens=110, input_tokens=100, output_tokens=10), EXACT),
    ("xai", _u(total_tokens=300, **_details(completion={"reasoning_tokens": 190})),
     EXACT + 190 * 30),
    ("gemini", _u(total_tokens=600), EXACT + 490 * 30),
]


@pytest.mark.parametrize(("usage", "amount"), [c[1:] for c in U_COHERENT],
                         ids=[c[0] for c in U_COHERENT])
def test_a_coherent_declaration_is_booked_exactly(usage: dict[str, Any], amount: int) -> None:
    assert _settle(usage) == (amount, False)               # below, and above, the reservation
    assert _settle(usage, reserve=1) == (amount, False)


# (name, usage, declared amount at DEAR prices): always max(reserve, declared), estimated
U_CONTRADICTORY: list[tuple[str, dict[str, Any], int]] = [
    *((f"U1 prompt {bad!r}", _u(p=bad), 10 * 30)
      for bad in (None, 0, -1, True, 100.0, "100", [], {})),
    *((f"U1 completion {bad!r}", _u(c=bad), 100 * 10)
      for bad in (None, -1, True, False, 10.0, "10", [], {})),
    ("U1 nothing", {}, 0),
    ("U1 both with total", {"total_tokens": 50}, 50 * 30),
    ("U1 prompt missing, total counts", {"completion_tokens": 10, "total_tokens": 60},
     10 * 30 + 50 * 30),
    ("U4 total too small", _u(total_tokens=109), EXACT),
    *((f"U4 total {bad!r}", _u(total_tokens=bad), EXACT)
      for bad in (True, False, -1, 110.0, 200.0, "110", [], {})),
    ("output figure above", _u(**_details(completion={"reasoning_tokens": 11})), EXACT + 11 * 30),
    ("reasoning 4000", _u(**_details(completion={"reasoning_tokens": 4000})), EXACT + 4000 * 30),
    ("input figure above", _u(**_details(prompt={"cached_tokens": 101})), EXACT + 101 * 30),
    ("D6 every figure above counts", _u(**_details(completion={"a": 20, "b": 30, "in": 10},
                                                   prompt={"c": 200, "d": 100})),
     EXACT + 250 * 30),
    ("D6 an unknown figure counts in both classes", _u(a_tokens=200, b_tokens=300, c_tokens=50),
     EXACT + (2 * 500 + 50) * 30),
    ("D6 with an excess", _u(total_tokens=160, reasoning_tokens=61), EXACT + (50 + 61) * 30),
    ("over-counted: a float under a token key", _u(total_tokens_per_sec=41.5), EXACT),
    ("over-counted: citations", _u(citation_tokens=11), EXACT + 11 * 30),
    *((f"D2 details {side} {bad!r}", _u(**_details(**{side: bad})), EXACT)
      for side in ("completion", "prompt") for bad in ("x", "", True, False, 1.5, -1)),
    *((f"D2 figure {bad!r}", _u(cached_tokens=bad), EXACT)
      for bad in (True, False, 1.0, -1, "1", float("inf"), float("nan"))),
    *((f"D2 nested {bad!r}", _u(x={"y": [{"cached_tokens": [None, bad]}]}), EXACT)
      for bad in (True, 1.0, -1, "1")),
]


@pytest.mark.parametrize(("usage", "declared"), [c[1:] for c in U_CONTRADICTORY],
                         ids=[c[0] for c in U_CONTRADICTORY])
def test_a_contradictory_declaration_is_never_below_the_reservation(
        usage: dict[str, Any], declared: int) -> None:
    assert _settle(usage) == (BIG, True)
    assert _settle(usage, reserve=declared) == (declared, True)
    assert _settle(usage, reserve=max(0, declared - 1)) == (declared, True)   # … nor declared


@pytest.mark.parametrize("raw", [{}, {"usage": None}, {"usage": []}, {"usage": "x"},
                                 {"usage": 3}, {"usage": True}, None, [], "x", 3], ids=repr)
def test_u0_no_usage_is_the_reservation(raw: Any) -> None:
    result = CompletionResult("text", 9, 9, "stop", None, raw)
    assert settled_cost(DEAR, reserve=77, prompt_bytes=0, result=result) == (77, True)


def test_the_dearer_price_is_the_maximum_of_both() -> None:
    usage = _u(total_tokens=111)
    assert _settle(usage) == (EXACT + 30, False)
    assert _settle(usage, tariff=CHEAP) == (100 * 30 + 10 * 10 + 30, False)
    assert _settle(_u(prompt_x_tokens=111), tariff=CHEAP, reserve=0) == (3100 + 111 * 30, True)


# p = 100, c = 10. A figure's class is read from its path: the smallest value that contradicts
# tells it (11 => counted as output, 101 => as input only).
CLASSES: list[tuple[str, Callable[[int], dict[str, Any]], int]] = [
    ("prompt", lambda n: {"prompt_x_tokens": n}, 101),
    ("input", lambda n: {"input_tokens": n}, 101),
    ("cache", lambda n: {"cached_tokens": n}, 101),
    ("reasoning", lambda n: {"reasoning_tokens": n}, 11),
    ("output", lambda n: {"output_tokens": n}, 11),
    ("completion", lambda n: {"completion_x_tokens": n}, 11),
    ("unknown", lambda n: {"citation_tokens": n}, 11),
    ("ambiguous key", lambda n: {"input_output_tokens": n}, 11),
    ("ambiguous path", lambda n: {"prompt_tokens_details": {"reasoning": n}}, 11),
    ("ambiguous path 2", lambda n: {"completion_tokens_details": {"cached": n}}, 11),
    ("parent key names the token", lambda n: {"token_counts": {"input": n}}, 101),
    ("parent key names the class", lambda n: {"input": {"tokens": n}}, 101),
    ("list", lambda n: {"input_tokens": [0, n]}, 101),
    ("list of objects", lambda n: {"details": [{"output": [[n]]}, {"output_tokens": n}]}, 11),
    ("deep", lambda n: {"a": {"b": [{"c": {"prompt_tokens": n}}]}}, 101),
    ("case", lambda n: {"CACHED_Tokens": n}, 101),
    ("case 2", lambda n: {"OutPut_TOKENS": n}, 11),
    ("a counter in another case", lambda n: {"Completion_Tokens": n}, 11),
    ("a counter in another case 2", lambda n: {"PROMPT_TOKENS": n}, 101),
    ("a nested total", lambda n: {"x": {"total_tokens": n}}, 11),
    ("a nested counter", lambda n: {"x": {"completion_tokens": n}}, 11),
]


@pytest.mark.parametrize(("build", "first"), [c[1:] for c in CLASSES],
                         ids=[c[0] for c in CLASSES])
def test_the_class_of_a_figure_comes_from_its_whole_path(
        build: Callable[[int], dict[str, Any]], first: int) -> None:
    assert _settle(_u(**build(first - 1))) == (EXACT, False)
    assert _settle(_u(**build(first))) == (BIG, True)
    if first == 11:                                          # also an input ⇔ in BOTH classes
        both = _settle(_u(**build(101)), reserve=0)[0] - EXACT
        assert both in (101 * 30, 2 * 101 * 30)


@pytest.mark.parametrize(("usage", "times"), [
    ({"citation_tokens": 101}, 2), ({"prompt_tokens_details": {"reasoning": 101}}, 2),
    ({"reasoning_tokens": 101}, 1), ({"output_tokens": 101}, 1), ({"cached_tokens": 101}, 1),
    ({"rea\u017foning_tokens": 101}, 1),                  # casefold (lower() would miss it)
    ({"prompt_rea\u017foning_tokens": 101}, 2),           # … and here it would count less
    ({"completion_tokens_details": {"cached": 101}}, 2), ({"citation_tokens": 100}, 1),
    ({"citation_tokens": 11}, 1), ({"cached_tokens": [101, 102]}, 0)], ids=repr)
def test_d6_counts_each_figure_in_each_class_it_exceeds(usage: dict[str, Any],
                                                        times: int) -> None:
    if times == 0:
        assert _settle(_u(**usage), reserve=0) == (EXACT + 203 * 30, True)
        return
    value = next(iter(usage.values()))
    n = value if isinstance(value, int) else next(iter(value.values()))
    assert _settle(_u(**usage), reserve=0) == (EXACT + times * n * 30, True)


@pytest.mark.parametrize(("usage", "amount"), [
    ({"completion_tokens": {"reasoning_tokens": 40_000}}, EXACT - 10 * 30 + 40_000 * 30),
    ({"completion_tokens": [40_000]}, EXACT - 10 * 30 + 40_000 * 30),
    ({"prompt_tokens": {"cached": 40_000}}, 10 * 30 + 40_000 * 30),
    ({"total_tokens": {"x": 101}}, EXACT + 2 * 101 * 30)], ids=repr)
def test_a_counter_that_is_a_container_is_walked(usage: dict[str, Any], amount: int) -> None:
    assert _settle(_u(**usage), reserve=0) == (amount, True)
    assert _settle(_u(**usage)) == (max(BIG, amount), True)        # never below the reservation


# N: one envelope, spent once. (excess E, figures, text bytes, prompt bytes, coherent)
N_ROWS: list[tuple[str, int, dict[str, Any], int, int, bool]] = [
    ("do = E", 50, {"reasoning_tokens": 60}, 0, 0, True),
    ("do = E + 1", 50, {"reasoning_tokens": 61}, 0, 0, False),
    ("di = E", 50, {"cached_tokens": 150}, 0, 0, True),
    ("di = E + 1", 50, {"cached_tokens": 151}, 0, 0, False),
    ("so = 32 E", 2, {}, 320 + 64, 0, True),
    ("so = 32 E + 1", 2, {}, 320 + 65, 0, False),
    ("si = 32 E", 2, {}, 0, 3200 + 64, True),
    ("si = 32 E + 1", 2, {}, 0, 3200 + 65, False),
    ("do + di = E", 50, {"reasoning_tokens": 40, "cached_tokens": 120}, 0, 0, True),
    ("do + di = E + 1", 50, {"reasoning_tokens": 40, "cached_tokens": 121}, 0, 0, False),
    ("E is never spent twice", 4000, {"reasoning_tokens": 4010, "cached_tokens": 4100}, 0, 0,
     False),
    ("so + si = 32 E", 2, {}, 320 + 32, 3200 + 32, True),
    ("so + si = 32 E + 1", 2, {}, 320 + 32, 3200 + 33, False),
    ("do + si = E", 50, {"reasoning_tokens": 30}, 0, 3200 + 30 * 32, True),
    ("do + si = E + 1 byte", 50, {"reasoning_tokens": 30}, 0, 3200 + 30 * 32 + 1, False),
    ("so + di = E", 50, {"cached_tokens": 130}, 320 + 20 * 32, 0, True),
    ("so + di = E + 1 byte", 50, {"cached_tokens": 130}, 320 + 20 * 32 + 1, 0, False),
    ("output: the MAX of declared and seen", 50, {"reasoning_tokens": 60}, 320 + 50 * 32, 0, True),
    ("output: seen above declared", 50, {"reasoning_tokens": 60}, 320 + 50 * 32 + 1, 0, False),
    ("input: the MAX of declared and sent", 50, {"cached_tokens": 150}, 0, 3200 + 50 * 32, True),
    ("input: sent above declared", 50, {"cached_tokens": 150}, 0, 3200 + 50 * 32 + 1, False),
    ("all four", 50, {"reasoning_tokens": 30, "cached_tokens": 130}, 320 + 20 * 32,
     3200 + 30 * 32, True),
    ("all four + 1", 50, {"reasoning_tokens": 31, "cached_tokens": 130}, 320 + 20 * 32,
     3200 + 30 * 32, False),
    ("no excess, nothing missing", 0, {"reasoning_tokens": 10, "cached_tokens": 100}, 320, 3200,
     True),
    ("slack never helps the other side", 0, {"reasoning_tokens": 11, "cached_tokens": 1}, 0, 0,
     False),
]


@pytest.mark.parametrize(("excess", "figures", "text", "size", "coherent"),
                         [r[1:] for r in N_ROWS], ids=[r[0] for r in N_ROWS])
def test_n_one_envelope_covers_what_the_counters_do_not(
        excess: int, figures: dict[str, Any], text: int, size: int, coherent: bool) -> None:
    got = _settle(_u(total_tokens=110 + excess, **figures), text="x" * text, size=size)
    assert got == ((EXACT + excess * 30, False) if coherent else (BIG, True))


def test_an_excess_vouches_for_the_output_and_the_prompt() -> None:
    """v1.25.4 (inverted): the excess is billed at the dearer price, so it covers what was seen."""
    for kw in ({"text": "x" * 8000}, {"size": 18_000}):
        assert _settle(_u(), **kw) == (BIG, True)
        assert _settle(_u(total_tokens=10_000), **kw) == (EXACT + 9890 * 30, False)


def _nested(levels: int, leaf: Any = 1) -> Any:
    """``levels`` objects / lists, alternating, the innermost holding a token figure."""
    value: Any = {"cached_tokens": leaf}
    for n in range(levels - 1):
        value = [value] if n % 2 else {"x": value}
    return value


def test_d1_levels() -> None:
    assert _settle(_u(x=_nested(7))) == (EXACT, False)          # the usage block is level 1
    assert _settle(_u(x=_nested(8))) == (BIG, True)
    assert _settle(_u(x=_nested(8, leaf=None))) == (BIG, True)  # whatever it holds
    assert _settle(_u(x=_nested(100_000))) == (BIG, True)       # no RecursionError
    empty: Any = []
    for _ in range(7):
        empty = [empty]
    assert _settle(_u(x=empty)) == (BIG, True) and _settle(_u(x=empty[0])) == (EXACT, False)


@pytest.mark.parametrize("build", [
    lambda n: {f"k{i}": 0 for i in range(n)}, lambda n: {"k": [0] * (n - 1)},
    lambda n: {"k": [None] * (n - 1)}, lambda n: {"k": [{"x": 0} for _ in range((n - 1) // 2)],
                                                  **({} if (n - 1) % 2 == 0 else {"z": 0})},
    lambda n: {"cached_tokens": [1] * (n - 1)}],
                         ids=["keys", "items", "nulls", "nested", "figures"])
def test_d1_entries(build: Callable[[int], dict[str, Any]]) -> None:
    assert _settle(_u(total_tokens=110, **build(512))) == (EXACT, False)   # counters not counted
    assert _settle(_u(total_tokens=110, **build(513))) == (BIG, True)
    assert _settle(_u(**build(50_001))) == (BIG, True)


HUGE = 10**9


@pytest.mark.parametrize("tariff", [DEAR, CHEAP, Tariff("EUR", 0, 0)], ids=["dear", "cheap", "0"])
@pytest.mark.parametrize("usage", [
    lambda n: _u(p=n), lambda n: _u(c=n), lambda n: _u(total_tokens=n),
    lambda n: _u(p="x", total_tokens=n), lambda n: _u(reasoning_tokens=n),
    lambda n: _u(cached_tokens=n), lambda n: _u(x=[{"output_tokens": [n]}]),
    lambda n: {"cached_tokens": n, "x_tokens": True}], ids=range(8))
def test_an_out_of_range_figure_books_nothing_and_never_settles(
        usage: Callable[[int], dict[str, Any]], tariff: Tariff) -> None:
    assert PICO_BOUND == 10**24
    for n in (HUGE + 1, 10**40, 10**400):
        assert _settle(usage(n), tariff=tariff) == (PICO_BOUND, True)
    assert _settle(usage(HUGE), tariff=tariff)[0] < PICO_BOUND


@pytest.mark.parametrize("zero", [False, True])
def test_an_out_of_range_figure_halts_and_leaves_the_reservation_open(
        tmp_path: Path, card: ModelCard, zero: bool) -> None:
    if zero:
        card = replace(card, tariff=Tariff("EUR", 0, 0))
    m = meter(tmp_path)
    usage = {"usage": _u(11, 4, cached_tokens=HUGE + 1)}
    with pytest.raises(Halt) as info:
        provider(tmp_path, Inner(usage), card, m).complete(_req())
    assert info.value.kind == "COST_BUDGET"
    assert m.usage() == CostUsage(0, 0 if zero else RESERVE, 0, 0)
    assert list(doc(m)["open"]) == [RID]


@pytest.mark.parametrize(("c", "kw", "believed"), [
    (0, {}, True), (0, {"text": "x"}, False), (0, {"tool_calls": []}, True),
    (0, {"tool_calls": [{"id": "a"}]}, False),
    (0, {"message": {"reasoning_content": "x"}}, False),
    (0, {"message": {"reasoning": "x"}}, False),
    (0, {"message": {"reasoning_content": None, "reasoning": ""}}, True),
    (10, {"text": "x" * 320}, True), (10, {"text": "x" * 321}, False),
    (10, {"text": "é" * 160}, True), (10, {"text": "é" * 160 + "x"}, False),   # BYTES
    (10, {"text": "\ud800" * 107}, False), (10, {"text": "x" * 8000}, False),
    (10, {"tool_calls": [{"a": "x" * 310}]}, True),           # [{"a":"…"}] = 310 + 10 bytes
    (10, {"tool_calls": [{"a": "x" * 311}]}, False),
    (10, {"tool_calls": [{"a": "é" * 156}]}, False),
    (10, {"tool_calls": [{"a": "é" * 155}]}, True),
    (10, {"text": "x" * 160, "message": {"reasoning": "x" * 160}}, True),
    (10, {"text": "x" * 160, "message": {"reasoning": "x" * 161}}, False),
    (10, {"text": "x" * 160, "message": {"reasoning_content": "x" * 161}}, False),
    (10, {"message": {"reasoning": {"a": "x" * 400}}}, False),
    (10, {"text": [{"type": "text", "text": "x" * 400}]}, False),
], ids=repr)
def test_d5_output_that_cannot_be_that_few_tokens(c: int, kw: dict[str, Any],
                                                  believed: bool) -> None:
    amount = 100 * 10 + c * 30
    assert _settle(_u(c=c), **kw) == ((amount, False) if believed else (BIG, True))


@pytest.mark.parametrize(("p", "size", "believed"), [
    (1, 32, True), (1, 33, False), (100, 3200, True), (100, 3201, False), (1, 18_000, False)])
def test_d5_a_prompt_that_cannot_be_that_few_tokens(p: int, size: int, believed: bool) -> None:
    assert _settle(_u(p=p), size=size) == ((p * 10 + 300, False) if believed else (BIG, True))


@pytest.mark.parametrize("choices", [None, [], [None], ["x"], [{}], [{"message": None}],
                                     [{"message": []}], {"0": 1}, 3, "x"], ids=repr)
def test_an_odd_answer_shape_never_raises(choices: Any) -> None:
    assert _settle(None, raw={"usage": _u(), "choices": choices}) == (EXACT, False)


# Reviewer probe b1 (p/c/total, figures, the cost its figures support): six were under-counted.
B1: list[tuple[str, dict[str, Any], int, int, bool]] = [
    ("top-level reasoning", _u(5000, 50, total_tokens=5050, reasoning_tokens=4000), 5000, 4000,
     False),
    ("output_tokens", _u(5000, 50, output_tokens=4000), 5000, 4000, False),
    ("input_tokens", _u(700, 5000, input_tokens=5500), 5500, 5000, False),
    ("output_tokens_details", _u(5000, 50, output_tokens_details={"reasoning_tokens": 4000}),
     5000, 4000, False),
    ("cache read above the prompt", _u(700, 2000, cache_read_input_tokens=2600), 2600, 2000,
     False),
    ("E shared twice", _u(700, 50, total_tokens=4750, **_details(
        completion={"reasoning_tokens": 4050}, prompt={"cached_tokens": 4700})), 4700, 4050, False),
    ("nested reasoning", _u(5000, 50, total_tokens=5050, **_details(
        completion={"reasoning_tokens": 4000})), 5000, 4000, False),
    ("reasoning inside E", _u(5000, 50, total_tokens=9050, reasoning_tokens=4000), 5000, 4050,
     True),
    ("gemini hidden", _u(5000, 50, total_tokens=9050), 5000, 4050, True),
]


@pytest.mark.parametrize(("usage", "i", "o", "exact"), [r[1:] for r in B1], ids=[r[0] for r in B1])
def test_the_reviewers_b1_rows(usage: dict[str, Any], i: int, o: int, exact: bool) -> None:
    for reserve in (0, 10_096_000_000):
        amount, estimated = _settle(usage, tariff=Tariff("EUR", IN, OUT), reserve=reserve,
                                    size=20_000, text="x" * 200)
        assert estimated is not exact
        if exact:
            assert amount == i * IN + o * OUT               # here the excess is output
        else:
            assert amount >= max(reserve, i * IN + o * OUT)


# --- an ORACLE written apart (recursive, sets of words, fractions): no helper of llm/cost.py --

class Oracle:
    """What a usage supports at the very least: its largest figure per class."""

    GOING_IN = {"prompt", "input", "cache"}
    COMING_OUT = {"reasoning", "output", "completion"}

    def __init__(self, usage: dict[str, Any]) -> None:
        self.into: set[int] = {0}
        self.out: set[int] = {0}
        for name, value in usage.items():
            if name == "prompt_tokens":
                self.into |= self.number(value)
            elif name == "completion_tokens":
                self.out |= self.number(value)
            elif name != "total_tokens":
                self.visit(value, [name.lower()])
        for name in ("prompt_tokens", "completion_tokens", "total_tokens"):
            if type(usage.get(name)) in (dict, list):     # a counter that is a container
                self.visit(usage[name], [name])
        self.largest = max(self.into | self.out | self.number(usage.get("total_tokens")))

    @staticmethod
    def number(value: Any) -> set[int]:
        return {value} if type(value) is int and value >= 0 else set()

    def visit(self, value: Any, keys: list[str]) -> None:
        if type(value) is dict:
            for key, inner in value.items():
                self.visit(inner, [*keys, key.lower()])
            return
        if type(value) is list:
            for inner in value:
                self.visit(inner, keys)
            return
        text = " ".join(keys)
        if "token" not in text:
            return
        is_in = {w for w in self.GOING_IN if w in text}
        is_out = {w for w in self.COMING_OUT if w in text}
        if not is_out or is_in:
            self.into |= self.number(value)
        if not is_in or is_out:
            self.out |= self.number(value)


_KEYS = ["reasoning_tokens", "output_tokens", "input_tokens", "cache_read_input_tokens",
         "cached_tokens", "Completion_Tokens", "PROMPT_TOKENS", "citation_tokens", "tokens",
         "total_tokens_x", "x", "cost", "queue_time", "details", "output_tokens_details",
         "prompt_tokens_details", "completion_tokens_details", "input", "output", "audio_tokens"]


def _fuzz_usage(rng: random.Random) -> dict[str, Any]:
    odd = [None, True, False, -1, 1.5, "5", float("nan"), 10**9, 10**9 + 1, 10**40]
    p, c = rng.choice([1, 50, 700, 5000]), rng.choice([0, 1, 50, 700, 5000])
    tame = rng.random() < 0.6                         # mostly figures the counters may cover

    def number() -> Any:
        if rng.random() < (0.01 if tame else 0.15):
            return rng.choice(odd)
        return rng.choice([0, 1, c, p, min(p, c)] if tame else [0, 1, 50, 700, 4050, 5000, 9000])

    def tree(depth: int) -> Any:
        kind = rng.random()
        if depth == 0 or kind < 0.6:
            return number()
        if kind < 0.75:
            return [tree(depth - 1) for _ in range(rng.randrange(3))]
        return {rng.choice(_KEYS): tree(depth - 1) for _ in range(rng.randrange(4))}

    usage: dict[str, Any] = {"prompt_tokens": p, "completion_tokens": c}
    if rng.random() < 0.1:
        usage[rng.choice(list(usage))] = rng.choice(odd)
    if rng.random() < 0.6:
        usage["total_tokens"] = p + c + rng.choice([0, 0, 1, 50, 4000, 9000, -1])
    for _ in range(rng.randrange(4)):
        usage[rng.choice(_KEYS)] = tree(3)
    return usage


@pytest.mark.parametrize("seed", [1253, 1254, 7, 20251202])
def test_fuzz_against_the_independent_oracle(seed: int) -> None:
    rng, cases, coherent, absurd = random.Random(seed), 4000, 0, 0
    for _ in range(cases):
        usage = _fuzz_usage(rng)
        tariff = Tariff("EUR", *rng.choice([(250_000, 1_000_000), (0, 0), (5, 0), (0, 5), (3, 1)]))
        size, text = rng.choice([0, 30, 20_000]), rng.choice([0, 10, 2000])
        reserve = rng.choice([0, 10**9, 10**11])
        amount, estimated = settled_cost(tariff, reserve=reserve, prompt_bytes=size,
                                         result=CompletionResult("x" * text, 0, 0, "stop", None,
                                                                 {"usage": usage}))
        oracle = Oracle(usage)
        assert type(amount) is int
        if oracle.largest > 10**9:
            absurd += 1
            assert (amount, estimated) == (10**24, True), usage
            continue
        into, out = max(oracle.into), max(oracle.out)
        assert amount >= into * tariff.input_micro + out * tariff.output_micro, usage
        if estimated:
            assert amount >= reserve, usage
            continue
        coherent += 1
        # coherent: also not below what was visibly sent and produced, at 32 bytes per token
        seen = (max(Fraction(into), Fraction(size, 32)) * tariff.input_micro
                + max(Fraction(out), Fraction(text, 32)) * tariff.output_micro)
        assert amount >= seen, usage
        total = usage.get("total_tokens")
        declared = usage["prompt_tokens"] + usage["completion_tokens"]
        excess = total - declared if type(total) is int else 0
        assert amount == (usage["prompt_tokens"] * tariff.input_micro
                          + usage["completion_tokens"] * tariff.output_micro
                          + excess * max(tariff.input_micro, tariff.output_micro)), usage
    assert coherent > cases // 5 and absurd > 20               # not vacuous


def test_no_json_whatsoever_makes_the_reader_raise() -> None:
    rng = random.Random(1253)
    scalars: list[Any] = [None, True, False, 0, 1, -1, 5, 10**30, 1.5, float("inf"),
                          float("nan"), "", "x", "\ud800", "5"]
    keys = ["prompt_tokens", "completion_tokens", "total_tokens", "completion_tokens_details",
            "prompt_tokens_details", "reasoning_tokens", "cached_tokens", "x_tokens", "cost", ""]

    def value(depth: int) -> Any:
        kind = rng.randrange(6)
        if depth == 0 or kind < 4:
            return rng.choice(scalars)
        if kind == 4:
            return [value(depth - 1) for _ in range(rng.randrange(3))]
        return {rng.choice(keys): value(depth - 1) for _ in range(rng.randrange(5))}

    for _ in range(3000):
        usage = {k: value(2) for k in keys if rng.random() < 0.6}
        raw = {"usage": usage if rng.random() < 0.9 else value(2), "choices": value(3)}
        amount, estimated = settled_cost(
            DEAR, reserve=500, prompt_bytes=rng.choice([0, 40, 10**5]),
            result=CompletionResult(rng.choice(["", "x", "x" * 999]), 0, 0, "stop",
                                    value(3), raw))
        assert type(amount) is int and amount >= 0 and (not estimated or amount >= 500)


def test_an_unmeasurable_output_is_contradictory() -> None:
    deep: Any = "x"
    for _ in range(100_000):
        deep = [deep]
    for tool_calls in (deep, [object()]):
        assert _settle(_u(), tool_calls=tool_calls) == (BIG, True)
        assert _settle(_u(total_tokens=10_000), tool_calls=tool_calls) == (BIG, True)


def test_the_reviewers_cases_are_not_below_the_reservation(
        tmp_path: Path, card: ModelCard) -> None:
    """Probe a1: text for 0 tokens, hidden thinking, reasoning beyond completion."""
    for usage in (_usage(10, 0), {"usage": _u(1000, 50, total_tokens=5050)},
                  {"usage": _u(1000, 50, **_details(completion={"reasoning_tokens": 4000}))}):
        m = meter(tmp_path / str(len(str(usage))))
        inner = Inner(usage)
        req = replace(_req(), messages=[ChatMessage("user", "x" * 300)], tools=TOOLS)
        result_text = "x" * 8000

        def complete(_req: CompletionRequest, raw: Any = usage,
                     text: str = result_text) -> CompletionResult:
            return CompletionResult(text, 0, 0, "stop", None, raw)

        inner.complete = complete  # type: ignore[method-assign]
        provider(tmp_path, inner, card, m).complete(req)
        assert m.usage().used >= call_reserve(card, req)      # the 2nd is exact: E covers it
        assert m.usage().estimated_calls == (0 if usage["usage"].get("total_tokens") else 1)


# --- counted at least at its reservation without a coherent declaration -----------------------

@pytest.mark.parametrize("raw", [
    {}, {"usage": None}, {"usage": []}, {"usage": {}}, _usage(None, 4), _usage(11, None),
    {"usage": {"prompt_tokens": 11}}, {"usage": {"completion_tokens": 4}}, _usage(0, 0),
    _usage(0, 4), _usage(-1, 4), _usage(11, -4), _usage(True, 4), _usage(11, False),
    _usage(11.0, 4), _usage(11, 4.0), _usage("11", 4), _usage(float("nan"), 4)], ids=repr)
def test_unusable_usage_is_booked_at_the_reservation(
        tmp_path: Path, card: ModelCard, raw: dict[str, Any]) -> None:
    m = meter(tmp_path)
    provider(tmp_path, Inner(raw), card, m).complete(_req())
    assert m.usage() == CostUsage(RESERVE, 0, 1, 1)


@pytest.mark.parametrize(("prompt", "completion"), [(11, 4), (1, 1), (6000, 1024)])
def test_reported_usage_is_booked_exactly(
        tmp_path: Path, card: ModelCard, prompt: int, completion: int) -> None:
    m = meter(tmp_path)
    provider(tmp_path, Inner(_usage(prompt, completion)), card, m).complete(_req())
    assert m.usage() == CostUsage(prompt * IN + completion * OUT, 0, 1, 0)


def test_usage_above_the_reservation_is_exact_and_stops_the_next_call(
        tmp_path: Path, card: ModelCard) -> None:
    m = meter(tmp_path, cap=RESERVE)
    inner = Inner(_usage(20_000, 4_000))                   # more than the card's bounds
    p = provider(tmp_path, inner, card, m)
    p.complete(_req())                                     # the call itself is delivered
    spent = 20_000 * IN + 4_000 * OUT
    assert spent > RESERVE and m.usage() == CostUsage(spent, 0, 1, 0)
    with pytest.raises(Halt) as info:
        p.complete(_req())
    assert info.value.kind == "COST_BUDGET" and len(inner.calls) == 1


def test_an_unreadable_answer_is_booked_at_the_reservation(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("bug in the reader")

    monkeypatch.setattr(halting, "settled_cost", boom)
    m = meter(tmp_path)
    provider(tmp_path, Inner(_usage(11, 4)), card, m).complete(_req())
    assert m.usage() == CostUsage(RESERVE, 0, 1, 1)


def test_the_request_bytes_reach_the_reader(tmp_path: Path, card: ModelCard) -> None:
    """U9 end to end: 1 prompt token declared for a long prompt is not believed."""
    req = replace(_req(), messages=[ChatMessage("user", "x" * 5000)])
    m = meter(tmp_path)
    provider(tmp_path, Inner(_usage(1, 4)), card, m).complete(req)
    assert m.usage() == CostUsage(call_reserve(card, req), 0, 1, 1)
    provider(tmp_path, Inner(_usage(1300, 4)), card, m).complete(req)
    assert m.usage().used == call_reserve(card, req) + 1300 * IN + 4 * OUT


def test_the_token_meter_still_books_what_it_always_did(
        tmp_path: Path, card: ModelCard) -> None:
    """A contradictory usage changes the COST only (``reported_usage`` is unchanged)."""
    m, tokens = meter(tmp_path), token_meter(tmp_path)
    raw = {"usage": {"prompt_tokens": 11, "completion_tokens": 4, "total_tokens": 3}}
    provider(tmp_path, Inner(raw), card, m, tokens).complete(_req())
    assert m.usage() == CostUsage(RESERVE, 0, 1, 1)
    assert (tokens.usage().tokens, tokens.usage().estimated_calls) == (15, 0)


def test_an_absurd_usage_halts_and_leaves_the_reservation(
        tmp_path: Path, card: ModelCard) -> None:
    m = meter(tmp_path)
    with pytest.raises(Halt) as info:
        provider(tmp_path, Inner(_usage(10**30, 1)), card, m).complete(_req())
    assert info.value.kind == "COST_BUDGET" and m.usage() == CostUsage(0, RESERVE, 0, 0)


@pytest.mark.parametrize("exc", [
    RuntimeError("endpoint down"), OSError(errno.ECONNRESET, "reset"), ValueError("bad json"),
    KeyboardInterrupt(), SystemExit(3), MemoryError(), Halt("KILL_SWITCH", "x"),
    Halt("STOP_REQUESTED"), GeneratorExit()], ids=lambda e: type(e).__name__)
@pytest.mark.parametrize("with_tokens", [False, True])
def test_any_exception_inside_the_call_books_the_reservation_and_is_reraised(
        tmp_path: Path, card: ModelCard, exc: BaseException, with_tokens: bool) -> None:
    m = meter(tmp_path)
    tokens = token_meter(tmp_path) if with_tokens else None
    with pytest.raises(type(exc)) as info:
        provider(tmp_path, Inner(fail=exc), card, m, tokens).complete(_req())
    assert info.value is exc                               # the ORIGINAL exception
    assert m.usage() == CostUsage(RESERVE, 0, 1, 1)
    if tokens is not None:
        assert tokens.usage().tokens == 6000 + 1024


def _fail_after(m: CostMeter, monkeypatch: pytest.MonkeyPatch, n: int,
                exc: BaseException) -> None:
    """The ``n+1``-th document write fails (``n`` writes succeed first)."""
    real, count = capstore.write_json, iter(range(10**6))

    def write(path: Path, document: object) -> None:
        if path == m.path and next(count) >= n:
            raise exc
        real(path, document)

    monkeypatch.setattr(capstore, "write_json", write)


@pytest.mark.parametrize("exc", [OSError(errno.ENOSPC, "full"), ValueError("x")],
                         ids=["ENOSPC", "ValueError"])
def test_a_failed_settlement_halts_and_the_reservation_stays(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch,
        exc: Exception) -> None:
    m, tokens = meter(tmp_path), token_meter(tmp_path)
    inner = Inner(_usage(11, 4))
    with monkeypatch.context() as patch:
        _fail_after(m, patch, 1, exc)                      # reserve writes, settle fails
        with pytest.raises(Halt) as info:
            provider(tmp_path, inner, card, m, tokens).complete(_req())
    assert (info.value.kind, HALT_EXIT[info.value.kind]) == ("COST_BUDGET", 20)
    assert len(inner.calls) == 1 and tokens.usage().tokens == 15
    assert m.usage() == CostUsage(0, RESERVE, 0, 0)        # worst case, after a restart too
    assert meter(tmp_path, cap=2 * RESERVE - 1).reserve(RESERVE) is None


@pytest.mark.parametrize("settle_exc", [OSError(errno.ENOSPC, "full"), ValueError("x"),
                                        RuntimeError("bug")],
                         ids=lambda e: type(e).__name__)
@pytest.mark.parametrize("call_exc", [RuntimeError("down"), KeyboardInterrupt(),
                                      Halt("KILL_SWITCH", "x")],
                         ids=lambda e: type(e).__name__)
def test_a_failed_settlement_never_masks_the_calls_exception(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch,
        call_exc: BaseException, settle_exc: Exception) -> None:
    m = meter(tmp_path)
    with monkeypatch.context() as patch:
        _fail_after(m, patch, 1, settle_exc)
        with pytest.raises(type(call_exc)) as info:
            provider(tmp_path, Inner(fail=call_exc), card, m).complete(_req())
    assert info.value is call_exc
    assert m.usage() == CostUsage(0, RESERVE, 0, 0)


@pytest.mark.parametrize("exc", [OSError("full"), KeyboardInterrupt(), RuntimeError("bug")],
                         ids=lambda e: type(e).__name__)
def test_the_call_is_settled_even_when_the_token_booking_raises(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch,
        exc: BaseException) -> None:
    m, tokens = meter(tmp_path), token_meter(tmp_path)

    def record(*_a: object, **_k: object) -> None:
        raise exc

    monkeypatch.setattr(tokens, "record", record)
    with pytest.raises(BaseException) as info:
        provider(tmp_path, Inner(_usage(11, 4)), card, m, tokens).complete(_req())
    if isinstance(exc, OSError):
        assert isinstance(info.value, Halt) and info.value.kind == "TOKEN_BUDGET"
    else:
        assert info.value is exc
    assert m.usage() == CostUsage(11 * IN + 4 * OUT, 0, 1, 0)   # exact: the usage is known


def test_a_keyboard_interrupt_during_the_settlement_loses_nothing(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch) -> None:
    for n, inner in enumerate((Inner(_usage(11, 4)), Inner(fail=RuntimeError("down")))):
        m = meter(tmp_path / str(n))
        with monkeypatch.context() as patch:
            _fail_after(m, patch, 1, KeyboardInterrupt())
            with pytest.raises(KeyboardInterrupt):
                provider(tmp_path, inner, card, m).complete(_req())
        assert m.usage() == CostUsage(0, RESERVE, 0, 0)


def test_a_keyboard_interrupt_during_the_reservation_means_no_call(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch) -> None:
    m, inner = meter(tmp_path), Inner()
    with monkeypatch.context() as patch:
        _fail_after(m, patch, 0, KeyboardInterrupt())
        with pytest.raises(KeyboardInterrupt):
            provider(tmp_path, inner, card, m).complete(_req())
    assert inner.calls == [] and not m.path.exists()


def test_a_simulated_crash_between_reserve_and_settle_stays_counted(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch) -> None:
    m = meter(tmp_path)
    monkeypatch.setattr(m, "settle", lambda *_a, **_k: None)      # the process died first
    provider(tmp_path, Inner(_usage(11, 4)), card, m).complete(_req())
    again = meter(tmp_path, cap=RESERVE)                          # restart
    assert again.usage() == CostUsage(0, RESERVE, 0, 0)
    inner = Inner()
    with pytest.raises(Halt):
        provider(tmp_path, inner, card, again).complete(_req())
    assert inner.calls == []


def test_a_real_sigkill_inside_the_call_stays_counted(tmp_path: Path, card: ModelCard) -> None:
    root = tmp_path / "state"
    path = card_file(tmp_path, TARIFF)
    child = _child("hold", str(root), str(CAP), str(FROZEN), str(path), stdin=subprocess.PIPE)
    try:
        assert child.stdout is not None
        assert child.stdout.readline().strip() == "in-call"    # reserved, the call is out
        child.send_signal(signal.SIGKILL)
        assert child.wait(timeout=60) == -signal.SIGKILL
    finally:
        child.kill()
        child.communicate()
    m = meter(tmp_path)
    assert m.usage() == CostUsage(0, RESERVE, 0, 0)
    (entry,) = doc(m)["open"].values()
    assert entry == [MINUTE, RESERVE]
    inner = Inner(_usage(11, 4))                               # a new process, same window
    with pytest.raises(Halt):
        provider(tmp_path, inner, card, meter(tmp_path, cap=2 * RESERVE - 1)).complete(_req())
    assert inner.calls == []
    provider(tmp_path, inner, card, meter(tmp_path, new_id=lambda: "e" * 32)).complete(_req())
    assert m.usage() == CostUsage(11 * IN + 4 * OUT, RESERVE, 1, 0)   # never purged


def test_a_process_killed_while_holding_the_lock_never_blocks_the_next(tmp_path: Path) -> None:
    m = meter(tmp_path)
    child = _child("lock", str(m.path.with_name("cost.lock")), stdin=subprocess.PIPE)
    try:
        assert child.stdout is not None and child.stdout.readline().strip() == "locked"
    finally:
        child.kill()
        child.communicate()
    assert m.reserve(1) is not None


# --- I99: without a cap -----------------------------------------------------------------------

def test_without_a_cost_meter_nothing_is_reserved_nor_created(
        tmp_path: Path, card: ModelCard, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("a cost meter was used without a cap")

    for name in ("__init__", "reserve", "settle", "admit", "usage"):
        monkeypatch.setattr(cost_mod.CostMeter, name, boom)
    inner, tokens = Inner(_usage(11, 4)), token_meter(tmp_path)
    req = _req()
    provider(tmp_path, inner, card, None).complete(req)                # attended
    assert inner.calls[0] is req and not (tmp_path / "state").exists()
    provider(tmp_path, inner, load_model_card(CARD), None, tokens).complete(_req())
    provider(tmp_path, inner, card, None, tokens).complete(_req())     # a tariff alone: nothing
    assert tokens.usage().tokens == 30
    assert sorted(p.name for p in (tmp_path / "state" / ".runner").iterdir()) == [
        "meter.json", "meter.lock"]


# --- root counters that are containers (v1.25.5, §S4.18.13.A) ------------------------------------

def _lists(depth: int, leaf: Any) -> Any:
    """``leaf`` inside ``depth`` nested lists."""
    value: Any = leaf
    for _ in range(depth):
        value = [value]
    return value


# p = 100 and c = 10 unless replaced; DEAR prices (10 / 30, so 30 is the dearer one).
CONTAINER_SHAPES: list[tuple[str, dict[str, Any], int]] = [
    ("prompt object: an input figure, once", _u(p={"x": 10**6}), 10 * 30 + 10**6 * 30),
    ("completion object: an output figure, once", _u(c={"x": 10**6}), 1000 + 10**6 * 30),
    ("total object: a class word below decides", _u(total_tokens={"prompt": 200}),
     EXACT + 200 * 30),
    ("total object without a class word: both", _u(total_tokens={"x": 200}), EXACT + 400 * 30),
    ("a key named like a counter, under prompt", _u(p={"prompt_tokens": 40_000}),
     10 * 30 + 40_000 * 30),
    ("a key named like a counter, under completion", _u(c={"total_tokens": 40_000}),
     1000 + 40_000 * 30),
    ("the three names under total", _u(total_tokens={
        "prompt_tokens": 200, "completion_tokens": 300, "total_tokens": 500}),
     EXACT + (200 + 300 + 2 * 500) * 30),
    ("a list of objects", _u(total_tokens=[{"input": 200}, {"output": 300}]), EXACT + 500 * 30),
    ("level 8 (the usage block is level 1)", _u(total_tokens=_lists(7, 500)), EXACT + 1000 * 30),
    ("level 9: stopped there", _u(total_tokens=_lists(8, 500)), EXACT),
    ("entry 512: the counter and its 511 items", _u(c=[0] * 510 + [4000]), 1000 + 4000 * 30),
    ("entry 513: stopped there", _u(c=[0] * 511 + [4000]), 1000),
]


@pytest.mark.parametrize(("usage", "amount"), [s[1:] for s in CONTAINER_SHAPES],
                         ids=[s[0] for s in CONTAINER_SHAPES])
def test_container_counter_shapes(usage: dict[str, Any], amount: int) -> None:
    assert _settle(usage, reserve=0) == (amount, True)
    assert _settle(usage, reserve=amount + 1) == (amount + 1, True)     # never below it either


@pytest.mark.parametrize("build", [lambda n: [n], lambda n: {"x": n},
                                   lambda n: [{"x": [0, n]}]], ids=["list", "dict", "nested"])
@pytest.mark.parametrize("counter", ["prompt_tokens", "completion_tokens", "total_tokens"])
def test_container_counter_out_of_range(counter: str, build: Callable[[int], Any]) -> None:
    for n in (HUGE + 1, 10**40):
        assert _settle({**_u(), counter: build(n)}, reserve=0) == (PICO_BOUND, True)
    amount, estimated = _settle({**_u(), counter: build(HUGE)}, reserve=0)
    assert estimated and HUGE * 30 <= amount < PICO_BOUND


def _fuzz_container_usage(rng: random.Random) -> dict[str, Any]:
    """A fuzz usage whose counters are, for one to three of them, objects or lists."""
    usage = _fuzz_usage(rng)
    odd = [None, True, -1, 1.5, "5", 10**9, 10**9 + 1, 10**40]
    names = ["x", "prompt", "input", "cache", "output", "reasoning", "completion", "cost",
             "prompt_tokens", "completion_tokens", "total_tokens"]

    def number() -> Any:
        return rng.choice(odd) if rng.random() < 0.05 else rng.choice([0, 1, 50, 700, 5000, 9000])

    def tree(depth: int) -> Any:
        if depth == 0 or rng.random() < 0.5:
            return number()
        if rng.random() < 0.5:
            return [tree(depth - 1) for _ in range(rng.randrange(3))]
        return {rng.choice(names): tree(depth - 1) for _ in range(rng.randrange(3))}

    for counter in rng.sample(["prompt_tokens", "completion_tokens", "total_tokens"],
                              rng.choice([1, 1, 2, 3])):
        usage[counter] = (tree(2), [tree(2), tree(2)], {rng.choice(names): tree(2)})[
            rng.randrange(3)]
        if type(usage[counter]) not in (dict, list):
            usage[counter] = [usage[counter]]
    return usage


@pytest.mark.parametrize("seed", [1255, 1256, 11, 20251205])
def test_fuzz_container_counters_against_the_independent_oracle(seed: int) -> None:
    rng, cases, absurd, above = random.Random(seed), 1000, 0, 0
    for _ in range(cases):
        usage = _fuzz_container_usage(rng)
        tariff = Tariff("EUR", *rng.choice([(250_000, 1_000_000), (5, 0), (0, 5), (3, 1)]))
        reserve = rng.choice([0, 0, 10**9])
        amount, estimated = settled_cost(tariff, reserve=reserve, prompt_bytes=0,
                                         result=CompletionResult("", 0, 0, "stop", None,
                                                                 {"usage": usage}))
        assert type(amount) is int and estimated is True, usage    # U1 / U4: never coherent
        oracle = Oracle(usage)
        if oracle.largest > 10**9:
            absurd += 1
            assert amount == 10**24, usage
            continue
        floor = max(oracle.into) * tariff.input_micro + max(oracle.out) * tariff.output_micro
        assert amount >= max(floor, reserve), usage
        # what the scalar counters alone support (the walk must have added the rest)
        plain = Oracle({k: v for k, v in usage.items() if type(v) not in (dict, list)})
        above += floor > (max(plain.into) * tariff.input_micro
                          + max(plain.out) * tariff.output_micro)
    assert absurd > 20 and above > cases // 4                      # not vacuous
