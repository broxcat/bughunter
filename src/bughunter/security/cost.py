"""Monetary cost meter of the unattended processes (S4-9a, PLAN §S4.18.2).

Amounts are EXACT integers, never floats: a price is held in MICRO-units of the currency per
1 000 000 tokens, so ``tokens * price`` is an exact number of PICO-units (hyp. 268). The only
float of this module is the wall clock, which touches no amount (I94).

:class:`CostMeter` is WRITE-AHEAD: :meth:`CostMeter.reserve` checks the cap and persists the
worst case of a call in ONE critical section, BEFORE the call; :meth:`CostMeter.settle`
replaces the reservation by what the call really cost. A process that dies in between leaves
its reservation behind, counted until it leaves the window (hyp. 271), unlike
:class:`~.halt.TokenMeter` which records after the fact.

Its files are REGULAR files or absent: ``os.lstat`` before any open, and any other type (a
link — even dangling —, a FIFO, a directory…) or any other error is a ``ValueError``: never
opened, replaced nor removed.

Depends on ``capstore`` only (``halt.py`` imports this module, never the reverse). Building a
meter touches nothing on disk; only an unattended process whose runner config sets
``budget.cost_per_24h`` ever builds one (I99).
"""

from __future__ import annotations

import math
import os
import re
import stat
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import capstore

MICRO_PER_UNIT = 10**6           # micro-units in one unit of the currency
PICO_PER_MICRO = 10**6           # pico-units in one micro-unit
PICO_BOUND = 10**24              # sanity: every persisted integer stays below this

_AMOUNT = re.compile(r"(0|[1-9][0-9]{0,5})(?:\.([0-9]{1,6}))?")
_CURRENCY = re.compile(r"[A-Z]{3}")
_RID = re.compile(r"[0-9a-f]{32}")


def micro_units(value: object) -> int:
    """THE grammar of every amount (card tariff and runner config), in micro-units: a ``str``
    ``(0|[1-9][0-9]{0,5})(.[0-9]{1,6})?`` and nothing else. Every plain YAML scalar of that
    grammar is loaded as an ``int`` or a ``float`` — and YAML 1.1 reads ``010`` as 8 and ``1:30``
    as 90 — so an unquoted amount is refused, like a leading zero, a sign, an exponent or a
    blank: a ``ValueError`` with a FIXED text, which never echoes the value."""
    if isinstance(value, str):
        match = _AMOUNT.fullmatch(value)
        if match is not None:
            return int(match[1]) * MICRO_PER_UNIT + int((match[2] or "").ljust(6, "0"))
    raise ValueError("not an amount: quote the amount as a decimal string, e.g. \"0.25\"")


def valid_currency(value: object) -> bool:
    """Three uppercase ASCII letters."""
    return isinstance(value, str) and _CURRENCY.fullmatch(value) is not None


def micro_ceil(picos: int) -> int:
    """``picos`` in micro-units, rounded UP (a displayed spend is never too small)."""
    return -(-picos // PICO_PER_MICRO)


def _picos(value: object, what: str, *, minimum: int = 0) -> int:
    if (isinstance(value, bool) or not isinstance(value, int)
            or not minimum <= value < PICO_BOUND):
        raise ValueError(f"{what}: expected an integer in range")
    return value


def _present(path: Path) -> bool:
    """``path`` is a regular file (``True``) or absent (``False``); ``ValueError`` otherwise.
    ``lstat`` only: nothing is followed nor opened."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ValueError(f"cannot inspect {path.name} ({type(exc).__name__})") from None
    if not stat.S_ISREG(mode):
        raise ValueError(f"{path.name} is not a regular file (fail closed)")
    return True


@dataclass(frozen=True)
class CostUsage:
    """What the meter holds over its window, in pico-units (``used``: settled calls;
    ``reserved``: calls in flight, or lost by a crash, at their worst case)."""

    used: int
    reserved: int
    calls: int
    estimated_calls: int


@dataclass
class _Ledger:
    buckets: dict[int, tuple[int, int, int]]     # minute -> (picos, calls, estimated)
    pending: dict[str, tuple[int, int]]          # reservation id -> (minute, picos)

    def spent(self) -> int:
        return (sum(b[0] for b in self.buckets.values())
                + sum(p for _, p in self.pending.values()))


class CostMeter:
    """GLOBAL cost over a rolling window (default 24 h), persisted and shared by every process
    of a state root (``path`` = :func:`~.halt.cost_meter_path`).

    Document ``{"v":1,"currency","buckets":{"<minute>":[picos,calls,estimated]},
    "open":{"<32 hex>":[minute,picos]}}``. A bucket OR a reservation counts until the END of
    its minute leaves the window. Writes hold a flock on the sibling ``cost.lock`` and replace
    the file atomically; reads take no lock and create nothing. An unreadable document, or one
    in another currency, is a ``ValueError`` (fail closed: the caller halts)."""

    def __init__(self, path: Path, *, cap: int, currency: str, window_s: int = 86400,
                 clock: Callable[[], float] = time.time,
                 new_id: Callable[[], str] = lambda: uuid.uuid4().hex) -> None:
        if not valid_currency(currency):
            raise ValueError("currency must match [A-Z]{3}")
        self.path = path
        self.cap = _picos(cap, "cap", minimum=1)
        self.currency = currency
        self.window_s = _picos(window_s, "window_s", minimum=1)
        self.clock = clock
        self.new_id = new_id
        self._lock = path.with_suffix(".lock")
        self._tmp = path.with_name(f".{path.name}.tmp")     # durable.atomic_write_text's

    def _now(self) -> float:
        now = float(self.clock())
        if not math.isfinite(now) or now < 0:
            raise ValueError("the clock is unusable (fail closed)")
        return now

    def _load(self, now: float) -> _Ledger:
        """The document, validated strictly and pruned to the window."""
        data = capstore.read_json(self.path) if _present(self.path) else None
        if data is None:   # absent (or gone since the lstat): no spend
            return _Ledger({}, {})
        name = self.path.name
        bad = ValueError(f"{name}: unexpected content (fail closed)")
        if (not isinstance(data, dict) or set(data) != {"v", "currency", "buckets", "open"}
                or type(data["v"]) is not int or data["v"] != 1
                or not isinstance(data["buckets"], dict) or not isinstance(data["open"], dict)):
            raise bad
        if data["currency"] != self.currency:
            raise ValueError(f"{name}: another currency (fail closed)")
        horizon = now - self.window_s

        def live(minute: int) -> bool:   # the END of the minute is still inside the window
            return (minute + 1) * 60 > horizon

        ledger = _Ledger({}, {})
        for key, value in data["buckets"].items():
            if not key.isascii() or not key.isdigit() or str(int(key)) != key:
                raise bad
            if not isinstance(value, list) or len(value) != 3:
                raise bad
            minute = _picos(int(key), name)
            spent, calls, estimated = (_picos(v, name) for v in value)
            if estimated > calls:
                raise bad
            if live(minute):
                ledger.buckets[minute] = (spent, calls, estimated)
        for rid, value in data["open"].items():
            if (_RID.fullmatch(rid) is None or not isinstance(value, list)
                    or len(value) != 2):
                raise bad
            minute, amount = (_picos(v, name) for v in value)
            if live(minute):
                ledger.pending[rid] = (minute, amount)
        return ledger

    @contextmanager
    def _locked(self) -> Iterator[None]:
        _present(self._lock)
        with capstore.locked(self._lock):
            yield

    def _save(self, ledger: _Ledger) -> None:
        _present(self.path)
        _present(self._tmp)          # a crash's regular leftover is overwritten
        capstore.write_json(self.path, {
            "v": 1, "currency": self.currency,
            "buckets": {str(m): list(b) for m, b in sorted(ledger.buckets.items())},
            "open": {rid: list(r) for rid, r in sorted(ledger.pending.items())}})

    def usage(self) -> CostUsage:
        """Totals over the window (read-only, no lock)."""
        ledger = self._load(self._now())
        buckets = ledger.buckets.values()
        return CostUsage(used=sum(b[0] for b in buckets),
                         reserved=sum(p for _, p in ledger.pending.values()),
                         calls=sum(b[1] for b in buckets),
                         estimated_calls=sum(b[2] for b in buckets))

    def admit(self, amount: int) -> bool:
        """``amount`` more pico-units fit right now (read-only; reserves nothing)."""
        _picos(amount, "amount")
        return self._load(self._now()).spent() + amount <= self.cap

    def reserve(self, amount: int) -> str | None:
        """Check the cap and persist ``amount`` (the worst case of ONE call) in a single
        critical section; its id, or ``None`` (cap reached: nothing written)."""
        _picos(amount, "amount")
        with self._locked():
            now = self._now()
            ledger = self._load(now)
            if ledger.spent() + amount > self.cap:
                return None
            rid = self.new_id()
            if _RID.fullmatch(rid) is None or rid in ledger.pending:
                raise ValueError("unusable reservation id (fail closed)")
            ledger.pending[rid] = (int(now // 60), amount)
            self._save(ledger)
            return rid

    def settle(self, rid: str, amount: int, *, estimated: bool) -> None:
        """Replace reservation ``rid`` by ``amount``, what the call really cost (never
        refused, may exceed the reservation and the cap). An unknown ``rid`` is booked all
        the same. A clock that went BACK since the reservation never shortens its life."""
        _picos(amount, "amount")
        with self._locked():
            now = self._now()
            ledger = self._load(now)
            minute = int(now // 60)
            reserved = ledger.pending.pop(rid, None)
            if reserved is not None:
                minute = max(minute, reserved[0])
            spent, calls, estimates = ledger.buckets.get(minute, (0, 0, 0))
            total = _picos(spent + amount, "bucket")   # never write what _load would refuse
            ledger.buckets[minute] = (total, calls + 1, estimates + int(bool(estimated)))
            self._save(ledger)


__all__ = ["MICRO_PER_UNIT", "PICO_BOUND", "PICO_PER_MICRO", "CostMeter", "CostUsage",
           "micro_ceil", "micro_units", "valid_currency"]
