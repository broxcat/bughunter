"""S4-2 — authorised time windows (PLAN « Incrément S4 » §S4.4.5, Q11, hyp. 121/135, I67;
§S4.11.B follow-up).

* Source: the OPTIONAL ``time_windows`` key of ``scope.json`` ⇒ ``Scope.time_windows`` ⇒
  ``build_policy``; absent or ``[]`` ⇒ the exact pre-S4 policy (S4-0 golden).
* Fail closed: a bad ``HH:MM`` or an unknown zone ⇒ ``ScopeError`` at load (exit 2);
  ``TimeWindow`` validates at construction (``ValueError``) and ``ScopeGuard._in_window`` has
  NO UTC fallback any more.
* Campaign (attended or not): outside the window ⇒ ``Halt(OUTSIDE_WINDOW)`` ⇒ 17 ``paused``,
  at the dispatch boundary or mid-subtask, never a burnt attempt; a standalone command keeps
  the ``ScopeViolation`` ``OUTSIDE_TIME_WINDOW`` (unchanged); windows wrapping midnight.
* §S4.11.B: the recon launcher outside the window WITHOUT ``window_halts`` (standalone
  ``recon``) ⇒ ``CommandResult(returncode=126, stderr="refused [OUTSIDE_TIME_WINDOW]")``, the
  tool never launched, no ``Halt``; WITH ``window_halts`` ⇒ ``Halt(OUTSIDE_WINDOW)``.

Hermetic: frozen clocks, ``tmp_path`` only, placeholder hosts, sockets refused.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfoNotFoundError

import httpx
import pytest

from _unattended_rig import (
    CARD,
    CLOSED_WINDOW,
    FROZEN,
    HOST,
    OPEN_WINDOW,
    make_rig,
    no_network,
)
from bughunter import cli, config
from bughunter.orchestrator import recon_pipeline
from bughunter.security import (
    ExecutionPolicy,
    Halt,
    HaltSource,
    KillSwitch,
    ScopeError,
    ScopeGuard,
    TimeWindow,
    detect_scope_asset,
    load_scope,
)
from bughunter.tools import ScopeViolation
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from no_network(monkeypatch)


def write_scope(path: Path, **extra: Any) -> Path:
    path.write_text(json.dumps({"assets": [HOST], "exclusions": [], **extra}), encoding="utf-8")
    return path


def at(hour: int, minute: int = 0) -> float:
    return datetime(2023, 11, 14, hour, minute, tzinfo=UTC).timestamp()


def guard_at(epoch: float, *windows: TimeWindow, window_halts: bool = False,
             kill: Path | None = None) -> ScopeGuard:
    halts = None if kill is None else HaltSource(kill=KillSwitch((kill,)),
                                                 window_halts=window_halts)
    return ScopeGuard([detect_scope_asset(HOST)],
                      ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000,
                                      time_windows=list(windows)),
                      clock=lambda: epoch, halts=halts)


# --- the source: scope.json --------------------------------------------------------------------

def test_time_windows_are_loaded_from_scope_json(tmp_path: Path) -> None:
    scope = load_scope(write_scope(tmp_path / "scope.json", time_windows=[
        {"start": "09:00", "end": "17:30", "tz": "Europe/Paris"},
        {"start": "22:00", "end": "02:00", "tz": "UTC"}]))
    assert scope.time_windows == (TimeWindow("09:00", "17:30", "Europe/Paris"),
                                  TimeWindow("22:00", "02:00", "UTC"))
    assert config.build_policy(scope).time_windows == list(scope.time_windows)


@pytest.mark.parametrize("extra", [{}, {"time_windows": []}])
def test_absent_or_empty_windows_give_the_pre_s4_scope_and_policy(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    scope = load_scope(write_scope(tmp_path / "scope.json", **extra))
    assert scope.time_windows == ()
    assert scope == load_scope(write_scope(tmp_path / "plain.json"))
    assert config.build_policy(scope).time_windows == []
    assert all(guard_at(at(h)).within_window() for h in range(24))


_BAD_WINDOWS: list[Any] = [
    None, {}, "09:00-17:00", [None], ["09:00"],
    [{"start": "24:00", "end": "17:00", "tz": "UTC"}],
    [{"start": "9:00", "end": "17:00", "tz": "UTC"}],
    [{"start": "09:60", "end": "17:00", "tz": "UTC"}],
    [{"start": "09:00", "end": "17:00:00", "tz": "UTC"}],
    [{"start": " 09:00", "end": "17:00", "tz": "UTC"}],
    [{"start": "０9:00", "end": "17:00", "tz": "UTC"}],
    [{"start": 900, "end": "17:00", "tz": "UTC"}],
    [{"start": "09:00", "end": "17:00", "tz": "Mars/Olympus"}],
    [{"start": "09:00", "end": "17:00", "tz": ""}],
    [{"start": "09:00", "end": "17:00", "tz": "../../etc/passwd"}],
    [{"start": "09:00", "end": "17:00", "tz": None}],
    [{"start": "09:00", "end": "17:00"}],
    [{"start": "09:00", "end": "17:00", "tz": "UTC", "days": "mon-fri"}],
]


@pytest.mark.parametrize("windows", _BAD_WINDOWS)
def test_bad_windows_are_a_scope_error(tmp_path: Path, windows: Any) -> None:
    with pytest.raises(ScopeError):
        load_scope(write_scope(tmp_path / "scope.json", time_windows=windows))


@pytest.mark.parametrize(("start", "end", "tz"), [
    ("24:00", "01:00", "UTC"), ("00:00", "23:60", "UTC"), ("00:00", "01:00", "Mars/Olympus"),
    ("00:00", "01:00", ""), ("0:00", "01:00", "UTC"),
])
def test_time_window_validates_at_construction(start: str, end: str, tz: str) -> None:
    with pytest.raises(ValueError):
        TimeWindow(start, end, tz)


def test_valid_bounds_are_accepted() -> None:
    assert TimeWindow("00:00", "23:59", "UTC").end_hhmm == "23:59"
    assert TimeWindow("12:00", "12:00", "Asia/Kolkata").tz == "Asia/Kolkata"


def test_the_guard_never_falls_back_to_utc() -> None:
    # A window that bypassed validation (it cannot be built normally) must RAISE in the
    # guard: no silent UTC substitute (Q11).
    rogue = object.__new__(TimeWindow)
    for name, value in (("start_hhmm", "00:00"), ("end_hhmm", "23:59"), ("tz", "Mars/Olympus")):
        object.__setattr__(rogue, name, value)
    with pytest.raises(ZoneInfoNotFoundError):
        ScopeGuard._in_window(FROZEN, rogue)
    with pytest.raises(ZoneInfoNotFoundError):
        guard_at(FROZEN, rogue).within_window()


@pytest.mark.parametrize("argv", [
    ["campaign", "resume", HOST], ["hunt", HOST], ["recon", HOST],
])
def test_cli_bad_windows_exit_2_before_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    rig.scope([{"start": "09:00", "end": "17:00", "tz": "Mars/Olympus"}])
    before = rig.tree()
    assert cli.main(["--model", CARD, *argv]) == 2
    assert rig.tree() == before and rig.brain.requests == [] and rig.target.seen == []


# --- semantics ----------------------------------------------------------------------------------

def test_a_window_wrapping_midnight() -> None:
    night = TimeWindow("22:00", "02:00", "UTC")
    inside = [at(22), at(23, 30), at(0), at(1, 59), at(2, 0)]
    outside = [at(2, 1), at(12), at(21, 59)]
    assert all(guard_at(t, night).within_window() for t in inside)
    assert not any(guard_at(t, night).within_window() for t in outside)


def test_a_window_is_local_to_its_zone() -> None:
    office = TimeWindow("09:00", "17:00", "Europe/Paris")   # UTC+1 in November
    assert not guard_at(at(7, 30), office).within_window()  # 08:30 in Paris
    assert guard_at(at(8, 30), office).within_window()      # 09:30 in Paris
    assert not guard_at(at(16, 30), office).within_window()  # 17:30 in Paris


def test_a_standalone_request_outside_the_window_stays_a_scope_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    path = config.scope_path(HOST)
    path.parent.mkdir(parents=True)
    write_scope(path, time_windows=[CLOSED_WINDOW])
    guard = config.build_guard(load_scope(path), HOST)       # attended: window_halts False
    guard._clock = lambda: FROZEN
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200)

    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(answer)))
    with pytest.raises(ScopeViolation) as info:
        http.get(f"https://{HOST}/c/1", "AUTHENTICATED_TESTING")
    assert info.value.decision.reason == "OUTSIDE_TIME_WINDOW" and seen == []


class FakeRunner:
    def __init__(self) -> None:
        self.runs: list[list[str]] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0) -> CommandResult:
        self.runs.append(argv)
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


def test_guarded_runner_outside_the_window_is_126_without_window_halts(tmp_path: Path) -> None:
    # §S4.11.B: standalone `recon` (window_halts False) — refused, never launched, no Halt
    runner = FakeRunner()
    guard = guard_at(FROZEN, TimeWindow("00:00", "00:01", "UTC"), kill=tmp_path / "KILL")
    gated = recon_pipeline._GuardedRunner(runner, guard, 5)
    assert gated.run(["subfinder", "-d", HOST]) == CommandResult(
        present=True, returncode=126, stdout="", stderr="refused [OUTSIDE_TIME_WINDOW]")
    assert runner.runs == []


def test_guarded_runner_outside_the_window_is_a_halt_with_window_halts(tmp_path: Path) -> None:
    runner = FakeRunner()
    guard = guard_at(FROZEN, TimeWindow("00:00", "00:01", "UTC"), window_halts=True,
                     kill=tmp_path / "KILL")
    with pytest.raises(Halt) as info:
        recon_pipeline._GuardedRunner(runner, guard, 5).run(["subfinder", "-d", HOST])
    assert info.value.kind == "OUTSIDE_WINDOW" and runner.runs == []


def test_standalone_recon_outside_the_window_completes_without_launching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.scope([CLOSED_WINDOW])
    assert cli.main(["recon", HOST]) == 0                 # no Halt: exit 0, not 17
    assert rig.recon.runs == []                           # every tool refused (126)


# --- campaigns ----------------------------------------------------------------------------------

@pytest.mark.parametrize("unattended", [False, True])
def test_campaign_outside_the_window_pauses_17_without_dispatching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    unattended: bool
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    rig.scope([CLOSED_WINDOW])
    capsys.readouterr()
    if unattended:
        before = rig.tree()
        assert rig.unattended() == 17                     # pre-flight: nothing written
        assert rig.tree() == before
        assert "OUTSIDE_WINDOW" in capsys.readouterr().err
    else:
        assert cli.main(["--model", CARD, "campaign", "resume", HOST]) == 17
        assert "outside the authorised time window" in capsys.readouterr().out
    meta = rig.meta()
    assert meta.iterations == 0 and rig.target.seen == [] and rig.brain.requests == []
    (item,) = rig.items()
    assert (item.status, item.attempts) == ("to_hunt", 0)
    if not unattended:
        assert (meta.state, meta.last_exit) == ("paused", 17)
        assert cli.main(["campaign", "status", HOST]) == 0
        assert "last stop: outside the authorised time window" in capsys.readouterr().out


@pytest.mark.parametrize("unattended", [False, True])
def test_a_window_closing_mid_subtask_pauses_17_item_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unattended: bool
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    rig.scope([OPEN_WINDOW])                               # 22:00–23:00 UTC, open at FROZEN
    rig.target.on_request = lambda n: rig.clock.advance(3600) if n == 1 else None
    code = rig.unattended() if unattended else cli.main(
        ["--model", CARD, "campaign", "resume", HOST])
    assert code == 17
    assert len(rig.target.seen) == 1                      # the 2nd request was never sent
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 17, 1)
    (item,) = rig.items()
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    rig.clock.advance(23 * 3600)                           # the next day's window
    rig.target.on_request = None
    code = rig.unattended() if unattended else cli.main(
        ["--model", CARD, "campaign", "resume", HOST])
    assert code in (0, 11) and len(rig.target.seen) > 1


def test_unattended_window_closing_after_preflight_halts_at_the_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    rig.scope([OPEN_WINDOW])
    real = cli._unattended_preflight

    def preflight(u: Any, scope: Any, target: str) -> None:
        real(u, scope, target)
        rig.clock.advance(3600)                           # closes before the first dispatch

    monkeypatch.setattr(cli, "_unattended_preflight", preflight)
    assert rig.unattended() == 17
    meta = rig.meta()
    assert (meta.last_exit, meta.iterations) == (17, 0)   # before the counter moved
    assert rig.target.seen == [] and rig.brain.requests == []
