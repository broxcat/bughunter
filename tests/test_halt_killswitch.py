"""S4-1 — kill-switch at the guard and the HTTP client; membership untouched; human-only
lifting (PLAN « Incrément S4 » §S4.4.2–§S4.4.4, I59, I60, I63).

* I59 — a kill flag (global ``state/.runner/KILL`` / ``$BUGHUNTER_KILL_FILE``, or
  ``state/<t>/KILL``; file, directory, link — even dangling; an ``lstat`` error) makes
  ``check_url`` answer ``KILL_SWITCH`` FIRST (even for an out-of-scope or unparseable URL),
  the rate limiter is never consulted, ``HttpClient`` raises ``Halt`` before counting and the
  transport sees nothing; a flag set BETWEEN two requests of one tool stops the second; a
  removed flag lets requests go again (no cache).
* I60 — ``covers_url``, ``check_host``, ``in_scope``, ``admit_asset``/``admit_lead`` answer
  exactly the same with the flag engaged; a campaign started under kill writes no
  ``WITHDRAWN`` and no ``dropped``.
* I63 — AST: no code but ``cli.cmd_runner_unkill`` removes a kill path, none but
  ``cli.cmd_runner_kill`` creates one; ``security/halt.py`` writes nothing. CLI ``runner
  kill|unkill``: atomic, idempotent, scrubbed capped reason, files/dirs/links.

Hermetic: placeholder hosts under ``*.example``, ``httpx.MockTransport`` with benign JSON, a
frozen clock, every socket connect refused; flags live under ``tmp_path`` only.
"""

from __future__ import annotations

import argparse
import ast
import errno
import json
import os
import socket
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from _campaign_fakes import FakeVertical, World, world
from bughunter import cli, config
from bughunter.campaign import CampaignConfig, admit_asset, admit_lead, decide, in_scope
from bughunter.campaign import engine as engine_mod
from bughunter.cli import main
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.orchestrator.verticals import Lead
from bughunter.security import (
    HALT_EXIT,
    HALT_REASONS,
    Decision,
    ExecutionPolicy,
    Halt,
    HaltSource,
    KillSwitch,
    RateLimiter,
    ScopeGuard,
    StopFlag,
    detect_scope_asset,
    env_kill_path,
    global_kill_path,
    global_kill_paths,
    halt_for,
    target_kill_path,
)
from bughunter.security import halt as halt_mod
from bughunter.security.scope_guard import DecisionReason
from bughunter.tools import ScopeViolation
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient

HOST = "shop.example"
FROZEN = 1_700_000_000.0
SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
IN_SCOPE = f"https://{HOST}/c/1"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a kill-switch test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture(autouse=True)
def _no_kill_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(halt_mod.KILL_FILE_ENV, raising=False)


class SpyLimiter(RateLimiter):
    """A real (in-memory) limiter that records every ``allow`` call."""

    def __init__(self) -> None:
        super().__init__(max_events=10**6, window_s=1.0)
        self.calls = 0

    def allow(self, now: float | None = None) -> bool:
        self.calls += 1
        return super().allow(now)


class Flags:
    """The two kill paths of a hermetic state root under ``tmp_path``."""

    def __init__(self, tmp_path: Path) -> None:
        self.state = tmp_path / "state"
        self.glob = global_kill_path(self.state)
        self.tgt = target_kill_path(self.state / "t")
        self.switch = KillSwitch((self.glob, self.tgt))

    def path(self, which: str) -> Path:
        return self.glob if which == "global" else self.tgt


def guard_with(flags: Flags, *, limiter: RateLimiter | None = None,
               policy: ExecutionPolicy | None = None, stop: StopFlag | None = None,
               window_halts: bool = False) -> ScopeGuard:
    return ScopeGuard(
        [detect_scope_asset(HOST)],
        policy or ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000,
                                  host_exclusions=[f"admin.{HOST}"]),
        clock=lambda: FROZEN, limiter=limiter or SpyLimiter(),
        halts=HaltSource(kill=flags.switch, stop=stop, window_halts=window_halts),
    )


def make_flag(path: Path, kind: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if kind == "file":
        path.write_text("", encoding="utf-8")
    elif kind == "dir":
        path.mkdir()
    elif kind == "dangling-link":
        path.symlink_to(path.parent / "does-not-exist")
    elif kind == "link":
        target = path.parent / "real"
        target.write_text("x", encoding="utf-8")
        path.symlink_to(target)
    else:  # pragma: no cover - table typo
        raise AssertionError(kind)


class Target:
    """MockTransport with benign JSON; ``on_request`` runs after each recorded request."""

    def __init__(self, on_request: Callable[[int], None] | None = None) -> None:
        self.seen: list[str] = []
        self.on_request = on_request

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(str(request.url))
        if self.on_request is not None:
            self.on_request(len(self.seen))
        return httpx.Response(200, json={"id": request.url.path.rsplit("/", 1)[-1],
                                         "owner": "placeholder"})


def http_for(guard: ScopeGuard, target: Target) -> HttpClient:
    return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(target)))


# --- primitives ------------------------------------------------------------------------------

def test_halt_is_a_base_exception_with_the_frozen_exit_table() -> None:
    assert issubclass(Halt, BaseException) and not issubclass(Halt, Exception)
    assert dict(HALT_EXIT) == {"KILL_SWITCH": 14, "RATE_CAP": 15, "TOKEN_BUDGET": 16,
                               "OUTSIDE_WINDOW": 17, "STOP_REQUESTED": 130,
                               "JOURNAL_UNAVAILABLE": 18, "COST_BUDGET": 20, "LLM_STOP": 19}
    assert (engine_mod.EXIT_KILLED, engine_mod.EXIT_RATE_CAP, engine_mod.EXIT_BUDGET,
            engine_mod.EXIT_OUTSIDE_WINDOW) == (14, 15, 16, 17)
    assert set(halt_mod.HALT_KINDS) == set(HALT_EXIT)
    h = Halt("KILL_SWITCH", "/x/KILL")
    assert (h.kind, h.detail, str(h)) == ("KILL_SWITCH", "/x/KILL", "KILL_SWITCH: /x/KILL")
    assert Halt("STOP_REQUESTED").detail == ""
    with pytest.raises(ValueError, match="unknown halt kind"):
        Halt("NOPE")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HALT_EXIT["KILL_SWITCH"] = 0  # type: ignore[index]


def test_kill_paths_and_the_env_extra(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "state"
    default = root / ".runner" / "KILL"
    assert global_kill_path(root) == default
    assert target_kill_path(root / "acme") == root / "acme" / "KILL"
    assert (env_kill_path(), global_kill_paths(root)) == (None, (default,))
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, "")  # empty => no extra flag
    assert (env_kill_path(), global_kill_paths(root)) == (None, (default,))
    extra = tmp_path / "elsewhere" / "STOPALL"
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(extra))
    # A2: the variable ADDS a flag, the default is still there (and never replaced)
    assert global_kill_path(root) == default
    assert (env_kill_path(), global_kill_paths(root)) == (extra, (default, extra))
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(default))  # the same path: once
    assert global_kill_paths(root) == (default,)
    with pytest.raises(ValueError, match="at least one path"):
        KillSwitch(())


def test_build_guard_wires_the_default_kill_switch_and_creates_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    scope = config.Scope(assets=[detect_scope_asset(HOST)], exclusions=[])
    guard = config.build_guard(scope, "acme/../x")
    assert guard.halts is not None
    assert guard.halts.kill.paths == (tmp_path / "state" / ".runner" / "KILL",
                                      config.target_dir("acme/../x") / "KILL")
    assert guard.halts.stop is None and guard.halts.window_halts is False
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(tmp_path / "ops" / "PANIC"))
    extra = config.build_guard(scope, "acme").halts
    assert extra is not None and extra.kill.paths == (
        tmp_path / "state" / ".runner" / "KILL", tmp_path / "ops" / "PANIC",
        tmp_path / "state" / "bughunter_acme" / "KILL")
    assert not (tmp_path / "state").exists() and not (tmp_path / "ops").exists()
    given = HaltSource(kill=KillSwitch((tmp_path / "K",)))
    assert config.build_guard(scope, "acme", halts=given).halts is given
    # a target can never be named ".runner": the leading dot is stripped
    assert config.target_dir(".runner").name == "bughunter_runner"


# --- I59: the kill-switch blocks HTTP --------------------------------------------------------

@pytest.mark.parametrize("which", ["global", "target"])
@pytest.mark.parametrize("kind", ["file", "dir", "dangling-link", "link"])
def test_any_flag_kind_engages_and_is_checked_first(tmp_path: Path, which: str,
                                                   kind: str) -> None:
    flags = Flags(tmp_path)
    limiter = SpyLimiter()
    guard = guard_with(flags, limiter=limiter)
    assert flags.switch.engaged() is None
    make_flag(flags.path(which), kind)
    assert flags.switch.engaged() == flags.path(which)
    for url in (IN_SCOPE, "https://other.invalid/x", "not a url", f"https://admin.{HOST}/",
                f"https://{HOST}/logout"):
        d = guard.check_url(url, "AUTHENTICATED_TESTING")
        assert (d.allow, d.reason, d.detail) == (False, "KILL_SWITCH", str(flags.path(which)))
    d = guard.check_redirect("::::", "also not a url", "AUTHENTICATED_TESTING")
    assert d.reason == "KILL_SWITCH"
    assert limiter.calls == 0                            # nothing consumed
    assert guard.is_halt(d) and guard.check_halt().reason == "KILL_SWITCH"


def test_kill_is_checked_before_parse_and_before_the_rate_limit(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    limiter = SpyLimiter()
    guard = guard_with(flags, limiter=limiter)
    assert guard.check_url(IN_SCOPE, "AUTHENTICATED_TESTING").allow
    assert limiter.calls == 1
    make_flag(flags.glob, "file")
    assert guard.check_url(IN_SCOPE, "AUTHENTICATED_TESTING").reason == "KILL_SWITCH"
    assert guard.check_url("https://other.invalid/", "AUTHENTICATED_TESTING").reason == (
        "KILL_SWITCH")
    assert limiter.calls == 1


@pytest.mark.parametrize(("exc", "engaged"), [
    (FileNotFoundError(errno.ENOENT, "absent"), False),
    (NotADirectoryError(errno.ENOTDIR, "parent is a file"), False),
    (PermissionError(errno.EACCES, "denied"), True),
    (OSError(errno.EIO, "io error"), True),
    (OSError(errno.ELOOP, "loop"), True),
    (OSError(errno.ENAMETOOLONG, "too long"), True),
    (ValueError("embedded null byte"), True),
])
def test_lstat_errors_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                  exc: BaseException, engaged: bool) -> None:
    flags = Flags(tmp_path)
    real = os.lstat

    def fake(path: Any, *a: Any, **k: Any) -> os.stat_result:
        if Path(path) == flags.tgt:
            raise exc
        return real(path, *a, **k)

    monkeypatch.setattr(halt_mod.os, "lstat", fake)
    assert flags.switch.engaged() == (flags.tgt if engaged else None)
    d = guard_with(flags).check_url(IN_SCOPE, "AUTHENTICATED_TESTING")
    assert d.reason == ("KILL_SWITCH" if engaged else "ALLOW")


def test_a_real_not_a_directory_parent_is_absent(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    flags.state.mkdir(parents=True)
    (flags.state / "t").write_text("a file where the target dir should be", encoding="utf-8")
    assert flags.switch.engaged() is None


def test_every_check_lstats_every_path_no_cache(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    flags = Flags(tmp_path)
    seen: list[Path] = []
    real = os.lstat

    def spy(path: Any, *a: Any, **k: Any) -> os.stat_result:
        seen.append(Path(path))
        return real(path, *a, **k)

    monkeypatch.setattr(halt_mod.os, "lstat", spy)
    guard = guard_with(flags)
    for _ in range(3):
        assert guard.check_url(IN_SCOPE, "AUTHENTICATED_TESTING").allow
    assert seen == [flags.glob, flags.tgt] * 3
    make_flag(flags.tgt, "file")
    assert guard.check_url(IN_SCOPE, "AUTHENTICATED_TESTING").reason == "KILL_SWITCH"
    flags.tgt.unlink()
    assert guard.check_url(IN_SCOPE, "AUTHENTICATED_TESTING").allow     # lifted: emits again


def test_the_global_flag_wins_and_kill_beats_stop(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    stop = StopFlag()
    guard = guard_with(flags, stop=stop)
    stop.request_stop()
    assert guard.check_url(IN_SCOPE, "AUTHENTICATED_TESTING").reason == "STOP_REQUESTED"
    make_flag(flags.tgt, "file")
    make_flag(flags.glob, "file")
    d = guard.check_url(IN_SCOPE, "AUTHENTICATED_TESTING")
    assert (d.reason, d.detail) == ("KILL_SWITCH", str(flags.glob))


def test_env_kill_file_adds_a_flag_and_the_default_still_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    custom = tmp_path / "ops" / "PANIC"
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(custom))
    with_env = config.default_halts("t")
    monkeypatch.delenv(halt_mod.KILL_FILE_ENV)
    without_env = config.default_halts("t")
    assert with_env.kill.engaged() is None and without_env.kill.engaged() is None
    make_flag(state / ".runner" / "KILL", "file")         # an operator WITHOUT the variable
    assert with_env.kill.engaged() == state / ".runner" / "KILL"
    (state / ".runner" / "KILL").unlink()
    make_flag(custom, "file")                             # only the extra flag
    assert with_env.kill.engaged() == custom
    assert without_env.kill.engaged() is None             # (runner kill sets both, below)


def test_http_client_raises_halt_before_counting(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    target = Target()
    http = http_for(guard_with(flags), target)
    assert http.get(IN_SCOPE, "AUTHENTICATED_TESTING").status == 200
    assert (http.sent_count, len(target.seen)) == (1, 1)
    make_flag(flags.glob, "file")
    for method in ("GET", "POST"):
        with pytest.raises(Halt) as info:
            http.request(method, IN_SCOPE, "AUTHENTICATED_TESTING", mutating=True)
        assert not isinstance(info.value, ScopeViolation)
        assert (info.value.kind, info.value.detail) == ("KILL_SWITCH", str(flags.glob))
    assert (http.sent_count, len(target.seen)) == (1, 1)
    flags.glob.unlink()
    http.get(IN_SCOPE, "AUTHENTICATED_TESTING")
    assert (http.sent_count, len(target.seen)) == (2, 2)
    # a non-halting refusal is still a ScopeViolation (unchanged)
    with pytest.raises(ScopeViolation):
        http.get("https://other.invalid/", "AUTHENTICATED_TESTING")


def test_a_flag_set_between_two_requests_of_one_tool_stops_the_second(tmp_path: Path) -> None:
    flags = Flags(tmp_path)

    def engage(n: int) -> None:
        if n == 1:
            make_flag(flags.tgt, "file")

    target = Target(engage)
    http = http_for(guard_with(flags), target)
    sessions = SessionStore()
    sessions.set(Identity("alice", {"X-Test-User": "alice"}))
    sessions.set(Identity("bob", {"X-Test-User": "bob"}))
    tools, _ = build_runtime_tools(http, sessions)
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500,
                 count_tokens=lambda s: len(s.split()))
    with pytest.raises(Halt) as info:
        tools["idor_probe"].run({"url_template": f"https://{HOST}/c/{{id}}", "id_self": 1,
                                 "id_other": 2, "identity_self": "alice",
                                 "identity_other": "bob"}, http._guard, ctx)
    assert info.value.kind == "KILL_SWITCH"
    assert target.seen == [IN_SCOPE] and http.sent_count == 1


def test_stop_flag_halts_requests_and_never_raises_itself(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    stop = StopFlag()
    target = Target()
    http = http_for(guard_with(flags, stop=stop), target)
    assert (stop.stop, stop.drain) == (False, False)
    stop.request_drain()                                 # drain alone: requests still go
    assert (stop.stop, stop.drain) == (False, True)
    http.get(IN_SCOPE, "AUTHENTICATED_TESTING")
    for _ in range(2):
        stop.request_stop()                              # idempotent, returns None
    assert (stop.stop, stop.drain) == (True, True)
    with pytest.raises(Halt) as info:
        http.get(IN_SCOPE, "AUTHENTICATED_TESTING")
    assert info.value.kind == "STOP_REQUESTED"
    assert len(target.seen) == http.sent_count == 1


# --- decisions: is_halt / check_launch / halt_for ---------------------------------------------

def test_is_halt_and_halt_for_table(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    plain = guard_with(flags)
    windowed = guard_with(flags, window_halts=True)
    bare = ScopeGuard([detect_scope_asset(HOST)], ExecutionPolicy(required_user_agent="t"))
    assert bare.halts is None and bare.check_halt() == Decision(True, "ALLOW")
    assert {"KILL_SWITCH", "STOP_REQUESTED", "HOURLY_CAP"} == HALT_REASONS
    table: list[tuple[DecisionReason, bool, bool, str | None]] = [
        ("KILL_SWITCH", True, True, "KILL_SWITCH"),
        ("STOP_REQUESTED", True, True, "STOP_REQUESTED"),
        ("HOURLY_CAP", True, True, "RATE_CAP"),
        ("OUTSIDE_TIME_WINDOW", False, True, "OUTSIDE_WINDOW"),
        ("RATE_LIMITED", False, False, None),
        ("OUT_OF_SCOPE", False, False, None),
        ("EXCLUDED", False, False, None),
        ("DENY_CATEGORY", False, False, None),
        ("UNSAFE_ACTION", False, False, None),
        ("BAD_URL", False, False, None),
        ("ALLOW", False, False, None),
    ]
    for reason, attended, campaign, kind in table:
        d = Decision(reason == "ALLOW", reason, "detail")
        assert plain.is_halt(d) is attended, reason
        assert bare.is_halt(d) is attended, reason
        assert windowed.is_halt(d) is campaign, reason
        if kind is None:
            with pytest.raises(ValueError, match="not a halt"):
                halt_for(d)
        else:
            assert (halt_for(d).kind, halt_for(d).detail) == (kind, "detail")


def test_check_launch_halts_then_category_then_window(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    open_policy = ExecutionPolicy(required_user_agent="t/1.0")
    limiter = SpyLimiter()
    assert guard_with(flags, policy=open_policy, limiter=limiter).check_launch(
        "ACTIVE_SCANNING") == Decision(True, "ALLOW")
    forbidden = replace(open_policy, forbidden_categories=["ACTIVE_SCANNING"])
    assert guard_with(flags, policy=forbidden).check_launch("ACTIVE_SCANNING").reason == (
        "DENY_CATEGORY")
    closed = replace(open_policy, time_windows=[halt_window()])
    shut = guard_with(flags, policy=closed)
    assert not shut.within_window()
    assert shut.check_launch("ACTIVE_SCANNING").reason == "OUTSIDE_TIME_WINDOW"
    make_flag(flags.glob, "file")
    for policy in (open_policy, forbidden, closed):
        assert guard_with(flags, policy=policy).check_launch("ACTIVE_SCANNING").reason == (
            "KILL_SWITCH")
    assert limiter.calls == 0                            # a launch check consumes nothing


def halt_window() -> Any:
    """A window that is closed at FROZEN (00:00..00:01 UTC; FROZEN is 22:13 UTC)."""
    from bughunter.security import TimeWindow
    return TimeWindow("00:00", "00:01", "UTC")


# --- I60: membership is untouched -------------------------------------------------------------

MEMBERSHIP_URLS = (IN_SCOPE, f"https://{HOST}/", f"https://x.{HOST}/", f"https://admin.{HOST}/",
                   "https://other.invalid/", "ftp://shop.example/", "", "https://[::1/")
MEMBERSHIP_HOSTS = (HOST, f"x.{HOST}", f"admin.{HOST}", "other.invalid", "", " ")


def membership(guard: ScopeGuard) -> tuple[list[bool], list[Decision]]:
    return ([guard.covers_url(u) for u in MEMBERSHIP_URLS],
            [guard.check_host(h) for h in MEMBERSHIP_HOSTS])


def test_membership_is_identical_with_the_flag_engaged(tmp_path: Path) -> None:
    flags = Flags(tmp_path)
    bare = ScopeGuard([detect_scope_asset(HOST)],
                      ExecutionPolicy(required_user_agent="t/1.0",
                                      host_exclusions=[f"admin.{HOST}"]))
    guard = guard_with(flags)
    expected = membership(bare)
    assert membership(guard) == expected
    make_flag(flags.glob, "file")
    make_flag(flags.tgt, "dir")
    assert guard.check_halt().reason == "KILL_SWITCH"
    assert membership(guard) == expected


def _killed_world(tmp_path: Path, *, engaged: bool) -> tuple[World, FakeVertical, Flags]:
    flags = Flags(tmp_path)
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, gates=frozenset()),
              found={HOST: ["https://app.shop.example/x"]})
    w.guard.halts = HaltSource(kill=flags.switch)
    w.env.halt_check = w.guard.halts.check
    if engaged:
        make_flag(flags.glob, "file")
    return w, v, flags


def test_admission_and_in_scope_are_identical_under_kill(tmp_path: Path) -> None:
    outcomes = []
    for engaged in (False, True):
        w, v, _ = _killed_world(tmp_path / str(engaged), engaged=engaged)
        meta = w.meta()
        with w.store.lock():
            assets = [admit_asset(w.store, w.guard, meta, c, source="recon",
                                  approved_by="auto:no-gate")
                      for c in (f"https://x.{HOST}/", "https://other.invalid/",
                                f"https://secret.{HOST}/", "nonsense")]
            v.seed(w.memory, w.env.scope)
            leads = v.leads(w.memory)
            outside = Lead("idor", leads[0].endpoint, "idor:GET:/z:p",
                           ("https://other.invalid/z",))
            admitted = [admit_lead(w.store, w.guard, meta, lead, status="to_hunt",
                                   finding_id=None, approved_by="auto:no-gate",
                                   source="config") for lead in (*leads, outside)]
        items = {i.key: i for i in w.items()}
        lead_of = {lead.key: lead for lead in leads}
        replay = sorted((key, in_scope(w.guard, item, lead_of.get(key)))
                        for key, item in items.items())
        outcomes.append(([(a.admitted, a.reason) for a in assets],
                         [(a.admitted, a.reason) for a in admitted], replay,
                         sorted((d.candidate, d.reason) for d in w.store.dropped(meta.id))))
        assert w.guard.check_halt().allow is (not engaged)
    assert outcomes[0] == outcomes[1]


def test_a_campaign_started_under_kill_withdraws_and_drops_nothing(tmp_path: Path) -> None:
    w, v, flags = _killed_world(tmp_path, engaged=True)
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, meta.state, meta.last_exit, meta.iterations) == (14, "paused", 14, 0)
    items = w.items()
    assert len(items) == 2                               # both scope assets admitted
    assert all(i.status == "to_recon" and i.last is not None and i.last.event == "CREATED"
               for i in items)
    assert w.store.dropped(meta.id) == []
    assert w.recon.calls == [] and v.hunt_calls == []
    # resumed again, still under kill: still nothing withdrawn
    assert w.run().exit_code == 14
    assert [i.status for i in w.items()] == [i.status for i in items]
    # lifted: the same campaign proceeds
    flags.glob.unlink()
    assert w.run().exit_code == 0
    assert w.recon.calls


def test_a_campaign_resumed_under_kill_withdraws_and_drops_nothing(tmp_path: Path) -> None:
    # leads exist and are approved; the resume replays in_scope (recheck) and re-admits the
    # leads (seeding) — both through covers_url — before the dispatch halt.
    flags = Flags(tmp_path)
    v = FakeVertical("idor", paths=("/a", "/b"))
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, skip_recon=True,
                                                    gates=frozenset({"before_hunt"})))
    w.guard.halts = HaltSource(kill=flags.switch)
    w.env.halt_check = w.guard.halts.check
    assert w.run().exit_code == 10
    meta = w.meta()
    ck = w.store.pending_checkpoint(meta.id)
    assert ck is not None
    with w.store.lock():
        decide(w.store, meta, ck.id, approve="all")
    before = sorted((i.id, i.status, i.attempts, i.approved_by) for i in w.items())
    assert [s for _, s, _, _ in before] == ["to_hunt", "to_hunt"]
    covers_before = len([c for c in w.log if c[0] == "covers"])
    make_flag(flags.tgt, "file")
    res = w.run()
    assert (res.exit_code, w.meta().state, w.meta().last_exit) == (14, "paused", 14)
    assert len([c for c in w.log if c[0] == "covers"]) > covers_before   # membership replayed
    assert sorted((i.id, i.status, i.attempts, i.approved_by) for i in w.items()) == before
    assert all(i.last is not None and i.last.event != "WITHDRAWN" for i in w.items())
    assert w.store.dropped(meta.id) == [] and v.hunt_calls == []


# --- I63: lifting is human-only (AST) ---------------------------------------------------------

_KILL_FUNCS = {"global_kill_path", "global_kill_paths", "env_kill_path", "target_kill_path",
               "_kill_paths"}
_REMOVE = {"unlink", "remove", "rmdir", "rename", "replace", "truncate", "removedirs",
           "rmtree", "renames"}
_CREATE = {"write_text", "write_bytes", "touch", "mkdir", "makedirs", "atomic_write_text",
           "symlink_to", "hardlink_to", "symlink", "link", "mkfifo", "mknod"}


def _call_name(node: ast.Call) -> str:
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _writes(node: ast.Call) -> bool:
    """``open(..., 'w'|'a'|'x'|'+')`` / ``os.open(..., O_WRONLY|O_RDWR|O_CREAT…)``."""
    name = _call_name(node)
    if name == "open":
        modes = [a for a in node.args[1:2]] + [k.value for k in node.keywords
                                               if k.arg in ("mode", "flags")]
        for m in modes:
            text = ast.unparse(m)
            if any(c in text for c in "wax+") or "O_" in text:
                return True
    return False


def _functions() -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef, Path]]:
    out = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                out.append((path.relative_to(SRC).as_posix(), node, path))
    return out


def _mentions_kill(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _call_name(node) in _KILL_FUNCS:
            return True
        if isinstance(node, ast.Constant) and node.value in ("KILL", ".runner"):
            return True
        if isinstance(node, ast.Name | ast.Attribute):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if name in ("KILL_FILENAME", "RUNNER_DIRNAME", "KILL_FILE_ENV"):
                return True
    return False


def _ops(fn: ast.AST) -> tuple[set[str], set[str]]:
    removes, creates = set(), set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in _REMOVE:
                removes.add(name)
            if name in _CREATE or _writes(node):
                creates.add(name)
    return removes, creates


def test_ast_only_runner_kill_creates_and_only_runner_unkill_removes() -> None:
    seen: dict[str, tuple[set[str], set[str]]] = {}
    for rel, fn, _ in _functions():
        if not _mentions_kill(fn):
            continue
        removes, creates = _ops(fn)
        if removes or creates:
            seen[f"{rel}:{fn.name}"] = (removes, creates)
    assert set(seen) == {"cli.py:cmd_runner_kill", "cli.py:cmd_runner_unkill"}, seen
    k_rm, k_mk = seen["cli.py:cmd_runner_kill"]
    u_rm, u_mk = seen["cli.py:cmd_runner_unkill"]
    assert k_rm == set() and k_mk == {"mkdir", "atomic_write_text"}
    assert u_mk == set() and u_rm == {"rmdir", "unlink"}


def test_ast_kill_paths_are_only_built_where_allowed() -> None:
    callers: dict[str, set[str]] = {}
    for rel, fn, _ in _functions():
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and _call_name(node) in _KILL_FUNCS:
                callers.setdefault(_call_name(node), set()).add(f"{rel}:{fn.name}")
    assert callers == {
        "global_kill_path": {"security/halt.py:global_kill_paths"},
        "env_kill_path": {"security/halt.py:global_kill_paths"},
        "global_kill_paths": {"config.py:default_halts", "cli.py:_kill_paths"},
        "target_kill_path": {"config.py:default_halts", "cli.py:_kill_paths"},
        "_kill_paths": {"cli.py:cmd_runner_kill", "cli.py:cmd_runner_unkill"},
    }


def test_ast_halt_module_writes_nothing_and_only_lstats() -> None:
    tree = ast.parse((SRC / "security" / "halt.py").read_text(encoding="utf-8"))
    calls = {_call_name(n) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    assert not calls & (_REMOVE | _CREATE | {"open", "stat", "exists", "is_file"}), calls
    engaged = next(n for n in ast.walk(tree)
                   if isinstance(n, ast.FunctionDef) and n.name == "engaged")
    io_calls = {ast.unparse(n.func) for n in ast.walk(engaged) if isinstance(n, ast.Call)}
    assert io_calls == {"os.lstat"}


# --- CLI: runner kill / unkill ----------------------------------------------------------------

@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(root))
    monkeypatch.chdir(tmp_path)  # load_dotenv() reads ./.env: never the checkout's
    return root


def test_runner_kill_global_is_atomic_idempotent_and_scrubbed(
    state: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"
    reason = f"maintenance window {secret} " + "x" * 500
    assert main(["runner", "kill", "--reason", reason]) == 0
    flag = state / ".runner" / "KILL"
    assert sorted(p.name for p in state.rglob("*")) == [".runner", "KILL"]   # no tmp left
    body = json.loads(flag.read_text(encoding="utf-8"))
    assert sorted(body) == ["reason", "ts"]
    assert "eyJ" not in body["reason"] and len(body["reason"]) <= cli.KILL_REASON_MAX_CHARS
    assert body["reason"].startswith("maintenance window")
    out = capsys.readouterr().out
    assert f"kill-switch engaged: {flag}" in out
    before = flag.read_bytes()
    assert main(["runner", "kill", "--reason", "again"]) == 0
    assert flag.read_bytes() == before                   # idempotent: first diagnostic kept
    assert "already engaged" in capsys.readouterr().out


def test_runner_kill_target_touches_only_its_flag(state: Path) -> None:
    assert main(["runner", "kill", "--target", "acme.example"]) == 0
    flag = state / "bughunter_acme.example" / "KILL"
    assert flag.is_file() and not (state / ".runner").exists()
    assert sorted(p.relative_to(state).as_posix() for p in state.rglob("*")) == [
        "bughunter_acme.example", "bughunter_acme.example/KILL"]
    assert main(["runner", "unkill"]) == 0               # the global one: not engaged
    assert flag.exists() and not (state / ".runner").exists()
    assert main(["runner", "unkill", "--target", "acme.example"]) == 0
    assert not flag.exists() and (state / "bughunter_acme.example").is_dir()


def test_runner_kill_with_the_env_engages_both_global_flags(
    state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str]
) -> None:
    custom = tmp_path / "ops" / "PANIC"
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(custom))
    assert main(["runner", "kill"]) == 0
    assert custom.is_file() and (state / ".runner" / "KILL").is_file()
    monkeypatch.delenv(halt_mod.KILL_FILE_ENV)            # a service WITHOUT the variable
    assert config.default_halts("t").kill.engaged() == state / ".runner" / "KILL"
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(custom))
    capsys.readouterr()
    assert main(["runner", "unkill"]) == 0
    out = capsys.readouterr().out
    assert f"kill-switch lifted: {state / '.runner' / 'KILL'}" in out
    assert f"kill-switch lifted: {custom}" in out
    assert not custom.exists() and not (state / ".runner" / "KILL").exists()


def test_runner_kill_without_the_env_stops_a_service_that_has_it(
    state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert main(["runner", "kill"]) == 0                  # operator: no variable
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(tmp_path / "ops" / "PANIC"))
    assert config.default_halts("t").kill.engaged() == state / ".runner" / "KILL"
    # the operator's unkill WITH the variable lifts the default flag too
    assert main(["runner", "unkill"]) == 0
    assert config.default_halts("t").kill.engaged() is None


def test_runner_kill_target_without_scope_warns_but_engages(
    state: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["runner", "kill", "--target", "typo.example"]) == 0
    err = capsys.readouterr().err
    assert "warning: no" in err and "scope.json" in err and "anyway" in err
    assert (state / "bughunter_typo.example" / "KILL").is_file()
    (state / "bughunter_acme.example").mkdir()
    (state / "bughunter_acme.example" / "scope.json").write_text('{"assets": [], "exclusions": []}',
                                                       encoding="utf-8")
    assert main(["runner", "kill", "--target", "acme.example"]) == 0
    assert "warning" not in capsys.readouterr().err
    assert main(["runner", "kill"]) == 0                  # global: never a scope warning
    assert "warning" not in capsys.readouterr().err


def test_runner_kill_reports_a_failed_directory_fsync_as_engaged(
    state: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from bughunter.memory import durable

    def broken_fsync(path: Path) -> None:
        raise OSError(errno.EIO, "fsync failed")

    monkeypatch.setattr(durable, "fsync_dir", broken_fsync)
    assert main(["runner", "kill"]) == 1
    err = capsys.readouterr().err
    assert "kill-switch flag engaged" in err and "directory fsync failed" in err
    assert "cannot engage" not in err
    assert (state / ".runner" / "KILL").is_file()


def test_runner_kill_reports_a_failed_replace_as_not_engaged(
    state: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from bughunter.memory import durable

    def broken_replace(src: Any, dst: Any) -> None:
        raise OSError(errno.EIO, "replace failed")

    monkeypatch.setattr(durable.os, "replace", broken_replace)
    assert main(["runner", "kill"]) == 1
    monkeypatch.undo()
    err = capsys.readouterr().err
    assert "cannot engage the kill-switch" in err and "flag engaged" not in err
    assert not os.path.lexists(state / ".runner" / "KILL")


@pytest.mark.parametrize("kind", ["file", "dir", "dangling-link", "link"])
def test_runner_unkill_lifts_any_flag_kind_without_following_links(
    state: Path, kind: str, capsys: pytest.CaptureFixture[str]
) -> None:
    flag = state / ".runner" / "KILL"
    make_flag(flag, kind)
    assert main(["runner", "kill"]) == 0                 # already engaged: left as is
    assert "already engaged" in capsys.readouterr().out
    assert os.path.lexists(flag)
    assert main(["runner", "unkill"]) == 0
    assert not os.path.lexists(flag)
    if kind == "link":
        assert (flag.parent / "real").read_text(encoding="utf-8") == "x"   # target kept
    assert f"kill-switch lifted: {flag}" in capsys.readouterr().out
    assert main(["runner", "unkill"]) == 0               # idempotent
    assert "not engaged" in capsys.readouterr().out


def test_runner_unkill_refuses_a_non_empty_directory(state: Path,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    flag = state / ".runner" / "KILL"
    flag.mkdir(parents=True)
    (flag / "note").write_text("human", encoding="utf-8")
    assert main(["runner", "unkill"]) == 1
    assert "remove it by hand" in capsys.readouterr().err
    assert (flag / "note").exists()


def test_runner_unkill_creates_nothing(state: Path) -> None:
    assert main(["runner", "unkill"]) == 0
    assert main(["runner", "unkill", "--target", "acme.example"]) == 0
    assert not state.exists()


def test_runner_kill_failure_is_reported(state: Path, capsys: pytest.CaptureFixture[str]
                                         ) -> None:
    state.mkdir()
    (state / ".runner").write_text("a file, not a directory", encoding="utf-8")
    # lstat(<file>/KILL) => NotADirectoryError (absent), then mkdir fails: reported, exit 1
    assert main(["runner", "kill"]) == 1
    assert "cannot engage the kill-switch" in capsys.readouterr().err


def _choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    (action,) = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    return dict(action.choices)


def test_runner_parser_has_only_kill_and_unkill() -> None:
    runner = _choices(cli.build_parser())["runner"]
    assert set(_choices(runner)) == {"kill", "unkill", "run", "status", "review", "stop",
                                     "release", "requests", "egress"}
    with pytest.raises(SystemExit):
        main(["runner", "submit"])


def test_runner_kill_engages_the_env_flag_when_the_default_one_fails(
    state: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str]
) -> None:
    # N9: state/.runner is a regular file, so the default global flag cannot be created; the
    # extra $BUGHUNTER_KILL_FILE flag must still be engaged (never stop at the first failure).
    custom = tmp_path / "ops" / "PANIC"
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(custom))
    state.mkdir()
    (state / ".runner").write_text("a file, not a directory", encoding="utf-8")
    assert main(["runner", "kill"]) == 1
    captured = capsys.readouterr()
    assert f"cannot engage the kill-switch at {state / '.runner' / 'KILL'}" in captured.err
    assert f"kill-switch engaged: {custom}" in captured.out
    assert custom.is_file()
    assert config.default_halts("t").kill.engaged() == custom   # every process is stopped


def test_ast_mcp_runtime_is_built_only_by_the_halting_helper() -> None:
    # BLOCK-1: the only McpRuntime(...) construction in src/ is cli._mcp_runtime (its
    # provider_factory wraps the model in a HaltingProvider on the guard's halt source).
    sites = {f"{rel}:{fn.name}"
             for rel, fn, _ in _functions()
             for node in ast.walk(fn)
             if isinstance(node, ast.Call) and _call_name(node) == "McpRuntime"}
    assert sites == {"cli.py:_mcp_runtime"}, sites
    module_level = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        funcs = {id(n) for f in ast.walk(tree)
                 if isinstance(f, ast.FunctionDef | ast.AsyncFunctionDef) for n in ast.walk(f)}
        module_level += [path.name for n in ast.walk(tree)
                         if isinstance(n, ast.Call) and _call_name(n) == "McpRuntime"
                         and id(n) not in funcs]
    assert module_level == []
