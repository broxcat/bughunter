"""S4-6 — the durable per-request journal of unattended runs (PLAN « Incrément S4 » §S4.16.2).

* I77 write-ahead: the ``send``/``start`` record is durable BEFORE the transport / the tool
  (spies read the journal AT the call); a failed open / append => ``Halt(JOURNAL_UNAVAILABLE)``
  => 18 ``paused``, nothing sent, ``sent_count`` and the item untouched; a failed ``done``
  => the NEXT request halts; a failed refusal record => the ORIGINAL exception; recon: start
  before the tool, refusal => 126 + ``refused``, a raising tool => ``done`` with ``error``
  then the original exception;
* I78 no leak: canaries (Authorization, cookie, query value, bodies, Set-Cookie, Location,
  ``Decision.detail``/``Halt.detail`` phrases, userinfo, fragment, tool argument and stdin)
  never reach ``requests/*``; every line follows the EXACT schema; URL capped at 512;
  ``error`` is a type name; AST: no LLM-side package imports ``tools.requestlog``;
* I79 footprint / writers / rotation: attended commands never journal; writers of
  ``tools/requestlog.py`` are EXACTLY ``{open, _append, _rotate}``; ``RequestJournal(`` only
  in ``cli._cmd_campaign_resume_unattended``; pending (10), missing gates (2), pre-flight
  (14–17) open no journal; size rotation keeps ``keep`` files; torn tail repaired;
  ``runner requests`` creates nothing; config bounds;
* I85 code 18: ``HALT_EXIT``, engine and runner constants, ``on_exit`` => ``journal``
  suspension (no error counted, ``target_suspended`` critical, no relaunch until a human
  ``runner release --target``), ``runner.json`` round trip, ``campaign status`` motive.

Hermetic: ``httpx.MockTransport``, fake recon runner, frozen clocks, sockets refused.
"""

from __future__ import annotations

import ast
import contextlib
import json
import math
import os
import stat
import uuid
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

import test_halt_engine
from _runner_rig import Rig as RunnerRig
from _runner_rig import make_campaign
from _runner_rig import make_rig as make_runner_rig
from _unattended_rig import (
    CARD,
    FROZEN,
    HOST,
    RUN_FLAGS,
    URig,
    changed,
    make_rig,
    no_network,
    runner_files,
)
from bughunter import cli
from bughunter.campaign import engine as engine_mod
from bughunter.orchestrator.recon_pipeline import _GuardedRunner
from bughunter.runner import plan as plan_mod
from bughunter.runner.config import RunnerConfigError, parse_runner_config
from bughunter.runner.plan import CampaignView, TargetState, on_exit
from bughunter.runner.state import RunnerState, load_runner_state, save_runner_state
from bughunter.runner.supervisor import run_runner
from bughunter.security import (
    HALT_EXIT,
    ExecutionPolicy,
    Halt,
    HaltSource,
    HourlyCap,
    KillSwitch,
    RequestAudit,
    ScopeGuard,
    detect_scope_asset,
)
from bughunter.security import halt as halt_mod
from bughunter.tools import ScopeViolation
from bughunter.tools import requestlog as requestlog_mod
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult
from bughunter.tools.requestlog import (
    CAPABILITY_SUBSTRING_MIN,
    CAPABILITY_WORDS,
    REDACTED,
    REQUEST_LAST_MAX,
    REQUEST_URL_MAX_CHARS,
    TRUNCATED_SUFFIX,
    RequestJournal,
    looks_secret,
    read_request_log,
    request_log_path,
    safe_error,
    safe_method,
    safe_status,
    safe_tool,
    scrub_request_url,
    validate_request_record,
)
from bughunter.tools.safety import safe_observation_url

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
LOCK = ".campaign.lock"
SESSION = "0123456789abcdef0123456789abcdef"
IN = f"https://{HOST}"
UA = "UA-CANARY-7f3a/1.0"
PROGRAM = "PROGRAM-CANARY-91be"
AUTH = "Bearer AUTH-CANARY-55d1"
COOKIE = "sid=COOKIE-CANARY-0c2e"
QUERY = "QUERY-CANARY-a7d0"
BODY = b"BODY-CANARY-3e19"
RESP_BODY = b"RESPONSE-BODY-CANARY-77aa"
SET_COOKIE = "sid=SETCOOKIE-CANARY-c4f1"
LOCATION = f"{IN}/LOCATION-CANARY-e0b8"
USERINFO = "USERINFO-CANARY-1d2c"
FRAGMENT = "FRAGMENT-CANARY-6b90"
ARG = "ARG-CANARY-4e5f"
STDIN = "STDIN-CANARY-8a1b"
# fixed phrases that exist ONLY in Decision.detail / Halt.detail (never in a record)
DETAIL_PHRASES = ("no asset covers", "excluded:", "category forbidden", "outside authorised",
                  "local rate limit", "hourly request cap", "unparseable", "stop requested",
                  "action-shaped")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from no_network(monkeypatch)


# --- helpers ---------------------------------------------------------------------------------

class Clock:
    def __init__(self, now: float = FROZEN) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def journal_at(path: Path, *, max_bytes: int = 1 << 20, keep: int = 3,
               clock: Callable[[], float] = lambda: FROZEN,
               session: str = SESSION) -> RequestJournal:
    return RequestJournal(path, session=session, campaign_id="cp_test", max_bytes=max_bytes,
                          keep=keep, clock=clock)


def opened(tmp_path: Path, **kw: Any) -> RequestJournal:
    j = journal_at(tmp_path / "state" / ".runner" / "requests" / f"{HOST}.jsonl", **kw)
    j.open(("run-a", "run-b"))
    return j


def records(path: Path) -> list[dict[str, Any]]:
    out = read_request_log(path)
    for record in out:
        validate_request_record(record)   # EVERY line follows the exact schema
    return out


def phases(path: Path) -> list[tuple[str, str]]:
    return [(r["kind"], r.get("phase", "-")) for r in records(path)]


def a_guard(tmp_path: Path, *, audit: RequestAudit | None = None, forbidden: tuple[Any, ...] = (),
            hourly: HourlyCap | None = None, rps: float = 1000.0) -> ScopeGuard:
    halts = HaltSource(kill=KillSwitch((tmp_path / "flags" / "KILL",)), hourly=hourly)
    policy = ExecutionPolicy(required_user_agent=UA, required_headers=[("X-Program", PROGRAM)],
                             requests_per_second=rps, forbidden_categories=list(forbidden),
                             host_exclusions=[f"secret.{HOST}"])
    return ScopeGuard([detect_scope_asset(HOST), detect_scope_asset(f"*.{HOST}")], policy,
                      clock=lambda: FROZEN, halts=halts, audit=audit)


def kill(tmp_path: Path) -> Path:
    flag = tmp_path / "flags" / "KILL"
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("")
    return flag


class Target:
    """A MockTransport handler that reads the journal AT the transport call."""

    def __init__(self, journal: Path | None = None, *, fail: BaseException | None = None,
                 status: int = 200) -> None:
        self.journal = journal
        self.fail = fail
        self.status = status
        self.requests: list[httpx.Request] = []
        self.seen_at_call: list[list[tuple[str, str]]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.journal is not None:
            self.seen_at_call.append(phases(self.journal))
        if self.fail is not None:
            raise self.fail
        return httpx.Response(self.status, content=RESP_BODY, headers=[
            ("Set-Cookie", SET_COOKIE), ("Location", LOCATION), ("X-Echo", AUTH)])


def http(guard: ScopeGuard, target: Target) -> HttpClient:
    return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(target)))


class SpyAudit:
    """Records every call; ``fail`` names methods that raise (``before_*``: Halt; others
    must never raise — the spy proves the CALLER does not depend on that)."""

    def __init__(self, fail: frozenset[str] = frozenset()) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail = fail
        self.seq = 0

    def _record(self, name: str, kw: dict[str, Any]) -> None:
        self.calls.append((name, kw))
        if name in self.fail:
            if name.startswith("before_"):
                raise Halt("JOURNAL_UNAVAILABLE", "spy")
            raise RuntimeError("a best-effort record raised")

    def before_send(self, **kw: Any) -> int:
        self._record("before_send", kw)
        self.seq += 1
        return self.seq

    def after_send(self, seq: int, **kw: Any) -> None:
        self._record("after_send", {"seq": seq, **kw})

    def refused(self, **kw: Any) -> None:
        self._record("refused", kw)

    def before_launch(self, **kw: Any) -> int:
        self._record("before_launch", kw)
        self.seq += 1
        return self.seq

    def after_launch(self, seq: int, **kw: Any) -> None:
        self._record("after_launch", {"seq": seq, **kw})

    def launch_refused(self, **kw: Any) -> None:
        self._record("launch_refused", kw)

    def names(self) -> list[str]:
        return [n for n, _ in self.calls]


def tree(root: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    if not root.exists():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        for name in [*dirnames, *filenames]:
            full = Path(dirpath, name)
            out[full.relative_to(root).as_posix()] = None if full.is_dir() else full.read_bytes()
    return out


def all_journal_bytes(state: Path) -> bytes:
    root = state / ".runner" / "requests"
    return b"".join(p.read_bytes() for p in sorted(root.iterdir())) if root.exists() else b""


# === pure helpers =============================================================================

def test_request_log_path_is_pure_and_frozen(tmp_path: Path) -> None:
    root = tmp_path / "st"
    assert request_log_path(root, "shop.example") == root / ".runner" / "requests" / \
        "shop.example.jsonl"
    assert not root.exists()


@pytest.mark.parametrize(("raw", "observation", "journal"), [
    (f"https://{USERINFO}:pw@{HOST}/a?k={QUERY}#{FRAGMENT}", f"https://{HOST}/a?k=[REDACTED]",
     f"https://{HOST}/a?k=[REDACTED]"),
    (f"https://{HOST}:8443/x/token/{QUERY}/y?a=1&b=2",
     f"https://{HOST}:8443/x/token/[REDACTED]/y?a=[REDACTED]&b=[REDACTED]",
     # v1.22.3: the segment after the already-masked one is a capability position too
     f"https://{HOST}:8443/x/token/[REDACTED]/[REDACTED]?a=[REDACTED]&b=[REDACTED]"),
    ("not a url", "[REDACTED URL]", "[REDACTED URL]"),
    (f"{IN}/c/1", f"{IN}/c/1", f"{IN}/c/1"),
])
def test_scrub_request_url_starts_from_safe_observation_url(raw: str, observation: str,
                                                            journal: str) -> None:
    assert safe_observation_url(raw) == observation
    assert scrub_request_url(raw) == journal
    for canary in (USERINFO, QUERY, FRAGMENT):
        assert canary not in scrub_request_url(raw)


@pytest.mark.parametrize("length", [400, 511, 512, 513, 2000, 10_000])
def test_scrub_request_url_caps_at_exactly_512(length: int) -> None:
    segments = "/".join(["abcdefgh"] * (length // 9 + 1))
    raw = f"{IN}/{segments}"
    scrubbed = safe_observation_url(raw)
    out = scrub_request_url(raw)
    if len(scrubbed) <= REQUEST_URL_MAX_CHARS:
        assert out == scrubbed
    else:
        assert len(out) == REQUEST_URL_MAX_CHARS
        assert out.endswith(TRUNCATED_SUFFIX)
        assert out == scrubbed[:REQUEST_URL_MAX_CHARS - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX


@pytest.mark.parametrize(("method", "expected"), [
    ("GET", "GET"), ("get", "GET"), ("Post", "POST"), ("PROPFIND", "PROPFIND"),
    ("A" * 16, "A" * 16), ("A" * 17, "OTHER"), ("", "OTHER"), ("M-SEARCH", "OTHER"),
    ("GET\r\nX: y", "OTHER"), ("GÉT", "OTHER"), ("G1T", "OTHER"), (" GET", "OTHER"),
])
def test_safe_method(method: str, expected: str) -> None:
    assert safe_method(method) == expected


@pytest.mark.parametrize(("argv0", "expected"), [
    ("httpx", "httpx"), ("/usr/local/bin/subfinder", "subfinder"), ("./katana", "katana"),
    ("nuclei-3.1_x.y", "nuclei-3.1_x.y"), ("a" * 32, "a" * 32), ("a" * 33, "other"),
    ("", "other"), ("/usr/bin/", "other"), ("rm -rf", "other"), ("tool;id", "other"),
    (f"/opt/{ARG}/bin/go tool", "other"), ("ẞtool", "other"),
])
def test_safe_tool(argv0: str, expected: str) -> None:
    assert safe_tool(argv0) == expected


# --- schema ------------------------------------------------------------------------------------

def _base(kind: str, **extra: Any) -> dict[str, Any]:
    return {"v": 1, "kind": kind, "ts": FROZEN, "session": SESSION, "campaign_id": "cp_1",
            **extra}


VALID: dict[str, dict[str, Any]] = {
    "session": _base("session", pid=42, run_ids=["r1", "r2"]),
    "send": _base("request", phase="send", seq=1, method="GET", url=f"{IN}/a",
                  category="ACTIVE_SCANNING", mutating=False, reason="ALLOW"),
    "refused": _base("request", phase="refused", seq=2, method="POST", url=f"{IN}/a",
                     category="FUZZING", mutating=True, reason="OUT_OF_SCOPE"),
    "halted": _base("request", phase="halted", seq=3, method="GET", url=f"{IN}/a",
                    category="ACTIVE_SCANNING", mutating=False, reason="KILL_SWITCH"),
    "done_status": _base("request", phase="done", seq=1, elapsed_ms=3, status=200),
    "done_error": _base("request", phase="done", seq=1, elapsed_ms=0, error="ConnectError"),
    "done_null": _base("request", phase="done", seq=1, elapsed_ms=0, status=None),
    "start": _base("launch", phase="start", seq=4, tool="httpx", category="ACTIVE_SCANNING",
                   reason="ALLOW"),
    "lrefused": _base("launch", phase="refused", seq=5, tool="other",
                      category="ACTIVE_SCANNING", reason="DENY_CATEGORY"),
    "lhalted": _base("launch", phase="halted", seq=6, tool="katana",
                     category="ACTIVE_SCANNING", reason="STOP_REQUESTED"),
    "ldone_rc": _base("launch", phase="done", seq=4, elapsed_ms=2000, charged=7, returncode=0),
    "ldone_err": _base("launch", phase="done", seq=4, elapsed_ms=1, charged=0,
                       error="KeyboardInterrupt"),
}


@pytest.mark.parametrize("name", sorted(VALID))
def test_every_valid_shape_passes(name: str) -> None:
    validate_request_record(VALID[name])


_DROP = object()

INVALID: list[tuple[str, str, Any]] = [
    ("session", "extra", 1), ("session", "pid", 0), ("session", "pid", True),
    ("session", "run_ids", "r1"), ("session", "run_ids", [1]), ("session", "phase", "send"),
    ("session", "seq", 1), ("send", "v", 2), ("send", "v", True), ("send", "v", 1.0),
    ("send", "ts", float("nan")), ("send", "ts", float("inf")), ("send", "ts", True),
    ("send", "ts", "1"), ("send", "session", "XYZ"), ("send", "session", SESSION.upper()),
    ("send", "session", SESSION + "0"), ("send", "campaign_id", 1), ("send", "seq", 0),
    ("send", "seq", True), ("send", "seq", 1.0), ("send", "method", "get"),
    ("send", "method", "A" * 17), ("send", "url", "x" * 513), ("send", "url", None),
    ("send", "url", f"{IN}/é"), ("send", "url", f"{IN}/\udcff"), ("refused", "url", "\u009b"),
    ("done_status", "status", "200"), ("done_status", "status", 200.0),
    ("done_null", "error", "OSError"), ("done_error", "error", "Érreur"),
    ("done_error", "error", "E" * 70),
    ("send", "category", "NOPE"), ("send", "mutating", 1), ("send", "reason", "NOPE"),
    ("send", "reason", "OUT_OF_SCOPE"), ("refused", "reason", "ALLOW"),
    ("halted", "reason", "ALLOW"), ("send", "headers", {}), ("send", "detail", "x"),
    ("send", "body", "x"), ("send", "url", _DROP), ("send", "phase", "start"),
    ("send", "kind", "nope"), ("done_status", "status", 99), ("done_status", "status", 600),
    ("done_status", "status", True), ("done_status", "error", "ValueError"),
    ("done_status", "status", _DROP), ("done_status", "elapsed_ms", -1),
    ("done_status", "elapsed_ms", 1.5), ("done_error", "error", "ValueError: boom"),
    ("done_error", "error", "A" * 65), ("done_error", "error", "1Error"),
    ("done_error", "error", ""), ("done_error", "message", "boom"), ("done_status", "seq", 0),
    ("start", "category", "FUZZING"), ("start", "tool", "a b"), ("start", "tool", "a" * 33),
    ("start", "reason", "DENY_CATEGORY"), ("lrefused", "reason", "ALLOW"),
    ("start", "phase", "send"), ("start", "argv", ["x"]), ("start", "stdin", "x"),
    ("ldone_rc", "charged", -1), ("ldone_rc", "charged", _DROP), ("ldone_rc", "returncode", True),
    ("ldone_rc", "returncode", "0"), ("ldone_rc", "error", "OSError"),
    ("ldone_rc", "returncode", _DROP), ("ldone_rc", "status", 200), ("ldone_err", "stderr", "x"),
]


@pytest.mark.parametrize(("name", "key", "value"), INVALID)
def test_schema_is_exact(name: str, key: str, value: Any) -> None:
    record = dict(VALID[name])
    if value is _DROP:
        del record[key]
    else:
        record[key] = value
    with pytest.raises(ValueError):
        validate_request_record(record)


@pytest.mark.parametrize("bad", [{}, {"v": 1}, {"kind": "session"}, [], "x"])
def test_schema_refuses_non_records(bad: Any) -> None:
    with pytest.raises(ValueError):
        validate_request_record(bad)


# === the journal object ======================================================================

def test_the_constructor_does_no_io(tmp_path: Path) -> None:
    j = journal_at(tmp_path / "a" / ".runner" / "requests" / "t.jsonl")
    assert tree(tmp_path) == {} and j._broken is None
    with pytest.raises(ValueError):
        journal_at(tmp_path / "x.jsonl", max_bytes=0)
    with pytest.raises(ValueError):
        journal_at(tmp_path / "x.jsonl", keep=0)


def test_open_creates_a_0700_dir_and_writes_the_session_record(tmp_path: Path) -> None:
    j = opened(tmp_path)
    mode = stat.S_IMODE(os.stat(j.path.parent).st_mode)
    assert mode & 0o077 == 0 and mode & 0o700 == 0o700
    (session,) = records(j.path)
    assert session == {"v": 1, "kind": "session", "ts": FROZEN, "session": SESSION,
                       "campaign_id": "cp_test", "pid": os.getpid(),
                       "run_ids": ["run-a", "run-b"]}


def test_one_seq_counter_for_requests_and_launches(tmp_path: Path) -> None:
    j = opened(tmp_path)
    assert j.before_send(method="get", url=f"{IN}/a", category="ACTIVE_SCANNING",
                         mutating=False) == 1
    j.refused(method="GET", url=f"{IN}/b", category="ACTIVE_SCANNING", mutating=False,
              reason="OUT_OF_SCOPE", halt=False)
    assert j.before_launch(tool="/usr/bin/httpx") == 3
    j.after_send(1, status=204, error=None, elapsed_ms=5)
    j.launch_refused(tool="katana", reason="KILL_SWITCH", halt=True)
    j.after_launch(3, returncode=0, error=None, elapsed_ms=9, charged=2)
    j.refused(method="GET", url=f"{IN}/c", category="ACTIVE_SCANNING", mutating=False,
              reason="STOP_REQUESTED", halt=True)
    got = [(r["kind"], r.get("phase"), r.get("seq")) for r in records(j.path)]
    assert got == [("session", None, None), ("request", "send", 1), ("request", "refused", 2),
                   ("launch", "start", 3), ("request", "done", 1), ("launch", "halted", 4),
                   ("launch", "done", 3), ("request", "halted", 5)]
    send, refused = records(j.path)[1:3]
    assert send["method"] == "GET" and send["reason"] == "ALLOW"
    assert refused["reason"] == "OUT_OF_SCOPE"
    assert records(j.path)[3]["tool"] == "httpx"   # the journal applies safe_tool itself


def test_rotation_keeps_exactly_keep_files_and_drops_the_oldest(tmp_path: Path) -> None:
    j = opened(tmp_path, max_bytes=2048, keep=3)
    for _ in range(200):
        seq = j.before_send(method="GET", url=f"{IN}/items/{'x' * 40}", category="CRAWLING",
                            mutating=False)
        j.after_send(seq, status=200, error=None, elapsed_ms=1)
    names = sorted(p.name for p in j.path.parent.iterdir())
    assert names == [f"{HOST}.jsonl", f"{HOST}.jsonl.1", f"{HOST}.jsonl.2", f"{HOST}.jsonl.3"]
    seqs: list[int] = []
    for name in reversed(names[1:]):
        path = j.path.parent / name
        assert 0 < path.stat().st_size <= 2048
        seqs += [r["seq"] for r in records(path) if r["kind"] == "request"]
    assert 0 < j.path.stat().st_size <= 2048
    seqs += [r["seq"] for r in records(j.path) if r["kind"] == "request"]
    assert seqs[-1] == 200 and 1 not in seqs     # the newest kept, the oldest dropped
    assert seqs == sorted(seqs)


def test_an_append_that_fits_never_rotates(tmp_path: Path) -> None:
    j = opened(tmp_path, max_bytes=1 << 20, keep=1)
    for _ in range(20):
        j.before_launch(tool="httpx")
    assert sorted(p.name for p in j.path.parent.iterdir()) == [f"{HOST}.jsonl"]


def test_a_torn_tail_is_repaired_before_the_next_record(tmp_path: Path) -> None:
    j = opened(tmp_path)
    with j.path.open("ab") as fh:
        fh.write(b'{"v": 1, "kind": "req')               # a kill -9 during an append
    assert len(read_request_log(j.path)) == 1               # the torn line is skipped
    j.before_send(method="GET", url=IN, category="CRAWLING", mutating=False)
    data = j.path.read_bytes()
    assert data.endswith(b"\n") and b'"kind": "req\n' not in data
    assert phases(j.path) == [("session", "-"), ("request", "send")]


def test_open_failure_is_a_halt_without_the_path(tmp_path: Path) -> None:
    blocker = tmp_path / "state" / ".runner" / "requests"
    blocker.parent.mkdir(parents=True)
    blocker.write_text("not a directory")
    j = journal_at(blocker / f"{HOST}.jsonl")
    with pytest.raises(Halt) as info:
        j.open(())
    assert info.value.kind == "JOURNAL_UNAVAILABLE"
    assert info.value.detail == "request journal unwritable (FileExistsError)"
    assert str(tmp_path) not in str(info.value) and j._broken == "FileExistsError"
    with pytest.raises(Halt):   # broken: every later send halts too
        j.before_send(method="GET", url=IN, category="CRAWLING", mutating=False)


def test_a_failed_write_ahead_halts_and_breaks(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    j = opened(tmp_path)
    before = j.path.read_bytes()

    def fail(*_a: object, **_k: object) -> None:
        raise OSError(28, f"No space left on {tmp_path}")

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail)
    with pytest.raises(Halt) as info:
        j.before_send(method="GET", url=IN, category="CRAWLING", mutating=False)
    assert (info.value.kind, info.value.detail) == (
        "JOURNAL_UNAVAILABLE", "request journal unwritable (OSError)")
    monkeypatch.undo()
    with pytest.raises(Halt):               # sticky: a later success is never assumed
        j.before_launch(tool="httpx")
    assert j.path.read_bytes() == before


@pytest.mark.parametrize("method", ["after_send", "refused", "after_launch", "launch_refused"])
def test_best_effort_records_never_raise_but_break_the_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    j = opened(tmp_path)
    seq = j.before_send(method="GET", url=IN, category="CRAWLING", mutating=False)

    def fail(*_a: object, **_k: object) -> None:
        raise OSError("EIO")

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail)
    calls: dict[str, Callable[[], None]] = {
        "after_send": lambda: j.after_send(seq, status=200, error=None, elapsed_ms=1),
        "refused": lambda: j.refused(method="GET", url=IN, category="CRAWLING",
                                     mutating=False, reason="OUT_OF_SCOPE", halt=False),
        "after_launch": lambda: j.after_launch(seq, returncode=0, error=None, elapsed_ms=1,
                                               charged=0),
        "launch_refused": lambda: j.launch_refused(tool="httpx", reason="DENY_CATEGORY",
                                                   halt=False),
    }
    assert calls[method]() is None
    assert j._broken == "OSError"
    monkeypatch.undo()
    with pytest.raises(Halt) as info:
        j.before_send(method="GET", url=IN, category="CRAWLING", mutating=False)
    assert info.value.kind == "JOURNAL_UNAVAILABLE"


def test_a_record_our_code_builds_wrongly_breaks_the_journal(tmp_path: Path) -> None:
    j = opened(tmp_path)
    seq = j.before_send(method="GET", url=IN, category="CRAWLING", mutating=False)
    j.after_send(seq, status=200, error=None, elapsed_ms=-1)    # a regression of OUR code
    assert j._broken == "ValueError"
    with pytest.raises(Halt):
        j.before_send(method="GET", url=IN, category="CRAWLING", mutating=False)


# === HttpClient.request: the frozen order ======================================================

def test_the_send_record_is_durable_before_the_transport(tmp_path: Path) -> None:
    j = opened(tmp_path)
    target = Target(j.path)
    client = http(a_guard(tmp_path, audit=j), target)
    resp = client.get(f"{IN}/c/1", "ACTIVE_SCANNING")
    assert resp.status == 200 and client.sent_count == 1
    assert target.seen_at_call == [[("session", "-"), ("request", "send")]]
    send, done = records(j.path)[1:]
    assert (send["seq"], done["seq"], done["status"]) == (1, 1, 200)
    assert send["url"] == f"{IN}/c/1" and done["elapsed_ms"] >= 0 and "error" not in done


def test_without_an_audit_nothing_is_journaled_anywhere(tmp_path: Path) -> None:
    guard = a_guard(tmp_path)
    assert guard.audit is None
    before = tree(tmp_path)
    target = Target()
    client = http(guard, target)
    assert client.get(f"{IN}/c/1", "ACTIVE_SCANNING").status == 200
    with pytest.raises(ScopeViolation):
        client.get("https://other.example/", "ACTIVE_SCANNING")
    assert tree(tmp_path) == before and len(target.requests) == 1


def test_a_failed_write_ahead_sends_nothing_and_does_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    j = opened(tmp_path)
    cap = HourlyCap(tmp_path / "cap.json", limit=10, clock=lambda: FROZEN)
    target = Target()
    client = http(a_guard(tmp_path, audit=j, hourly=cap), target)

    def fail(*_a: object, **_k: object) -> None:
        raise OSError("EROFS")

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail)
    with pytest.raises(Halt) as info:
        client.get(f"{IN}/c/1", "ACTIVE_SCANNING")
    assert info.value.kind == "JOURNAL_UNAVAILABLE"
    assert target.requests == [] and client.sent_count == 0
    assert cap.headroom() == 9            # the hourly place taken by check_url is NOT returned


def test_a_failed_done_record_halts_the_next_request(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    j = opened(tmp_path)
    target = Target()
    client = http(a_guard(tmp_path, audit=j), target)
    real = requestlog_mod.append_jsonl

    def fail_done(path: Path, record: Mapping[str, Any], *, repair: bool) -> Any:
        if record.get("phase") == "done":
            raise OSError("EIO")
        return real(path, record, repair=repair)

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail_done)
    assert client.get(f"{IN}/c/1", "ACTIVE_SCANNING").status == 200   # never raised here
    with pytest.raises(Halt) as info:
        client.get(f"{IN}/c/2", "ACTIVE_SCANNING")
    assert info.value.kind == "JOURNAL_UNAVAILABLE"
    assert len(target.requests) == 1 and client.sent_count == 1


@pytest.mark.parametrize("exc", [httpx.ConnectError("refused"), KeyboardInterrupt(),
                                 Halt("STOP_REQUESTED", "x")])
def test_a_transport_exception_is_journaled_by_type_then_reraised(
    tmp_path: Path, exc: BaseException
) -> None:
    j = opened(tmp_path)
    client = http(a_guard(tmp_path, audit=j), Target(j.path, fail=exc))
    with pytest.raises(type(exc)) as info:
        client.get(f"{IN}/c/1", "ACTIVE_SCANNING")
    assert info.value is exc                      # the ORIGINAL exception, unchanged
    assert client.sent_count == 1                 # "maybe sent" (hyp. 104)
    done = records(j.path)[-1]
    assert (done["phase"], done["seq"], done["error"]) == ("done", 1, type(exc).__name__)
    assert "status" not in done and "refused" not in str(done)


@pytest.mark.parametrize(("url", "kw", "reason"), [
    ("https://other.example/x", {}, "OUT_OF_SCOPE"),
    (f"https://secret.{HOST}/x", {}, "EXCLUDED"),
    (f"{IN}/account/delete", {}, "UNSAFE_ACTION"),
    ("ftp://shop.example/x", {}, "BAD_URL"),
    (f"{IN}/x", {"category": "BRUTE_FORCE"}, "DENY_CATEGORY"),
])
def test_a_refusal_is_journaled_then_the_same_scope_violation(
    tmp_path: Path, url: str, kw: dict[str, Any], reason: str
) -> None:
    j = opened(tmp_path)
    category = kw.get("category", "ACTIVE_SCANNING")
    target = Target()
    client = http(a_guard(tmp_path, audit=j, forbidden=("BRUTE_FORCE",)), target)
    plain = http(a_guard(tmp_path, forbidden=("BRUTE_FORCE",)), Target())
    with pytest.raises(ScopeViolation) as journaled:
        client.request("GET", url, category)
    with pytest.raises(ScopeViolation) as unjournaled:
        plain.request("GET", url, category)
    assert journaled.value.decision == unjournaled.value.decision
    assert journaled.value.decision.reason == reason
    assert target.requests == [] and client.sent_count == 0
    refused = records(j.path)[-1]
    assert (refused["phase"], refused["reason"], refused["seq"]) == ("refused", reason, 1)
    assert refused["url"] == scrub_request_url(url)
    detail = journaled.value.decision.detail
    assert detail and detail not in j.path.read_text(encoding="utf-8")   # never the detail


def test_a_halt_is_journaled_then_the_same_halt(tmp_path: Path) -> None:
    j = opened(tmp_path)
    flag = kill(tmp_path)
    target = Target()
    client = http(a_guard(tmp_path, audit=j), target)
    with pytest.raises(Halt) as info:
        client.get(f"{IN}/c/1", "ACTIVE_SCANNING")
    assert (info.value.kind, info.value.detail) == ("KILL_SWITCH", str(flag))
    assert target.requests == [] and client.sent_count == 0
    halted = records(j.path)[-1]
    assert (halted["phase"], halted["reason"]) == ("halted", "KILL_SWITCH")
    assert str(flag) not in j.path.read_text(encoding="utf-8")        # never Halt.detail


@pytest.mark.parametrize("halting", [False, True])
def test_a_failed_refusal_record_keeps_the_original_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, halting: bool
) -> None:
    j = opened(tmp_path)
    if halting:
        kill(tmp_path)

    def fail(*_a: object, **_k: object) -> None:
        raise OSError("EIO")

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail)
    client = http(a_guard(tmp_path, audit=j), Target())
    expected: type[BaseException] = Halt if halting else ScopeViolation
    url = f"{IN}/c/1" if halting else "https://other.example/"
    with pytest.raises(expected) as info:
        client.get(url, "ACTIVE_SCANNING")
    if halting:
        assert isinstance(info.value, Halt) and info.value.kind == "KILL_SWITCH"
    assert j._broken == "OSError"


def test_the_spy_order_of_an_allowed_and_a_refused_request(tmp_path: Path) -> None:
    spy = SpyAudit()
    client = http(a_guard(tmp_path, audit=spy), Target())
    client.request("POST", f"{IN}/c/1", "ACTIVE_SCANNING", mutating=True, content=BODY,
                   headers={"Authorization": AUTH})
    with pytest.raises(ScopeViolation):
        client.get("https://other.example/", "CRAWLING")
    assert spy.names() == ["before_send", "after_send", "refused"]
    assert spy.calls[0][1] == {"method": "POST", "url": f"{IN}/c/1",
                               "category": "ACTIVE_SCANNING", "mutating": True}
    assert spy.calls[1][1]["status"] == 200 and spy.calls[1][1]["error"] is None
    assert spy.calls[2][1] == {"method": "GET", "url": "https://other.example/",
                               "category": "CRAWLING", "mutating": False,
                               "reason": "OUT_OF_SCOPE", "halt": False}


def test_the_guard_never_calls_its_audit(tmp_path: Path) -> None:
    spy = SpyAudit()
    guard = a_guard(tmp_path, audit=spy)
    guard.check_url(f"{IN}/x", "ACTIVE_SCANNING")
    guard.check_url("https://other.example/", "ACTIVE_SCANNING")
    guard.check_redirect("/y", f"{IN}/x", "ACTIVE_SCANNING")
    guard.check_launch("ACTIVE_SCANNING")
    guard.check_halt()
    guard.check_host(HOST)
    guard.covers_url(f"{IN}/x")
    guard.check_callback("https://cb.example/")
    guard.identify({})
    assert spy.calls == []


def test_audit_is_a_keyword_only_final_slot(tmp_path: Path) -> None:
    policy = ExecutionPolicy(required_user_agent=UA)
    assert ScopeGuard([], policy).audit is None
    with pytest.raises(TypeError):
        ScopeGuard([], policy, None, None, None, SpyAudit())  # type: ignore[misc]
    guard = ScopeGuard([], policy)
    guard.audit = SpyAudit()                       # settable after construction
    assert guard.audit is not None


# --- I78: nothing secret reaches the journal (unit) -------------------------------------------

def test_no_canary_reaches_the_journal_unit(tmp_path: Path) -> None:
    j = opened(tmp_path)
    client = http(a_guard(tmp_path, audit=j), Target())
    client.request("POST", f"{IN}/c/1?tok={QUERY}#{FRAGMENT}", "ACTIVE_SCANNING",
                   mutating=True, content=BODY,
                   headers={"Authorization": AUTH, "Cookie": COOKIE})
    long_url = f"{IN}/" + "/".join(["seg"] * 700) + f"?k={QUERY}"
    client.get(long_url, "CRAWLING")
    for url in (f"https://{USERINFO}@other.example/?q={QUERY}", f"https://secret.{HOST}/",
                f"{IN}/account/delete?x={QUERY}"):
        with pytest.raises(ScopeViolation):
            client.get(url, "ACTIVE_SCANNING")
    kill(tmp_path)
    with pytest.raises(Halt):
        client.get(f"{IN}/c/2?tok={QUERY}", "ACTIVE_SCANNING")
    data = j.path.read_text(encoding="utf-8")
    for canary in (UA, PROGRAM, AUTH, COOKIE, QUERY, BODY.decode(), RESP_BODY.decode(),
                   SET_COOKIE, "LOCATION-CANARY", USERINFO, FRAGMENT, str(tmp_path),
                   *DETAIL_PHRASES):
        assert canary not in data, canary
    urls = [r["url"] for r in records(j.path) if "url" in r]
    assert any(len(u) == REQUEST_URL_MAX_CHARS and u.endswith(TRUNCATED_SUFFIX) for u in urls)
    assert all(len(u) <= REQUEST_URL_MAX_CHARS for u in urls)
    assert f"{IN}/c/1?tok=[REDACTED]" in urls


# === recon launcher: _GuardedRunner.run ======================================================

class FakeTool:
    def __init__(self, clock: Clock, journal: Path | None = None, *, seconds: float = 2.0,
                 raises: BaseException | None = None, rc: int = 0) -> None:
        self.clock, self.journal, self.seconds = clock, journal, seconds
        self.raises, self.rc = raises, rc
        self.runs: list[tuple[list[str], str | None]] = []
        self.seen_at_call: list[list[tuple[str, str]]] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0) -> CommandResult:
        self.runs.append((list(argv), stdin))
        if self.journal is not None:
            self.seen_at_call.append(phases(self.journal))
        self.clock.advance(self.seconds)
        if self.raises is not None:
            raise self.raises
        return CommandResult(present=True, returncode=self.rc, stdout=f"out {ARG}",
                             stderr=f"err {STDIN}")


def launcher(tmp_path: Path, tool: FakeTool, clock: Clock, *, audit: RequestAudit | None,
             hourly: HourlyCap | None = None, forbidden: tuple[Any, ...] = ()) -> _GuardedRunner:
    return _GuardedRunner(tool, a_guard(tmp_path, audit=audit, hourly=hourly,
                                        forbidden=forbidden), 5, monotonic=clock)


ARGV = ["/usr/local/bin/httpx", "-silent", "-u", ARG]


def test_the_start_record_precedes_the_tool_and_done_follows_the_charge(
    tmp_path: Path
) -> None:
    clock = Clock()
    j = opened(tmp_path)
    cap = HourlyCap(tmp_path / "cap.json", limit=1000, clock=clock)
    tool = FakeTool(clock, j.path, seconds=2.5, rc=3)
    result = launcher(tmp_path, tool, clock, audit=j, hourly=cap).run(ARGV, stdin=STDIN)
    assert result.returncode == 3
    assert tool.seen_at_call == [[("session", "-"), ("launch", "start")]]
    start, done = records(j.path)[1:]
    assert (start["tool"], start["category"], start["reason"]) == ("httpx", "ACTIVE_SCANNING",
                                                                   "ALLOW")
    booked = math.ceil(5 * 2.5)
    assert (done["seq"], done["returncode"], done["charged"], done["elapsed_ms"]) == (
        start["seq"], 3, booked, 2500)
    assert cap.headroom() == 1000 - booked and "error" not in done


def test_a_launch_without_a_cap_charges_zero(tmp_path: Path) -> None:
    clock = Clock()
    j = opened(tmp_path)
    launcher(tmp_path, FakeTool(clock, seconds=1.0), clock, audit=j).run(ARGV)
    done = records(j.path)[-1]
    assert (done["phase"], done["charged"], done["returncode"]) == ("done", 0, 0)


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), Halt("STOP_REQUESTED", "x"),
                                 RuntimeError(f"boom {ARG}")])
def test_a_raising_tool_gets_a_done_error_then_the_original_exception(
    tmp_path: Path, exc: BaseException
) -> None:
    clock = Clock()
    j = opened(tmp_path)
    cap = HourlyCap(tmp_path / "cap.json", limit=1000, clock=clock)
    tool = FakeTool(clock, seconds=1.0, raises=exc)
    with pytest.raises(type(exc)) as info:
        launcher(tmp_path, tool, clock, audit=j, hourly=cap).run(ARGV, stdin=STDIN)
    assert info.value is exc
    done = records(j.path)[-1]
    assert (done["phase"], done["error"], done["charged"]) == ("done", type(exc).__name__, 5)
    assert "returncode" not in done and ARG not in j.path.read_text(encoding="utf-8")


def test_a_failed_charge_after_a_normal_tool_is_rate_cap_with_charged_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    j = opened(tmp_path)
    cap = HourlyCap(tmp_path / "cap.json", limit=1000, clock=clock)
    monkeypatch.setattr(cap, "charge", lambda n: (_ for _ in ()).throw(OSError("EIO")))
    with pytest.raises(Halt) as info:
        launcher(tmp_path, FakeTool(clock, rc=0), clock, audit=j, hourly=cap).run(ARGV)
    assert info.value.kind == "RATE_CAP"
    done = records(j.path)[-1]
    assert (done["phase"], done["returncode"], done["charged"]) == ("done", 0, 0)


def test_a_raising_tool_and_a_failed_charge_keep_the_tool_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    j = opened(tmp_path)
    cap = HourlyCap(tmp_path / "cap.json", limit=1000, clock=clock)
    monkeypatch.setattr(cap, "charge", lambda n: (_ for _ in ()).throw(ValueError("torn")))
    with pytest.raises(KeyboardInterrupt):
        launcher(tmp_path, FakeTool(clock, raises=KeyboardInterrupt()), clock, audit=j,
                 hourly=cap).run(ARGV)
    done = records(j.path)[-1]
    assert (done["error"], done["charged"]) == ("KeyboardInterrupt", 0)


def test_a_failed_start_record_never_launches_nor_charges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    j = opened(tmp_path)
    cap = HourlyCap(tmp_path / "cap.json", limit=1000, clock=clock)

    def fail(*_a: object, **_k: object) -> None:
        raise OSError("ENOSPC")

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail)
    tool = FakeTool(clock)
    with pytest.raises(Halt) as info:
        launcher(tmp_path, tool, clock, audit=j, hourly=cap).run(ARGV)
    assert info.value.kind == "JOURNAL_UNAVAILABLE"
    assert tool.runs == [] and cap.headroom() == 1000


def test_a_refused_launch_is_126_plus_a_refused_record(tmp_path: Path) -> None:
    clock = Clock()
    j = opened(tmp_path)
    tool = FakeTool(clock)
    result = launcher(tmp_path, tool, clock, audit=j,
                      forbidden=("ACTIVE_SCANNING",)).run(ARGV, stdin=STDIN)
    assert (result.returncode, result.stderr) == (126, "refused [DENY_CATEGORY]")
    assert tool.runs == []
    refused = records(j.path)[-1]
    assert (refused["kind"], refused["phase"], refused["tool"], refused["reason"]) == (
        "launch", "refused", "httpx", "DENY_CATEGORY")


def test_a_halted_launch_is_journaled_then_the_same_halt(tmp_path: Path) -> None:
    clock = Clock()
    j = opened(tmp_path)
    flag = kill(tmp_path)
    tool = FakeTool(clock)
    with pytest.raises(Halt) as info:
        launcher(tmp_path, tool, clock, audit=j).run(ARGV)
    assert (info.value.kind, info.value.detail) == ("KILL_SWITCH", str(flag))
    assert tool.runs == []
    halted = records(j.path)[-1]
    assert (halted["phase"], halted["reason"]) == ("halted", "KILL_SWITCH")


def test_a_failed_launch_refusal_record_keeps_126(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    j = opened(tmp_path)

    def fail(*_a: object, **_k: object) -> None:
        raise OSError("EIO")

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail)
    result = launcher(tmp_path, FakeTool(clock), clock, audit=j,
                      forbidden=("ACTIVE_SCANNING",)).run(ARGV)
    assert (result.returncode, result.stderr) == (126, "refused [DENY_CATEGORY]")
    assert j._broken == "OSError"


def test_no_tool_argument_nor_stdin_reaches_the_journal(tmp_path: Path) -> None:
    clock = Clock()
    j = opened(tmp_path)
    run = launcher(tmp_path, FakeTool(clock), clock, audit=j)
    run.run([f"/opt/{ARG}/httpx", "-u", ARG], stdin=STDIN)
    run.run([f"{ARG} tool", ARG], stdin=STDIN)
    run.run([], stdin=STDIN)
    data = j.path.read_text(encoding="utf-8")
    assert ARG not in data and STDIN not in data
    assert [r["tool"] for r in records(j.path) if r.get("phase") == "start"] == [
        "httpx", "other", "other"]


def test_without_an_audit_the_launcher_is_unchanged(tmp_path: Path) -> None:
    clock = Clock()
    cap = HourlyCap(tmp_path / "cap.json", limit=1000, clock=clock)
    before = tree(tmp_path)
    tool = FakeTool(clock, seconds=2.0)
    assert launcher(tmp_path, tool, clock, audit=None, hourly=cap).run(ARGV).returncode == 0
    assert set(changed(before, tree(tmp_path))) == {"cap.json", "cap.lock"}


# === end to end: the unattended child =========================================================

@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> URig:
    return make_rig(tmp_path, monkeypatch)


def live(rig: URig) -> Path:
    return request_log_path(rig.state, HOST)


def test_an_unattended_resume_journals_every_request(rig: URig) -> None:
    rig.ready_to_hunt()
    assert not (rig.state / ".runner").exists()             # the attended run journals nothing
    code = rig.unattended()
    assert code in (0, 11) and rig.target.seen
    recs = records(live(rig))
    session = recs[0]
    meta = rig.meta()
    uses = rig.store().card_uses(meta.id)
    assert session["kind"] == "session" and session["campaign_id"] == meta.id
    assert session["run_ids"] == [rid for _, rid in uses[-1].run_ids]
    assert session["pid"] == os.getpid() and uuid.UUID(hex=session["session"])
    sends = [r for r in recs if r.get("phase") == "send"]
    dones = [r for r in recs if r.get("phase") == "done"]
    assert len(sends) == len(dones) == len(rig.target.seen)
    assert [s["seq"] for s in sends] == [d["seq"] for d in dones]
    assert all(r["session"] == session["session"] and r["campaign_id"] == meta.id
               for r in recs)
    assert sorted(s["url"] for s in sends) == sorted(scrub_request_url(u)
                                                     for u in rig.target.seen)
    assert {d["status"] for d in dones} == {200}


def test_each_child_is_a_new_session_in_the_same_file(rig: URig) -> None:
    rig.ready_to_hunt()
    rig.unattended()
    first = [r["session"] for r in records(live(rig)) if r["kind"] == "session"]
    rig.unattended()
    sessions = [r["session"] for r in records(live(rig)) if r["kind"] == "session"]
    assert len(first) == 1 and len(sessions) == 2 and sessions[0] != sessions[1]


def test_every_send_is_on_disk_when_the_target_sees_it(rig: URig) -> None:
    rig.ready_to_hunt()
    seen_sends: list[int] = []
    rig.target.on_request = lambda n: seen_sends.append(
        sum(1 for r in read_request_log(live(rig)) if r.get("phase") == "send"))
    rig.unattended()
    assert seen_sends and seen_sends == list(range(1, len(seen_sends) + 1))


def test_canaries_never_reach_the_journal_e2e(rig: URig, monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", UA)
    (rig.tdir / "accounts.json").write_text(json.dumps({
        "attacker": "alice", "victim": "bob",
        "identities": {"alice": {"Authorization": AUTH, "Cookie": COOKIE},
                       "bob": {"Authorization": AUTH + "b", "Cookie": COOKIE + "b"}},
        "model_hunt_identities": {"alice": [IN], "bob": [IN]},
        # BH80 (PLAN §BH80.10): the LEAD itself carries ?tok=<canary>, so the model's URL (same
        # value) targets the lead's object (R4 satisfied) — the probe runs and sends the query
        # canary, instead of the added param reading as a deviation (object_mismatch).
        "id_map": {f"/c/{{id}}?tok={QUERY}": [1, 2]}}), encoding="utf-8")
    monkeypatch.setattr(test_halt_engine, "TEMPLATE", f"{IN}/c/{{id}}?tok={QUERY}")

    sent_headers: list[str] = []

    def respond(self: Any, request: httpx.Request) -> httpx.Response:
        self.seen.append(str(request.url))
        sent_headers.append(json.dumps(dict(request.headers)))
        if self.on_request is not None:
            self.on_request(len(self.seen))
        return httpx.Response(200, content=RESP_BODY, headers=[
            ("Set-Cookie", SET_COOKIE), ("Location", LOCATION), ("Content-Type", "text/plain")])

    monkeypatch.setattr(test_halt_engine.Target, "__call__", respond)
    rig.ready_to_hunt()
    flag = rig.tdir / "KILL"
    rig.target.on_request = lambda n: flag.write_text("") if n == 1 else None
    assert rig.unattended() == 14                       # Halt(KILL_SWITCH, <path>) mid-run
    capsys.readouterr()
    data = all_journal_bytes(rig.state).decode("utf-8")
    assert '"phase": "halted"' in data and '"reason": "KILL_SWITCH"' in data
    for canary in (UA, AUTH, COOKIE, QUERY, RESP_BODY.decode(), SET_COOKIE, "LOCATION-CANARY",
                   str(flag), str(rig.state), *DETAIL_PHRASES):
        assert canary not in data, canary
    assert any(QUERY in u for u in rig.target.seen)      # the canaries WERE sent
    assert all(AUTH in h and COOKIE.split("=")[1] in h and UA in h for h in sent_headers)
    urls = [r["url"] for r in records(live(rig)) if "url" in r]
    assert urls and all(u.endswith("?tok=[REDACTED]") for u in urls)
    assert {scrub_request_url(u) for u in rig.target.seen} <= set(urls)


def test_recon_launches_are_journaled_e2e(rig: URig) -> None:
    rig.ready_to_recon()
    code = rig.unattended()
    assert code == 10 and rig.recon.runs                 # after_recon gate opened
    recs = records(live(rig))
    starts = [r for r in recs if r["kind"] == "launch" and r["phase"] == "start"]
    dones = [r for r in recs if r["kind"] == "launch" and r["phase"] == "done"]
    assert [s["tool"] for s in starts] == [safe_tool(argv[0]) for argv in rig.recon.runs]
    assert [d["seq"] for d in dones] == [s["seq"] for s in starts]
    data = live(rig).read_text(encoding="utf-8")
    for argv in rig.recon.runs:
        for arg in argv[1:]:
            if arg.startswith("-") and len(arg) > 3:
                assert f'"{arg}"' not in data


def test_an_unwritable_journal_at_open_is_18_and_writes_nothing(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    blocker = rig.state / ".runner" / "requests"
    blocker.parent.mkdir(parents=True)
    blocker.write_text("not a dir")
    before, items = rig.tree(), rig.items()
    capsys.readouterr()
    assert rig.unattended() == 18
    assert changed(before, rig.tree()) <= {f"bughunter_{HOST}/{LOCK}"}
    assert rig.items() == items and rig.target.seen == [] and rig.brain.requests == []
    err = capsys.readouterr().err
    assert "halted: JOURNAL_UNAVAILABLE (request journal unwritable (FileExistsError))" in err
    assert "nothing written under the target's directory\n" in err
    assert rig.restored == rig.signals                     # handlers restored


def test_a_failed_send_record_mid_run_is_18_paused_item_untouched(
    rig: URig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    items = [(i.id, i.status, i.attempts, i.feedback) for i in rig.items()]
    real = requestlog_mod.append_jsonl

    def fail_requests(path: Path, record: Mapping[str, Any], *, repair: bool) -> Any:
        if record["kind"] != "session":
            raise OSError(28, "No space left on device")
        return real(path, record, repair=repair)

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail_requests)
    capsys.readouterr()
    assert rig.unattended() == 18
    out = capsys.readouterr().out
    assert "request journal unwritable: no request was sent without its record" in out
    assert f"`bughunter runner release --target {HOST}` (runner)" in out
    assert rig.target.seen == []
    meta = rig.meta()
    assert (meta.state, meta.last_exit) == ("paused", 18)
    assert [(i.id, i.status, i.attempts, i.feedback) for i in rig.items()] == items
    assert cli.main(["campaign", "status", HOST]) == 0
    assert ("last stop: request journal unwritable (JOURNAL_UNAVAILABLE, exit 18) — fix the "
            "state directory, then `bughunter runner release --target <t>`"
            in capsys.readouterr().out)


def test_a_failed_done_record_mid_run_halts_the_next_request(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    real = requestlog_mod.append_jsonl

    def fail_done(path: Path, record: Mapping[str, Any], *, repair: bool) -> Any:
        if record.get("phase") == "done":
            raise OSError("EIO")
        return real(path, record, repair=repair)

    monkeypatch.setattr(requestlog_mod, "append_jsonl", fail_done)
    assert rig.unattended() == 18
    assert len(rig.target.seen) == 1
    assert phases(live(rig)) == [("session", "-"), ("request", "send")]


@pytest.mark.parametrize("cause", ["kill", "window"])
def test_preflight_halts_open_no_journal(rig: URig, cause: str) -> None:
    rig.ready_to_hunt()
    if cause == "kill":
        (rig.tdir / "KILL").write_text("")
    else:
        rig.scope([{"start": "00:00", "end": "00:01", "tz": "UTC"}])
    assert rig.unattended() == (14 if cause == "kill" else 17)
    assert runner_files(rig.state) == []


def test_pending_and_missing_gates_open_no_journal(rig: URig) -> None:
    assert rig.run(*RUN_FLAGS) == 10
    assert rig.unattended() == 10
    assert runner_files(rig.state) == []


def test_a_campaign_without_gates_opens_no_journal(rig: URig) -> None:
    assert rig.run(*RUN_FLAGS, "--gates", "none", "--max-iterations", "1") in (0, 11, 12)
    assert rig.unattended() == 2
    assert runner_files(rig.state) == []


def test_attended_commands_never_journal(rig: URig) -> None:
    rig.ready_to_hunt()
    assert cli.main(["--model", CARD, "campaign", "resume", HOST]) in (0, 11)
    assert rig.target.seen
    assert cli.main(["campaign", "status", HOST]) == 0
    assert not (rig.state / ".runner").exists()


def test_the_journal_gets_the_configured_bounds(rig: URig,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[dict[str, Any]] = []

    class Recording(RequestJournal):
        def __init__(self, path: Path, **kw: Any) -> None:
            built.append({"path": path, **kw})
            super().__init__(path, **kw)

    monkeypatch.setattr(cli, "RequestJournal", Recording)
    rig.ready_to_hunt()
    cfg = rig.config(logs={"requests_max_bytes": 65536, "requests_keep": 1})
    rig.unattended(cfg=cfg)
    (kw,) = built
    assert (kw["path"], kw["max_bytes"], kw["keep"], kw["campaign_id"]) == (
        live(rig), 65536, 1, rig.meta().id)
    assert kw["clock"] is cli._unattended_clock


# === config =================================================================================

def _doc(**logs: Any) -> dict[str, Any]:
    return {"version": 1, "targets": [{"target": "a.example", "model": "c.yaml"}],
            "logs": logs}


def test_config_defaults_and_bounds() -> None:
    cfg = parse_runner_config(_doc(), source=Path("/etc/r.yaml"))
    assert (cfg.logs.requests_max_bytes, cfg.logs.requests_keep) == (20971520, 10)
    for size, keep in ((65536, 1), (1073741824, 100)):
        cfg = parse_runner_config(_doc(requests_max_bytes=size, requests_keep=keep),
                                  source=Path("/etc/r.yaml"))
        assert (cfg.logs.requests_max_bytes, cfg.logs.requests_keep) == (size, keep)


@pytest.mark.parametrize(("key", "value"), [
    ("requests_max_bytes", 65535), ("requests_max_bytes", 1073741825),
    ("requests_max_bytes", 0), ("requests_max_bytes", True), ("requests_max_bytes", 1e6),
    ("requests_keep", 0), ("requests_keep", 101), ("requests_keep", "3"),
])
def test_config_out_of_bounds_is_2(rig: URig, capsys: pytest.CaptureFixture[str], key: str,
                                   value: Any) -> None:
    with pytest.raises(RunnerConfigError, match=f"logs.{key}"):
        parse_runner_config(_doc(**{key: value}), source=Path("/etc/r.yaml"))
    before = rig.tree()
    capsys.readouterr()
    assert rig.unattended(cfg=rig.config(logs={key: value})) == 2
    assert rig.tree() == before and f"logs.{key}" in capsys.readouterr().err


def test_the_example_documents_the_request_journal() -> None:
    example = Path(__file__).resolve().parents[1] / "configs" / "runner.example.yaml"
    from bughunter.runner.config import load_runner_config
    cfg = load_runner_config(example)
    assert (cfg.logs.requests_max_bytes, cfg.logs.requests_keep) == (20971520, 10)


# === `runner requests` ========================================================================

def _write_sample(rig: URig) -> RequestJournal:
    j = RequestJournal(live(rig), session=SESSION, campaign_id="cp_x", max_bytes=1 << 20,
                       keep=2, clock=lambda: FROZEN)
    j.open(("r1",))
    for _ in range(3):
        seq = j.before_send(method="GET", url=f"{IN}/a", category="CRAWLING", mutating=False)
        j.after_send(seq, status=200, error=None, elapsed_ms=1)
    j.refused(method="GET", url="https://other.example/", category="CRAWLING", mutating=False,
              reason="OUT_OF_SCOPE", halt=False)
    seq = j.before_launch(tool="httpx")
    j.after_launch(seq, returncode=0, error=None, elapsed_ms=1, charged=1)
    with live(rig).open("ab") as fh:
        fh.write(b'{"v": 1, "kind": "bogus"}\n{"v": 1, "kind": "torn')
    return j


def test_runner_requests_json(rig: URig, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = str(rig.config())
    _write_sample(rig)
    before = tree(rig.tmp)
    capsys.readouterr()
    assert cli.main(["runner", "requests", "--config", cfg, "--json", "--last", "3"]) == 0
    assert tree(rig.tmp) == before
    out = json.loads(capsys.readouterr().out)
    (entry,) = out["targets"]
    assert set(entry) == {"target", "alias", "exists", "summary", "last"}
    assert (entry["target"], entry["alias"], entry["exists"]) == (HOST, "t1", True)
    assert entry["summary"] == {"invalid": 1, "launch/done/-": 1, "launch/start/ALLOW": 1,
                                "request/done/-": 3, "request/refused/OUT_OF_SCOPE": 1,
                                "request/send/ALLOW": 3, "session/-/-": 1}
    assert [(r["kind"], r["phase"]) for r in entry["last"]] == [
        ("request", "refused"), ("launch", "start"), ("launch", "done")]


def test_runner_requests_text(rig: URig, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = str(rig.config())
    _write_sample(rig)
    capsys.readouterr()
    assert cli.main(["runner", "requests", "--config", cfg, "--target", HOST,
                     "--last", "1"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"t1 ({HOST}): 11 record(s)"
    assert lines[1:8] == ["  invalid: 1", "  launch/done/-: 1", "  launch/start/ALLOW: 1",
                          "  request/done/-: 3", "  request/refused/OUT_OF_SCOPE: 1",
                          "  request/send/ALLOW: 3", "  session/-/-: 1"]
    last_valid = read_request_log(live(rig))[-2]           # [-1] is the schema-invalid line
    assert last_valid["phase"] == "done"
    assert json.loads(lines[8]) == last_valid and " " not in lines[8].strip()
    assert len(lines) == 9


def test_runner_requests_creates_nothing_without_state(rig: URig,
                                                       capsys: pytest.CaptureFixture[str]
                                                       ) -> None:
    cfg = str(rig.config())
    before = tree(rig.tmp)
    capsys.readouterr()
    assert cli.main(["runner", "requests", "--config", cfg, "--json"]) == 0
    assert tree(rig.tmp) == before and not (rig.state / ".runner").exists()
    (entry,) = json.loads(capsys.readouterr().out)["targets"]
    assert (entry["exists"], entry["summary"], entry["last"]) == (False, {}, [])


@pytest.mark.parametrize("argv", [["--target", "zz.example"], ["--last", "0"],
                                  ["--last", str(REQUEST_LAST_MAX + 1)], ["--last", "-3"]])
def test_runner_requests_usage_errors_are_2(rig: URig, argv: list[str]) -> None:
    cfg = str(rig.config())
    before = tree(rig.tmp)
    assert cli.main(["runner", "requests", "--config", cfg, *argv]) == 2
    assert tree(rig.tmp) == before


def test_runner_requests_accepts_the_max_and_reads_only_the_live_file(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = str(rig.config())
    j = _write_sample(rig)
    j.rotated(1).write_text(json.dumps(VALID["send"]) + "\n", encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["runner", "requests", "--config", cfg, "--json",
                     "--last", str(REQUEST_LAST_MAX)]) == 0
    (entry,) = json.loads(capsys.readouterr().out)["targets"]
    assert sum(entry["summary"].values()) == 11 and len(entry["last"]) == 10


# === I85: code 18 =============================================================================

def test_the_exit_code_18_constants() -> None:
    assert HALT_EXIT["JOURNAL_UNAVAILABLE"] == 18
    assert "JOURNAL_UNAVAILABLE" in halt_mod.HALT_KINDS
    assert engine_mod.EXIT_JOURNAL == plan_mod.EXIT_JOURNAL == 18
    assert "EXIT_JOURNAL" in engine_mod.__all__
    assert "journal" in plan_mod.SUSPENSIONS
    assert {HALT_EXIT[k] for k in HALT_EXIT if k != "JOURNAL_UNAVAILABLE"} == {
        14, 15, 16, 17, 130, 19, 20}


def _view() -> CampaignView:
    return CampaignView(target="a.example", campaign_id="cp_1", state="paused", last_exit=18,
                        iterations=3, max_iterations=200, gates=frozenset(), pending=None,
                        needs_human=0, confirmed=0, readable=True, fingerprint="fp")


def test_on_exit_18_suspends_journal_without_counting_an_error() -> None:
    cfg = parse_runner_config(_doc(), source=Path("/etc/r.yaml"))
    st = TargetState(consecutive_errors=2, next_eligible_ts=5.0)
    new, events = on_exit(cfg, "a.example", 18, _view(), st, FROZEN)
    assert new == TargetState(last_exit=18, consecutive_errors=2, next_eligible_ts=5.0,
                              suspended="journal")
    (event,) = events
    assert (event.event, event.level, event.exit, event.detail, event.target) == (
        "target_suspended", "critical", 18, "journal", "a.example")


def test_the_runner_suspends_on_18_and_waits_for_a_human_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rr: RunnerRig = make_runner_rig(tmp_path, monkeypatch, script=lambda t, n: (0.0, 18, {}))
    make_campaign(rr.state, "a.example")
    cfg = rr.config()
    monkeypatch.setattr(cli, "_runner_now", rr.clock)
    assert run_runner(cfg, rr.deps(), once=True) == 0
    assert rr.spawner.launches() == 1
    state = load_runner_state(rr.state)
    assert state is not None
    assert state.targets["a.example"].suspended == "journal"
    assert state.targets["a.example"].consecutive_errors == 0
    (suspended,) = [e for e in rr.events() if e["event"] == "target_suspended"]
    assert (suspended["severity"], suspended["exit"], suspended["detail"]) == (
        "critical", 18, "journal")
    for _ in range(3):                                       # never relaunched by itself
        assert run_runner(cfg, rr.deps(), once=True) == 0
    assert rr.spawner.launches() == 1
    assert cli.main(["runner", "release", "--config", str(cfg.source), "--target",
                     "a.example"]) == 0
    state = load_runner_state(rr.state)
    assert state is not None and state.targets["a.example"].suspended is None
    assert rr.events()[-1]["event"] == "target_released"
    assert rr.events()[-1]["detail"] == "journal"
    assert run_runner(cfg, rr.deps(), once=True) == 0
    assert rr.spawner.launches() == 2


def test_runner_json_with_a_journal_suspension_reads_back(tmp_path: Path) -> None:
    save_runner_state(tmp_path, RunnerState(targets={
        "a.example": TargetState(last_exit=18, suspended="journal")}))
    state = load_runner_state(tmp_path)
    assert state is not None and state.targets["a.example"].suspended == "journal"


# === AST ======================================================================================

_WRITE_CALLS = {"mkdir", "makedirs", "write_text", "write_bytes", "touch", "replace", "rename",
                "renames", "unlink", "remove", "rmdir", "truncate", "append_jsonl",
                "atomic_write_text", "symlink_to", "hardlink_to", "symlink", "link", "fsync",
                "rmtree"}


def _name(node: ast.Call) -> str:
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _writes(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            if _name(node) in _WRITE_CALLS:
                return True
            if _name(node) == "open":
                modes = [*node.args[:2], *(k.value for k in node.keywords
                                           if k.arg in ("mode", "flags"))]
                if any(any(c in ast.unparse(m) for c in "wax+") or "O_" in ast.unparse(m)
                       for m in modes if isinstance(m, ast.Constant | ast.Attribute |
                                                    ast.BinOp | ast.Name)):
                    return True
    return False


def _top_functions(path: Path) -> list[tuple[str, ast.FunctionDef]]:
    tree_ = ast.parse(path.read_text(encoding="utf-8"))
    out: list[tuple[str, ast.FunctionDef]] = []
    for node in tree_.body:
        if isinstance(node, ast.FunctionDef):
            out.append((node.name, node))
        elif isinstance(node, ast.ClassDef):
            out += [(f"{node.name}.{f.name}", f) for f in node.body
                    if isinstance(f, ast.FunctionDef)]
    return out


def _mentions_runner_dir(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Constant) and node.value in (".runner", "KILL"):
            return True
        if isinstance(node, ast.Name | ast.Attribute):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if name in ("RUNNER_DIRNAME", "KILL_FILENAME"):
                return True
    return False


def test_ast_requestlog_writers_are_exactly_open_append_rotate() -> None:
    fns = _top_functions(SRC / "tools" / "requestlog.py")
    writers = {name for name, fn in fns if _writes(fn)}
    assert writers == {"RequestJournal.open", "RequestJournal._append",
                       "RequestJournal._rotate"}
    for name, fn in fns:
        if name in writers:
            assert not _mentions_runner_dir(fn), name
    namers = {name for name, fn in fns if _mentions_runner_dir(fn)}
    assert namers == {"request_log_path"}


def test_ast_request_journal_is_built_only_by_the_unattended_child() -> None:
    callers: set[str] = set()
    path_callers: set[str] = set()
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        for name, fn in _top_functions(path):
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and _name(node) == "RequestJournal":
                    callers.add(f"{rel}:{name}")
                if isinstance(node, ast.Call) and _name(node) == "request_log_path":
                    path_callers.add(f"{rel}:{name}")
    assert callers == {"cli.py:_cmd_campaign_resume_unattended"}
    assert path_callers == {"cli.py:_cmd_campaign_resume_unattended", "cli.py:_requests_entry"}


def test_ast_requests_dir_is_named_only_by_requestlog() -> None:
    """No other module builds a path under ``requests/``: the directory name (constant or
    literal) appears only in ``tools/requestlog.py`` — and as the CLI sub-command name."""
    seen: set[str] = set()
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        tree_ = ast.parse(path.read_text(encoding="utf-8"))
        scopes: list[tuple[str, ast.AST]] = [("<module>", n) for n in tree_.body
                                             if not isinstance(n, ast.FunctionDef)]
        scopes += _top_functions(path)
        for name, scope in scopes:
            for node in ast.walk(scope):
                if (isinstance(node, ast.Constant) and node.value == "requests") or (
                        isinstance(node, ast.Name | ast.Attribute)
                        and (node.id if isinstance(node, ast.Name) else node.attr)
                        == "REQUESTS_DIRNAME"):
                    seen.add(f"{rel}:{name}")
    assert seen == {"tools/requestlog.py:<module>", "tools/requestlog.py:request_log_path",
                    "cli.py:_add_runner_parser"}


_LLM_SIDE = ("orchestrator", "llm", "agents", "memory", "mcp", "campaign")


def test_ast_no_llm_side_module_imports_the_journal() -> None:
    offenders: list[str] = []
    for pkg in _LLM_SIDE:
        for path in sorted((SRC / pkg).rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or "", *(a.name for a in node.names)]
                if any("requestlog" in n for n in names):
                    offenders.append(path.relative_to(SRC).as_posix())
    assert offenders == []


def test_ast_audit_module_is_pure() -> None:
    tree_ = ast.parse((SRC / "security" / "audit.py").read_text(encoding="utf-8"))
    imports: set[str] = set()
    for node in ast.walk(tree_):
        if isinstance(node, ast.Import):
            imports |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imports.add("." * node.level + (node.module or ""))
    assert imports <= {"__future__", "typing", ".policy"}
    calls = {_name(n) for n in ast.walk(tree_) if isinstance(n, ast.Call)}
    assert calls == set()


def test_ast_the_guard_only_stores_its_audit() -> None:
    tree_ = ast.parse((SRC / "security" / "scope_guard.py").read_text(encoding="utf-8"))
    uses = [(type(n.ctx).__name__) for n in ast.walk(tree_)
            if isinstance(n, ast.Attribute) and n.attr == "audit"]
    assert uses == ["Store"]


# === I77 (v1.22.1): target-controlled values never block (§S4.16.12.C) ========================

@pytest.mark.parametrize(("status", "expected"), [
    (100, 100), (200, 200), (599, 599), (0, None), (99, None), (600, None), (999, None),
    (-1, None), (True, None), ("200", None), (200.0, None),
])
def test_safe_status(status: Any, expected: int | None) -> None:
    assert safe_status(status) == expected


@pytest.mark.parametrize(("name", "expected"), [
    ("ConnectError", "ConnectError"), ("_Private9", "_Private9"), ("E" * 64, "E" * 64),
    ("E" * 65, "Exception"), ("Érreur", "Exception"), ("1Bad", "Exception"),
    ("a b", "Exception"), ("", "Exception"), ("ValueError: x", "Exception"),
    ("Ｅrror", "Exception"),
])
def test_safe_error(name: str, expected: str) -> None:
    assert safe_error(name) == expected


@pytest.mark.parametrize("raw", [f"{IN}/a\udcffb", f"{IN}/a\u009bb", f"{IN}/bücher?k=ü",
                                 "https://bü.shop.example/x", f"{IN}/{'é' * 400}",
                                 f"{IN}/" + "\udcff" * 300, f"{IN}" + "/é" * 200,
                                 f"{IN}" + "/\udcff" * 120, f"{IN}/a" + "/中" * 100])
def test_scrub_request_url_is_ascii_and_capped(raw: str) -> None:
    out = scrub_request_url(raw)
    assert out.isascii() and len(out) <= REQUEST_URL_MAX_CHARS
    assert TRUNCATED_SUFFIX == "...[TRUNCATED]" and TRUNCATED_SUFFIX.isascii()
    ascii_form = safe_observation_url(raw).encode("ascii", "backslashreplace").decode("ascii")
    if len(ascii_form) > REQUEST_URL_MAX_CHARS:   # the cap applies to the ASCII form
        assert len(out) == REQUEST_URL_MAX_CHARS and out.endswith(TRUNCATED_SUFFIX)
        assert out == ascii_form[:REQUEST_URL_MAX_CHARS - len(TRUNCATED_SUFFIX)] + \
            TRUNCATED_SUFFIX
    else:
        assert out == ascii_form
    out.encode("utf-8")                                  # never an encoding failure
    validate_request_record({**VALID["send"], "url": out})


def test_a_lone_surrogate_becomes_six_ascii_characters() -> None:
    assert scrub_request_url(f"{IN}/a\udcffb") == f"{IN}/a\\udcffb"
    assert len("\\udcff") == 6


@pytest.mark.parametrize("status", [0, 99, 600, 999])
def test_an_out_of_range_status_is_null_and_the_next_request_goes(tmp_path: Path,
                                                                 status: int) -> None:
    j = opened(tmp_path)
    target = Target(status=status)
    client = http(a_guard(tmp_path, audit=j), target)
    assert client.get(f"{IN}/c/1", "ACTIVE_SCANNING").status == status
    target.status = 200
    assert client.get(f"{IN}/c/2", "ACTIVE_SCANNING").status == 200      # no 18
    assert len(target.requests) == 2 and j._broken is None
    dones = [r for r in records(j.path) if r.get("phase") == "done"]
    assert [d["status"] for d in dones] == [None, 200]


_ODD_ERRORS = [type("Érreur", (httpx.TransportError,), {}),
               type("E" * 70, (httpx.TransportError,), {})]


@pytest.mark.parametrize("cls", _ODD_ERRORS, ids=["non-ascii", "over-64"])
def test_an_odd_exception_class_is_exception_and_reraised(tmp_path: Path,
                                                         cls: type[BaseException]) -> None:
    j = opened(tmp_path)
    exc = cls("boom")
    target = Target(fail=exc)
    client = http(a_guard(tmp_path, audit=j), target)
    with pytest.raises(cls) as info:
        client.get(f"{IN}/c/1", "ACTIVE_SCANNING")
    assert info.value is exc
    target.fail = None
    assert client.get(f"{IN}/c/2", "ACTIVE_SCANNING").status == 200
    assert j._broken is None and len(target.requests) == 2
    dones = [r for r in records(j.path) if r.get("phase") == "done"]
    assert dones[0]["error"] == "Exception" and dones[1]["status"] == 200


@pytest.mark.parametrize(("url", "fragment"), [
    (f"{IN}/bücher", "\\xfc"), (f"{IN}/c中", "\\u4e2d"),
])
def test_non_ascii_urls_are_journaled_ascii_and_sent(tmp_path: Path, url: str,
                                                    fragment: str) -> None:
    j = opened(tmp_path)
    target = Target(j.path)
    client = http(a_guard(tmp_path, audit=j), target)
    assert client.get(url, "ACTIVE_SCANNING").status == 200
    assert len(target.requests) == 1 and target.seen_at_call[0][-1] == ("request", "send")
    send = records(j.path)[1]
    assert send["url"].isascii() and fragment in send["url"] and j._broken is None


@pytest.mark.parametrize(("url", "fragment"), [
    (f"{IN}/a\u009bb", "\\x9b"), (f"{IN}/a\udcffb", "\\udcff"),
])
def test_a_c1_or_lone_surrogate_path_is_refused_with_an_ascii_record(
        tmp_path: Path, url: str, fragment: str) -> None:
    """S6-4.2(1) (strengthened, was: journaled and handed to the client): a raw C1 control or a
    lone surrogate in the path fails ``canonical_path`` => the guard refuses it before any
    send (OUT_OF_SCOPE); the refusal is journaled in ASCII and the next request goes."""
    j = opened(tmp_path)
    target = Target()
    client = http(a_guard(tmp_path, audit=j), target)
    with pytest.raises(ScopeViolation):
        client.get(url, "ACTIVE_SCANNING")
    assert client.sent_count == 0 and not target.requests
    refused = records(j.path)[-1]
    assert refused["phase"] == "refused" and refused["url"].isascii()
    assert fragment in refused["url"] and refused["reason"] == "OUT_OF_SCOPE"
    assert client.get(f"{IN}/c/2", "ACTIVE_SCANNING").status == 200
    assert j._broken is None and len(target.requests) == 1


def test_an_idn_host_is_refused_with_an_ascii_record_and_never_blocks(tmp_path: Path) -> None:
    j = opened(tmp_path)
    target = Target()
    client = http(a_guard(tmp_path, audit=j), target)
    with pytest.raises(ScopeViolation):                  # the guard's own decision, unchanged
        client.get("https://bü.shop.example/x", "ACTIVE_SCANNING")
    refused = records(j.path)[-1]
    assert refused["phase"] == "refused" and refused["url"] == "https://b\\xfc.shop.example/x"
    assert client.get(f"{IN}/c/2", "ACTIVE_SCANNING").status == 200
    assert j._broken is None and len(target.requests) == 1


@pytest.mark.parametrize("argv0", ["outil-é", "a" * 40, "/bin/to ol", ""])
def test_a_non_conforming_argv0_is_other_and_never_blocks(tmp_path: Path, argv0: str) -> None:
    clock = Clock()
    j = opened(tmp_path)
    run = launcher(tmp_path, FakeTool(clock), clock, audit=j)
    assert run.run([argv0, "-x"]).returncode == 0
    assert run.run(ARGV).returncode == 0
    starts = [r["tool"] for r in records(j.path) if r.get("phase") == "start"]
    assert starts == ["other", "httpx"] and j._broken is None


@pytest.mark.parametrize("cls", _ODD_ERRORS, ids=["non-ascii", "over-64"])
def test_an_odd_tool_exception_is_exception_and_reraised(tmp_path: Path,
                                                        cls: type[BaseException]) -> None:
    clock = Clock()
    j = opened(tmp_path)
    exc = cls("boom")
    with pytest.raises(cls) as info:
        launcher(tmp_path, FakeTool(clock, raises=exc), clock, audit=j).run(ARGV)
    assert info.value is exc
    assert records(j.path)[-1]["error"] == "Exception" and j._broken is None


def test_an_e2e_target_answering_999_never_stops_the_run(rig: URig,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    def respond(self: Any, request: httpx.Request) -> httpx.Response:
        self.seen.append(str(request.url))
        return httpx.Response(999, json={"id": "1", "owner": "placeholder"})

    rig.ready_to_hunt()
    monkeypatch.setattr(test_halt_engine.Target, "__call__", respond)
    code = rig.unattended()
    assert code != 18 and rig.meta().last_exit != 18 and len(rig.target.seen) >= 2
    dones = [r for r in records(live(rig)) if r.get("phase") == "done"]
    assert len(dones) == len(rig.target.seen) and {d["status"] for d in dones} == {None}


# === I78 (v1.22.2): the journal's own extra scrubbing (§S4.16.13.A/B) ========================

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"
HEX32 = "0123456789abcdef0123456789abcdef"
B64KEY = "Zx9Qk2Lm8Np4Rs6Tv1Wy3Ab5"
UUID_ID = "123e4567-e89b-12d3-a456-426614174000"
F1_CANARIES = ("SESSIONCANARY1234", "CANARYA", "CANARYB", "CANARYC", "CANARYPCT", JWT,
               "eyJhbGciOiJIUzI1NiJ9", HEX32, B64KEY, "123456789012345678901234",
               "a" * 40, "SIDCANARY99", "TOKCANARY", "Zq3vX9aBcD4eF5gH6iJ7kL",
               "V1StGXR8_Z5jdHi6B-myT", "aB3dE5fG7hJ9kL1m", "PWCANARY", "AbCd1234")

# §S4.16.13.D — the COMPLETE v1.22.3 canary table (31 rows, EXACT outputs; "N5" is
# /verify/123456). Prefix https://shop.example except the host row.
D_TABLE: list[tuple[str, str]] = [
    (f"{IN}/a;jsessionid=SESSIONCANARY1234", f"{IN}/a;[REDACTED]"),
    (f"{IN}/a;JSESSIONID=SESSIONCANARY1234", f"{IN}/a;[REDACTED]"),
    (f"{IN}/a;JSESSIONID=CANARYA;foo=CANARYB/b;x=CANARYC/c", f"{IN}/a;[REDACTED]/b;[REDACTED]/c"),
    (f"{IN}/a%3Bjsessionid%3DCANARYPCT/b", f"{IN}/a;[REDACTED]/b"),
    (f"{IN}/x?{JWT}", f"{IN}/x?redacted_key=[REDACTED]"),
    (f"{IN}/x?{JWT}&a=1", f"{IN}/x?redacted_key=[REDACTED]&a=[REDACTED]"),
    (f"{IN}/reset/{HEX32}", f"{IN}/reset/[REDACTED]"),
    (f"{IN}/x?{B64KEY}=1", f"{IN}/x?redacted_key=[REDACTED]"),
    (f"https://{HEX32}.{HOST}/x", f"https://[REDACTED].{HOST}/x"),
    (f"{IN}/reset-password/{UUID_ID}", f"{IN}/reset-password/[REDACTED]"),
    (f"{IN}/password/reset/{UUID_ID}", f"{IN}/password/[REDACTED]/[REDACTED]"),
    (f"{IN}/account/reset/{UUID_ID}", f"{IN}/account/reset/[REDACTED]"),
    (f"{IN}/accept-invitation/Zq3vX9aBcD4eF5gH6iJ7kL", f"{IN}/accept-invitation/[REDACTED]"),
    (f"{IN}/magic-link/V1StGXR8_Z5jdHi6B-myT", f"{IN}/magic-link/[REDACTED]"),
    (f"{IN}/verify/123456", f"{IN}/verify/[REDACTED]"),
    (f"{IN}/verify-email/abc/confirm", f"{IN}/verify-email/[REDACTED]/confirm"),
    (f"{IN}/auth/reset/{UUID_ID};x=1", f"{IN}/auth/reset/[REDACTED];[REDACTED]"),
    (f"{IN}/reset//{UUID_ID}", f"{IN}/reset//[REDACTED]"),
    (f"{IN}/reset-password/", f"{IN}/reset-password/"),
    (f"{IN}/a/sid=SIDCANARY99/b", f"{IN}/a/sid=[REDACTED]/b"),
    (f"{IN}/a/token=TOKCANARY/b", f"{IN}/a/token=[REDACTED]/b"),
    (f"{IN}/a/page=2", f"{IN}/a/page=[REDACTED]"),
    (f"{IN}/a/{JWT}=1", f"{IN}/[REDACTED]"),
    (f"{IN}/files/aB3dE5fG7hJ9kL1m", f"{IN}/files/[REDACTED]"),
    (f"{IN}/x?aB3dE5fG7hJ9kL1m=1", f"{IN}/x?redacted_key=[REDACTED]"),
    (f"{IN}/api/v1/users/{UUID_ID}", f"{IN}/api/v1/users/{UUID_ID}"),
    (f"{IN}/o/{UUID_ID}", f"{IN}/o/{UUID_ID}"),
    (f"{IN}/users/123", f"{IN}/users/123"),
    (f"{IN}/docs/getting-started-guide", f"{IN}/docs/getting-started-guide"),
    (f"{IN}/api/users/123?id=5&page=2", f"{IN}/api/users/123?id=[REDACTED]&page=[REDACTED]"),
    (f"{IN}/products/Widget2000/reviews", f"{IN}/products/Widget2000/reviews"),
]
assert len(D_TABLE) == 31

# v1.22.2 verified edge cases, and rows that separate each rule (24 digits: hex only; key
# shapes: _SAFE_KEY only)
EDGE_TABLE: list[tuple[str, str]] = [
    ("http://[::1]:8080/x;a=b", "http://::1:8080/x;[REDACTED]"),
    (f"https://{HOST}:8443/x/y", f"https://{HOST}:8443/x/y"),
    (f"{IN}/x\udcff;s=1", f"{IN}/x\\udcff;[REDACTED]"),
    ("not a url", "[REDACTED URL]"),
    (f"{IN}/" + "a" * 2000, f"{IN}/[REDACTED]"),
    (f"{IN}/x/123456789012345678901234", f"{IN}/x/[REDACTED]"),
    (f"{IN}/users/12345678901234567890123", f"{IN}/users/12345678901234567890123"),
    (f"{IN}/x?{'a' * 40}=1", f"{IN}/x?redacted_key=[REDACTED]"),
    (f"{IN}/x?_x=1&items[0]=2&Page=3",
     f"{IN}/x?redacted_key=[REDACTED]&redacted_key=[REDACTED]&Page=[REDACTED]"),
    (f"{IN}/x/{B64KEY}", f"{IN}/x/[REDACTED]"),
    (f"{IN}/files/ab3de5fg7hj9kl1m", f"{IN}/files/ab3de5fg7hj9kl1m"),
]
# §S4.16.13.E (v1.22.4) — rows 43..70: glued words (B2), chained masking (B3), added words
# (N6), hex name before '=' (T1), and the short-word non-regression rows (NR)
E_TABLE: list[tuple[str, str]] = [
    (f"{IN}/resetpassword/{UUID_ID}", f"{IN}/resetpassword/[REDACTED]"),
    (f"{IN}/Account/ResetPassword/{UUID_ID}", f"{IN}/Account/ResetPassword/[REDACTED]"),
    (f"{IN}/passwordreset/{UUID_ID}", f"{IN}/passwordreset/[REDACTED]"),
    (f"{IN}/reset~password/{UUID_ID}", f"{IN}/reset~password/[REDACTED]"),
    (f"{IN}/reset+password/{UUID_ID}", f"{IN}/reset+password/[REDACTED]"),
    (f"{IN}/reset%2Fpassword/{UUID_ID}", f"{IN}/reset%2Fpassword/[REDACTED]"),
    (f"{IN}/a/password=PWCANARY/b", f"{IN}/a/password=[REDACTED]/b"),
    (f"{IN}/reset-password/42/{UUID_ID}", f"{IN}/reset-password/[REDACTED]/[REDACTED]"),
    (f"{IN}/reset-password/42/Zq3vX9aBcD4eF5gH6iJ7kL",
     f"{IN}/reset-password/[REDACTED]/[REDACTED]"),
    (f"{IN}/invite/accept/{UUID_ID}", f"{IN}/invite/[REDACTED]/[REDACTED]"),
    (f"{IN}/auth/reset/42/{UUID_ID}", f"{IN}/auth/reset/[REDACTED]/[REDACTED]"),
    (f"{IN}/auth/users/123", f"{IN}/auth/[REDACTED]/[REDACTED]"),
    (f"{IN}/reset/42/confirm/{UUID_ID}", f"{IN}/reset/[REDACTED]/confirm/[REDACTED]"),
    (f"{IN}/share/AbCd1234", f"{IN}/share/[REDACTED]"),
    (f"{IN}/shared/{UUID_ID}", f"{IN}/shared/[REDACTED]"),
    (f"{IN}/join/12345", f"{IN}/join/[REDACTED]"),
    (f"{IN}/forgot-password/{UUID_ID}", f"{IN}/forgot-password/[REDACTED]"),
    (f"{IN}/sso/{UUID_ID}", f"{IN}/sso/[REDACTED]"),
    (f"{IN}/oauth/authorize", f"{IN}/oauth/[REDACTED]"),
    (f"{IN}/pw/reset/{UUID_ID}", f"{IN}/pw/reset/[REDACTED]"),
    (f"{IN}/a/{HEX32}=1/b", f"{IN}/a/redacted_key=[REDACTED]/b"),
    (f"{IN}/auth/login", f"{IN}/auth/login"),
    (f"{IN}/api/keys", f"{IN}/api/keys"),
    (f"{IN}/monkey/42", f"{IN}/monkey/42"),
    (f"{IN}/barcode/42", f"{IN}/barcode/42"),
    (f"{IN}/authors/42", f"{IN}/authors/42"),
    (f"{IN}/keyboard/42", f"{IN}/keyboard/42"),
    (f"{IN}/joiner/42", f"{IN}/joiner/42"),
]
assert len(E_TABLE) == 28
SCRUB_TABLE = D_TABLE + EDGE_TABLE + E_TABLE
assert len(SCRUB_TABLE) == 70


@pytest.mark.parametrize(("raw", "expected"), SCRUB_TABLE)
def test_scrub_request_url_journal_table(raw: str, expected: str) -> None:
    out = scrub_request_url(raw)
    assert out == expected
    assert out.isascii() and len(out) <= REQUEST_URL_MAX_CHARS
    for canary in F1_CANARIES:
        assert canary not in out, canary


@pytest.mark.parametrize(("token", "secret"), [
    (JWT, True), (HEX32, True), (B64KEY, True), ("123456789012345678901234", True),
    ("abc%41def%42" + "1" * 20, True), ("Zx9Qk2Lm8Np4Rs6Tv1Wy3Ab", True),
    ("aB3dE5fG7hJ9kL1m", True), ("aB3dE5fG7hJ9kL1", False), ("ab3de5fg7hj9kl1m", False),
    ("AB3DE5FG7HJ9KL1M", False), ("aBcDeFgHiJkLmNoP", False), ("Widget2000", False),
    ("12345678901234567890123", False), ("abcdefghijklmnopqrstuvwxyz", False),
    (UUID_ID, False), (UUID_ID.upper(), False), (UUID_ID + "0", True), ("shop", False),
    ("", False), ("eyJabcd", True),
])
def test_looks_secret(token: str, secret: bool) -> None:
    assert looks_secret(token) is secret


def test_safe_observation_url_itself_is_unchanged() -> None:
    # the extra rules live in the journal only: the LLM-observation scrubber still passes these
    assert safe_observation_url(f"{IN}/a;jsessionid=X1") == f"{IN}/a;jsessionid=X1"
    assert safe_observation_url(f"{IN}/reset/{HEX32}") == f"{IN}/reset/{HEX32}"
    assert REDACTED == "[REDACTED]"


@pytest.mark.parametrize(("raw", "expected"), SCRUB_TABLE)
def test_the_table_end_to_end_in_send_refused_and_halted_records(
    tmp_path: Path, raw: str, expected: str
) -> None:
    j = opened(tmp_path, session="f" * 32)   # SESSION would collide with the HEX32 canary
    client = http(a_guard(tmp_path, audit=j, forbidden=("FUZZING",)), Target())
    # allowed (send) or refused by the guard: either way ONE record of this URL
    with contextlib.suppress(ScopeViolation, UnicodeEncodeError):
        client.request("GET", raw, "ACTIVE_SCANNING", mutating=True)
    with pytest.raises(ScopeViolation):                  # refused (forbidden category)
        client.request("GET", raw, "FUZZING", mutating=True)
    kill(tmp_path)
    with pytest.raises(Halt):                            # halted (kill-switch)
        client.request("GET", raw, "ACTIVE_SCANNING", mutating=True)
    url_records = [r for r in records(j.path) if "url" in r]
    assert len(url_records) == 3 and url_records[-1]["phase"] == "halted"
    assert url_records[1]["phase"] == "refused"
    assert {r["url"] for r in url_records} == {expected}
    data = j.path.read_bytes()
    extra = [c for c in (UUID_ID, "123456", "abc", "Zq3vX9aBcD4eF5gH6iJ7kL", "/42",
                         "/12345", "users/123", "accept", "authorize")
             if c in raw and c not in expected]       # capability-position tokens
    for canary in (*F1_CANARIES, *extra):
        assert canary.encode() not in data.replace(b'"session": "' + b"f" * 32, b""), canary
    assert j._broken is None


def test_some_table_rows_really_reach_a_send_record(tmp_path: Path) -> None:
    j = opened(tmp_path)
    client = http(a_guard(tmp_path, audit=j), Target())
    for raw, _ in D_TABLE[:9]:
        with contextlib.suppress(ScopeViolation):
            client.request("GET", raw, "ACTIVE_SCANNING", mutating=True)
    sends = [r["url"] for r in records(j.path) if r.get("phase") == "send"]
    assert sends == [expected for raw, expected in D_TABLE[:9]]


# === F2 / F3 (§S4.16.13.C) ====================================================================

def test_f2_a_failed_open_closes_the_runtime_once_then_18(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    calls: list[tuple[object, object]] = []
    real = cli._close_runtime

    def spy(env: Any, http_client: Any) -> None:
        calls.append((env, http_client))
        real(env, http_client)

    monkeypatch.setattr(cli, "_close_runtime", spy)
    blocker = rig.state / ".runner" / "requests"
    blocker.parent.mkdir(parents=True)
    blocker.write_text("not a dir")
    uses = len(rig.store().card_uses(rig.meta().id))
    assert rig.unattended() == 18
    assert len(calls) == 1
    env, http_client = calls[0]
    assert isinstance(http_client, HttpClient) and env.guard.audit is None
    assert len(rig.store().card_uses(rig.meta().id)) == uses       # no CardUse appended


class ScriptedMonotonic:
    def __init__(self) -> None:
        self.now = 100.0

    def monotonic(self) -> float:
        return self.now


@pytest.mark.parametrize("fail", [False, True])
def test_f3_time_spent_in_before_send_is_not_elapsed(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch,
                                                     fail: bool) -> None:
    from bughunter.tools import http as http_mod

    mono = ScriptedMonotonic()
    monkeypatch.setattr(http_mod, "time", mono)

    class SlowJournal(RequestJournal):
        def before_send(self, **kw: Any) -> int:
            mono.now += 10.0                                 # a slow fsync
            return super().before_send(**kw)

    j = SlowJournal(tmp_path / "r" / f"{HOST}.jsonl", session=SESSION, campaign_id="cp",
                    max_bytes=1 << 20, keep=1, clock=lambda: FROZEN)
    j.open(())

    def handler(request: httpx.Request) -> httpx.Response:
        mono.now += 0.25                                     # the transport itself
        if fail:
            raise httpx.ConnectError("down")
        return httpx.Response(200)

    client = HttpClient(a_guard(tmp_path, audit=j),
                        client=httpx.Client(transport=httpx.MockTransport(handler)))
    if fail:
        with pytest.raises(httpx.ConnectError):
            client.get(f"{IN}/c/1", "ACTIVE_SCANNING")
    else:
        assert client.get(f"{IN}/c/1", "ACTIVE_SCANNING").elapsed_ms == 250
    done = records(j.path)[-1]
    assert done["phase"] == "done" and done["elapsed_ms"] == 250


def test_f3_open_with_a_non_string_run_id_halts_and_writes_nothing(tmp_path: Path) -> None:
    j = journal_at(tmp_path / "st" / ".runner" / "requests" / f"{HOST}.jsonl")
    with pytest.raises(Halt) as info:
        j.open((1,))  # type: ignore[arg-type]
    assert (info.value.kind, info.value.detail) == (
        "JOURNAL_UNAVAILABLE", "request journal unwritable (ValueError)")
    assert j._broken == "ValueError" and not j.path.exists()


def test_a_record_failing_validation_in_write_ahead_halts(tmp_path: Path) -> None:
    j = opened(tmp_path)
    j.clock = lambda: float("nan")                           # our own bad record (ValueError)
    target = Target()
    client = http(a_guard(tmp_path, audit=j), target)
    with pytest.raises(Halt) as info:
        client.get(f"{IN}/c/1", "ACTIVE_SCANNING")
    assert info.value.detail == "request journal unwritable (ValueError)"
    assert target.requests == [] and client.sent_count == 0


# --- §S4.16.13.D helpers (capability positions) --------------------------------------------

def test_capability_words_are_the_frozen_closed_list() -> None:
    expected = frozenset({
        "reset", "password", "passwd", "pwd", "pw", "token", "tokens", "secret", "secrets",
        "session", "sessions", "verify", "verification", "confirm", "confirmation", "activate",
        "activation", "invite", "invites", "invitation", "invitations", "magic", "unsubscribe",
        "recover", "recovery", "apikey", "otp", "auth", "oauth", "sso", "key", "keys", "login",
        "code", "callback", "share", "shared", "join", "forgot"})
    assert expected == CAPABILITY_WORDS
    assert CAPABILITY_SUBSTRING_MIN == 5


@pytest.mark.parametrize(("raw", "expected"), [
    (f"{IN}/Reset_Password/abc", f"{IN}/Reset_Password/[REDACTED]"),       # pieces, any case
    (f"{IN}/%72eset/abc", f"{IN}/%72eset/[REDACTED]"),                      # percent-decoded
    (f"{IN}/reset/confirm/abc", f"{IN}/reset/confirm/[REDACTED]"),          # route words kept
    (f"{IN}/resetx/abc", f"{IN}/resetx/[REDACTED]"),                        # B2 substring
    (f"{IN}/keyx/abc", f"{IN}/keyx/abc"),                                   # short: piece only
    (f"{IN}/reset///abc/def", f"{IN}/reset///[REDACTED]/[REDACTED]"),       # non-empty, chained
    (f"{IN}/reset/a/token=1/b", f"{IN}/reset/[REDACTED]/token=[REDACTED]/b"),  # '=' stops it
    (f"{IN}/x/{B64KEY}/y", f"{IN}/x/[REDACTED]/y"),                         # looks_secret: no chain
    (f"{IN}/reset/a=1/b", f"{IN}/reset/a=[REDACTED]/b"),                    # '=' rule first
    (f"{IN}/code", f"{IN}/code"),
])
def test_capability_positions(raw: str, expected: str) -> None:
    assert scrub_request_url(raw) == expected
