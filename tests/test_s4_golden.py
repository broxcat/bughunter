"""S4-0 — pre-S4 golden, recorded on main BEFORE any S4 code (PLAN « Incrément S4 » §S4.3
S4-0, §S4.6, base of I76; nothing under ``src/`` changed by this unit).

S4-1..S4-3 add a kill-switch, unattended caps/windows and a runner. Without ``--unattended``,
without any ``runner …`` command and without ``time_windows`` in ``scope.json``, every
existing command must keep today's behaviour. This module pins, on today's code:

* the engine exit-code table (0/1/2/10/11/12/13/130), each code reached end to end through
  the REAL ``bughunter.cli.main([...])``, with the campaign state / ``last_exit`` it leaves;
* gates (§S4.0 A1–A4, engine level, ``_campaign_fakes``): a gate opens ONLY when nothing
  approved is dispatchable; ``after_recon`` → ``before_hunt`` → ``before_report`` are
  serialised; a gate stops the whole run (exit 10, ``paused``); at most ONE pending
  checkpoint per campaign;
* a pending checkpoint ⇒ the engine writes nothing (bytes of ``state/<t>/`` identical except
  ``.campaign.lock``) — and, at the CLI, ``campaign resume`` still appends exactly one
  ``CardUse`` before the engine returns 10 (§S4.0 A5, attended behaviour kept by S4-2);
* ``KeyboardInterrupt`` ⇒ ``paused`` / 130, item untouched;
* a ``scope.json`` without ``time_windows`` ⇒ a policy without any window (any hour allowed),
  and building the guard creates nothing under ``state/``;
* ``tests/golden/s4_state_files.json``: for every step of hermetic scenarios (a complete
  three-gate campaign, the standalone commands, and one scenario per exit code incl.
  ``reject``/``requeue``/``discard``/``report``) the exit code, the campaign state and the
  FULL set of entries under the state root — which records, step by step, the ABSENCE of
  ``state/.runner/`` and of ``state/<t>/KILL`` (I76 (a)/(b) baseline).

Technique and helpers are those of the S2-0 golden (``test_routing_single_card_golden``,
imported, not modified): the rig and its ``_install`` seams (recording provider on a
``MockTransport`` LLM, ``MockTransport`` target, fake ``katana``, uuid counter), the
``Normaliser`` and the benign IDOR target setup. Local: the guard is the REAL
``config.build_guard`` (counted; ``BUGHUNTER_RPS`` raised so it never throttles) so the
golden sees every file it creates; a scripted LLM mode per scenario; ``cwd`` moved to the
tmp root; an autouse socket blocker. IDOR only, placeholder data, no payload anywhere.

Regenerate ONLY on purpose (never in the gate):
``BUGHUNTER_REGEN_GOLDEN=1 uv run pytest tests/test_s4_golden.py``. With the switch set the
file is rewritten and the test fails on purpose; without it any difference — or a missing
golden — fails.
"""

from __future__ import annotations

import dataclasses
import json
import os
import socket
import tempfile
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, get_args

import httpx
import pytest

import bughunter.campaign.engine as engine_mod
from _campaign_fakes import FakeVertical, World, world
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CAP,
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_LOCKED,
    EXIT_NEEDS_HUMAN,
    EXIT_USAGE,
    CampaignConfig,
    CampaignMeta,
    CampaignState,
    CampaignStore,
    Checkpoint,
    Gate,
    WorkItem,
    decide,
    open_checkpoint,
)
from bughunter.security import RateLimiter, ScopeGuard, load_scope
from bughunter.security.policy import DEFAULT_MAX_CONCURRENCY, DEFAULT_REQUESTS_PER_SECOND
from test_routing_single_card_golden import (
    _RAW_RE,
    CAMPAIGN,
    CARD_YAML,
    STANDALONE,
    Normaliser,
    Rig,
    _dump,
    _install,
    _setup_target,
    model_flags,
)

_GOLDEN = Path(__file__).resolve().parent / "golden" / "s4_state_files.json"
_REGEN_ENV = "BUGHUNTER_REGEN_GOLDEN"
_REAL_BUILD_GUARD = config.build_guard       # captured at import: never a test's patch
LOCK = ".campaign.lock"
# The S4 paths that must NOT exist after any attended command (I76 base, §S4.4.1 rule 7).
WATCHED = (".runner", f"bughunter_{CAMPAIGN}/KILL", f"bughunter_{STANDALONE}/KILL")
HOME = "home"  # HOME / XDG_* / TMPDIR of every test, under its tmp root
MAX_GATES = 8  # bound on the approve/resume loop (a stuck campaign fails, never spins)

# The frozen engine exit codes (PLAN §S1.12) — S4 adds 14..17, never renumbers these.
CODE_TABLE = {"EXIT_DONE": 0, "EXIT_ERROR": 1, "EXIT_USAGE": 2, "EXIT_CHECKPOINT": 10,
              "EXIT_NEEDS_HUMAN": 11, "EXIT_CAP": 12, "EXIT_LOCKED": 13,
              "EXIT_INTERRUPTED": 130}


# --- the rig: the S2-0 one + a scripted LLM mode + the REAL guard --------------------------

@dataclass
class S4Rig(Rig):
    """``mode``: ``idor`` (the S2-0 scripted model), ``never-probe`` (always ``final``: every
    hunt is unprobed), ``down`` (HTTP 503) or ``interrupt`` (Ctrl-C during the LLM call)."""

    mode: str = "idor"
    guards: list[str] = field(default_factory=list)

    def llm(self, request: httpx.Request) -> httpx.Response:
        if self.mode == "idor":
            return super().llm(request)
        self._pending_http.append((str(request.url), request.content))
        if self.mode == "interrupt":
            raise KeyboardInterrupt
        if self.mode == "down":
            return httpx.Response(503, json={"error": "unavailable"})
        assert self.mode == "never-probe", self.mode
        text = json.dumps({"thought": "nothing to probe", "action": {"tool": "final",
                                                                       "args": {}}})
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": text},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        })


def isolate_env(tmp_root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No ``BUGHUNTER_*`` variable of the caller's shell leaks in (S4-1 adds new ones, e.g.
    ``BUGHUNTER_KILL_FILE``); cwd, ``HOME``, ``XDG_STATE_HOME``, ``XDG_CACHE_HOME`` and
    ``TMPDIR`` (and ``tempfile``'s cached dir) all point under ``tmp_root``, so a write
    outside the state tree lands where the tree snapshots see it. Returns the home dir."""
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    home = tmp_root / HOME
    (home / "tmp").mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    monkeypatch.setenv("TMPDIR", str(home / "tmp"))
    monkeypatch.setattr(tempfile, "tempdir", str(home / "tmp"))
    monkeypatch.chdir(tmp_root)  # load_dotenv() reads ./.env: never the checkout's
    return home


def install_s4(tmp_root: Path, monkeypatch: pytest.MonkeyPatch,
               rig: S4Rig) -> tuple[Path, list[str]]:
    """Hermetic env under ``tmp_root``; returns ``(state_root, card_flags)``."""
    state_root = tmp_root / "state"
    tmp_root.mkdir(parents=True, exist_ok=True)
    isolate_env(tmp_root, monkeypatch)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state_root))
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "t/1.0")
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")  # the real limiter never throttles here
    _install(monkeypatch, rig)

    def guard(scope: Any, target: str, **kw: Any) -> ScopeGuard:
        rig.bump("build_guard")
        rig.guards.append(target)
        return _REAL_BUILD_GUARD(scope, target, **kw)  # a future keyword is forwarded

    monkeypatch.setattr(config, "build_guard", guard)
    card = tmp_root / "cards" / "golden.yaml"
    card.parent.mkdir(parents=True, exist_ok=True)
    card.write_text(CARD_YAML, encoding="utf-8")
    _setup_target(CAMPAIGN, [CAMPAIGN, f"*.{CAMPAIGN}"])
    _setup_target(STANDALONE, [STANDALONE])
    return state_root, model_flags(card)


# --- recording -----------------------------------------------------------------------------

Tree = dict[str, tuple[str, bytes | str | None]]


def tree(root: Path) -> Tree:
    """Every entry under ``root`` (links never followed): kind + bytes / link target."""
    out: Tree = {}
    if not root.exists():
        return out
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [*dirnames, *filenames]:
            full = Path(dirpath, name)
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                out[rel] = ("link", os.readlink(full))
            elif full.is_dir():
                out[rel] = ("dir", None)
            else:
                out[rel] = ("file", full.read_bytes())
    return out


def changed(before: Tree, after: Tree) -> set[str]:
    return {k for k in set(before) | set(after) if before.get(k) != after.get(k)}


@dataclass
class Step:
    argv: list[str]
    exit: int
    before: Tree
    after: Tree
    llm_calls: int
    target_requests: int
    recon_argvs: int
    outside: set[str] = field(default_factory=set)  # changed under tmp root, not state/


@dataclass
class Scenario:
    name: str
    tmp_root: Path
    state_root: Path
    card_flags: list[str]
    rig: S4Rig
    steps: list[Step] = field(default_factory=list)


class Driver:
    def __init__(self, sc: Scenario, capsys: pytest.CaptureFixture[str]) -> None:
        self.sc, self._capsys = sc, capsys

    def __call__(self, argv: list[str], *, llm: bool = False,
                 holding: AbstractContextManager[Any] | None = None) -> Step:
        rig, sc = self.sc.rig, self.sc
        full = [*sc.card_flags, *argv] if llm else list(argv)
        with holding or nullcontext():  # held (and its diagnostic written) BEFORE `before`
            before = tree(sc.state_root)
            around = outside_state(sc)
            n_calls, n_target = len(rig.calls), len(rig.target_requests)
            n_recon = len(rig.crawled)
            rig.built.clear()
            code = cli.main(full)
            after = tree(sc.state_root)
            moved = changed(around, outside_state(sc))
        self._capsys.readouterr()
        step = Step(full, code, before, after, len(rig.calls) - n_calls,
                    len(rig.target_requests) - n_target, len(rig.crawled) - n_recon, moved)
        sc.steps.append(step)
        return step


def outside_state(sc: Scenario) -> Tree:
    """Everything under the tmp root but the state tree: cwd, cards, home, XDG, TMPDIR."""
    state = sc.state_root.relative_to(sc.tmp_root).as_posix()
    return {k: v for k, v in tree(sc.tmp_root).items()
            if k != state and not k.startswith(f"{state}/")}


def _store() -> CampaignStore:
    return CampaignStore(config.target_dir(CAMPAIGN))


def _meta() -> CampaignMeta:
    meta = _store().load_meta()
    assert meta is not None
    return meta


def _pending() -> Checkpoint:
    ck = _store().pending_checkpoint(_meta().id)
    assert ck is not None
    return ck


def _items() -> list[WorkItem]:
    return _store().items(_meta().id)


def _complete(run: Driver) -> None:
    """run → (review, approve --all, resume)* → status, status --json, review, report."""
    step = run(["campaign", "run", CAMPAIGN], llm=True)
    for _ in range(MAX_GATES):
        if step.exit != EXIT_CHECKPOINT:
            break
        run(["campaign", "review", CAMPAIGN])
        run(["campaign", "approve", CAMPAIGN, _pending().id, "--all"])
        step = run(["campaign", "resume", CAMPAIGN], llm=True)
    run(["campaign", "status", CAMPAIGN])
    run(["campaign", "status", CAMPAIGN, "--json"])
    run(["campaign", "review", CAMPAIGN])
    run(["campaign", "report", CAMPAIGN])


def _standalone(run: Driver) -> None:
    run(["recon", STANDALONE])
    for cmd in ("surface", "hunt", "validate"):
        run([cmd, STANDALONE], llm=True)


def _pending_rerun(run: Driver) -> None:
    """A pending gate: resume again (engine writes nothing), reject it, resume."""
    run(["campaign", "run", CAMPAIGN], llm=True)
    run(["campaign", "resume", CAMPAIGN], llm=True)
    run(["campaign", "reject", CAMPAIGN, _pending().id])
    run(["campaign", "resume", CAMPAIGN], llm=True)


def _usage(run: Driver) -> None:
    run(["campaign", "run", CAMPAIGN], llm=True)
    run(["campaign", "resume", CAMPAIGN, "--max-attempts", "3"], llm=True)


def _locked(run: Driver) -> None:
    run(["campaign", "run", CAMPAIGN], llm=True)
    run(["campaign", "resume", CAMPAIGN], llm=True, holding=_store().lock())


def _needs_human(run: Driver) -> None:
    run.sc.rig.mode = "never-probe"
    run(["campaign", "run", CAMPAIGN, "--gates", "none", "--max-attempts", "1"], llm=True)
    waiting = sorted(i.id for i in _items() if i.status == "needs_human")
    assert len(waiting) >= 2, waiting
    run(["campaign", "requeue", CAMPAIGN, waiting[0]])
    run(["campaign", "discard", CAMPAIGN, waiting[1]])


def _cap(run: Driver) -> None:
    run(["campaign", "run", CAMPAIGN, "--gates", "none", "--max-iterations", "1"], llm=True)


def _error(run: Driver) -> None:
    run.sc.rig.mode = "down"
    run(["campaign", "run", CAMPAIGN, "--gates", "none", "--no-surface"], llm=True)


def _interrupted(run: Driver) -> None:
    run.sc.rig.mode = "interrupt"
    run(["campaign", "run", CAMPAIGN, "--gates", "none"], llm=True)


SCENARIOS: dict[str, Callable[[Driver], None]] = {
    "complete": _complete, "standalone": _standalone, "pending_rerun": _pending_rerun,
    "usage": _usage, "locked": _locked, "needs_human": _needs_human, "cap": _cap,
    "error": _error, "interrupted": _interrupted,
}


def record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
           capsys: pytest.CaptureFixture[str]) -> dict[str, Scenario]:
    out: dict[str, Scenario] = {}
    for name, script in SCENARIOS.items():
        with monkeypatch.context() as m:
            rig = S4Rig()
            root = tmp_path / name
            state_root, flags = install_s4(root, m, rig)
            sc = Scenario(name, root, state_root, flags, rig)
            capsys.readouterr()
            script(Driver(sc, capsys))
            out[name] = sc
    return out


def _state_of(t: Tree) -> dict[str, Any]:
    raw = t.get(f"bughunter_{CAMPAIGN}/campaign.json")
    if raw is None or not isinstance(raw[1], bytes):
        return {}
    meta = json.loads(raw[1])
    return {"state": meta["state"], "last_exit": meta.get("last_exit"),
            "iterations": meta["iterations"]}


def snapshot(rec: dict[str, Scenario]) -> dict[str, Any]:
    """The comparable, normalised view (what the golden stores)."""
    scenarios: dict[str, Any] = {}
    for name, sc in rec.items():
        norm = Normaliser(sc.tmp_root, sc.state_root, [])
        n = len(sc.card_flags)

        def one(s: Step, norm: Normaliser = norm, n: int = n, sc: Scenario = sc
                ) -> dict[str, Any]:
            head = ["<CARD_FLAGS>"] if s.argv[:n] == sc.card_flags else []
            rest = s.argv[n:] if head else s.argv
            return {
                "argv": [*head, *(norm.text(a) for a in rest)],
                "exit": s.exit,
                "campaign": _state_of(s.after),
                # raw evidence names carry a clock: one ``<raw>`` per file (a multiset)
                "entries": sorted(norm.text(_RAW_RE.sub(r"\1<raw>", k))
                                  + ("/" if s.after[k][0] == "dir" else "")
                                  for k in sorted(s.after)),
                "absent": [p for p in WATCHED if p not in s.after],
            }

        scenarios[name] = [one(s) for s in sc.steps]
    return {"watched": list(WATCHED), "scenarios": scenarios}


def compare_with_golden(snap: dict[str, Any]) -> None:
    assert _GOLDEN.exists(), f"missing golden {_GOLDEN}; record it with {_REGEN_ENV}=1"
    expected = json.loads(_GOLDEN.read_text(encoding="utf-8"))
    assert snap.get("watched") == expected.get("watched")
    got, want = snap.get("scenarios", {}), expected.get("scenarios", {})
    assert sorted(got) == sorted(want)
    for name in sorted(want):
        assert [s["argv"] for s in got[name]] == [s["argv"] for s in want[name]], name
        for i, (g, w) in enumerate(zip(got[name], want[name], strict=True)):
            for key in sorted(set(g) | set(w)):
                assert g.get(key) == w.get(key), (
                    f"{name}[{i}] {' '.join(w['argv'])}: {key} drifted from {_GOLDEN.name}")
    assert snap == {k: v for k, v in expected.items() if not k.startswith("_")}


# --- fixtures ------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in the S4-0 golden")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def recording(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
              capsys: pytest.CaptureFixture[str]) -> Iterator[dict[str, Scenario]]:
    yield record(tmp_path, monkeypatch, capsys)


# --- the golden ----------------------------------------------------------------------------

def test_s4_state_files_match_golden(recording: dict[str, Scenario]) -> None:
    snap = snapshot(recording)
    if os.environ.get(_REGEN_ENV) == "1":
        doc = ("S4-0 pre-S4 golden (tests/test_s4_golden.py), recorded before any S4 code; "
               "PLAN « Incrément S4 » §S4.3 S4-0, I76. Per step: exit, campaign state and "
               "EVERY entry under the state root ('absent' lists the watched S4 paths that do "
               f"not exist). Regenerate only on purpose: {_REGEN_ENV}=1 uv run pytest "
               "tests/test_s4_golden.py")
        _GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        _GOLDEN.write_text(_dump({"_doc": doc, **snap}), encoding="utf-8")
        pytest.fail(f"{_GOLDEN.name} regenerated ({_REGEN_ENV}=1); unset it and re-run")
    compare_with_golden(snap)


def test_recording_is_deterministic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                    capsys: pytest.CaptureFixture[str]) -> None:
    first = snapshot(record(tmp_path / "a", monkeypatch, capsys))
    second = snapshot(record(tmp_path / "b", monkeypatch, capsys))
    assert first == second


def test_missing_golden_fails_instead_of_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(_REGEN_ENV, raising=False)
    monkeypatch.setitem(globals(), "_GOLDEN", tmp_path / "absent.json")
    with pytest.raises(AssertionError, match="missing golden"):
        compare_with_golden({"watched": list(WATCHED), "scenarios": {}})
    assert not (tmp_path / "absent.json").exists()


# --- what was recorded, independent of the golden bytes ------------------------------------

def test_no_s4_path_exists_after_any_attended_command(recording: dict[str, Scenario]) -> None:
    # I76 base: neither state/.runner/ nor state/<t>/KILL, after EVERY step of every scenario.
    for sc in recording.values():
        for s in sc.steps:
            assert not any(p in s.after for p in WATCHED), (sc.name, s.argv)
            assert not (sc.state_root / ".runner").exists()
            # the state root only ever holds target directories
            assert {k for k in s.after if "/" not in k} <= {f"bughunter_{CAMPAIGN}",
                                                         f"bughunter_{STANDALONE}"}, s.argv


def test_no_attended_command_writes_outside_the_state_tree(
    recording: dict[str, Scenario]
) -> None:
    # cwd, HOME, XDG_STATE_HOME, XDG_CACHE_HOME and TMPDIR all live under the tmp root
    for sc in recording.values():
        for s in sc.steps:
            assert s.outside == set(), (sc.name, s.argv, s.outside)
        home = tree(sc.tmp_root / HOME)
        assert home == {"tmp": ("dir", None)}, (sc.name, sorted(home))


# scenario -> (exit code of each step, (state, last_exit) left by the step that ended the
# campaign run: its LAST engine step; 2 and 13 leave the paused campaign untouched)
EXPECTED_CODES: dict[str, tuple[list[int], tuple[str, int] | None]] = {
    "complete": ([10, 0, 0, 10, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0], ("done", 0)),
    "standalone": ([0, 0, 0, 0], None),
    "pending_rerun": ([10, 10, 0, 10], ("paused", 10)),
    "usage": ([10, 2], ("paused", 10)),
    "locked": ([10, 13], ("paused", 10)),
    "needs_human": ([11, 0, 0], ("blocked", 11)),
    "cap": ([12], ("capped", 12)),
    "error": ([1], ("error", 1)),
    "interrupted": ([130], ("paused", 130)),
}


def test_exit_code_table_end_to_end(recording: dict[str, Scenario]) -> None:
    assert {k: getattr(engine_mod, k) for k in CODE_TABLE} == CODE_TABLE
    assert (EXIT_DONE, EXIT_ERROR, EXIT_USAGE, EXIT_CHECKPOINT, EXIT_NEEDS_HUMAN, EXIT_CAP,
            EXIT_LOCKED, EXIT_INTERRUPTED) == (0, 1, 2, 10, 11, 12, 13, 130)
    assert set(get_args(CampaignState)) == {"running", "paused", "blocked", "capped", "error",
                                            "done", "abandoned"}
    assert sorted(recording) == sorted(EXPECTED_CODES)
    seen: set[int] = set()
    for name, (codes, final) in EXPECTED_CODES.items():
        sc = recording[name]
        assert [s.exit for s in sc.steps] == codes, name
        seen |= set(codes)
        engine_steps = [s for s in sc.steps
                        if "campaign" in s.argv and ("run" in s.argv or "resume" in s.argv)]
        if final is None:
            assert not engine_steps
            continue
        meta = _state_of(engine_steps[-1].after)
        assert (meta["state"], meta["last_exit"]) == final, name
    assert seen == set(CODE_TABLE.values())             # every code reached end to end
    assert _state_of(recording["cap"].steps[0].after)["iterations"] == 1


def test_usage_and_locked_write_nothing(recording: dict[str, Scenario]) -> None:
    # exit 2 (frozen config drift): the tree is identical, only the lock diagnostic moves
    usage = recording["usage"].steps[-1]
    assert changed(usage.before, usage.after) <= {f"bughunter_{CAMPAIGN}/{LOCK}"}
    assert set(usage.before) == set(usage.after)
    # exit 13 (lock held elsewhere): byte-for-byte identical, the lock included
    locked = recording["locked"].steps[-1]
    assert locked.after == locked.before
    for s in (usage, locked):
        assert (s.llm_calls, s.target_requests, s.recon_argvs) == (0, 0, 0)


def test_pending_checkpoint_resume_appends_one_card_use_and_nothing_else(
    recording: dict[str, Scenario]
) -> None:
    # §S4.0 A5 (attended behaviour, kept by S4-2): resume with a pending gate appends ONE
    # CardUse before the engine returns 10; the engine itself writes nothing.
    run, again = recording["pending_rerun"].steps[:2]
    assert (run.exit, again.exit) == (EXIT_CHECKPOINT, EXIT_CHECKPOINT)
    cards = f"bughunter_{CAMPAIGN}/campaign_cards.jsonl"
    assert changed(again.before, again.after) == {cards, f"bughunter_{CAMPAIGN}/{LOCK}"}
    old, new = again.before[cards][1], again.after[cards][1]
    assert isinstance(old, bytes) and isinstance(new, bytes) and new.startswith(old)
    appended = new[len(old):].decode("utf-8").splitlines()
    assert len(appended) == 1 and json.loads(appended[0])["event"] == "resume"
    assert (again.llm_calls, again.target_requests, again.recon_argvs) == (0, 0, 0)


def test_real_guard_files_are_only_the_rate_limiter(recording: dict[str, Scenario]) -> None:
    # The real build_guard ran for every networked command; its only file is .ratelimit.
    complete = recording["complete"]
    assert complete.rig.guards and set(complete.rig.guards) == {CAMPAIGN}
    final = complete.steps[-1].after
    assert f"bughunter_{CAMPAIGN}/.ratelimit" in final
    hidden = sorted(k.rsplit("/", 1)[-1] for k in final
                    if k.startswith(f"bughunter_{CAMPAIGN}/")
                    and k.rsplit("/", 1)[-1].startswith("."))
    assert hidden == [LOCK, ".ledger.lock", ".ratelimit"]  # no runner/cap/meter/kill file
    assert not any(word in k for k in final for word in ("reqcap", "meter", "KILL", "runner"))


# --- engine level: gates (§S4.0 A1–A4), pending without writes, Ctrl-C ----------------------

def _dispatchable(items: list[WorkItem]) -> list[WorkItem]:
    """Items the engine's select() would pick (FakeVertical is non-mutating)."""
    return [i for i in items
            if (i.approved_by is not None and i.status in ("to_recon", "to_hunt"))
            or i.status == "to_validate"]


@dataclass
class _Opened:
    gate: Gate
    items: list[WorkItem]
    hunts: int


def _spy_gates(monkeypatch: pytest.MonkeyPatch, w: World, v: FakeVertical) -> list[_Opened]:
    opened: list[_Opened] = []
    # the very function engine.gate() calls (re-exported by bughunter.campaign)
    assert vars(engine_mod)["open_checkpoint"] is open_checkpoint

    def spy(store: CampaignStore, meta: CampaignMeta, gate: Gate,
            item_ids: list[str]) -> Checkpoint:
        opened.append(_Opened(gate, store.items(meta.id), len(v.hunt_calls)))
        return open_checkpoint(store, meta, gate, item_ids)

    monkeypatch.setattr(engine_mod, "open_checkpoint", spy)
    return opened


def _approve_all(w: World) -> None:
    meta = w.meta()
    ck = w.store.pending_checkpoint(meta.id)
    assert ck is not None
    with w.store.lock():
        decide(w.store, meta, ck.id, approve="all")


def _gated_world(tmp_path: Path) -> tuple[World, FakeVertical]:
    v = FakeVertical("idor", paths=("/a", "/b"),
                     hunts={"/a": ["positive"], "/b": ["negative"]})
    w = world(tmp_path, [v], config=CampaignConfig(surface=False),
              found={"shop.example": ["https://app.shop.example/x"]})
    return w, v


def test_gates_open_only_when_idle_serialised_one_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, v = _gated_world(tmp_path)
    opened = _spy_gates(monkeypatch, w, v)
    results = []
    for _ in range(MAX_GATES):
        res = w.run()
        meta = w.meta()
        results.append((res.exit_code, res.state, meta.state, meta.last_exit))
        if res.exit_code != EXIT_CHECKPOINT:
            break
        # A4: at most ONE pending checkpoint per campaign
        assert sum(c.state == "pending" for c in w.store.checkpoints(meta.id)) == 1
        _approve_all(w)
    # A3: a gate stops the WHOLE run (exit 10, paused, last_exit 10)
    assert results == [(10, "paused", "paused", 10)] * 3 + [(0, "done", "done", 0)]
    # A2: serialised in this order, after_recon first although unapproved to_hunt waited
    assert [o.gate for o in opened] == ["after_recon", "before_hunt", "before_report"]
    first = opened[0]
    assert any(i.status == "to_hunt" and i.approved_by is None for i in first.items)
    # A1: when ANY gate opened, nothing approved was dispatchable…
    for o in opened:
        assert _dispatchable(o.items) == [], o.gate
    # …so before_report waited for /b's last attempt although /a was confirmed long before
    report = opened[2]
    assert report.hunts == len(v.hunt_calls) == 1 + CampaignConfig().max_attempts
    assert [p for p, _ in v.hunt_calls].count("/b") == CampaignConfig().max_attempts


def test_a_pending_checkpoint_makes_the_engine_write_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, v = _gated_world(tmp_path)
    first = w.run()
    assert first.exit_code == EXIT_CHECKPOINT and first.pending_checkpoint is not None
    target = tmp_path / "t"
    before = tree(target)
    calls = (list(w.recon.calls), list(v.hunt_calls), list(v.validate_calls))
    meta = w.meta()
    again = w.run()
    after = tree(target)
    assert (again.exit_code, again.state, again.pending_checkpoint) == (
        EXIT_CHECKPOINT, "paused", first.pending_checkpoint)
    assert changed(before, after) <= {LOCK}             # only the lock diagnostic
    assert set(before) == set(after)
    assert (list(w.recon.calls), list(v.hunt_calls), list(v.validate_calls)) == calls
    assert w.meta() == meta


def test_a_second_pending_checkpoint_is_refused(tmp_path: Path) -> None:
    w, _ = _gated_world(tmp_path)
    assert w.run().exit_code == EXIT_CHECKPOINT
    meta = w.meta()
    other = next(i for i in w.items() if i.status == "to_hunt")
    before = w.store.checkpoints_path.read_bytes()
    with w.store.lock(), pytest.raises(ValueError, match="already pending"):
        open_checkpoint(w.store, meta, "before_hunt", [other.id])
    assert w.store.checkpoints_path.read_bytes() == before


def test_keyboard_interrupt_pauses_with_130_and_leaves_the_item(tmp_path: Path) -> None:
    v = FakeVertical("idor", hunts={"/a": ["crash-after-draft"]})
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, gates=frozenset(),
                                                    skip_recon=True))
    res = w.run()
    meta = w.meta()
    assert (res.exit_code, res.state, meta.state, meta.last_exit) == (
        EXIT_INTERRUPTED, "paused", "paused", 130)
    (item,) = w.items()
    assert (item.status, item.attempts, item.feedback, item.finding_id) == (
        "to_hunt", 0, (), None)
    assert item.approved_by is not None


# --- policy: no time_windows in scope.json -------------------------------------------------

def _frozen(now: float) -> Callable[[], float]:
    return lambda: now


def test_scope_without_time_windows_gives_a_policy_without_any_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    for var in ("BUGHUNTER_HUNTER_USERNAME", "BUGHUNTER_USER_AGENT", "BUGHUNTER_RPS"):
        monkeypatch.delenv(var, raising=False)
    path = config.scope_path(CAMPAIGN)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"assets": [CAMPAIGN, f"*.{CAMPAIGN}"],
                                "exclusions": [f"admin.{CAMPAIGN}"]}), encoding="utf-8")
    scope = load_scope(path)
    policy = config.build_policy(scope)
    assert dataclasses.asdict(policy) == {
        "required_user_agent": "bughunter-research scanner", "required_headers": [],
        "requests_per_second": DEFAULT_REQUESTS_PER_SECOND,
        "max_concurrency": DEFAULT_MAX_CONCURRENCY, "forbidden_categories": [],
        "time_windows": [], "url_exclusions": [], "host_exclusions": [f"admin.{CAMPAIGN}"],
    }
    before = tree(state)
    guard = config.build_guard(scope, CAMPAIGN)
    assert tree(state) == before                         # building the guard writes nothing
    assert guard.policy.time_windows == [] and guard.policy.forbidden_categories == []
    # any hour of the day (injected clock) is inside the absent window
    base = 1_700_000_000.0
    for hour in range(0, 48):
        clocked = ScopeGuard(scope.assets, policy, clock=_frozen(base + hour * 1800.0),
                             limiter=RateLimiter(max_events=10**6, window_s=1.0))
        decision = clocked.check_url(f"https://{CAMPAIGN}/api/notes/1",
                                     "AUTHENTICATED_TESTING")
        assert (decision.allow, decision.reason) == (True, "ALLOW"), hour
    assert tree(state) == before
