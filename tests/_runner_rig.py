"""Hermetic rig of the S4-3 runner tests (supervisor, notifications, CLI).

Everything ``run_runner`` touches outside its state directory is injected: a fake clock
advanced by the fake ``sleep`` (no real sleep), a scripted :class:`FakeSpawner` (no process
is ever started), a spy notifier, a signal "installer" that only records the ``StopFlag``
(tests call ``request_stop``/``request_drain`` themselves). Campaigns are REAL files under a
``tmp_path`` state root, built with the campaign API (the test plays the human). No socket:
every S4-3 module carries an autouse blocker. Target names and URLs are placeholders.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

from _campaign_fakes import SpyGuard
from bughunter.campaign import (
    DEFAULT_GATES,
    CampaignConfig,
    CampaignStore,
    Gate,
    admit_asset,
    decide,
    new_campaign,
    open_checkpoint,
)
from bughunter.config import safe_target_name
from bughunter.runner.config import RunnerConfig, load_runner_config
from bughunter.runner.supervisor import RunnerDeps
from bughunter.runner.views import read_view
from bughunter.security import StopFlag

T0 = 1_700_000_000.0
RUNAWAY_S = 10_000.0     # no S4-3 test sleeps this long: beyond it, the loop ran away


class ForbiddenArgv(BaseException):
    """The runner asked the fake launcher for anything but ``campaign resume <t>
    --unattended`` (a BaseException: the runner cannot swallow it as a launch failure)."""


def assert_resume_argv(argv: Sequence[str]) -> str:
    """Independent of the code's own check: EXACTLY the card flag + card, then
    ``campaign resume <t> --unattended --runner-config <cfg>``; returns ``<t>``."""
    args = list(argv)
    ok = (len(args) == 11 and args[0] == sys.executable and args[1:3] == ["-m", "bughunter"]
          and args[3] in ("--model", "--routing") and not args[4].startswith("-")
          and args[5:7] == ["campaign", "resume"] and not args[7].startswith("-")
          and args[8:10] == ["--unattended", "--runner-config"]
          and not args[10].startswith("-"))
    if not ok:
        raise ForbiddenArgv(repr(args))
    return args[7]


class RunawayLoop(BaseException):
    """Raised by the fake sleep past :data:`RUNAWAY_S` (a BaseException: the runner's
    ``except Exception`` cannot turn a runaway into a plausible exit code)."""
CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")


class FakeClock:
    def __init__(self, now: float = T0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeSleep:
    """Records each slice and advances the clock by it; ``hook(total_slept)`` runs after."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.calls: list[float] = []
        self.total = 0.0
        self.hook: Callable[[float], None] | None = None

    def __call__(self, seconds: float) -> None:
        assert 0 < seconds <= 1.0, seconds        # slices of at most 1 s
        self.calls.append(seconds)
        self.total += seconds
        if self.total > RUNAWAY_S:                # a runaway loop fails fast, never hangs
            raise RunawayLoop(f"slept {self.total:.0f} fake seconds")
        self.clock.now += seconds
        if self.hook is not None:
            self.hook(self.total)


@dataclass
class FakeChild:
    """Exits with ``code`` once the clock reaches ``end`` (``None``: never by itself).
    ``on_signal`` maps a signal to the exit code it causes (absent: ignored, except SIGKILL
    which always ends it with -9)."""

    clock: FakeClock
    target: str
    end: float | None
    code: int
    on_signal: dict[int, int] = field(default_factory=dict)
    pid: int = 4242
    signals: list[int] = field(default_factory=list)
    _forced: int | None = None

    def poll(self) -> int | None:
        if self._forced is not None:
            return self._forced
        if self.end is not None and self.clock.now >= self.end:
            return self.code
        return None

    def signal(self, sig: int) -> None:
        self.signals.append(sig)
        if sig == 9:
            self._forced = -9
        elif sig in self.on_signal and self._forced is None:
            self._forced = self.on_signal[sig]


Script = Callable[[str, int], tuple[float | None, int, dict[int, int]]]


class FakeSpawner:
    """``script(target, nth_launch) -> (duration or None, exit code, {signal: code})``."""

    def __init__(self, clock: FakeClock, script: Script | None = None) -> None:
        self.clock = clock
        self.script: Script = script or (lambda t, n: (0.0, 0, {}))
        self.started: list[tuple[str, list[str], dict[str, str]]] = []
        self.children: list[FakeChild] = []
        self.fail: set[str] = set()

    def start(self, argv: Sequence[str], env: Mapping[str, str]) -> FakeChild:
        target = assert_resume_argv(argv)
        if target in self.fail:
            raise OSError("cannot exec")
        n = sum(1 for t, _, _ in self.started if t == target)
        self.started.append((target, list(argv), dict(env)))
        duration, code, on_signal = self.script(target, n)
        end = None if duration is None else self.clock.now + duration
        child = FakeChild(self.clock, target, end, code, dict(on_signal),
                          pid=1000 + len(self.started))
        self.children.append(child)
        return child

    def launches(self, target: str | None = None) -> int:
        return sum(1 for t, _, _ in self.started if target is None or t == target)


class SpyNotifier:
    def __init__(self) -> None:
        self.payloads: list[dict[str, object]] = []
        self.fail_next = 0
        self.on_send: Callable[[Mapping[str, object]], None] | None = None

    def send(self, payload: Mapping[str, object]) -> None:
        if self.on_send is not None:
            self.on_send(payload)
        if self.fail_next > 0:
            self.fail_next -= 1
            raise ConnectionError("notifier down")
        self.payloads.append(dict(payload))

    def events(self) -> list[object]:
        return [p["event"] for p in self.payloads]


@dataclass
class Rig:
    tmp: Path
    state: Path
    clock: FakeClock
    sleep: FakeSleep
    spawner: FakeSpawner
    notifier: SpyNotifier
    flags: list[StopFlag] = field(default_factory=list)
    views: list[str] = field(default_factory=list)

    def deps(self) -> RunnerDeps:
        def install(stop: StopFlag) -> None:
            self.flags.append(stop)

        def view(target: str) -> Any:
            self.views.append(target)
            return read_view(target)

        return RunnerDeps(clock=self.clock, sleep=self.sleep, spawn=self.spawner,
                          notifier=self.notifier, install_signals=install, read_view=view)

    def config(self, targets: Sequence[str] = ("a.example",), **over: Any) -> RunnerConfig:
        entries = [{"target": t, "alias": f"t{i + 1}", "model": CARD,
                    "requests_per_hour": 1200} for i, t in enumerate(targets)]
        for i, extra in over.pop("target_over", {}).items():
            entries[i].update(extra)
        doc: dict[str, Any] = {"version": 1, "runner_label": "vps-test", "poll_interval_s": 10,
                               "stop_grace_s": 5, "dispatch_reserve": 6, "recon_reserve": 30,
                               "budget": {"tokens_per_24h": 100000, "llm_calls_per_24h": 100},
                               "targets": entries}
        doc.update(over)
        path = self.tmp / "etc" / "runner.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(doc, sort_keys=True), encoding="utf-8")
        return load_runner_config(path)

    def stop_after(self, seconds: float) -> None:
        """Request the stop once ``seconds`` were slept (deterministic tick count)."""

        def hook(total: float) -> None:
            if total >= seconds and self.flags:
                self.flags[-1].request_stop()

        self.sleep.hook = hook

    def runner_dir(self) -> Path:
        return self.state / ".runner"

    def events(self) -> list[dict[str, Any]]:
        path = self.runner_dir() / "events.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()]

    def event_names(self) -> list[str]:
        return [e["event"] for e in self.events()]

    def runner_json(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(
            (self.runner_dir() / "runner.json").read_text(encoding="utf-8"))
        return data


def make_rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
             script: Script | None = None) -> Rig:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "t/1.0")
    monkeypatch.chdir(tmp_path)
    clock = FakeClock()
    return Rig(tmp=tmp_path, state=state, clock=clock, sleep=FakeSleep(clock),
               spawner=FakeSpawner(clock, script), notifier=SpyNotifier())


@dataclass
class Campaign:
    store: CampaignStore
    target: str

    def meta_id(self) -> str:
        meta = self.store.load_meta()
        assert meta is not None
        return meta.id

    def approve_pending(self) -> None:
        """The HUMAN decision (test side only: the runner never does this)."""
        meta = self.store.load_meta()
        assert meta is not None
        ck = self.store.pending_checkpoint(meta.id)
        assert ck is not None
        with self.store.lock():
            decide(self.store, meta, ck.id, approve="all")


def make_campaign(state: Path, target: str, *, gates: frozenset[Gate] = DEFAULT_GATES,
                  pending: bool = False, windows: list[dict[str, str]] | None = None,
                  note_asset: str = "sub") -> Campaign:
    """A human-created campaign for ``target`` (a placeholder host) and its scope.json."""
    tdir = state / f"bughunter_{safe_target_name(target)}"
    tdir.mkdir(parents=True, exist_ok=True)
    doc: dict[str, Any] = {"assets": [target, f"*.{target}"], "exclusions": []}
    if windows is not None:
        doc["time_windows"] = windows
    (tdir / "scope.json").write_text(json.dumps(doc), encoding="utf-8")
    store = CampaignStore(tdir)
    guard = SpyGuard((target, f"*.{target}"), [])
    with store.lock():
        meta = new_campaign(store, target, CampaignConfig(gates=gates, surface=False),
                            card_id="card-x")
        if pending:
            adm = admit_asset(store, guard, meta, f"{note_asset}.{target}", source="recon",
                              approved_by=None)
            assert adm.item is not None
            open_checkpoint(store, meta, "after_recon", [adm.item.id])
    return Campaign(store, target)


def tree(root: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    if not root.exists():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted([*dirnames, *filenames]):
            full = Path(dirpath, name)
            out[full.relative_to(root).as_posix()] = None if full.is_dir() else full.read_bytes()
    return out


def no_popen(monkeypatch: pytest.MonkeyPatch) -> None:
    """Backstop: no real process can start in an S4-3 test (``subprocess.Popen`` raises)."""
    import subprocess

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("a real process was started in an S4-3 test")

    monkeypatch.setattr(subprocess, "Popen", refuse)


def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in an S4-3 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def write_yaml(path: Path, doc: Mapping[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(dict(doc), sort_keys=True), encoding="utf-8")
    return path
