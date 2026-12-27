"""Hermetic rig of the S4-2 tests (``campaign resume --unattended``, caps, windows).

The REAL ``bughunter.cli.main`` and the REAL ``config.build_guard`` (spied, keywords
forwarded); a scripted model (``test_halt_engine.Brain``: the in-scope ``idor_probe``), a
benign placeholder target on ``httpx.MockTransport``, a fake recon runner; ONE frozen clock
injected into the guard (``scope_guard.time``) and the unattended caps
(``cli._unattended_clock``); signal installation replaced by a recorder (no real signal is
ever installed or sent). No socket: the S4-2 test modules carry an autouse blocker.
"""

from __future__ import annotations

import json
import os
import tempfile
import types
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from bughunter import cli, config
from bughunter.campaign import CampaignMeta, CampaignStore, WorkItem
from bughunter.orchestrator import recon_pipeline
from bughunter.security import HaltSource, ScopeGuard, StopFlag
from bughunter.security import scope_guard as scope_guard_mod
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult
from test_halt_engine import Brain, Target

HOST = "shop.example"
FROZEN = 1_700_000_000.0            # 2023-11-14 22:13:20 UTC
CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")
RESERVE = 6000 + 1024               # smoke card: kv_cache_budget_tokens + max_output_tokens
OPEN_WINDOW = {"start": "22:00", "end": "23:00", "tz": "UTC"}      # open at FROZEN
CLOSED_WINDOW = {"start": "00:00", "end": "00:01", "tz": "UTC"}    # closed at FROZEN
RUN_FLAGS = ["--skip-recon", "--no-surface", "--max-steps", "2", "--max-attempts", "1"]
_REAL_BUILD_GUARD = config.build_guard


class Clock:
    """A frozen clock; ``advance`` moves it (never real time, never a sleep)."""

    def __init__(self, now: float = FROZEN) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeRecon:
    """Every recon tool 'installed'; each run advances the clock by ``seconds``."""

    def __init__(self, clock: Clock, seconds: float = 0.0) -> None:
        self.clock, self.seconds = clock, seconds
        self.runs: list[list[str]] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0, env: Mapping[str, str] | None = None,
            cwd: str | None = None) -> CommandResult:
        self.runs.append(list(argv))
        self.clock.advance(self.seconds)
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


@dataclass
class URig:
    tmp: Path
    state: Path
    tdir: Path
    brain: Brain
    target: Target
    clock: Clock
    recon: FakeRecon
    guards: list[tuple[str, HaltSource | None]] = field(default_factory=list)
    signals: list[StopFlag] = field(default_factory=list)
    restored: list[StopFlag] = field(default_factory=list)

    # --- runner config ---------------------------------------------------------------------
    def config(self, name: str = "runner.yaml", **over: Any) -> Path:
        target = {"target": HOST, "alias": "t1", "model": CARD, "requests_per_hour": 1200}
        target.update(over.pop("target", {}))
        doc: dict[str, Any] = {"version": 1, "runner_label": "test", "dispatch_reserve": 6,
                               "recon_reserve": 30,
                               "budget": {"tokens_per_24h": 10 * RESERVE,
                                          "llm_calls_per_24h": 100},
                               "targets": [target]}
        doc.update(over)
        path = self.tmp / "etc" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(doc, sort_keys=True), encoding="utf-8")
        return path

    # --- commands ---------------------------------------------------------------------------
    def run(self, *extra: str) -> int:
        return cli.main(["--model", CARD, "campaign", "run", HOST, *extra])

    def unattended(self, *extra: str, cfg: Path | None = None) -> int:
        path = cfg if cfg is not None else self.config()
        return cli.main(["--model", CARD, "campaign", "resume", HOST, "--unattended",
                         "--runner-config", str(path), *extra])

    def store(self) -> CampaignStore:
        return CampaignStore(self.tdir)

    def meta(self) -> CampaignMeta:
        meta = self.store().load_meta()
        assert meta is not None
        return meta

    def items(self) -> list[WorkItem]:
        return self.store().items(self.meta().id)

    def approve_pending(self) -> None:
        ck = self.store().pending_checkpoint(self.meta().id)
        assert ck is not None
        assert cli.main(["campaign", "approve", HOST, ck.id, "--all"]) == 0

    def ready_to_hunt(self) -> None:
        """A three-gate campaign whose leads are approved (no recon, no surface)."""
        assert self.run(*RUN_FLAGS) == 10                   # before_hunt pending
        self.approve_pending()

    def ready_to_recon(self) -> None:
        """A three-gate campaign whose next dispatch is the scope asset's recon (the
        attended run is stopped by a target kill before dispatching anything)."""
        assert cli.main(["runner", "kill", "--target", HOST]) == 0
        assert self.run("--no-surface", "--max-steps", "2", "--max-attempts", "1") == 14
        assert cli.main(["runner", "unkill", "--target", HOST]) == 0
        assert self.meta().iterations == 0

    def scope(self, windows: list[Mapping[str, str]] | None) -> None:
        doc: dict[str, Any] = {"assets": [HOST], "exclusions": []}
        if windows is not None:
            doc["time_windows"] = list(windows)
        (self.tdir / "scope.json").write_text(json.dumps(doc), encoding="utf-8")

    def tree(self) -> dict[str, bytes | None]:
        return snapshot(self.state)

    def unattended_guards(self) -> list[HaltSource]:
        return [h for _, h in self.guards if h is not None and h.meter is not None]


def snapshot(root: Path) -> dict[str, bytes | None]:
    out: dict[str, bytes | None] = {}
    if not root.exists():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        for name in [*dirnames, *filenames]:
            full = Path(dirpath, name)
            rel = full.relative_to(root).as_posix()
            out[rel] = None if full.is_dir() else full.read_bytes()
    return out


def changed(before: Mapping[str, bytes | None], after: Mapping[str, bytes | None]) -> set[str]:
    return {k for k in set(before) | set(after) if before.get(k) != after.get(k)}


def make_rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *,
             on_call: Callable[[int], None] | None = None,
             on_request: Callable[[int], None] | None = None,
             recon_seconds: float = 0.0, rps: str = "1000") -> URig:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    home = tmp_path / "home"
    (home / "tmp").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("TMPDIR", str(home / "tmp"))
    monkeypatch.setattr(tempfile, "tempdir", str(home / "tmp"))
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    monkeypatch.setenv("BUGHUNTER_RPS", rps)  # 1000: the frozen-clock limiter never throttles
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "t/1.0")
    monkeypatch.chdir(tmp_path)
    clock = Clock()
    brain, target = Brain(on_call), Target(on_request)
    rig = URig(tmp=tmp_path, state=state, tdir=state / f"bughunter_{HOST}", brain=brain,
               target=target,
               clock=clock, recon=FakeRecon(clock, recon_seconds))
    transport = httpx.MockTransport(target)
    monkeypatch.setattr(cli, "make_provider", lambda card: brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Tokens())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    monkeypatch.setattr(scope_guard_mod, "time", types.SimpleNamespace(time=clock))
    monkeypatch.setattr(cli, "_unattended_clock", clock)
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: rig.recon)
    monkeypatch.setattr(recon_pipeline, "_monotonic", clock)   # recon durations, frozen

    def guard(scope: Any, target_name: str, **kw: Any) -> ScopeGuard:
        built = _REAL_BUILD_GUARD(scope, target_name, **kw)
        rig.guards.append((target_name, kw.get("halts")))
        return built

    monkeypatch.setattr(config, "build_guard", guard)

    def install(stop: StopFlag) -> Callable[[], None]:
        rig.signals.append(stop)
        return lambda: rig.restored.append(stop)

    monkeypatch.setattr(cli, "_install_unattended_signals", install)
    rig.tdir.mkdir(parents=True)
    rig.scope(None)
    (rig.tdir / "accounts.json").write_text(json.dumps({
        "attacker": "alice", "victim": "bob",
        "identities": {"alice": {"X-Test-User": "alice"}, "bob": {"X-Test-User": "bob"}},
        "model_hunt_identities": {"alice": [f"https://{HOST}"], "bob": [f"https://{HOST}"]},
        "id_map": {"/c/{id}": [1, 2]}}), encoding="utf-8")
    return rig


class _Tokens:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def runner_files(state: Path) -> list[str]:
    root = state / ".runner"
    return sorted(p.relative_to(state).as_posix() for p in root.rglob("*")) if root.exists() \
        else []


def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    import socket

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in an S4-2 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield
