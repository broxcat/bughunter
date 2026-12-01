"""S4-1 — disk footprint of the kill-switch (PLAN « Incrément S4 » §S4.4.1 rule 7, I76 (b)–(c)).

(a) is the existing goldens (S1a, I29 ``routing_single_card.json``, S3-0 ``burp_off.json``,
S4-0 ``s4_state_files.json``) passing WITHOUT regeneration. Here:

(b) every attended command of the S4-0 scenarios (``recon``, ``surface``, ``hunt``,
    ``validate``, ``campaign run|resume|status|review|approve|reject|requeue|discard|report``)
    is run with SPIES on every filesystem mutation primitive (``os.mkdir``/``makedirs``/
    ``open``/``replace``/``rename``/``symlink``/``link``/``unlink``/``rmdir``/``truncate``,
    ``io.open``/``builtins.open`` in a write mode): none ever targets ``state/.runner`` or a
    ``KILL`` path — and the kill paths ARE ``lstat``-ed (the check is live in attended mode),
    and nothing exists there afterwards;
(c) ``state/.runner/`` appears only after ``runner kill`` (global), ``state/<t>/KILL`` only
    after ``runner kill --target``; ``runner unkill`` creates nothing.

Hermetic: the S4-0 rig (imported, unchanged) — scripted LLM on ``MockTransport``, benign IDOR
target, fake recon tool, the REAL ``config.build_guard``, sockets refused.
"""

from __future__ import annotations

import builtins
import io
import os
import socket
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from bughunter.cli import main
from test_s4_golden import (
    CAMPAIGN,
    SCENARIOS,
    STANDALONE,
    Driver,
    S4Rig,
    Scenario,
    install_s4,
    tree,
)

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


@dataclass
class Spy:
    """Every mutation attempted on a watched path, and every ``lstat`` of a KILL path."""

    state_root: Path
    touched: list[tuple[str, str]] = field(default_factory=list)
    lstats: list[str] = field(default_factory=list)
    names: set[str] = field(default_factory=set)       # positive control: every mutated name

    def watched(self, path: Any) -> bool:
        try:
            p = Path(os.fsdecode(path)) if not isinstance(path, int) else None
        except TypeError:
            return False
        if p is None:
            return False
        parts = p.parts
        return ".runner" in parts or p.name == "KILL" or p.name.startswith(".KILL")

    def note(self, op: str, path: Any) -> None:
        if not isinstance(path, int):
            self.names.add(Path(os.fsdecode(path)).name)
        if self.watched(path):
            self.touched.append((op, os.fsdecode(path)))


def _mode_writes(mode: str) -> bool:
    return any(c in mode for c in "wax+")


@pytest.fixture
def spy_install() -> Iterator[Any]:
    """``install(m, state_root) -> Spy``: patches the primitives in the MonkeyPatch ``m``."""

    def install(m: pytest.MonkeyPatch, state_root: Path) -> Spy:
        spy = Spy(state_root)

        def wrap_path_op(mod: Any, name: str, n_paths: int = 1) -> None:
            real = getattr(mod, name)

            def fake(*a: Any, **k: Any) -> Any:
                for p in a[:n_paths]:
                    spy.note(name, p)
                return real(*a, **k)

            m.setattr(mod, name, fake)

        for name in ("mkdir", "makedirs", "unlink", "remove", "rmdir", "truncate"):
            wrap_path_op(os, name)
        for name in ("replace", "rename", "symlink", "link"):
            wrap_path_op(os, name, 2)

        real_os_open = os.open

        def os_open(path: Any, flags: int, *a: Any, **k: Any) -> int:
            if flags & _WRITE_FLAGS:
                spy.note("os.open", path)
            return real_os_open(path, flags, *a, **k)

        m.setattr(os, "open", os_open)
        real_open = io.open

        def any_open(file: Any, mode: str = "r", *a: Any, **k: Any) -> Any:
            if _mode_writes(mode):
                spy.note("open", file)
            return real_open(file, mode, *a, **k)

        m.setattr(io, "open", any_open)
        m.setattr(builtins, "open", any_open)
        real_lstat = os.lstat

        def lstat(path: Any, *a: Any, **k: Any) -> os.stat_result:
            if spy.watched(path):
                spy.lstats.append(os.fsdecode(path))
            return real_lstat(path, *a, **k)

        m.setattr(os, "lstat", lstat)
        return spy

    yield install


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in the S4 disk-footprint test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


ATTENDED = {"recon", "surface", "hunt", "validate", "run", "resume", "status", "review",
            "approve", "reject", "requeue", "discard", "report"}
NETWORKED = {"recon", "surface", "hunt", "validate", "run", "resume"}


def _verb(argv: list[str]) -> str:
    rest = [a for a in argv if not a.startswith("-")]
    for a in rest:
        if a in ATTENDED and a != "campaign":
            return a
    return ""


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_attended_commands_only_lstat_the_kill_paths(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], spy_install: Any
) -> None:
    rig = S4Rig()
    root = tmp_path / name
    state_root, flags = install_s4(root, monkeypatch, rig)
    sc = Scenario(name, root, state_root, flags, rig)
    capsys.readouterr()
    with monkeypatch.context() as m:                         # spies off before asserting
        spy = spy_install(m, state_root)
        SCENARIOS[name](Driver(sc, capsys))
    verbs = {_verb(s.argv) for s in sc.steps}
    assert verbs <= ATTENDED and verbs, verbs
    assert spy.touched == [], spy.touched                    # no mkdir/open/... on S4 paths
    # positive control: the spies DID see the commands' ordinary writes
    assert {".campaign.lock", "campaign.json"} & spy.names or "endpoints.jsonl" in spy.names
    for s in sc.steps:
        assert not any(k == ".runner" or k.startswith(".runner/") or k.endswith("/KILL")
                       for k in s.after), s.argv
        assert not any(("reqcap" in k) or ("meter" in k) for k in s.after), s.argv
    assert not (state_root / ".runner").exists()
    if verbs & NETWORKED and any(s.exit == 0 or s.llm_calls or s.target_requests
                                 for s in sc.steps):
        # the attended kill check is LIVE: both kill paths were lstat-ed (read-only)
        kills = {Path(p).relative_to(state_root).as_posix() for p in spy.lstats}
        assert ".runner/KILL" in kills, kills
        assert kills & {f"{CAMPAIGN}/KILL", f"{STANDALONE}/KILL"}, kills
    if any(s.target_requests for s in sc.steps):
        assert ".ratelimit" in spy.names                     # the real guard's own file


def test_runner_kill_global_is_the_only_creator_of_the_runner_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spy_install: Any
) -> None:
    rig = S4Rig()
    state_root, _ = install_s4(tmp_path, monkeypatch, rig)
    before = tree(state_root)
    with monkeypatch.context() as m:
        spy = spy_install(m, state_root)
        assert main(["runner", "unkill"]) == 0
        assert main(["runner", "unkill", "--target", CAMPAIGN]) == 0
        assert spy.touched == [] and tree(state_root) == before   # unkill of nothing
        assert main(["runner", "kill", "--target", CAMPAIGN]) == 0
        after_target = tree(state_root)
        assert set(after_target) - set(before) == {f"{CAMPAIGN}/KILL"}
        assert not (state_root / ".runner").exists()
        assert main(["runner", "kill"]) == 0
        after_global = tree(state_root)
        assert set(after_global) - set(after_target) == {".runner", ".runner/KILL"}
    ops = {op for op, _ in spy.touched}
    assert ops <= {"mkdir", "makedirs", "open", "os.open", "replace", "unlink"}, spy.touched
    assert str(state_root).startswith(str(tmp_path))         # never the checkout's state/
    assert main(["runner", "unkill"]) == 0
    assert main(["runner", "unkill", "--target", CAMPAIGN]) == 0
    remaining = tree(state_root)
    assert set(remaining) - set(before) == {".runner"}      # the empty dir stays (harmless)
