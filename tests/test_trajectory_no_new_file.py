"""S2.5-1 — a trajectory append creates no new file in the state tree (PLAN §H.1, §H.5; I52(a)).

The append lock is ``flock`` on the trajectory file ITSELF: no ``.lock`` file, no tmp file,
no backup. In the real layout ``state/<t>/trajectories.jsonl``, the sorted set of paths under
``state/`` is identical before and after a logger append, whether the tail was clean or torn
(the repair truncates in place), and in the I51 (h) acceptance scenario (a campaign with card
uses carrying R1 and R2, R1 torn, then R2's append). The goldens (I29, S3-0) pin this too.

Hermetic: real ``TrajectoryLogger`` and ``CampaignStore`` under ``tmp_path`` (no model, no
HTTP), socket blocker, placeholder ``*.example`` target, ``*.invalid`` URL, no payload.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from bughunter import config
from bughunter.campaign import CampaignConfig, CampaignStore, CardUse, new_campaign
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger, TrajectoryStep
from bughunter.llm.routing import ROUTABLE_PHASES
from bughunter.memory import durable

TARGET = "notes.example"
_TORN = b'{"run_id":"r1","step":9,"tokens":{"pro'


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a trajectory logger test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(root))
    return root


def _tree(root: Path) -> list[Path]:
    return sorted(root.rglob("*"))


def _log(path: Path, run_id: str, model_id: str, n: int = 1) -> None:
    with TrajectoryLogger(path, run_id=run_id, model_id=model_id) as log:
        for _ in range(n):
            log.log_step(agent="hunter",
                         action=Action("http_get", {"url": "https://t.invalid/"}),
                         observation_summary="200", observation_raw_ref="", result="",
                         tokens=TokenUsage(3, 1), latency_ms=1, outcome="observed")


def _seed(path: Path, run_id: str, model_id: str, n: int) -> None:
    """Earlier complete records written WITHOUT a logger (another process, a previous
    version): the "before" snapshot then holds nothing a logger append could have created."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [TrajectoryStep(
        run_id=run_id, step=i, ts="2026-01-01T00:00:00Z", agent="hunter", model_id=model_id,
        state_slice_ref="", action=Action("http_get", {"url": "https://t.invalid/"}),
        observation_summary="200", observation_raw_ref="", result="",
        tokens=TokenUsage(3, 1), latency_ms=1, outcome="observed").validated().to_json_line()
        for i in range(n)]
    path.write_bytes("".join(f"{line}\n" for line in lines).encode("utf-8"))


def _tear(path: Path) -> None:
    with path.open("ab") as fh:
        fh.write(_TORN)


@pytest.mark.parametrize("tail", ["clean", "torn"])
def test_an_append_creates_no_file_in_the_state_tree(state: Path, tail: str) -> None:
    traj = config.trajectories_path(TARGET)
    assert traj == state / f"bughunter_{TARGET}" / "trajectories.jsonl"
    _seed(traj, "r1", "card-a", n=2)
    if tail == "torn":
        _tear(traj)
    before = _tree(state)
    _log(traj, "r2", "card-b")
    assert _tree(state) == before
    assert len(durable.read_jsonl(traj)) == 3 and _TORN not in traj.read_bytes()


def test_the_first_append_adds_only_the_trajectory_file(state: Path) -> None:
    traj = config.trajectories_path(TARGET)
    traj.parent.mkdir(parents=True)
    before = _tree(state)
    _log(traj, "r1", "card-a")
    assert _tree(state) == sorted([*before, traj])


@pytest.mark.parametrize("tail", ["clean", "torn"])
def test_the_acceptance_r2_append_creates_no_file(state: Path, tail: str) -> None:
    store = CampaignStore(config.target_dir(TARGET))
    routing = dict(zip(ROUTABLE_PHASES, ("sf-card", "hn-card", "hn-card"), strict=True))
    with store.lock():
        meta = new_campaign(store, TARGET, CampaignConfig(), card_id="sf-card",
                            routing=routing)
        store.append_card_use(CardUse(
            campaign_id=meta.id, ts="", event="run", iteration=0,
            routing=tuple(routing.items()), run_ids=(("sf-card", "R1"), ("hn-card", "R2"))))
    traj = config.trajectories_path(TARGET)
    _seed(traj, "R1", "sf-card", n=3)
    if tail == "torn":
        _tear(traj)
    before = _tree(state)
    _log(traj, "R2", "hn-card")
    assert _tree(state) == before
    data = traj.read_bytes()
    assert all(isinstance(json.loads(x), dict) for x in data.splitlines())
    assert [r["run_id"] for r in durable.read_jsonl(traj)] == ["R1"] * 3 + ["R2"]
