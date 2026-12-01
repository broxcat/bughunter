"""S2.5-1 acceptance — a torn trajectory, then an append, then ``campaign status --tokens``
(PLAN §H.0.1, §H.1; I51 (h)).

The campaign's card uses carry R1 (k complete records + a torn fragment: its writer was
killed mid-append) and R2. A ``TrajectoryLogger(run_id=R2)`` appends: the logger repairs the
tail under its lock first, so ``main(["campaign", "status", t, "--tokens", "--json"])`` reports
``tokens_malformed == 0`` and totals = the k records of R1 + the record(s) of R2; the text
output has no "malformed" line. Also the long-session case: R2's logger appends, R1's writer
tears the tail again, the SAME R2 session appends again.

Hermetic: the real ``cli.main`` on a campaign written with the real ``CampaignStore`` (no
model, no provider, no HTTP), socket blocker, placeholder ``*.example`` target, ``*.invalid``
URLs, no payload.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from bughunter import cli, config
from bughunter.campaign import (
    EXIT_DONE,
    CampaignConfig,
    CampaignStore,
    CardUse,
    new_campaign,
)
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger
from bughunter.llm.routing import ROUTABLE_PHASES

TARGET = "notes.example"
R1, R2 = "run-r1", "run-r2"
CARD_1, CARD_2 = "sf-card", "hn-card"
K = 3


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a torn-trajectory tokens test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def traj(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A campaign whose card use maps CARD_1 -> R1 (surface) and CARD_2 -> R2 (hunt,
    validate); returns its trajectory path (nothing logged yet)."""
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    store = CampaignStore(config.target_dir(TARGET))
    routing = dict(zip(ROUTABLE_PHASES, (CARD_1, CARD_2, CARD_2), strict=True))
    with store.lock():
        meta = new_campaign(store, TARGET, CampaignConfig(), card_id=CARD_1, routing=routing)
        store.append_card_use(CardUse(
            campaign_id=meta.id, ts="", event="run", iteration=0,
            routing=tuple(routing.items()), run_ids=((CARD_1, R1), (CARD_2, R2))))
    return config.trajectories_path(TARGET)


def _log(log: TrajectoryLogger, prompt: int, completion: int) -> None:
    log.log_step(agent="hunter", action=Action("http_get", {"url": "https://t.invalid/"}),
                 observation_summary="200", observation_raw_ref="", result="",
                 tokens=TokenUsage(prompt, completion), latency_ms=1, outcome="observed")


def _tear(path: Path, step: int) -> None:
    """R1's writer killed mid-append: a cut record of R1, no newline."""
    line = json.dumps({"run_id": R1, "step": step, "model_id": CARD_1,
                       "tokens": {"prompt": 900, "completion": 900}}).encode()
    with path.open("ab") as fh:
        fh.write(line[: len(line) // 2])


def _status(capsys: pytest.CaptureFixture[str], *extra: str) -> str:
    code = cli.main(["campaign", "status", TARGET, "--tokens", *extra])
    cap = capsys.readouterr()
    assert (code, cap.err) == (EXIT_DONE, ""), cap.err
    return cap.out


def _assert_counted(capsys: pytest.CaptureFixture[str], r2: tuple[int, int, int]) -> None:
    r1 = {"prompt": 10 * K, "completion": K, "steps": K}           # the k complete records
    want = {CARD_1: r1, CARD_2: dict(zip(("prompt", "completion", "steps"), r2, strict=True))}
    payload = json.loads(_status(capsys, "--json"))
    assert payload["tokens_malformed"] == 0
    assert payload["tokens"] == want
    text = _status(capsys)
    assert "malformed" not in text
    assert [x for x in text.splitlines() if x.startswith("  tokens: ") and "=" in x] == [
        f"  tokens: {cid} prompt={t['prompt']} completion={t['completion']} "
        f"steps={t['steps']}" for cid, t in want.items()]


def test_torn_trajectory_then_append_counts_every_complete_record(
    traj: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with TrajectoryLogger(traj, run_id=R1, model_id=CARD_1) as r1:
        for _ in range(K):
            _log(r1, 10, 1)
    _tear(traj, K)
    with TrajectoryLogger(traj, run_id=R2, model_id=CARD_2) as r2:
        _log(r2, 5, 7)
    _assert_counted(capsys, (5, 7, 1))


def test_long_session_append_after_another_writer_tore_the_tail(
    traj: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with TrajectoryLogger(traj, run_id=R1, model_id=CARD_1) as r1:
        for _ in range(K):
            _log(r1, 10, 1)
    _tear(traj, K)
    with TrajectoryLogger(traj, run_id=R2, model_id=CARD_2) as r2:
        _log(r2, 5, 7)
        _tear(traj, K + 1)                     # torn again while R2's session continues
        _log(r2, 6, 8)
    _assert_counted(capsys, (11, 15, 2))
