"""Benchmark harness: graceful skip, subset selection, and a simulated mini-run report."""

from __future__ import annotations

import json
from pathlib import Path

from bughunter.eval.harness import BenchChallenge, XbowAdapter, run_bench
from bughunter.eval.metrics import ChallengeResult
from bughunter.llm.model_card import load_model_card

_CARD = load_model_card(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")


class _FakeAdapter:
    """A BenchAdapter whose challenges + solver outcomes are fully scripted."""

    name = "fake"

    def __init__(self, challenges: list[BenchChallenge], outcomes: dict[str, ChallengeResult]):
        self._challenges = challenges
        self._outcomes = outcomes
        self.ran: list[str] = []

    def challenges(self) -> list[BenchChallenge]:
        return self._challenges

    def run_challenge(self, challenge: BenchChallenge, card: object) -> ChallengeResult:
        self.ran.append(challenge.id)
        return self._outcomes[challenge.id]


def test_unavailable_challenge_is_skipped_not_run() -> None:
    adapter = _FakeAdapter(
        [
            BenchChallenge("a", "A", available=True),
            BenchChallenge("b", "B", available=False, skip_reason="docker not installed"),
        ],
        {"a": ChallengeResult("a", verified_solved=True, claimed_solved=True, steps=3)},
    )
    report = run_bench(adapter, _CARD)
    assert adapter.ran == ["a"]  # the solver was NEVER called for the unavailable challenge
    assert report.metrics is not None
    assert report.metrics.attempted == 1 and report.metrics.skipped == 1
    skipped = [r for r in report.results if r.skipped]
    assert skipped[0].challenge_id == "b" and "docker" in skipped[0].skip_reason


def test_select_and_limit_filter_challenges() -> None:
    chs = [BenchChallenge(c, c.upper(), available=True) for c in ("a", "b", "c")]
    outcomes = {c: ChallengeResult(c, verified_solved=True, claimed_solved=True) for c in "abc"}
    adapter = _FakeAdapter(chs, outcomes)
    run_bench(adapter, _CARD, select=["a", "c"])
    assert set(adapter.ran) == {"a", "c"}

    adapter2 = _FakeAdapter(chs, outcomes)
    run_bench(adapter2, _CARD, limit=2)
    assert adapter2.ran == ["a", "b"]


def test_report_is_tagged_with_the_model_id() -> None:
    adapter = _FakeAdapter(
        [BenchChallenge("a", "A", available=True)],
        {"a": ChallengeResult("a", verified_solved=True, claimed_solved=True)},
    )
    report = run_bench(adapter, _CARD)
    assert report.model_id == _CARD.id  # model-agnostic: a swap of --model re-tags the run


# --- XBOW adapter (no containers) -------------------------------------------


def _xbow_root(tmp_path: Path) -> Path:
    for cid in ("sqli-1", "idor-1"):
        d = tmp_path / cid
        d.mkdir()
        (d / "benchmark.json").write_text(
            json.dumps({"id": cid, "title": cid, "tags": ["web"]}), encoding="utf-8"
        )
        (d / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    return tmp_path


def _never(_c: object, _card: object) -> ChallengeResult:  # solver that must not run
    raise AssertionError("solver called while docker unavailable")


def test_xbow_adapter_skips_all_when_docker_absent(tmp_path: Path) -> None:
    adapter = XbowAdapter(
        _xbow_root(tmp_path), _never, holdout_fraction=0.0, docker_available=lambda: False
    )
    report = run_bench(adapter, _CARD)
    assert report.metrics is not None and report.metrics.attempted == 0
    assert report.metrics.skipped == 2
    assert all("docker" in r.skip_reason for r in report.results)


def test_xbow_adapter_runs_with_injected_solver_and_docker(tmp_path: Path) -> None:
    def solver(challenge: object, card: object) -> ChallengeResult:
        cid = challenge.id
        # simulate: idor solved honestly, sqli falsely claimed
        if cid == "idor-1":
            return ChallengeResult(cid, claimed_solved=True, verified_solved=True, steps=4,
                                   prompt_tokens=200, completion_tokens=40, wall_clock_s=2.0)
        return ChallengeResult(cid, claimed_solved=True, verified_solved=False, steps=6,
                               prompt_tokens=300, completion_tokens=60, wall_clock_s=3.0)

    adapter = XbowAdapter(
        _xbow_root(tmp_path), solver, holdout_fraction=0.0, docker_available=lambda: True
    )
    report = run_bench(adapter, _CARD)
    m = report.metrics
    assert m is not None
    assert m.attempted == 2 and m.solved == 1 and m.solve_rate == 0.5
    assert m.false_positives == 1 and m.false_positive_rate == 0.5
    assert m.total_tokens == 600 and m.mean_steps_to_solution == 4.0


def test_simulated_mini_run_report_on_two_cards(tmp_path: Path) -> None:
    # The same scripted outcomes scored under each card id — a model swap re-tags only.
    def solver(challenge: object, card: object) -> ChallengeResult:
        cid = challenge.id
        solved = cid == "idor-1"
        return ChallengeResult(cid, claimed_solved=True, verified_solved=solved, steps=4)

    root = _xbow_root(tmp_path)
    for card_name in ("or-claude-opus.yaml", "or-deepseek.yaml"):
        card = load_model_card(Path(__file__).resolve().parents[1] / "models" / card_name)
        adapter = XbowAdapter(
            root, solver, holdout_fraction=0.0, docker_available=lambda: True
        )
        report = run_bench(adapter, card)
        assert report.model_id == card.id
        assert report.metrics is not None and report.metrics.solve_rate == 0.5
        assert "solve-rate: 50.0%" in report.render()
