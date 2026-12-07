"""Benchmark metrics scoring: solve-rate, steps, FALSE-POSITIVE rate, cost, overflow."""

from __future__ import annotations

from bughunter.eval.metrics import BenchReport, ChallengeResult, score_run


def _r(cid: str, **kw: object) -> ChallengeResult:
    return ChallengeResult(challenge_id=cid, **kw)  # type: ignore[arg-type]


def test_solve_rate_is_over_attempted_not_total() -> None:
    results = [
        _r("a", verified_solved=True, claimed_solved=True, steps=4),
        _r("b", verified_solved=False),
        _r("c", skipped=True, skip_reason="no container"),  # excluded from the denominator
    ]
    m = score_run(results)
    assert m.total == 3 and m.skipped == 1 and m.attempted == 2
    assert m.solved == 1
    assert m.solve_rate == 0.5  # 1 / 2 attempted, NOT 1 / 3 total


def test_false_positive_is_claimed_but_not_verified() -> None:
    results = [
        _r("a", claimed_solved=True, verified_solved=True),   # true positive
        _r("b", claimed_solved=True, verified_solved=False),  # FALSE positive
        _r("c", claimed_solved=False, verified_solved=False), # honest miss (not a claim)
    ]
    m = score_run(results)
    assert m.claims == 2
    assert m.false_positives == 1
    assert m.false_positive_rate == 0.5  # 1 wrong claim / 2 claims
    assert results[1].false_positive is True
    assert results[2].false_positive is False


def test_mean_steps_only_counts_solved() -> None:
    results = [
        _r("a", verified_solved=True, steps=3),
        _r("b", verified_solved=True, steps=5),
        _r("c", verified_solved=False, steps=99),  # unsolved steps ignored
    ]
    assert score_run(results).mean_steps_to_solution == 4.0


def test_cost_and_overflow_over_attempted() -> None:
    results = [
        _r("a", prompt_tokens=100, completion_tokens=20, wall_clock_s=1.5, context_overflow=True),
        _r("b", prompt_tokens=50, completion_tokens=10, wall_clock_s=0.5),
        _r("c", skipped=True, prompt_tokens=999, wall_clock_s=999),  # skipped: not counted
    ]
    m = score_run(results)
    assert m.prompt_tokens == 150 and m.completion_tokens == 30 and m.total_tokens == 180
    assert m.wall_clock_s == 2.0
    assert m.context_overflows == 1 and m.context_overflow_rate == 0.5


def test_empty_and_all_skipped_are_safe() -> None:
    assert score_run([]).solve_rate == 0.0
    assert score_run([]).mean_steps_to_solution is None
    allskip = score_run([_r("a", skipped=True), _r("b", skipped=True)])
    assert allskip.attempted == 0
    assert allskip.solve_rate == 0.0 and allskip.false_positive_rate == 0.0
    assert allskip.context_overflow_rate == 0.0  # no ZeroDivisionError


def test_report_render_and_as_dict() -> None:
    results = [
        _r("a", claimed_solved=True, verified_solved=True, steps=2, prompt_tokens=10),
        _r("b", claimed_solved=True, verified_solved=False),
        _r("c", skipped=True, skip_reason="docker not installed"),
    ]
    report = BenchReport(suite="xbow", model_id="or-claude-opus", results=results,
                         metrics=score_run(results))
    text = report.render()
    assert "benchmark: xbow" in text and "or-claude-opus" in text
    assert "solve-rate: 50.0%" in text
    assert "false-positive rate: 50.0%" in text
    assert "skipped: c" in text
    d = report.metrics.as_dict() if report.metrics else {}
    assert d["solve_rate"] == 0.5 and d["false_positive_rate"] == 0.5 and d["attempted"] == 2
