"""Config: the outbound rate limit is configurable via BUGHUNTER_RPS."""

from __future__ import annotations

import pytest

from bughunter import config
from bughunter.security.policy import DEFAULT_REQUESTS_PER_SECOND


def test_rps_defaults_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BUGHUNTER_RPS", raising=False)
    assert config.requests_per_second() == DEFAULT_REQUESTS_PER_SECOND
    assert config.build_policy().requests_per_second == DEFAULT_REQUESTS_PER_SECOND


def test_rps_override_is_honoured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_RPS", "50")
    assert config.requests_per_second() == 50.0
    # the override flows through to the assembled ExecutionPolicy (and thus the guard)
    assert config.build_policy().requests_per_second == 50.0


def test_rps_invalid_or_nonpositive_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad in ("abc", "0", "-3", ""):
        monkeypatch.setenv("BUGHUNTER_RPS", bad)
        assert config.requests_per_second() == DEFAULT_REQUESTS_PER_SECOND
