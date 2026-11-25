"""Execution policy — rps / concurrency / categories / identity / exclusions.

Ported (rewritten) from ../bughunter-web/src/lib/programExecutionPolicy.ts.
Carries the deterministic rules the scope guard enforces; no network, no model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, get_args

TestCategory = Literal[
    "PASSIVE_RECON",
    "DNS_LOOKUP",
    "PORT_SCAN",
    "ACTIVE_SCANNING",
    "CRAWLING",
    "FUZZING",
    "BRUTE_FORCE",
    "DENIAL_OF_SERVICE",
    "AUTHENTICATED_TESTING",
    "BROWSER",
]

TEST_CATEGORIES: tuple[str, ...] = get_args(TestCategory)

# Inherited defaults from the web policy (LEGACY_LIMITS).
DEFAULT_REQUESTS_PER_SECOND = 5.0
DEFAULT_MAX_CONCURRENCY = 2

# Used when neither the program nor the environment sets an identifying UA.
FALLBACK_USER_AGENT = "bughunter-research scanner"


@dataclass(frozen=True)
class TimeWindow:
    """An authorised time-of-day window (local to ``tz``), inclusive of start."""

    start_hhmm: str  # "HH:MM"
    end_hhmm: str  # "HH:MM"
    tz: str  # IANA tz name, e.g. "UTC", "Europe/Paris"


@dataclass
class ExecutionPolicy:
    """Deterministic engagement rules enforced on every outbound request."""

    required_user_agent: str
    required_headers: list[tuple[str, str]] = field(default_factory=list)
    requests_per_second: float = DEFAULT_REQUESTS_PER_SECOND
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    forbidden_categories: list[TestCategory] = field(default_factory=list)
    time_windows: list[TimeWindow] = field(default_factory=list)
    url_exclusions: list[str] = field(default_factory=list)
    host_exclusions: list[str] = field(default_factory=list)
