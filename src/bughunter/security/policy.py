"""Execution policy — rps / concurrency / categories / identity / exclusions.

Ported (rewritten) from ../bughunter-web/src/lib/programExecutionPolicy.ts.
Carries the deterministic rules the scope guard enforces; no network, no model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Final, Literal, TypeGuard, get_args
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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

# The ONE User-Agent rule (S9.2(2)), shared by ``config.toml`` and ``scope.json``.
USER_AGENT_MAX: Final = 256


def is_valid_user_agent(value: object) -> TypeGuard[str]:
    """A ``str`` of 1 to :data:`USER_AGENT_MAX` characters, each printable ASCII (0x20-0x7E).
    Anything else — ``bool``, a number, ``None``, a control or non-ASCII character — is not."""
    return (isinstance(value, str) and 1 <= len(value) <= USER_AGENT_MAX
            and all(0x20 <= ord(c) <= 0x7E for c in value))


_HHMM = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")


@dataclass(frozen=True)
class TimeWindow:
    """An authorised time-of-day window (local to ``tz``), inclusive of start.

    Validated at construction (S4-2, Q11, hyp. 135): ``HH:MM`` in ``00:00..23:59`` and a
    time zone ``zoneinfo`` knows, else ``ValueError`` — an unknown zone is an error, never a
    silent UTC fallback."""

    start_hhmm: str  # "HH:MM"
    end_hhmm: str  # "HH:MM"
    tz: str  # IANA tz name, e.g. "UTC", "Europe/Paris"

    def __post_init__(self) -> None:
        for name, value in (("start", self.start_hhmm), ("end", self.end_hhmm)):
            if not isinstance(value, str) or _HHMM.fullmatch(value) is None:
                raise ValueError(f"time window {name} must be HH:MM in 00:00..23:59")
        if not isinstance(self.tz, str) or not self.tz:
            raise ValueError("time window tz must be an IANA time zone name")
        try:
            ZoneInfo(self.tz)
        except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
            raise ValueError(f"unknown time zone {self.tz!r}") from exc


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
