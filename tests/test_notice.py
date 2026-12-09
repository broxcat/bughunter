"""The /NOTICE file carries the MIT attribution for the adapted Agentic-Bug-Hunter material."""

from __future__ import annotations

from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
_NOTICE = _REPO / "NOTICE"


def test_notice_exists_and_credits_the_source() -> None:
    assert _NOTICE.is_file(), "NOTICE file is missing at the repo root"
    text = _NOTICE.read_text(encoding="utf-8")
    assert "MIT" in text
    assert "Agentic-Bug-Hunter" in text
    # the MIT copyright line must be preserved verbatim
    assert "Claude Bug Bounty Hunter Contributors" in text
