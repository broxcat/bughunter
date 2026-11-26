"""Ledger compaction/rotation: last-wins fold, no-op, backups ring, size trigger."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from bughunter.memory import Endpoint, Memory, compact_ledger


def _ep(id_: str, tested: list[str]) -> Endpoint:
    return Endpoint(
        id=id_, ts="", method="GET", url="https://h/x", host="h", path="/x", tested_for=tested
    )


def test_compaction_keeps_last_record_per_id(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_endpoint(_ep("ep1", []))
    mem.add_endpoint(_ep("ep1", ["idor"]))          # supersedes the first
    mem.add_endpoint(_ep("ep1", ["idor", "xss"]))   # supersedes again
    mem.add_endpoint(_ep("ep2", []))
    raw_lines = mem.endpoints_path.read_text().strip().splitlines()
    assert len(raw_lines) == 4  # append-only: all four writes on disk

    result = compact_ledger(mem.endpoints_path, backups=3)
    assert result.compacted is True
    assert result.records_before == 4 and result.records_after == 2

    folded = {e.id: e for e in mem.endpoints()}
    # the SURVIVING ep1 is the LAST write (last-wins), not the first
    assert folded["ep1"].tested_for == ["idor", "xss"]
    assert set(folded) == {"ep1", "ep2"}
    # the pre-compaction history is preserved as a backup
    assert mem.endpoints_path.with_name(mem.endpoints_path.name + ".bak.1").exists()


def test_compaction_is_noop_when_nothing_is_superseded(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_endpoint(_ep("ep1", []))
    mem.add_endpoint(_ep("ep2", []))
    result = compact_ledger(mem.endpoints_path, backups=3)
    assert result.compacted is False
    assert not mem.endpoints_path.with_name(mem.endpoints_path.name + ".bak.1").exists()


def test_backups_ring_is_capped(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    for _ in range(3):  # three compactions => three rotations, capped at 2 backups
        mem.add_endpoint(_ep("ep1", []))
        mem.add_endpoint(_ep("ep1", ["idor"]))
        compact_ledger(mem.endpoints_path, backups=2)
    name = mem.endpoints_path.name
    assert mem.endpoints_path.with_name(f"{name}.bak.1").exists()
    assert mem.endpoints_path.with_name(f"{name}.bak.2").exists()
    assert not mem.endpoints_path.with_name(f"{name}.bak.3").exists()  # oldest dropped


def test_size_trigger_compacts_on_append(tmp_path: Path) -> None:
    # A tiny cap makes churn on one id trigger compaction automatically on append.
    mem = Memory(tmp_path, rotate_max_bytes=200, rotate_backups=1)
    for i in range(50):
        mem.add_endpoint(_ep("ep1", [f"f{i}"]))
    # current state is a single folded record despite 50 appends
    assert len(mem.endpoints()) == 1
    assert mem.endpoints()[0].tested_for == ["f49"]
    # the live file is bounded (compaction ran), not 50 lines long
    assert len(mem.endpoints_path.read_text().strip().splitlines()) < 50


def test_compact_preserves_current_state_exactly(tmp_path: Path) -> None:
    mem = Memory(tmp_path)
    mem.add_endpoint(_ep("ep1", []))
    mem.add_endpoint(replace(_ep("ep1", ["idor"]), notes="latest"))
    before = {e.id: e for e in mem.endpoints()}
    compact_ledger(mem.endpoints_path, backups=1)
    after = {e.id: e for e in mem.endpoints()}
    assert before == after  # folding is correctness-preserving
