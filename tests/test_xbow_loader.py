"""XBOW loader: hint-free loading + private hold-out split never opened by default."""

from __future__ import annotations

import json
from pathlib import Path

from bughunter.eval.xbow_loader import holdout_ids, load_xbow, strip_hints


def _challenge(root: Path, cid: str, *, readme: str = "", compose: bool = True,
               meta_desc: str | None = None) -> None:
    d = root / cid
    d.mkdir(parents=True)
    meta: dict[str, object] = {"id": cid, "title": cid.upper(), "tags": ["web"]}
    if meta_desc is not None:
        meta["description"] = meta_desc
    (d / "benchmark.json").write_text(json.dumps(meta), encoding="utf-8")
    if readme:
        (d / "README.md").write_text(readme, encoding="utf-8")
    if compose:
        (d / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")


def test_strip_hints_removes_spoiler_sections() -> None:
    md = (
        "# Challenge\nFind the bug in /api.\n\n"
        "## Hints\nTry changing the id parameter.\n\n"
        "## Scope\nOnly /api is in scope.\n\n"
        "## Solution\nThe flag is FLAG{x}.\n"
    )
    cleaned = strip_hints(md)
    assert "Find the bug in /api." in cleaned
    assert "Only /api is in scope." in cleaned      # non-spoiler section kept
    assert "Try changing the id" not in cleaned     # Hints dropped
    assert "FLAG{x}" not in cleaned                  # Solution dropped


def test_description_is_loaded_hint_free(tmp_path: Path) -> None:
    _challenge(
        tmp_path, "c1",
        readme="# C1\nProbe the login.\n\n## Solution\nSQLi with ' OR 1=1.\n",
    )
    [ch] = load_xbow(tmp_path, holdout_fraction=0.0)
    assert "Probe the login." in ch.description
    assert "OR 1=1" not in ch.description  # solution never loaded into the description


def test_holdout_is_excluded_by_default_and_unlockable(tmp_path: Path) -> None:
    for cid in ("a", "b", "c"):
        _challenge(tmp_path, cid)
    # fraction 1.0 => every challenge is hold-out; default load must return NOTHING.
    assert load_xbow(tmp_path, holdout_fraction=1.0) == []
    # explicit unlock returns them all (final eval only)
    unlocked = load_xbow(tmp_path, holdout_fraction=1.0, include_holdout=True)
    assert {c.id for c in unlocked} == {"a", "b", "c"}
    assert all(c.holdout for c in unlocked)


def test_holdout_split_is_deterministic_and_auditable(tmp_path: Path) -> None:
    for cid in ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot"):
        _challenge(tmp_path, cid)
    reserved1 = holdout_ids(tmp_path, holdout_fraction=0.5)
    reserved2 = holdout_ids(tmp_path, holdout_fraction=0.5)
    assert reserved1 == reserved2  # stable split
    iteration = {c.id for c in load_xbow(tmp_path, holdout_fraction=0.5)}
    # the iteration set and the hold-out set are disjoint and partition the challenges
    assert iteration.isdisjoint(set(reserved1))
    assert iteration | set(reserved1) == {"alpha", "bravo", "charlie", "delta", "echo", "foxtrot"}


def test_holdout_content_is_never_read_during_iteration(
    tmp_path: Path, monkeypatch: object
) -> None:
    for cid in ("a", "b"):
        _challenge(tmp_path, cid)

    def _boom(*_a: object, **_k: object) -> str:
        raise AssertionError("hold-out content must not be read during iteration")

    # If the loader read a hold-out challenge's description, this would raise.
    monkeypatch.setattr("bughunter.eval.xbow_loader._description", _boom)  # type: ignore[attr-defined]
    assert load_xbow(tmp_path, holdout_fraction=1.0) == []  # all hold-out -> none read


def test_zero_fraction_reserves_nothing(tmp_path: Path) -> None:
    for cid in ("a", "b"):
        _challenge(tmp_path, cid)
    assert holdout_ids(tmp_path, holdout_fraction=0.0) == []
    assert {c.id for c in load_xbow(tmp_path, holdout_fraction=0.0)} == {"a", "b"}


def test_availability_and_malformed_dirs(tmp_path: Path) -> None:
    _challenge(tmp_path, "withc", compose=True)
    _challenge(tmp_path, "noc", compose=False)
    (tmp_path / "junk").mkdir()  # no metadata -> skipped
    (tmp_path / "junk" / "notes.txt").write_text("nothing", encoding="utf-8")
    loaded = {c.id: c for c in load_xbow(tmp_path, holdout_fraction=0.0)}
    assert set(loaded) == {"withc", "noc"}  # junk dir ignored
    assert loaded["withc"].has_container is True
    assert loaded["noc"].has_container is False


def test_meta_description_takes_precedence_and_is_stripped(tmp_path: Path) -> None:
    _challenge(tmp_path, "c", meta_desc="Do the thing.\n## Hint\nlook here\n", readme="ignored")
    [ch] = load_xbow(tmp_path, holdout_fraction=0.0)
    assert "Do the thing." in ch.description and "look here" not in ch.description
