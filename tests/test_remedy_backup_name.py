"""I58 (S2.5-3, PLAN §H.3/§H.4) — the "unreadable campaign.json" remedy never suggests an
existing backup.

The suggested target is the first name among ``<meta>.bak``, ``<meta>.bak.1`` …
``<meta>.bak.99`` for which ``os.path.lexists`` is false (a dangling symlink counts as
existing: ``mv`` would replace it); beyond that ``<meta>.bak.<UTC %Y%m%dT%H%M%SZ>``; if that
exists too, a generic line with no target. The suffix is appended to the ``shlex``-quoted
path, so the plain ``.bak`` case is byte-identical to S2-5. Computing it writes, creates and
renames nothing; the exit code is unchanged (2).

Hermetic: tmp state dir, scripted/forbidden providers, an HTTP client that is never built, and
any socket connect refused (I9).
"""

from __future__ import annotations

import json
import os
import shlex
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bughunter import cli, config
from bughunter.campaign import CampaignStore
from bughunter.cli import main

TARGET = "shop.example"
_CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")
_FROZEN = datetime(2026, 11, 30, 12, 34, 56, tzinfo=UTC)
_STAMP = ".bak.20261130T123456Z"
_GENERIC = "       remedy: move it aside to an unused name, then `campaign run`\n"
_NUMBERED = [".bak"] + [f".bak.{i}" for i in range(1, 100)]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a remedy test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _forbidden(what: str) -> Callable[..., Any]:
    def build(*_a: Any, **_k: Any) -> Any:
        raise AssertionError(f"{what} built while campaign.json is unreadable")

    return build


@pytest.fixture
def meta(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An unreadable ``campaign.json`` in a hermetic state dir; returns its path."""
    monkeypatch.chdir(tmp_path)  # load_dotenv() reads ./.env: never the checkout's
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(cli, "_utc_now", lambda: _FROZEN)
    monkeypatch.setattr(cli, "make_provider", _forbidden("a provider"))
    monkeypatch.setattr(cli, "HttpClient", _forbidden("an HTTP client"))
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [TARGET], "exclusions": []}),
                                     encoding="utf-8")
    config.resolve_scope(TARGET, create=False)   # S5: its scope.md view, as any command makes it
    path = CampaignStore(tdir).meta_path
    path.write_text("{not json", encoding="utf-8")
    return path


def _line(path: Path, suffix: str) -> str:
    q = shlex.quote(str(path))
    return f"       remedy: move it aside, e.g. `mv {q} {q}{suffix}`, then `campaign run`\n"


def _touch(path: Path, suffixes: list[str]) -> None:
    for suffix in suffixes:
        Path(str(path) + suffix).write_text("old backup\n", encoding="utf-8")


def _status(capsys: pytest.CaptureFixture[str]) -> str:
    capsys.readouterr()
    assert main(["campaign", "status", TARGET]) == 2          # exit code unchanged
    err = capsys.readouterr().err
    assert "error: unreadable " in err
    return err


def _snapshot(root: Path) -> dict[str, tuple[str, bytes | str | None]]:
    """Every entry under ``root`` (never following links): kind + bytes / link target."""
    tree: dict[str, tuple[str, bytes | str | None]] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [*dirnames, *filenames]:
            full = Path(dirpath, name)
            rel = str(full.relative_to(root))
            if full.is_symlink():
                tree[rel] = ("link", os.readlink(full))
            elif full.is_dir():
                tree[rel] = ("dir", None)
            else:
                tree[rel] = ("file", full.read_bytes())
    return tree


# --- the pure helper ----------------------------------------------------------------------------

def test_no_backup_suggests_plain_bak(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    assert cli._free_backup_suffix(path, now=_forbidden("the clock")) == ".bak"


def test_existing_bak_suggests_bak_1(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, [".bak"])
    assert cli._free_backup_suffix(path, now=_forbidden("the clock")) == ".bak.1"


def test_first_free_name_in_order(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, [".bak", ".bak.1", ".bak.2"])
    assert cli._free_backup_suffix(path, now=_forbidden("the clock")) == ".bak.3"


def test_a_gap_is_reused_first(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, [".bak", ".bak.2"])
    assert cli._free_backup_suffix(path, now=_forbidden("the clock")) == ".bak.1"


def test_last_numbered_candidate_is_bak_99(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, _NUMBERED[:-1])
    assert cli._free_backup_suffix(path, now=_forbidden("the clock")) == ".bak.99"


def test_after_100_candidates_a_utc_timestamp(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, _NUMBERED)
    assert len(_NUMBERED) == 100 and cli._BACKUP_CANDIDATES == 100
    assert cli._free_backup_suffix(path, now=lambda: _FROZEN) == _STAMP


def test_timestamp_is_rendered_in_utc(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, _NUMBERED)
    plus_two = _FROZEN.astimezone(timezone(timedelta(hours=2)))
    assert plus_two.hour == 14
    assert cli._free_backup_suffix(path, now=lambda: plus_two) == _STAMP


def test_default_clock_is_utc_aware() -> None:
    now = cli._utc_now()
    assert now.utcoffset() == timedelta(0)


def test_timestamp_taken_too_gives_none(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, [*_NUMBERED, _STAMP])
    assert cli._free_backup_suffix(path, now=lambda: _FROZEN) is None


def test_dangling_symlink_counts_as_existing(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    os.symlink(tmp_path / "nowhere", str(path) + ".bak")
    assert not os.path.exists(str(path) + ".bak")               # dangling indeed
    assert cli._free_backup_suffix(path, now=_forbidden("the clock")) == ".bak.1"


def test_dangling_symlink_as_timestamp_gives_none(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    _touch(path, _NUMBERED)
    os.symlink(tmp_path / "nowhere", str(path) + _STAMP)
    assert cli._free_backup_suffix(path, now=lambda: _FROZEN) is None


def test_a_directory_counts_as_existing(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    Path(str(path) + ".bak").mkdir()
    assert cli._free_backup_suffix(path, now=_forbidden("the clock")) == ".bak.1"


def test_helper_writes_nothing(tmp_path: Path) -> None:
    path = tmp_path / "campaign.json"
    path.write_text("{not json", encoding="utf-8")
    _touch(path, _NUMBERED)
    before = _snapshot(tmp_path)
    assert cli._free_backup_suffix(path, now=lambda: _FROZEN) == _STAMP
    assert _snapshot(tmp_path) == before


# --- the CLI line -------------------------------------------------------------------------------

def test_cli_no_backup_line_is_the_s2_5_line(
    meta: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    err = _status(capsys)
    path = str(meta)
    s2_5 = (f"       remedy: move it aside, e.g. `mv {path} {path}.bak`, then "
            "`campaign run`\n")
    assert err.endswith(s2_5) and err.endswith(_line(meta, ".bak"))


def test_cli_existing_bak_suggests_bak_1(meta: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _touch(meta, [".bak"])
    err = _status(capsys)
    assert err.endswith(_line(meta, ".bak.1"))
    assert f"{meta}.bak`" not in err


def test_cli_dangling_symlink_bak_suggests_bak_1(
    meta: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    os.symlink(meta.parent / "gone", str(meta) + ".bak")
    assert _status(capsys).endswith(_line(meta, ".bak.1"))


def test_cli_all_numbered_taken_suggests_timestamp(
    meta: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _touch(meta, _NUMBERED)
    assert _status(capsys).endswith(_line(meta, _STAMP))


def test_cli_timestamp_taken_too_prints_the_generic_line(
    meta: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _touch(meta, [*_NUMBERED, _STAMP])
    err = _status(capsys)
    assert err.endswith(_GENERIC)
    assert "mv " not in err and ".bak" not in err


@pytest.mark.parametrize("dirname", [
    "st ate", "it's", 'dq"uote', "a b'c\"d $(x) `y` ;z", "-dash",
], ids=["space", "single-quote", "double-quote", "mixed-metachars", "leading-dash"])
@pytest.mark.parametrize("taken", [[], [".bak"]], ids=["bak", "bak.1"])
def test_cli_awkward_paths_stay_shell_quoted(
    dirname: str, taken: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / dirname / "state"))
    monkeypatch.setattr(cli, "_utc_now", _forbidden("the clock"))
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    path = CampaignStore(tdir).meta_path
    path.write_text("{not json", encoding="utf-8")
    _touch(path, taken)
    suffix = ".bak.1" if taken else ".bak"
    err = _status(capsys)
    assert err.endswith(_line(path, suffix))
    command = err.rsplit("`mv ", 1)[1].split("`, then", 1)[0]
    # A POSIX shell would see exactly: mv <meta> <meta><suffix>
    assert shlex.split(command) == [str(path), str(path) + suffix]


_COMMANDS = {
    "status": ["campaign", "status", TARGET],
    "status-json": ["campaign", "status", TARGET, "--json"],
    "review": ["campaign", "review", TARGET],
    "resume": ["--model", _CARD, "campaign", "resume", TARGET],
    "run": ["--model", _CARD, "campaign", "run", TARGET, "--gates", "none", "--skip-recon",
            "--no-surface"],
}
# run/resume hold `.campaign.lock` (S1b: it records a pid/time diagnostic) before reading the
# meta; that pre-existing behaviour is not the remedy's. Its PATH set is still checked.
_LOCKED = {"run", "resume"}


@pytest.mark.parametrize("name", list(_COMMANDS))
@pytest.mark.parametrize("taken", [[], [".bak"], _NUMBERED, [*_NUMBERED, _STAMP]],
                         ids=["none", "bak", "100", "100+stamp"])
def test_cli_writes_nothing_and_exits_2(
    name: str, taken: list[str], meta: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _touch(meta, taken)
    lock = meta.parent / ".campaign.lock"
    lock.write_text("", encoding="utf-8")                     # an existing campaign has one
    state = meta.parent.parent
    before = _snapshot(state)
    capsys.readouterr()
    assert main(_COMMANDS[name]) == 2
    err = capsys.readouterr().err
    assert "error: unreadable " in err
    assert err.endswith(_GENERIC if len(taken) > 100 else _line(meta, (
        ".bak" if not taken else ".bak.1" if len(taken) == 1 else _STAMP)))
    after = _snapshot(state)
    assert set(after) == set(before)
    lock_rel = str(lock.relative_to(state))
    if name in _LOCKED:
        before.pop(lock_rel)
        after.pop(lock_rel)
    assert after == before
