"""S4-0 — I73 "nothing written / nothing submitted" (PLAN « Incrément S4 » §S4.3 S4-0, §S4.5
I73; follow-up §S1.15 « matrice I58 incomplète »; nothing under ``src/`` changed).

Extends the I58 matrix of ``test_remedy_backup_name`` (``status``/``review``/``run``/
``resume``) to the locked decision commands that print the same remedy through
``_load_campaign`` — ``approve``, ``reject``, ``requeue``, ``discard`` and ``campaign
report`` — and pins, on today's code:

* unreadable ``campaign.json`` ⇒ exit 2, the remedy line, and the WHOLE tmp tree (state
  root AND cwd) identical: same paths, same bytes, except the bytes of ``.campaign.lock``
  (the lock holder's ``<pid> <ts>`` diagnostic, hyp. 112 — the lock pre-exists, as for an
  existing campaign); no provider, HTTP client, token counter, recon runner, engine or
  report writer built or called;
* those five commands + ``status``/``review`` on a REAL campaign (success paths) under an
  anti-socket fixture that records any socket creation / connect / resolution ⇒ zero
  sockets, no sending seam built, nothing written outside ``state/<t>/`` (reports only
  under ``state/<t>/reports/``), and neither ``state/.runner/`` nor ``state/<t>/KILL``;
* the parser: no ``submit|send|upload|post|publish`` verb (sub-command, alias or option
  word, option choice or metavar) under ``campaign`` — and, self-arming once S4-1 adds it
  (``runner kill|unkill``; S4-3 the rest), under ``runner``.

Hermetic: tmp state dir and cwd, the S2-0 rig on ``MockTransport`` (benign IDOR placeholder
data, no payload) to BUILD the campaigns, injected clock for the remedy's timestamp.
"""

from __future__ import annotations

import argparse
import os
import re
import socket
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import bughunter.orchestrator.recon_pipeline as recon_pipeline
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_NEEDS_HUMAN,
    EXIT_USAGE,
    CampaignStore,
)
from test_remedy_backup_name import _FROZEN, _GENERIC, _NUMBERED, _STAMP, _line, _touch
from test_routing_single_card_golden import CAMPAIGN
from test_s4_golden import (
    MAX_GATES,
    WATCHED,
    S4Rig,
    changed,
    install_s4,
    isolate_env,
    tree,
)

TARGET = CAMPAIGN
LOCK = ".campaign.lock"
VERBS = frozenset({"submit", "send", "upload", "post", "publish"})
CK, WI = "ck_" + "0" * 24, "wi_" + "0" * 24
UNREADABLE = {
    "approve": ["campaign", "approve", TARGET, CK, "--all"],
    "reject": ["campaign", "reject", TARGET, CK],
    "requeue": ["campaign", "requeue", TARGET, WI],
    "discard": ["campaign", "discard", TARGET, WI],
    "report": ["campaign", "report", TARGET],
}
# Every seam that could build a request, a model call or a recon process, plus the engine
# and the report writer: an unreadable meta (and a decision command) must reach none.
_SENDING = {
    cli: ("make_provider", "HttpClient", "make_counter", "run_campaign"),
    recon_pipeline: ("SubprocessRunner",),
}


# --- anti-socket: record AND refuse (an `except Exception` cannot hide an attempt) ---------

@pytest.fixture(autouse=True)
def sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    attempts: list[str] = []

    def refuse(name: str) -> Callable[..., Any]:
        def call(*_a: object, **_k: object) -> Any:
            attempts.append(name)
            raise AssertionError(f"socket use in a nothing-written test: {name}")
        return call

    for name in ("__init__", "connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, refuse(f"socket.{name}"))
    for name in ("create_connection", "getaddrinfo", "socketpair"):
        monkeypatch.setattr(socket, name, refuse(name))
    yield attempts
    assert attempts == [], attempts


def _forbid_sending(monkeypatch: pytest.MonkeyPatch, also: tuple[str, ...] = ()) -> list[str]:
    built: list[str] = []

    def forbidden(what: str) -> Callable[..., Any]:
        def build(*_a: object, **_k: object) -> Any:
            built.append(what)
            raise AssertionError(f"{what} reached by a nothing-sent command")
        return build

    for module, names in _SENDING.items():
        for name in names:
            monkeypatch.setattr(module, name, forbidden(name))
    for name in also:
        monkeypatch.setattr(cli, name, forbidden(name))
    return built


# --- 1. unreadable campaign.json: exit 2, identical tree -----------------------------------

@pytest.fixture
def unreadable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An unreadable ``campaign.json`` (lock pre-existing) under a tmp cwd + state dir."""
    isolate_env(tmp_path, monkeypatch)                    # cwd, HOME, XDG, TMPDIR, env
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(cli, "_utc_now", lambda: _FROZEN)
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text('{"assets": ["shop.example"], "exclusions": []}',
                                     encoding="utf-8")
    config.resolve_scope(TARGET, create=False)   # S5: its scope.md view, as any command makes it
    meta = CampaignStore(tdir).meta_path
    meta.write_text("{not json", encoding="utf-8")
    (tdir / LOCK).write_text("", encoding="utf-8")       # an existing campaign has one
    return meta


@pytest.mark.parametrize("name", list(UNREADABLE))
@pytest.mark.parametrize("taken", [[], [".bak"], _NUMBERED, [*_NUMBERED, _STAMP]],
                         ids=["none", "bak", "100", "100+stamp"])
def test_unreadable_meta_exits_2_and_writes_nothing(
    name: str, taken: list[str], unreadable: Path, tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    _touch(unreadable, taken)
    built = _forbid_sending(monkeypatch, also=("write_report",))
    before = tree(tmp_path)
    capsys.readouterr()
    assert cli.main(UNREADABLE[name]) == EXIT_USAGE
    out = capsys.readouterr()
    assert "error: unreadable " in out.err and out.out == ""
    assert out.err.endswith(_GENERIC if len(taken) > 100 else _line(unreadable, (
        ".bak" if not taken else ".bak.1" if len(taken) == 1 else _STAMP)))
    after = tree(tmp_path)
    assert set(after) == set(before)                       # no path created / removed
    lock = (unreadable.parent / LOCK).relative_to(tmp_path).as_posix()
    assert changed(before, after) <= {lock}                # only the lock diagnostic
    assert after[unreadable.relative_to(tmp_path).as_posix()] == ("file", b"{not json")
    assert built == []
    state = tmp_path / "state"
    assert not (state / ".runner").exists()
    assert not (state / f"bughunter_{TARGET}" / "KILL").exists()


def test_the_matrix_covers_every_locked_decision_command() -> None:
    # every campaign sub-command that takes the lock is in I58 (run/resume) or here
    names = set(_subcommands(_campaign_parser()))
    read_only = {"status", "review"}
    i58 = {"run", "resume"}
    assert names == read_only | i58 | set(UNREADABLE)


# --- 2. success paths: zero socket, nothing sent, nothing written outside state/<t>/ -------

class Built:
    """A real campaign on ``TARGET`` built through ``cli.main`` with the S2-0 rig."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                 capsys: pytest.CaptureFixture[str], mode: str = "idor") -> None:
        self.tmp_path, self.capsys = tmp_path, capsys
        self.rig = S4Rig(mode=mode)
        self.state_root, self.flags = install_s4(tmp_path, monkeypatch, self.rig)

    def main(self, argv: list[str], *, llm: bool = False) -> int:
        code = cli.main([*self.flags, *argv] if llm else argv)
        self.capsys.readouterr()
        return code

    @property
    def store(self) -> CampaignStore:
        return CampaignStore(config.target_dir(TARGET))

    def pending(self) -> str:
        meta = self.store.load_meta()
        assert meta is not None
        ck = self.store.pending_checkpoint(meta.id)
        assert ck is not None
        return ck.id

    def needs_human(self) -> list[str]:
        meta = self.store.load_meta()
        assert meta is not None
        return sorted(i.id for i in self.store.items(meta.id) if i.status == "needs_human")


def _paused(b: Built) -> list[str]:
    assert b.main(["campaign", "run", TARGET], llm=True) == EXIT_CHECKPOINT
    return [b.pending()]


def _done(b: Built) -> list[str]:
    code = b.main(["campaign", "run", TARGET], llm=True)
    for _ in range(MAX_GATES):
        if code != EXIT_CHECKPOINT:
            break
        assert b.main(["campaign", "approve", TARGET, b.pending(), "--all"]) == EXIT_DONE
        code = b.main(["campaign", "resume", TARGET], llm=True)
    assert code == EXIT_DONE
    return []


def _done_reports_removed(b: Built) -> list[str]:
    _done(b)
    reports = sorted((b.state_root / f"bughunter_{TARGET}" / "reports").iterdir())
    assert [r.suffix for r in reports] == [".json", ".md"]
    for r in reports:
        r.unlink()                                       # the human deleted the local copy
    return []


def _blocked(b: Built) -> list[str]:
    b.rig.mode = "never-probe"
    assert b.main(["campaign", "run", TARGET, "--gates", "none", "--max-attempts", "1"],
                  llm=True) == EXIT_NEEDS_HUMAN
    return b.needs_human()[:1]


# name -> (setup returning the ids the command needs, argv builder, allowed changed files
# under state/<t>/ — exact set, None = nothing may change at all)
_Setup = Callable[[Built], list[str]]
_Argv = Callable[[list[str]], list[str]]
SUCCESS: dict[str, tuple[_Setup, _Argv, set[str] | None]] = {
    "status": (_paused, lambda _: ["campaign", "status", TARGET], None),
    "status-json": (_paused, lambda _: ["campaign", "status", TARGET, "--json"], None),
    "status-tokens": (_paused, lambda _: ["campaign", "status", TARGET, "--tokens"], None),
    "review": (_paused, lambda _: ["campaign", "review", TARGET], None),
    "review-json": (_paused, lambda _: ["campaign", "review", TARGET, "--json"], None),
    "approve": (_paused, lambda ids: ["campaign", "approve", TARGET, ids[0], "--all"],
                {LOCK, "campaign.jsonl", "checkpoints.jsonl"}),
    "reject": (_paused, lambda ids: ["campaign", "reject", TARGET, ids[0]],
               {LOCK, "campaign.jsonl", "checkpoints.jsonl"}),
    "requeue": (_blocked, lambda ids: ["campaign", "requeue", TARGET, ids[0]],
                {LOCK, "campaign.jsonl"}),
    "discard": (_blocked, lambda ids: ["campaign", "discard", TARGET, ids[0]],
                {LOCK, "campaign.jsonl"}),
    # pins TODAY's behaviour, not an intended one: once its files are deleted, the report
    # is no longer "reported", so `campaign report` writes a NEW `<cid>-02` pair and lists
    # it in campaign.json (local files only; nothing sent)
    "report": (_done_reports_removed, lambda _: ["campaign", "report", TARGET],
               {LOCK, "campaign.json"}),
    "report-again": (_done, lambda _: ["campaign", "report", TARGET], {LOCK}),
}


@pytest.mark.parametrize("name", list(SUCCESS))
def test_success_path_opens_no_socket_and_writes_only_under_state_target(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], sockets: list[str],
) -> None:
    setup, argv, allowed = SUCCESS[name]
    b = Built(tmp_path, monkeypatch, capsys)
    ids = setup(b)
    built = _forbid_sending(monkeypatch)
    calls, requests, crawled = len(b.rig.calls), len(b.rig.target_requests), len(b.rig.crawled)
    before = tree(tmp_path)
    assert b.main(argv(ids)) == EXIT_DONE
    after = tree(tmp_path)
    assert sockets == [] and built == []
    assert (len(b.rig.calls), len(b.rig.target_requests), len(b.rig.crawled)) == (
        calls, requests, crawled)                         # nothing sent anywhere
    tdir = (b.state_root / f"bughunter_{TARGET}").relative_to(tmp_path).as_posix()
    moved = changed(before, after)
    assert all(p.startswith(f"{tdir}/") for p in moved), moved   # only under state/<t>/
    local = {p[len(tdir) + 1:] for p in moved}
    reports = {p for p in local if p.startswith("reports/")}
    if name == "report":
        # the approved local report is written again under state/<t>/reports/ ONLY
        meta = b.store.load_meta()
        assert meta is not None
        assert sorted(reports) == [f"reports/{meta.id}-02.json", f"reports/{meta.id}-02.md"]
        assert set(after) - set(before) == {f"{tdir}/{p}" for p in reports}
    else:
        # nothing else ever lands in reports/ (report-again: byte-identical rewrite)
        assert reports == set()
        assert set(after) == set(before)
    assert local - reports == (allowed or set())
    for watched in WATCHED:
        assert not os.path.lexists(b.state_root / watched), watched


# --- 3. the parser: no submit / send verb --------------------------------------------------

def _campaign_parser() -> argparse.ArgumentParser:
    return _subcommands(cli.build_parser())["campaign"]


def _subcommands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    found: dict[str, argparse.ArgumentParser] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            found.update(action.choices)                  # names AND aliases
    return found


def _split(text: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", text.lower()) if w]


def _words(parser: argparse.ArgumentParser, prefix: str = "") -> Iterator[tuple[str, str]]:
    """(where, word) for every sub-command name/alias, option string, positional dest,
    option ``choices`` (e.g. ``--channel post``) and ``metavar``, recursively."""
    for action in parser._actions:
        where = f"{prefix} {'/'.join(action.option_strings) or f'<{action.dest}>'}"
        texts = list(action.option_strings)
        if action.dest not in (argparse.SUPPRESS, None) and not action.option_strings:
            texts.append(str(action.dest))
        if not isinstance(action, argparse._SubParsersAction) and action.choices is not None:
            texts += [str(c) for c in action.choices]
        metavar = action.metavar
        texts += [str(m) for m in metavar] if isinstance(metavar, tuple) else (
            [str(metavar)] if metavar is not None else [])
        for text in texts:
            for word in _split(text):
                yield where, word
    for name, sub in _subcommands(parser).items():
        for word in _split(name):
            yield f"{prefix} {name}", word
        yield from _words(sub, f"{prefix} {name}")


def test_campaign_parser_has_no_submit_or_send_verb() -> None:
    words = list(_words(_campaign_parser(), "campaign"))
    assert len(words) > 20                                     # the walk really happened
    assert {"approve", "report", "gates", "extend"} <= {w for _, w in words}
    hits = [(where, w) for where, w in words if w in VERBS]
    assert hits == []


def test_runner_parser_has_no_submit_or_send_verb_once_it_exists() -> None:
    # Self-arming (S4-1 adds `runner kill|unkill`, S4-3 the rest): absent today, checked
    # as soon as it exists.
    top = _subcommands(cli.build_parser())
    runner = top.get("runner")
    if runner is None:
        assert "runner" not in top
        return
    hits = [(where, w) for where, w in _words(runner, "runner") if w in VERBS]
    assert hits == []


def test_the_verb_check_would_catch_a_send_command() -> None:
    # The walker is not vacuous: a planted `submit` sub-command / `--send-to` flag is found.
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    planted = sub.add_parser("submit-report", aliases=["publish"])
    planted.add_argument("--send-to")
    hits = {w for _, w in _words(parser) if w in VERBS}
    assert hits == {"submit", "publish", "send"}


@pytest.mark.parametrize("plant", ["choices", "metavar", "metavar-tuple", "positional"])
def test_the_verb_check_sees_option_choices_and_metavars(plant: str) -> None:
    # `--channel post` or a `SEND_TO` metavar is a send verb too (non-vacuity of A5).
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers().add_parser("report")
    if plant == "choices":
        sub.add_argument("--channel", choices=["local", "post"])
    elif plant == "metavar":
        sub.add_argument("--to", metavar="SEND_TO")
    elif plant == "metavar-tuple":
        sub.add_argument("--pair", nargs=2, metavar=("FILE", "UPLOAD_URL"))
    else:
        sub.add_argument("dest", choices=["disk", "publish"])
    assert [w for _, w in _words(parser) if w in VERBS] == [
        {"choices": "post", "metavar": "send", "metavar-tuple": "upload",
         "positional": "publish"}[plant]]
