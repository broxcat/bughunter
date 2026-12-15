"""S18-B-ESCALATION-WIRING — the human side (PLAN §S18B.7–§S18B.10; I612 hardened note, I613
state transition, I614 ``bughunter escalations``, I615 benign — note side, I617 docs).

``store.transition`` is the HUMAN path, DISTINCT from the insert-only upsert: it appends ONE
superseding line (open → acked → resolved / dismissed, never back to open) under ONE lock after
ONE load; a re-emission after a transition stays ``unchanged``. ``bughunter escalations`` is
offline: it reads / writes ``escalations.jsonl`` only (+ ``.ledger.lock`` for a transition),
never builds a card, a guard or an HTTP client, never prints a resolution, a trigger, a typed
id of a refusal, the note nor a file content. Hermetic: ``cli.main`` under
``monkeypatch.chdir(tmp_path)`` (default ``./workspaces/``), synthetic ``*.example`` data.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import json
import os
import re
import unicodedata
from collections.abc import Iterator
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

import pytest

import bughunter.escalation as esc_pkg
from bughunter import cli, config
from bughunter.escalation import store as store_mod
from bughunter.escalation.emit import HUMAN_ACTOR, human_resolution
from bughunter.escalation.record import (
    ASK,
    MAX_NOTE_CHARS,
    NOTE_REFUSED_CHARS,
    EscalationRecord,
    ReasonCode,
    Resolution,
    State,
    Subject,
    Trigger,
    TriggerSource,
    from_json_dict,
    make_record,
    make_resolution,
    to_json_dict,
)
from bughunter.escalation.store import (
    ESCALATIONS_FILE,
    RECORD_ID_RE,
    TRANSITIONS,
    StoreError,
    TransitionRefused,
    UnknownEscalation,
    load,
    transition,
    upsert_many,
)
from bughunter.memory import durable
from bughunter.memory.durable import LEDGER_LOCK_NAME
from bughunter.tools.safety import redact_observation_text

REPO = Path(__file__).resolve().parents[1]
COMMANDS = REPO / ".claude" / "commands"
T = "demo.example"
TS1, TS2, TS3 = ("2026-12-15T10:00:00.123Z", "2026-12-15T11:00:00.000Z",
                 "2026-12-15T12:00:00.000Z")
FIXED_NOW = 1797328800.123  # == TS1
REFUSED = ("error: escalations: note refused (at most 500 printable characters on one line, "
           "without '@' or '%'); nothing written")
UNKNOWN = "error: escalations: no escalation with this id; nothing written"
INVALID = ("error: escalations: escalations.jsonl is not a valid bughunter/escalation@1 store; "
           "nothing written")
SCRUBBED = "note: escalations: the note was scrubbed before it was recorded"


def _scope(target: str = T, host: str = "other.example", ts: str = TS2) -> EscalationRecord:
    return make_record(ReasonCode.SCOPE_AMBIGUOUS_ASSET, target=target,
                       subject=Subject(host=host),
                       trigger=Trigger(TriggerSource.notebook, raw_ref="leads.json"),
                       dedup_key=f"scope?:{target}:{host}", ts=ts)


def _access(ts: str = TS1) -> EscalationRecord:
    return make_record(ReasonCode.ACCESS_ENV_OR_SECRET_MISSING, target=T,
                       subject=Subject(origin="host-a.example:8080"),
                       trigger=Trigger(TriggerSource.probe),
                       dedup_key=f"access:{T}:host-a.example:8080", ts=ts)


def _logic(ts: str = TS2) -> EscalationRecord:
    lk = "lk_aae773ec3b17edabe34eb890"
    return make_record(ReasonCode.LOGIC_INTENDED_BEHAVIOR_UNCLEAR, target=T,
                       subject=Subject(host="host-a.example", lead_key=lk,
                                       endpoint_id="ep_0000000000000001deadbeef"),
                       trigger=Trigger(TriggerSource.notebook, raw_ref="leads.json"),
                       dedup_key=f"logic:{lk}", ts=ts)


def _policy(ts: str = TS3) -> EscalationRecord:
    return make_record(ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT, target=T,
                       subject=Subject(),
                       trigger=Trigger(TriggerSource.guard, raw_ref="scope.json"),
                       dedup_key=f"policy:{T}:window", ts=ts)


def res(note: str = "", ts: str = TS3) -> Resolution:
    return make_resolution(HUMAN_ACTOR, note, ts)


def snap(path: Path) -> tuple[bytes, int]:
    return path.read_bytes(), path.stat().st_mtime_ns


def files(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*")}


# --- I612 the hardened note (§S18B.7) --------------------------------------------------------

BAD_NOTES: list[object] = ["50%", "a%40b", "x@y", "a\nb", "a\rb", "a\tb", "a b",
                           "a b", "a b", "a\x00b", "a​b", "a\x7fb",
                           "x" * (MAX_NOTE_CHARS + 1), 5, None, b"note", ["n"]]
# S18-B amendment (hyp. 773): the NFKC lookalikes of `@` and `%` are refused like them
LOOKALIKE_NOTES = ["alice\uff20corp.example", "alice\ufe6bcorp.example", "50\uff05",
                   "a\ufe6a3Db"]
BAD_NOTES += LOOKALIKE_NOTES


@pytest.mark.parametrize("note", BAD_NOTES, ids=repr)
def test_i612_make_resolution_refuses(note: object) -> None:
    with pytest.raises(ValueError) as err:
        make_resolution(HUMAN_ACTOR, note, TS1)  # type: ignore[arg-type]
    assert "resolution.note" in str(err.value)
    if isinstance(note, str) and len(note) > 3:
        assert note not in str(err.value)  # the message names the field, never the value


@pytest.mark.parametrize("note", [n for n in BAD_NOTES if isinstance(n, str)], ids=repr)
def test_i612_resolution_refuses_a_hand_edited_note(note: str) -> None:
    with pytest.raises(ValueError):
        Resolution(actor=HUMAN_ACTOR, note=note, ts=TS1)
    doc = to_json_dict(_access())
    doc.update(state="resolved", resolution={"actor": HUMAN_ACTOR, "note": note, "ts": TS1})
    with pytest.raises(ValueError):
        from_json_dict(doc)


def test_i612_the_order_is_type_length_printable_then_at_percent() -> None:
    messages = []
    for note in ("x" * 501 + "@", "a\n@%", "a@%"):
        with pytest.raises(ValueError) as err:
            make_resolution(HUMAN_ACTOR, note, TS1)
        messages.append(str(err.value))
    assert "500" in messages[0] and "printable" in messages[1] and "'@'" in messages[2]


def test_i612_note_refused_chars_are_exactly_the_nfkc_preimages_of_at_and_percent() -> None:
    """The set is HARD-CODED in record.py (no `unicodedata` there); the scan lives HERE."""
    scan = {chr(i) for i in range(0x110000)
            if "@" in unicodedata.normalize("NFKC", chr(i))
            or "%" in unicodedata.normalize("NFKC", chr(i))}
    assert scan == NOTE_REFUSED_CHARS
    assert {"@", "\ufe6b", "\uff20", "%", "\ufe6a", "\uff05"} == NOTE_REFUSED_CHARS
    record_src = (REPO / "src" / "bughunter" / "escalation" / "record.py").read_text(
        encoding="utf-8")
    assert "unicodedata" not in record_src  # never normalised: refused as typed


@pytest.mark.parametrize("char", sorted(NOTE_REFUSED_CHARS), ids=lambda c: f"U+{ord(c):04X}")
def test_i612_each_refused_char_is_refused_in_both_places(char: str) -> None:
    for note in (char, f"ticket{char}42"):
        with pytest.raises(ValueError):
            Resolution(actor="human-cli", note=note, ts=TS1)
        with pytest.raises(ValueError):
            make_resolution(HUMAN_ACTOR, note, TS1)


@pytest.mark.parametrize("note", ["", "ajouté à scope.json, voir le ticket 42",
                                  "VPN accordé ; origine rouverte (ticket 7)", "x" * 500])
def test_i612_accepted_notes_are_stored_as_typed(note: str) -> None:
    r = make_resolution(HUMAN_ACTOR, note, TS1)
    assert r.note == note == redact_observation_text(note)
    assert Resolution(actor=HUMAN_ACTOR, note=note, ts=TS1) == r


@pytest.mark.parametrize(("note", "seed"), [
    ("ok; password=hunter2", "hunter2"),
    ("token Bearer s3cr3tT0k3nValue sent", "s3cr3tT0k3nValue"),
    ("Cookie: sid=c00k1e", "c00k1e"),
    ("Authorization: Basic Zm9vOmJhcg==", "Zm9vOmJhcg=="),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "eyJzdWIiOiIxIn0"),
    ("key AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
    ("see https://h.example/x?token=abc123", "abc123"),
])
def test_i612_known_secret_forms_are_scrubbed_to_a_whole_fixed_point(note: str,
                                                                    seed: str) -> None:
    r = make_resolution(HUMAN_ACTOR, note, TS1)
    assert seed not in r.note and "REDACTED" in r.note
    assert redact_observation_text(r.note) == r.note  # WHOLE fixed point
    assert r.note.isprintable() and "%" not in r.note and "@" not in r.note


# --- I613 the human transition (§S18B.8) -----------------------------------------------------

def test_i613_transitions_table_is_frozen() -> None:
    assert dict(TRANSITIONS) == {
        State.open: {State.acked, State.resolved, State.dismissed},
        State.acked: {State.resolved, State.dismissed},
        State.resolved: set(), State.dismissed: set()}
    assert RECORD_ID_RE.fullmatch(_access().id)


def _store_in(tmp_path: Path, state: State) -> tuple[Path, EscalationRecord]:
    """A store holding _access() in ``state`` (reached through legal transitions)."""
    rec = _access()
    assert upsert_many(tmp_path, [rec, _scope()]) == (2, 0)
    if state is not State.open:
        transition(tmp_path, rec.id, state, res("first", TS2))
    return tmp_path / ESCALATIONS_FILE, rec


@pytest.mark.parametrize("current", list(State))
@pytest.mark.parametrize("requested", list(State))
def test_i613_the_4x4_table(tmp_path: Path, current: State, requested: State) -> None:
    path, rec = _store_in(tmp_path, current)
    os.utime(path, ns=(10**18, 10**18))
    before = snap(path)
    n_lines = len(path.read_bytes().splitlines())
    decision = res("second", TS3)
    if requested is State.open:
        with pytest.raises(ValueError):
            transition(tmp_path, rec.id, requested, decision)
        assert snap(path) == before
        return
    if requested is current:
        prev, stored, written = transition(tmp_path, rec.id, requested, decision)
        assert written is False and prev is stored.state is requested is current
        assert stored.resolution == res("first", TS2)  # the stored decision is kept
        assert snap(path) == before
        return
    if requested in TRANSITIONS[current]:
        prev, new, written = transition(tmp_path, rec.id, requested, decision)
        assert written is True and new.state is requested and new.resolution == decision
        assert prev is current and prev in (State.open, State.acked)  # the state BEFORE
        assert len(path.read_bytes().splitlines()) == n_lines + 1
        assert path.read_bytes().startswith(before[0])  # nothing rewritten, one line appended
        loaded = load(tmp_path)[rec.dedup_key]
        assert loaded == new
        assert (loaded.id, loaded.ts, loaded.dedup_key, loaded.subject, loaded.trigger,
                loaded.ask, loaded.pending_behavior) == (
            rec.id, rec.ts, rec.dedup_key, rec.subject, rec.trigger, rec.ask,
            rec.pending_behavior)
        return
    with pytest.raises(TransitionRefused) as err:
        transition(tmp_path, rec.id, requested, decision)
    assert (err.value.current, err.value.requested) == (current, requested)
    assert str(err.value) == f"a {current.value} escalation cannot become {requested.value}"
    assert snap(path) == before


def test_i613_bad_arguments_read_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                         ) -> None:
    path, rec = _store_in(tmp_path, State.open)

    def never(*_a: object, **_k: object) -> object:
        raise AssertionError("read or locked")

    monkeypatch.setattr(store_mod, "load", never)
    monkeypatch.setattr(store_mod, "ledger_lock", never)
    for state in (State.open, "acked", None):
        with pytest.raises(ValueError):
            transition(tmp_path, rec.id, state, res())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        transition(tmp_path, rec.id, State.acked, ("human-cli", "", TS1))  # type: ignore[arg-type]
    for bad in ("esc_123", "ESC_" + "0" * 24, rec.id + "0", "", "../x", None, 7):
        with pytest.raises(UnknownEscalation):
            transition(tmp_path, bad, State.acked, res())  # type: ignore[arg-type]


def test_i613_unknown_id_absent_store_corrupt_store(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(UnknownEscalation):
        transition(empty, _access().id, State.acked, res())
    assert list(empty.iterdir()) == []  # neither escalations.jsonl nor .ledger.lock
    full = tmp_path / "full"
    full.mkdir()
    path, rec = _store_in(full, State.open)
    before = snap(path)
    with pytest.raises(UnknownEscalation):
        transition(full, "esc_" + "0" * 24, State.acked, res())
    assert snap(path) == before
    corrupt = tmp_path / "corrupt"
    corrupt.mkdir()
    (corrupt / ESCALATIONS_FILE).write_bytes(b'{"schema": "bughunter/escalation@2"}\n')
    with pytest.raises(StoreError):
        transition(corrupt, rec.id, State.acked, res())
    assert (corrupt / ESCALATIONS_FILE).read_bytes() == b'{"schema": "bughunter/escalation@2"}\n'


def test_i613_one_lock_and_one_load_per_transition(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    _, rec = _store_in(tmp_path, State.open)
    locks: list[Path] = []
    loads: list[Path] = []
    real_lock, real_load = store_mod.ledger_lock, store_mod.load

    def lock(target_dir: Path) -> AbstractContextManager[bool]:
        locks.append(target_dir)
        return real_lock(target_dir)

    def counted_load(target_dir: Path) -> dict[str, EscalationRecord]:
        loads.append(target_dir)
        return real_load(target_dir)

    monkeypatch.setattr(store_mod, "ledger_lock", lock)
    monkeypatch.setattr(store_mod, "load", counted_load)
    assert transition(tmp_path, rec.id, State.acked, res())[::2] == (State.open, True)
    assert len(locks) == 1 and len(loads) == 1
    # same state: still one of each; the previous state is the one read under the lock
    assert transition(tmp_path, rec.id, State.acked, res())[::2] == (State.acked, False)
    assert len(locks) == 2 and len(loads) == 2
    assert transition(tmp_path, rec.id, State.resolved, res())[::2] == (State.acked, True)
    assert len(locks) == 3 and len(loads) == 3


def test_i613_re_emission_after_transitions_stays_unchanged(tmp_path: Path) -> None:
    path, rec = _store_in(tmp_path, State.open)
    transition(tmp_path, rec.id, State.acked, res("", TS2))
    transition(tmp_path, rec.id, State.resolved, res("ajouté à scope.json", TS3))
    assert len(path.read_bytes().splitlines()) == 4  # open, scope, acked, resolved
    os.utime(path, ns=(10**18, 10**18))
    before = snap(path)
    assert upsert_many(tmp_path, [rec]) == (0, 1)  # insert-only: never reopened
    assert snap(path) == before
    stored = load(tmp_path)[rec.dedup_key]
    assert stored.state is State.resolved and stored.ts == rec.ts
    assert stored.resolution == res("ajouté à scope.json", TS3)


# --- I614 `bughunter escalations` ------------------------------------------------------------

@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """No card, no guard, no HTTP client may be built by ``bughunter escalations``."""
    def never(*_a: object, **_k: object) -> object:
        raise AssertionError("escalations built a card / guard / HTTP client")

    monkeypatch.setattr(cli, "make_provider", never)
    monkeypatch.setattr(cli, "load_model_card", never)
    monkeypatch.setattr(config, "build_guard", never)
    monkeypatch.setattr(cli, "HttpClient", never)


@pytest.fixture
def ws(offline: None) -> Path:
    tdir = config.target_dir(T)
    tdir.mkdir(parents=True)
    upsert_many(tdir, [_access(TS1), _scope(ts=TS2), _logic(TS2), _policy(TS3)])
    return tdir


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = cli.main(["escalations", T, *argv])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def line(r: EscalationRecord) -> str:
    subj = " ".join(f"{k}={v}" for k, v in vars(r.subject).items() if v is not None) or "-"
    return (f"{r.id} {r.state.value} {r.reason_code.value} {r.family.value} {subj} "
            f"dedup_key={r.dedup_key} ask={r.ask}")


def test_i614_no_workspace(tmp_path: Path, offline: None,
                           capsys: pytest.CaptureFixture[str]) -> None:
    for argv in ([], ["--all"], ["ack", _access().id], ["resolve", _access().id, "--note", "x"]):
        code, out, err = run(capsys, *argv)
        assert (code, out) == (2, "")
        assert err == (f"error: no workspace for '{T}': run bughunter recon {T} first\n")
    assert files(tmp_path) <= {"home"} and not (tmp_path / "workspaces").exists()


def test_i614_list_exact_lines_sorted_open_only(ws: Path,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    path = ws / ESCALATIONS_FILE
    os.utime(path, ns=(10**18, 10**18))
    before, tree = snap(path), files(ws)
    code, out, err = run(capsys)
    assert code == 0 and err == ""
    # sort (ts, dedup_key): TS1 access, TS2 logic: < scope?:, TS3 policy
    assert out.splitlines() == [
        line(_access()), line(_logic()), line(_scope()), line(_policy()),
        "escalations: 4 open, 4 total -> escalations.jsonl"]
    assert out.splitlines()[0] == (
        f"{_access().id} open ACCESS_ENV_OR_SECRET_MISSING ACCESS origin=host-a.example:8080 "
        f"dedup_key=access:{T}:host-a.example:8080 "
        f"ask={ASK[ReasonCode.ACCESS_ENV_OR_SECRET_MISSING]}")
    assert out.splitlines()[3] == (
        f"{_policy().id} open SCOPE_AUTOMATION_POLICY_CONFLICT SCOPE - "
        f"dedup_key=policy:{T}:window ask={ASK[ReasonCode.SCOPE_AUTOMATION_POLICY_CONFLICT]}")
    assert snap(path) == before and files(ws) == tree  # read-only: not even .ledger.lock
    assert not (ws / LEDGER_LOCK_NAME).exists() or LEDGER_LOCK_NAME in tree


def test_i614_list_default_open_and_all(ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, "ack", _logic().id)[0] == 0
    assert run(capsys, "resolve", _policy().id, "--note", "fenêtre élargie")[0] == 0
    code, out, _ = run(capsys)
    assert code == 0 and out.splitlines() == [
        line(_access()), line(_scope()), "escalations: 2 open, 4 total -> escalations.jsonl"]
    code, out, _ = run(capsys, "--all")
    stored = load(ws)
    assert code == 0 and out.splitlines() == [
        line(_access()), line(stored[_logic().dedup_key]), line(_scope()),
        line(stored[_policy().dedup_key]), "escalations: 2 open, 4 total -> escalations.jsonl"]
    assert " acked " in out and " resolved " in out
    for hidden in (HUMAN_ACTOR, "fenêtre", "leads.json", "scope.json:", "probe", "notebook"):
        assert hidden not in out, hidden  # never a resolution nor a trigger


def test_i614_empty_or_absent_store_lists_nothing_and_creates_nothing(
        offline: None, capsys: pytest.CaptureFixture[str]) -> None:
    tdir = config.target_dir(T)
    tdir.mkdir(parents=True)
    code, out, err = run(capsys, "--all")
    assert (code, out, err) == (0, "escalations: 0 open, 0 total -> escalations.jsonl\n", "")
    assert list(tdir.iterdir()) == []


@pytest.mark.parametrize(("action", "state"), [("ack", State.acked),
                                               ("resolve", State.resolved),
                                               ("dismiss", State.dismissed)])
def test_i614_transitions_persist(ws: Path, capsys: pytest.CaptureFixture[str], action: str,
                                  state: State) -> None:
    rid = _access().id
    argv = [action, rid] + ([] if action == "ack" else ["--note", "ticket 42"])
    code, out, err = run(capsys, *argv)
    assert (code, out, err) == (0, f"escalations: {rid} open -> {state.value}\n", "")
    stored = load(ws)[_access().dedup_key]
    assert stored.state is state and stored.resolution is not None
    assert stored.resolution.actor == "human-cli"
    assert stored.resolution.note == ("" if action == "ack" else "ticket 42")
    assert RECORD_ID_RE.fullmatch(stored.id) and stored.ts == TS1
    code, out, err = run(capsys, *argv)  # replay: the same state is a no-op
    assert (code, out, err) == (0, f"escalations: {rid} already {state.value}; nothing written\n",
                                "")


def test_i614_ack_then_resolve_prints_the_previous_state(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rid = _policy().id
    assert run(capsys, "ack", rid)[1] == f"escalations: {rid} open -> acked\n"
    assert run(capsys, "resolve", rid)[1] == f"escalations: {rid} acked -> resolved\n"
    code, out, err = run(capsys, "dismiss", rid)
    assert (code, out) == (2, "")
    assert err == "error: escalations: a resolved escalation cannot become dismissed; " \
                  "nothing written\n"


def spy_store_access(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """ONE shared counter per store primitive (hyp. 780): a counting wrapper that calls the
    original, installed on EVERY name a caller could reach it by — ``load`` on the package and
    on ``store``, ``ledger_lock`` on ``store`` and on ``memory.durable``."""
    real_load, real_lock = store_mod.load, durable.ledger_lock
    assert esc_pkg.load is real_load and store_mod.ledger_lock is real_lock
    counts = {"load": 0, "ledger_lock": 0}

    def counted_load(target_dir: Path) -> dict[str, EscalationRecord]:
        counts["load"] += 1
        return real_load(target_dir)

    def counted_lock(target_dir: Path) -> AbstractContextManager[bool]:
        counts["ledger_lock"] += 1
        return real_lock(target_dir)

    for module in (esc_pkg, store_mod):
        monkeypatch.setattr(module, "load", counted_load)
    for module in (store_mod, durable):
        monkeypatch.setattr(module, "ledger_lock", counted_lock)
    return counts


@pytest.mark.parametrize(("start", "argv", "expected"), [
    (State.open, ["ack"], "open -> acked"),
    (State.open, ["resolve", "--note", "ticket 42"], "open -> resolved"),
    (State.acked, ["resolve", "--note", "ticket 42"], "acked -> resolved"),
    (State.open, ["dismiss"], "open -> dismissed"),
    (State.acked, ["dismiss", "--note", "ticket 42"], "acked -> dismissed"),
    (State.acked, ["ack"], "already acked; nothing written"),
    (State.resolved, ["resolve"], "already resolved; nothing written"),
], ids=["ack", "resolve-from-open", "resolve-from-acked", "dismiss-from-open",
        "dismiss-from-acked", "noop-acked", "noop-resolved"])
def test_i614_one_load_and_one_lock_per_cli_transition(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        start: State, argv: list[str], expected: str) -> None:
    """The ONLY store access of a CLI transition is ``transition`` itself: EXACTLY one ``load``
    and one ``ledger_lock`` IN TOTAL, and the printed old state is the one it RETURNED (no
    lock-free pre-read for the display, hyp. 780)."""
    rid = _access().id
    if start is not State.open:  # the starting state is set BEFORE the spies are installed
        transition(ws, rid, start, res("first", TS2))
    counts = spy_store_access(monkeypatch)
    code, out, err = run(capsys, argv[0], rid, *argv[1:])
    assert (code, out, err) == (0, f"escalations: {rid} {expected}\n", "")
    assert counts == {"load": 1, "ledger_lock": 1}


def test_i614_list_and_refusals_touch_the_store_as_specified(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    counts = spy_store_access(monkeypatch)
    assert run(capsys, "--all")[0] == 0
    assert counts == {"load": 1, "ledger_lock": 0}  # the list: one read, never a lock
    assert run(capsys, "resolve", _access().id, "--note", "50%")[0] == 2
    assert counts == {"load": 1, "ledger_lock": 0}  # a refused note: store neither read nor locked
    assert run(capsys, "ack", "esc_123")[0] == 2
    assert counts == {"load": 1, "ledger_lock": 0}  # a malformed id: refused by `transition`


LAZY_IMPORT = frozenset({"SUBJECT_KEYS", "State", "StoreError", "TransitionRefused",
                         "UnknownEscalation", "human_resolution", "load", "transition"})


def _cmd_escalations_node() -> ast.FunctionDef:
    tree = ast.parse((REPO / "src" / "bughunter" / "cli.py").read_text(encoding="utf-8"))
    (node,) = [n for n in tree.body
               if isinstance(n, ast.FunctionDef) and n.name == "cmd_escalations"]
    return node


def test_i614_ast_eight_lazy_names_one_load_call_one_transition() -> None:
    fn = _cmd_escalations_node()
    imports = [n for n in ast.walk(fn) if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert len(imports) == 1  # ONE lazy import statement
    (imp,) = imports
    assert isinstance(imp, ast.ImportFrom)
    assert (imp.module, imp.level) == ("bughunter.escalation", 0)
    names = [alias.name for alias in imp.names]
    assert all(alias.asname is None for alias in imp.names)
    assert len(names) == len(LAZY_IMPORT) == 8 and set(names) == LAZY_IMPORT
    assert "RECORD_ID_RE" not in {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
    calls = [n.func.id for n in ast.walk(fn)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
    assert calls.count("load") == 1 and calls.count("transition") == 1
    (assign,) = [n for n in ast.walk(fn) if isinstance(n, ast.Assign)
                 and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name)
                 and n.value.func.id == "transition"]
    (target,) = assign.targets
    assert isinstance(target, ast.Tuple)
    assert [e.id for e in target.elts if isinstance(e, ast.Name)] == ["previous", "rec",
                                                                       "written"]


def _print_arg_nodes(fn: ast.AST) -> set[int]:
    """ids of every node under the arguments of a ``print(...)`` call."""
    inside: set[int] = set()
    for node in ast.walk(fn):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "print"):
            for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                inside.update(id(sub) for sub in ast.walk(arg))
    return inside


def test_i614_ast_no_other_read_of_the_store() -> None:
    """The ONLY read of the store is the ONE ``load`` (list) and ``transition`` (decision): no
    ``open``, no ``read_text`` / ``read_bytes`` / ``read_jsonl``, and the file name appears only
    in the frozen ``print`` messages of §S18B.9 (never a built path)."""
    fn = _cmd_escalations_node()
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
    names = [c.func.id for c in calls if isinstance(c.func, ast.Name)]
    attrs = [c.func.attr for c in calls if isinstance(c.func, ast.Attribute)]
    assert "open" not in names and "open" not in attrs
    for reader in ("read_text", "read_bytes", "read_jsonl"):
        assert reader not in attrs and reader not in names, reader
    assert names.count("load") == 1
    inside_print = _print_arg_nodes(fn)
    mentions = [n for n in ast.walk(fn) if isinstance(n, ast.Constant)
                and isinstance(n.value, str) and ESCALATIONS_FILE in n.value]
    assert mentions  # the summary line and the StoreError message do name it
    assert all(id(n) in inside_print for n in mentions)


def test_i614_scrubbed_note_is_reported_on_stderr(ws: Path,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    rid = _scope().id
    code, out, err = run(capsys, "dismiss", rid, "--note", "hors scope; password=hunter2")
    assert (code, out, err) == (0, f"escalations: {rid} open -> dismissed\n", f"{SCRUBBED}\n")
    stored = load(ws)[_scope().dedup_key].resolution
    assert stored is not None and "hunter2" not in stored.note
    assert stored.note == redact_observation_text(stored.note)
    assert b"hunter2" not in (ws / ESCALATIONS_FILE).read_bytes()


@pytest.mark.parametrize("note", ["50%", "a%3Db", "alice@corp.example", "u:pw@h.example",
                                  "a\nb", "a\tb", "x" * 501])
def test_i614_refused_note_writes_nothing(ws: Path, capsys: pytest.CaptureFixture[str],
                                          note: str) -> None:
    path = ws / ESCALATIONS_FILE
    before, tree = snap(path), files(ws)
    code, out, err = run(capsys, "resolve", _access().id, "--note", note)
    assert (code, out, err) == (2, "", f"{REFUSED}\n")
    assert snap(path) == before and files(ws) == tree


@pytest.mark.parametrize("rid", ["esc_" + "0" * 24, "esc_123", "../../etc/passwd",
                                 "esc_eyJhbGciOiJIUzI1NiJ9", "x; password=hunter2"])
def test_i614_unknown_id_is_never_echoed(ws: Path, capsys: pytest.CaptureFixture[str],
                                         rid: str) -> None:
    path = ws / ESCALATIONS_FILE
    before = snap(path)
    for argv in (["ack", rid], ["resolve", rid, "--note", "ticket 9"],
                 ["dismiss", rid, "--note", "ticket 9"]):
        code, out, err = run(capsys, *argv)
        assert (code, out, err) == (2, "", f"{UNKNOWN}\n")
        assert rid not in out + err and "ticket 9" not in out + err
    assert snap(path) == before


def test_i614_absent_store_transition_creates_nothing(offline: None,
                                                      capsys: pytest.CaptureFixture[str]
                                                      ) -> None:
    tdir = config.target_dir(T)
    tdir.mkdir(parents=True)
    assert run(capsys, "ack", _access().id) == (2, "", f"{UNKNOWN}\n")
    assert list(tdir.iterdir()) == []


@pytest.mark.parametrize("corrupt", [b"not json\n", b'{"schema": "bughunter/escalation@2"}\n'])
def test_i614_invalid_store(offline: None, capsys: pytest.CaptureFixture[str],
                            corrupt: bytes) -> None:
    tdir = config.target_dir(T)
    tdir.mkdir(parents=True)
    path = tdir / ESCALATIONS_FILE
    path.write_bytes(corrupt)
    for argv in ([], ["--all"], ["ack", _access().id], ["dismiss", _access().id]):
        assert run(capsys, *argv) == (2, "", f"{INVALID}\n")
    assert path.read_bytes() == corrupt


def test_i614_oserror_is_reported_by_class_name(offline: None,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    tdir = config.target_dir(T)
    (tdir / ESCALATIONS_FILE).mkdir(parents=True)  # a directory: reading it is an OSError
    for argv in ([], ["ack", _access().id]):
        assert run(capsys, *argv) == (
            1, "", "error: escalations: IsADirectoryError; nothing written\n")


def test_i614_parser_forms(ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as err:
        cli.main(["escalations", T, "ack", _access().id, "--note", "x"])
    assert err.value.code == 2  # --note is not an `ack` option
    with pytest.raises(SystemExit):
        cli.main(["escalations", T, "reopen", _access().id])
    with pytest.raises(SystemExit):
        cli.main(["escalations", T, "ack"])
    capsys.readouterr()
    code = cli.main(["escalations", T, "--all", "ack", _access().id])  # --all ignored
    assert code == 0 and capsys.readouterr().out.startswith(f"escalations: {_access().id} open")
    args = cli.build_parser().parse_args(["escalations", T])
    assert (args.esc_action, args.show_all, args.func) == (None, False, cli.cmd_escalations)
    args = cli.build_parser().parse_args(["escalations", T, "resolve", "esc_x"])
    assert (args.esc_action, args.esc_id, args.note) == ("resolve", "esc_x", "")
    for table in (cli.CARD_DEFAULT_COMMANDS, cli._CARDLESS_COMMANDS, cli._SUBCOMMAND_DEST):
        assert "escalations" not in table
    assert cli._fixed_errors(argparse.Namespace(command="escalations")) is False


# --- I615 benign: the note ---------------------------------------------------------------------

NOTE_SEEDS = [
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "eyJzdWIiOiIxIn0"),
    ("AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
    ("Authorization: Bearer s3cr3tT0k3nValue", "s3cr3tT0k3nValue"),
    ("Cookie: a=b", "a=b"),
    ("password=hunter2", "hunter2"),
    ("alice@corp.example", "alice"),
    ("u:pw@h.example", "pw@h"),
    ("x%3Dy", "%3D"),
]


@pytest.mark.parametrize(("note", "seed"), NOTE_SEEDS)
def test_i615_a_seeded_note_is_refused_or_scrubbed(ws: Path, capsys: pytest.CaptureFixture[str],
                                                   note: str, seed: str) -> None:
    code, out, err = run(capsys, "resolve", _access().id, "--note", note)
    data = (ws / ESCALATIONS_FILE).read_bytes()
    assert seed.encode() not in data and seed not in out + err
    assert code in (0, 2)
    if code == 2:
        assert err == f"{REFUSED}\n"
    else:
        assert err == f"{SCRUBBED}\n"
    for record in load(ws).values():
        if record.resolution is not None:
            for text in (record.resolution.note, record.resolution.actor):
                assert redact_observation_text(text) == text  # WHOLE fixed point
            assert record.resolution.actor == HUMAN_ACTOR


@pytest.mark.parametrize("note", ["alice\uff20corp.example", "alice\ufe6bcorp.example",
                                  "\uff053D", "\ufe6a3D"], ids=["fw-at", "small-at",
                                                                "fw-percent", "small-percent"])
def test_i615_a_lookalike_note_is_refused_and_nothing_is_written(
        ws: Path, capsys: pytest.CaptureFixture[str], note: str) -> None:
    path = ws / ESCALATIONS_FILE
    os.utime(path, ns=(10**18, 10**18))
    before, tree = snap(path), files(ws)
    for argv in (["resolve", _access().id, "--note", note],
                 ["dismiss", _scope().id, "--note", note]):
        code, out, err = run(capsys, *argv)
        assert (code, out, err) == (2, "", f"{REFUSED}\n")
        assert note not in out + err
    assert snap(path) == before and files(ws) == tree
    assert all(r.state is State.open for r in load(ws).values())


def test_i615_human_resolution_never_names_the_user(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USER", "alice")
    monkeypatch.setenv("LOGNAME", "alice")
    r = human_resolution("", now=lambda: FIXED_NOW)
    assert (r.actor, r.note, r.ts) == ("human-cli", "", TS1)


# --- I617 docs (the reviewer greps; pinned here too) ------------------------------------------

SHARED_2 = (
    "bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la "
    "cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` "
    "(notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` "
    "(hunt/validate : origine injoignable au transport, accès manquant ou simple panne), "
    "`AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), "
    "`LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), "
    "`SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre "
    "horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de "
    "réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête "
    "à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre "
    "`AUTH_SECOND_ACCOUNT_NEEDED` et "
    "`LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne "
    "ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, "
    "N already present`). Quand une sortie affiche une ligne "
    "`escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque "
    "`reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et "
    "`dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les "
    "autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou "
    "financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans "
    "code.")
SEVEN = ("bh", "bh-recon", "bh-notebook", "bh-hunt", "bh-validate", "bh-report",
         "bh-escalations")


def _escalation_paragraphs(name: str) -> list[str]:
    text = (COMMANDS / f"{name}.md").read_text(encoding="utf-8")
    block = text[text.index("## Escalade humaine\n"):]
    return [p.strip("\n") for p in block.split("\n\n")[1:] if p.strip()]


def test_i617_the_two_shared_paragraphs_are_identical_in_the_seven_files() -> None:
    assert {p.stem for p in COMMANDS.glob("bh*.md")} == set(SEVEN)
    first = {name: tuple(_escalation_paragraphs(name)[:2]) for name in SEVEN}
    assert len(set(first.values())) == 1
    assert first["bh"][1] == SHARED_2
    assert first["bh"][0].startswith("Si tu rencontres un mur d'auth/signup")
    for path in [*(REPO / ".claude").rglob("*.md")]:
        assert "ne définit encore aucun" not in path.read_text(encoding="utf-8"), path


REPORT_LINE = (
    "- En dernière ligne de son flux, s'il y en a une : `escalations: N recorded, M already "
    "present -> escalations.jsonl` (parfois suivie de ` (K not recorded)`), ou sur stderr "
    "`note: escalations: not recorded (<Classe>); no existing escalations.jsonl line "
    "rewritten`. Relaie-la telle quelle, puis applique « Escalade humaine ».")


@pytest.mark.parametrize(("name", "section", "after"), [
    ("bh-hunt", "## 3. Rapporter les lignes réellement imprimées\n",
     "- Sur stderr : `auto-hunt: skipped unreachable lead: family=… origin=… (<erreur>)`."),
    ("bh-validate", "## 2. Lancer\n", "- Viennent ensuite `findings: <workspace>/findings.jsonl`"),
])
def test_i617_the_report_line_ends_the_hunt_and_validate_lists(name: str, section: str,
                                                                after: str) -> None:
    text = (COMMANDS / f"{name}.md").read_text(encoding="utf-8")
    body = text[text.index(section):]
    items = body.split("\n\n")[2 if name == "bh-validate" else 1].split("\n")
    assert items[-1] == REPORT_LINE  # the LAST bullet of the list
    assert items[-2].startswith(after)
    for other in SEVEN:
        if other not in ("bh-hunt", "bh-validate"):
            assert REPORT_LINE not in (COMMANDS / f"{other}.md").read_text(encoding="utf-8")


def test_i617_index_readme_and_wrapper() -> None:
    bh = (COMMANDS / "bh.md").read_text(encoding="utf-8")
    readme = (REPO / ".claude" / "README.md").read_text(encoding="utf-8")
    sentence = "À tout moment : `/bh-escalations <cible>` (hors ligne)."
    assert sentence in bh and sentence in readme
    assert ("| `bughunter escalations` | Hors ligne. Liste les escalades enregistrées "
            "(`reason_code`, `ask`) ; `ack` / `resolve` / `dismiss` seulement sur demande "
            "explicite de l'humain. |") in bh
    assert "| `bughunter escalations` (hors ligne) |" in readme
    assert "- **Escalades enregistrées, jamais décidées à la place de l'humain.**" in readme
    assert "Pas d'escalade codée" not in readme
    for text in (bh, readme):
        for row in (ln for ln in text.splitlines() if ln.startswith("| `/bh")):
            cells = re.split(r"(?<!\\)\|", row)
            assert len(cells) == (5 if text is bh else 4), row  # no unescaped `|` in a cell
    wrapper = (COMMANDS / "bh-escalations.md").read_text(encoding="utf-8")
    assert wrapper.startswith("---\ndescription: ")
    assert ('argument-hint: "<cible> [--all] | <cible> ack <id> | <cible> resolve <id> '
            '[--note TEXTE] | <cible> dismiss <id> [--note TEXTE]"') in wrapper
    assert "```bash\nbughunter escalations $ARGUMENTS\n```" in wrapper
    report = (COMMANDS / "bh-report.md").read_text(encoding="utf-8")
    rules = report[report.index("## Règles\n"):report.index("## 1. Lancer")]
    assert rules in wrapper and "ls -dt" not in wrapper
    assert wrapper.index("## 1. Lancer") < wrapper.index("## 2. Rapporter") < wrapper.index(
        "## Escalade humaine")
    parser = cli.build_parser()
    argv = re.findall(r"^bughunter escalations (.+)$", wrapper, re.MULTILINE)
    assert argv == ["$ARGUMENTS"] and parser is not None


def _iter_lines(path: Path) -> Iterator[dict[str, Any]]:
    for raw in path.read_bytes().splitlines():
        yield json.loads(raw)


def test_i613_audit_trail_is_kept_in_the_file(tmp_path: Path) -> None:
    path, rec = _store_in(tmp_path, State.open)
    transition(tmp_path, rec.id, State.acked, res("", TS2))
    transition(tmp_path, rec.id, State.dismissed, res("panne passagère", TS3))
    trail = [(d["state"], d["resolution"]) for d in _iter_lines(path) if d["id"] == rec.id]
    assert trail == [("open", None),
                     ("acked", {"actor": "human-cli", "note": "", "ts": TS2}),
                     ("dismissed", {"actor": "human-cli", "note": "panne passagère", "ts": TS3})]
    assert dataclasses.replace(rec, state=State.dismissed,
                               resolution=res("panne passagère", TS3)) == load(tmp_path)[
        rec.dedup_key]
