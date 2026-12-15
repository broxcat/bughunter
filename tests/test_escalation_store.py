"""S18-ESCALATION-REGISTRY — ``escalations.jsonl`` store (PLAN §S18.4, I598).

Insert-if-absent by ``dedup_key`` under ONE ``ledger_lock``: one line per key (file and
batch), a present key is never rewritten (a human decision is never reopened), a corrupt
store is refused whole (nothing written), a torn last line is tolerated, an empty batch
touches nothing. Hermetic: ``tmp_path`` only, synthetic ``*.example`` data.
"""

from __future__ import annotations

import dataclasses
import json
import os
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

import pytest

from bughunter.escalation import store
from bughunter.escalation.record import (
    EscalationRecord,
    ReasonCode,
    Resolution,
    State,
    Subject,
    Trigger,
    TriggerSource,
    make_record,
    to_json_dict,
)
from bughunter.escalation.store import ESCALATIONS_FILE, StoreError, load, upsert_many
from bughunter.memory.durable import LEDGER_LOCK_NAME

TS = "2026-12-15T10:00:00.123Z"
TS_LATER = "2026-12-20T09:00:00.000Z"
OLD_NS = 1_000_000_000_000_000_000  # an mtime far from "now": any write would change it


def rec(host: str = "a.example", *, ts: str = TS,
        target: str = "demo.example") -> EscalationRecord:
    return make_record(ReasonCode.SCOPE_AMBIGUOUS_ASSET, target=target,
                       subject=Subject(host=host),
                       trigger=Trigger(TriggerSource.notebook, raw_ref="leads.json"),
                       dedup_key=f"scope?:{target}:{host}", ts=ts)


def line(r: EscalationRecord) -> bytes:
    return (json.dumps(to_json_dict(r), ensure_ascii=False, sort_keys=True) + "\n").encode()


def path_of(tdir: Path) -> Path:
    return tdir / ESCALATIONS_FILE


def freeze(path: Path) -> tuple[bytes, int, int]:
    os.utime(path, ns=(OLD_NS, OLD_NS))
    st = path.stat()
    return path.read_bytes(), st.st_mtime_ns, st.st_ino


def snapshot(path: Path) -> tuple[bytes, int, int]:
    st = path.stat()
    return path.read_bytes(), st.st_mtime_ns, st.st_ino


# --- basics ----------------------------------------------------------------------------------

def test_i598_file_name_and_error_type() -> None:
    assert ESCALATIONS_FILE == "escalations.jsonl"
    assert issubclass(StoreError, ValueError)


def test_i598_absent_file_loads_empty(tmp_path: Path) -> None:
    assert load(tmp_path) == {}
    assert list(tmp_path.iterdir()) == []


def test_i598_empty_batch_creates_nothing(tmp_path: Path) -> None:
    assert upsert_many(tmp_path, []) == (0, 0)
    assert upsert_many(tmp_path, iter(())) == (0, 0)
    assert list(tmp_path.iterdir()) == []  # neither escalations.jsonl nor .ledger.lock


def test_i598_lines_are_canonical_json(tmp_path: Path) -> None:
    a, b = rec("a.example"), rec("b.example")
    assert upsert_many(tmp_path, [a, b]) == (2, 0)
    data = path_of(tmp_path).read_bytes()
    assert data == line(a) + line(b)
    assert "à scope.json".encode() in data  # UTF-8, ensure_ascii=False (hyp. 752)
    assert load(tmp_path) == {a.dedup_key: a, b.dedup_key: b}
    assert (tmp_path / LEDGER_LOCK_NAME).exists()


# --- one line per dedup_key ------------------------------------------------------------------

def test_i598_one_line_per_key_within_a_batch(tmp_path: Path) -> None:
    first, again = rec("a.example"), rec("a.example", ts=TS_LATER)
    assert upsert_many(tmp_path, [first, again, rec("b.example"), first]) == (2, 2)
    data = path_of(tmp_path).read_bytes()
    assert data == line(first) + line(rec("b.example"))  # the FIRST of the batch is kept


def test_i598_one_line_per_key_across_runs(tmp_path: Path) -> None:
    assert upsert_many(tmp_path, [rec("a.example"), rec("b.example")]) == (2, 0)
    assert upsert_many(tmp_path, [rec("c.example", ts=TS_LATER), rec("a.example", ts=TS_LATER),
                                  rec("b.example", ts=TS_LATER)]) == (1, 2)
    rows = path_of(tmp_path).read_bytes().splitlines()
    keys = [json.loads(r)["dedup_key"] for r in rows]
    assert keys == ["scope?:demo.example:a.example", "scope?:demo.example:b.example",
                    "scope?:demo.example:c.example"]
    assert load(tmp_path)["scope?:demo.example:a.example"].ts == TS  # first observation kept


def test_i598_reupsert_leaves_bytes_and_mtime_unchanged(tmp_path: Path) -> None:
    batch = [rec("a.example"), rec("b.example")]
    upsert_many(tmp_path, batch)
    before = freeze(path_of(tmp_path))
    assert upsert_many(tmp_path, [rec("b.example", ts=TS_LATER), rec("a.example")]) == (0, 2)
    assert snapshot(path_of(tmp_path)) == before


@pytest.mark.parametrize("state", [State.acked, State.resolved, State.dismissed])
def test_i598_a_human_decision_is_never_reopened(tmp_path: Path, state: State) -> None:
    decided = dataclasses.replace(rec("a.example"), state=state,
                                  resolution=Resolution("analyst", "decided", TS_LATER))
    assert upsert_many(tmp_path, [decided]) == (1, 0)
    before = freeze(path_of(tmp_path))
    reopened = rec("a.example", ts="2027-01-01T00:00:00.000Z")
    assert reopened.state is State.open
    assert upsert_many(tmp_path, [reopened]) == (0, 1)
    assert snapshot(path_of(tmp_path)) == before
    kept = load(tmp_path)[decided.dedup_key]
    assert kept == decided and kept.state is state and kept.resolution is not None


def test_i598_duplicate_key_in_the_file_last_wins(tmp_path: Path) -> None:
    first, later = rec("a.example"), rec("a.example", ts=TS_LATER)
    path_of(tmp_path).write_bytes(line(first) + line(later))
    assert load(tmp_path) == {first.dedup_key: later}
    before = freeze(path_of(tmp_path))
    assert upsert_many(tmp_path, [rec("a.example")]) == (0, 1)
    assert snapshot(path_of(tmp_path)) == before


# --- corrupt store: refused whole, nothing written -------------------------------------------

def _doc(**change: Any) -> bytes:
    doc = to_json_dict(rec("z.example"))
    doc.update(change)
    return (json.dumps(doc) + "\n").encode()


CORRUPT: dict[str, bytes] = {
    "not-json": b"not json\n",
    "json-array": b"[1, 2]\n",
    "json-string": b'"x"\n',
    "invalid-utf8": b"\xff\xfe\n",
    "schema-2": _doc(schema="bughunter/escalation@2"),
    "forged-id": _doc(id="esc_ffffffffffffffffffffffff"),
    "unknown-key": _doc(extra=1),
    "unknown-code": _doc(reason_code="SCOPE_UNKNOWN"),
    "userinfo-host": _doc(subject={"host": "user:pw@z.example", "origin": None,
                                   "endpoint_id": None, "lead_key": None, "finding_id": None,
                                   "identity": None}),
    "nested-too-deep": b"[" * 100_000 + b"\n",
}


@pytest.mark.parametrize("where", ["first", "middle", "last-complete"])
@pytest.mark.parametrize("case", list(CORRUPT))
def test_i598_corrupt_line_or_invalid_record_is_a_store_error(tmp_path: Path, case: str,
                                                              where: str) -> None:
    good = line(rec("a.example"))
    bad = CORRUPT[case]
    data = {"first": bad + good, "middle": good + bad + line(rec("b.example")),
            "last-complete": good + bad}[where]
    path_of(tmp_path).write_bytes(data)
    before = freeze(path_of(tmp_path))
    with pytest.raises(StoreError):
        load(tmp_path)
    with pytest.raises(StoreError):
        upsert_many(tmp_path, [rec("new.example")])
    assert snapshot(path_of(tmp_path)) == before  # intact: nothing appended, nothing repaired


# --- torn tail: tolerated, then repaired by the next (locked) append -------------------------

def test_i598_torn_last_line_is_tolerated(tmp_path: Path) -> None:
    good = line(rec("a.example"))
    torn = b'{"schema": "bughunter/escalation@1", "id": "esc_'
    path_of(tmp_path).write_bytes(good + torn)
    assert load(tmp_path) == {rec("a.example").dedup_key: rec("a.example")}
    before = freeze(path_of(tmp_path))
    assert upsert_many(tmp_path, [rec("a.example")]) == (0, 1)  # nothing new: not even repaired
    assert snapshot(path_of(tmp_path)) == before
    assert upsert_many(tmp_path, [rec("b.example")]) == (1, 0)
    assert path_of(tmp_path).read_bytes() == good + line(rec("b.example"))


def test_i598_complete_last_line_without_newline_is_kept(tmp_path: Path) -> None:
    good = line(rec("a.example"))
    path_of(tmp_path).write_bytes(good[:-1])  # lost only its "\n"
    assert upsert_many(tmp_path, [rec("b.example")]) == (1, 0)
    assert path_of(tmp_path).read_bytes() == good + line(rec("b.example"))


# --- one lock, one load ----------------------------------------------------------------------

def test_i598_one_lock_one_load_per_batch(tmp_path: Path,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real_lock, real_load = store.ledger_lock, store.load

    def lock(target_dir: Path) -> AbstractContextManager[bool]:
        calls.append("lock")
        return real_lock(target_dir)

    def counted_load(target_dir: Path) -> dict[str, EscalationRecord]:
        calls.append("load")
        return real_load(target_dir)

    monkeypatch.setattr(store, "ledger_lock", lock)
    monkeypatch.setattr(store, "load", counted_load)
    assert upsert_many(tmp_path, [rec("a.example"), rec("b.example"), rec("c.example")]) == (3, 0)
    assert calls == ["lock", "load"]
    calls.clear()
    assert upsert_many(tmp_path, []) == (0, 0)
    assert calls == []


def test_i598_store_error_happens_before_any_write(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    appended: list[Path] = []

    def spy(path: Path, record: Any, *, repair: bool) -> str:
        appended.append(path)
        raise AssertionError("append after a StoreError")

    path_of(tmp_path).write_bytes(b"not json\n")
    monkeypatch.setattr(store, "append_jsonl", spy)
    with pytest.raises(StoreError):
        upsert_many(tmp_path, [rec("a.example")])
    assert appended == []
