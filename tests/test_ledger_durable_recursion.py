"""``memory/durable.py`` and over-nested JSON (S2-4 review A6, PLAN §S1.5.1 torn-tail rules).

A line too deeply nested for the JSON decoder (``RecursionError``) is UNDECODABLE, exactly
like a ``ValueError``: as the LAST line it is a torn tail (skipped by readers, truncated by
the next append's repair); in the MIDDLE it is a corrupt line and fails loud with a
``ValueError`` — never a raw ``RecursionError`` traceback, never "repaired".

Hermetic: files under ``tmp_path`` only, benign records, no network.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bughunter.memory.durable import append_jsonl, read_jsonl, repair_tail, torn_tail

_DEEP = 100_000          # far beyond the decoder's nesting limit
_GOOD = {"id": "r1", "v": 1}
_LINE = (json.dumps(_GOOD, sort_keys=True) + "\n").encode()
_TORN_DEEP = [b"[" * _DEEP, b'{"a":' * _DEEP]
_COMPLETE_DEEP = b"[" * _DEEP + b"]" * _DEEP      # valid JSON, still too deep to decode


@pytest.mark.parametrize("tail", [*_TORN_DEEP, _COMPLETE_DEEP])
def test_a_too_deeply_nested_last_line_is_torn(tail: bytes) -> None:
    assert torn_tail(tail) is True
    assert torn_tail(_LINE + tail) is True
    assert torn_tail(_LINE + tail + b"\n") is False       # a terminated line is never torn


@pytest.mark.parametrize("tail", [*_TORN_DEEP, _COMPLETE_DEEP])
def test_read_jsonl_skips_a_too_deeply_nested_last_line(tmp_path: Path, tail: bytes) -> None:
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(_LINE + tail)
    assert read_jsonl(path) == [_GOOD]


@pytest.mark.parametrize("middle", [*_TORN_DEEP, _COMPLETE_DEEP])
def test_a_too_deeply_nested_middle_line_raises_value_error(
    tmp_path: Path, middle: bytes
) -> None:
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(_LINE + middle + b"\n" + _LINE)
    with pytest.raises(ValueError, match="line 2") as exc:
        read_jsonl(path)
    assert not isinstance(exc.value, RecursionError)


@pytest.mark.parametrize("tail", [*_TORN_DEEP, _COMPLETE_DEEP])
def test_repair_truncates_a_too_deeply_nested_torn_tail_then_appends(
    tmp_path: Path, tail: bytes
) -> None:
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(_LINE + tail)
    assert append_jsonl(path, {"id": "r2", "v": 2}, repair=True) == "truncated"
    assert read_jsonl(path) == [_GOOD, {"id": "r2", "v": 2}]
    assert repair_tail(path) == "clean"
