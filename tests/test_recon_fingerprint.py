"""I164 — favicon fingerprint (PLAN S6-2.1(4)): pure-Python MurmurHash3 x86_32 (signed, as
``mmh3.hash``) and the Shodan-compatible ``favicon_hash`` over ``base64.encodebytes``.

Vectors: the PLAN's (``foo``, ``""``, ``hello``, ``favicon_hash(b"foo")``) plus the public
MurmurHash3_x86_32 verification table (unsigned there, signed here), which covers every tail
length 0-3 and several seeds. No new dependency: ``mmh3`` is never imported nor declared.
"""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from bughunter.tools.recon.fingerprint import favicon_hash, mmh3_32

ROOT = Path(__file__).resolve().parents[1]


def _signed(u: int) -> int:
    return u - (1 << 32) if u & 0x80000000 else u


def test_plan_vectors() -> None:
    assert mmh3_32(b"foo") == -156908512
    assert mmh3_32(b"") == 0
    assert mmh3_32(b"hello") == 613153351
    assert favicon_hash(b"foo") == "851989093"
    assert base64.encodebytes(b"foo") == b"Zm9v\n"  # the newline is part of the hashed bytes


@pytest.mark.parametrize(("data", "seed", "unsigned"), [
    (b"", 0, 0x00000000),
    (b"", 1, 0x514E28B7),
    (b"", 0xFFFFFFFF, 0x81F16F39),
    (b"\x00\x00\x00\x00", 0, 0x2362F9DE),
    (b"\xff\xff\xff\xff", 0, 0x76293B50),
    (b"\x21\x43\x65\x87", 0, 0xF55B516B),
    (b"\x21\x43\x65\x87", 0x5082EDEE, 0x2362F9DE),
    (b"\x21\x43\x65", 0, 0x7E4A8634),        # tail 3
    (b"\x21\x43", 0, 0xA0F7B07A),            # tail 2
    (b"\x21", 0, 0x72661CF4),                # tail 1
    (b"\x00\x00\x00", 0, 0x85F0B427),
    (b"\x00\x00", 0, 0x30F4C306),
    (b"\x00", 0, 0x514E28B7),
    (b"aaaa", 0x9747B28C, 0x5A97808A),
    (b"aaa", 0x9747B28C, 0x283E0130),
    (b"aa", 0x9747B28C, 0x5D211726),
    (b"a", 0x9747B28C, 0x7FA09EA6),
    (b"abcd", 0x9747B28C, 0xF0478627),
    (b"abc", 0x9747B28C, 0xC84A62DD),
    (b"ab", 0x9747B28C, 0x74875592),
    (b"Hello, world!", 0x9747B28C, 0x24884CBA),
    (b"The quick brown fox jumps over the lazy dog", 0x9747B28C, 0x2FA826CD),
])
def test_public_murmur3_x86_32_vectors(data: bytes, seed: int, unsigned: int) -> None:
    assert mmh3_32(data, seed) == _signed(unsigned)


@pytest.mark.parametrize("tail", [0, 1, 2, 3])
def test_every_tail_length_is_hashed(tail: int) -> None:
    body = b"\x10\x20\x30\x40\x50\x60\x70\x80"
    data = body + b"\x91\xa2\xb3"[:tail]
    h = mmh3_32(data)
    assert -(1 << 31) <= h < (1 << 31)
    if tail:  # each tail byte changes the hash (the tail is not dropped)
        assert h != mmh3_32(data[:-1] + bytes([data[-1] ^ 1]))


def test_result_is_signed_and_seed_is_taken_modulo_2_32() -> None:
    assert mmh3_32(b"foo") < 0 < mmh3_32(b"hello")
    assert mmh3_32(b"abc", 0x9747B28C + (1 << 32)) == mmh3_32(b"abc", 0x9747B28C)
    assert mmh3_32(b"", -1) == _signed(0x81F16F39)


def test_favicon_hash_uses_mime_base64_lines() -> None:
    body = bytes(range(256)) * 2  # > 57 bytes => several 76-char lines, each ending in \n
    encoded = base64.encodebytes(body)
    assert encoded.count(b"\n") > 1
    assert favicon_hash(body) == str(mmh3_32(encoded))
    assert favicon_hash(body) != str(mmh3_32(base64.b64encode(body)))


def test_favicon_hash_is_signed_decimal() -> None:
    for body in (b"foo", b"", b"\x00" * 300, b"hello"):
        text = favicon_hash(body)
        assert text == str(int(text)) and text.lstrip("-").isdigit()
    assert favicon_hash(b"") == str(mmh3_32(b""))  # encodebytes(b"") == b""


def test_no_new_dependency() -> None:
    assert "mmh3" not in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    source = (ROOT / "src/bughunter/tools/recon/fingerprint.py").read_text(encoding="utf-8")
    assert "import mmh3" not in source
