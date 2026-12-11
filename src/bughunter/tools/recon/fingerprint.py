"""Favicon fingerprint (S6-2.1(4)): MurmurHash3 x86_32 in pure Python + the Shodan-compatible
favicon hash. Pure, deterministic, stdlib only (no ``mmh3`` dependency, hyp. 383).

The favicon body itself is fetched by the pipeline through the guarded ``HttpClient``
(``<origin>/favicon.ico`` only, F2 / hyp. 382); this module only hashes bytes it is given.
"""

from __future__ import annotations

import base64
from typing import Final

_MASK32: Final = 0xFFFFFFFF
_C1: Final = 0xCC9E2D51
_C2: Final = 0x1B873593


def _rotl32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & _MASK32


def _scramble(k: int) -> int:
    k = (k * _C1) & _MASK32
    k = _rotl32(k, 15)
    return (k * _C2) & _MASK32


def _fmix32(h: int) -> int:
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK32
    h ^= h >> 16
    return h


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32, SIGNED 32-bit result (as ``mmh3.hash``).

    Vectors: ``b"foo" -> -156908512``; ``b"" -> 0``; ``b"hello" -> 613153351``. The seed is
    taken modulo 2**32 (unsigned, as the reference implementation)."""
    h = seed & _MASK32
    length = len(data)
    body_end = length - (length % 4)
    for i in range(0, body_end, 4):
        h ^= _scramble(int.from_bytes(data[i:i + 4], "little"))
        h = _rotl32(h, 13)
        h = (h * 5 + 0xE6546B64) & _MASK32
    tail = data[body_end:]
    if tail:
        h ^= _scramble(int.from_bytes(tail, "little"))  # same as the k1 ^= tail[i] << 8i cascade
    h = _fmix32(h ^ (length & _MASK32))
    return h - (1 << 32) if h & 0x80000000 else h


def favicon_hash(body: bytes) -> str:
    """Shodan-compatible favicon fingerprint: ``str(mmh3_32(base64.encodebytes(body)))`` —
    the MIME base64 (76-char lines, each ending in ``\\n``), signed decimal.
    ``favicon_hash(b"foo") == "851989093"``."""
    return str(mmh3_32(base64.encodebytes(body)))


__all__ = ["favicon_hash", "mmh3_32"]
