"""finding_verifier — the deterministic, NON-AI anti-FP barrier.

PURE: reads ONLY regular files under ``raw_dir``; no network, no model, no clock, no write.
Re-checks a DECLARED, machine-re-verifiable signal against the raw artefacts the agent
captured (and a baseline), on RAW BYTES (no HTML parsing, no case folding). Three binary
signal kinds. The agent provides the proof; this code verifies it. It never reads outside
``raw_dir`` (anti-exfiltration): a ref must resolve to a regular file UNDER ``raw_dir``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MARKER_MAX: Final = 256  # bound on a declared marker's length (bytes)
_HEAD_SEP: Final = b"\r\n\r\n"
_ELAPSED_HEADER: Final = "X-Bughunter-Elapsed-Ms"  # http_fetch's synthetic HEAD line (timing)


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of a signal re-check. ``diff`` is scrubbed proof when ``ok``; ``reason`` is
    the refusal motive otherwise. ``request_ref``/``response_ref`` name the primary artefact."""

    ok: bool
    request_ref: str
    response_ref: str
    diff: str
    reason: str


def _refuse(reason: str) -> VerifyResult:
    return VerifyResult(ok=False, request_ref="", response_ref="", diff="", reason=reason)


def _resolve_in(ref: object, raw_dir: Path) -> Path | None:
    """Resolve ``ref`` to an absolute path and return it ONLY if it is a regular file under
    ``raw_dir`` (anti path-escape / anti-exfiltration). ``None`` otherwise."""
    if not isinstance(ref, str) or not ref:
        return None
    try:
        p = Path(ref).resolve()
    except (OSError, ValueError, RuntimeError):
        return None
    if not p.is_file():
        return None
    root = raw_dir.resolve()
    if p == root or root in p.parents:
        return p
    return None


def _response_body(path: Path) -> bytes:
    """The bytes AFTER the first ``\\r\\n\\r\\n`` (uniform head/body split for http_probe and
    http_fetch artefacts). No separator => the whole file (defensive)."""
    data = path.read_bytes()
    idx = data.find(_HEAD_SEP)
    if idx == -1:
        return data
    return data[idx + len(_HEAD_SEP) :]


def _elapsed_ms(path: Path) -> int | None:
    """The int on the ``X-Bughunter-Elapsed-Ms:`` HEAD line, or ``None`` if absent/unparsable."""
    data = path.read_bytes()
    idx = data.find(_HEAD_SEP)
    head = data if idx == -1 else data[:idx]
    for line in head.decode("utf-8", errors="replace").splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip() == _ELAPSED_HEADER:
            try:
                return int(value.strip())
            except ValueError:
                return None
    return None


def _sign(n: int) -> int:
    return (n > 0) - (n < 0)


def _verify_marker(signal: Mapping[str, object], raw_dir: Path) -> VerifyResult:
    marker = signal.get("marker")
    if not isinstance(marker, str) or not marker:
        return _refuse("marker_raw_reflection requires a non-empty 'marker'")
    needle = marker.encode("utf-8")
    if len(needle) > MARKER_MAX:
        return _refuse(f"marker exceeds {MARKER_MAX} bytes")
    resp = _resolve_in(signal.get("response_ref"), raw_dir)
    if resp is None:
        return _refuse("response_ref missing, not a file, or outside raw_dir")
    base = _resolve_in(signal.get("baseline_ref"), raw_dir)
    if base is None:
        return _refuse("baseline_ref missing, not a file, or outside raw_dir")
    if needle not in _response_body(resp):
        return _refuse("marker not present raw in the response body")
    if needle in _response_body(base):
        return _refuse("marker already present in the baseline (not attacker-introduced)")
    diff = (
        f"marker_raw_reflection: marker present raw in {resp.name}, "
        f"absent from baseline {base.name}"
    )
    return VerifyResult(
        ok=True, request_ref=str(resp), response_ref=str(resp), diff=diff, reason=""
    )


def _verify_boolean(signal: Mapping[str, object], raw_dir: Path) -> VerifyResult:
    t1 = _resolve_in(signal.get("true_ref"), raw_dir)
    f1 = _resolve_in(signal.get("false_ref"), raw_dir)
    t2 = _resolve_in(signal.get("true_ref_2"), raw_dir)
    f2 = _resolve_in(signal.get("false_ref_2"), raw_dir)
    if t1 is None or f1 is None or t2 is None or f2 is None:
        return _refuse("boolean_differential requires four refs resolving under raw_dir")
    bt1, bf1 = _response_body(t1), _response_body(f1)
    bt2, bf2 = _response_body(t2), _response_body(f2)
    if bt1 == bf1 or bt2 == bf2:
        return _refuse("a trial collapsed: TRUE equals FALSE")
    d1 = _sign(len(bt1) - len(bf1))
    d2 = _sign(len(bt2) - len(bf2))
    if d1 == 0 or d2 == 0:
        return _refuse("length delta is zero (direction undefined)")
    if d1 != d2:
        return _refuse("direction inconsistent across the two trials")
    diff = (
        "boolean_differential: TRUE vs FALSE differ reproducibly over 2 trials "
        f"(dir={'+' if d1 > 0 else '-'})"
    )
    return VerifyResult(ok=True, request_ref=str(t1), response_ref=str(t1), diff=diff, reason="")


def _verify_timing(signal: Mapping[str, object], raw_dir: Path) -> VerifyResult:
    min_delta = signal.get("min_delta_ms")
    if isinstance(min_delta, bool) or not isinstance(min_delta, int) or min_delta <= 0:
        return _refuse("timing_differential requires a positive int 'min_delta_ms'")
    slow1 = _resolve_in(signal.get("slow_ref"), raw_dir)
    fast1 = _resolve_in(signal.get("fast_ref"), raw_dir)
    slow2 = _resolve_in(signal.get("slow_ref_2"), raw_dir)
    fast2 = _resolve_in(signal.get("fast_ref_2"), raw_dir)
    if slow1 is None or fast1 is None or slow2 is None or fast2 is None:
        return _refuse("timing_differential requires four refs resolving under raw_dir")
    es1, ef1 = _elapsed_ms(slow1), _elapsed_ms(fast1)
    es2, ef2 = _elapsed_ms(slow2), _elapsed_ms(fast2)
    if es1 is None or ef1 is None or es2 is None or ef2 is None:
        return _refuse("timing requires http_fetch-captured elapsed (X-Bughunter-Elapsed-Ms)")
    if es1 - ef1 < min_delta or es2 - ef2 < min_delta:
        return _refuse(f"slow-fast below {min_delta} ms in at least one trial")
    diff = f"timing_differential: slow-fast >= {min_delta} ms reproduced over 2 trials"
    return VerifyResult(
        ok=True, request_ref=str(slow1), response_ref=str(slow1), diff=diff, reason=""
    )


def verify_finding_signal(signal: Mapping[str, object], raw_dir: Path) -> VerifyResult:
    """Dispatch on ``signal['kind']`` and re-check it against artefacts under ``raw_dir``.

    ACCEPT (``ok=True``) only when the declared signal HOLDS deterministically; otherwise
    REFUSE with a precise reason. Unknown/malformed kind => REFUSE."""
    kind = signal.get("kind")
    if kind == "marker_raw_reflection":
        return _verify_marker(signal, raw_dir)
    if kind == "boolean_differential":
        return _verify_boolean(signal, raw_dir)
    if kind == "timing_differential":
        return _verify_timing(signal, raw_dir)
    return _refuse(f"unknown or missing signal kind: {kind!r}")
