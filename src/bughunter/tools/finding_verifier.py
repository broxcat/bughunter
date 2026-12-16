"""finding_verifier — the deterministic, NON-AI anti-FP barrier.

PURE: reads ONLY regular files under ``raw_dir``; no network, no model, no clock, no write.
Re-checks a DECLARED, machine-re-verifiable signal against the raw artefacts the agent
captured (and a baseline), on RAW BYTES (no HTML parsing, no case folding). Three binary
signal kinds. The agent provides the proof; this code verifies it. It never reads outside
``raw_dir`` (anti-exfiltration): a ref must resolve to a regular file UNDER ``raw_dir``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MARKER_MAX: Final = 256  # bound on a declared marker's length (bytes)
_HEAD_SEP: Final = b"\r\n\r\n"
_ELAPSED_HEADER: Final = "X-Bughunter-Elapsed-Ms"  # http_fetch's synthetic HEAD line (timing)

# --- POST request-metadata (shared contract with tools.recon.http_fetch; PLAN §S19B.3) --------
# These three head-line NAMES are MIRRORED (not imported) from http_fetch, to keep this module's
# import surface (no bughunter.tools.recon.http_fetch dependency). A test proves equality by
# importing http_fetch only there (the I631(f) precedent). A POST artefact carries these synthetic
# head lines; a GET artefact has NONE of them, so the request-aware branch stays INACTIVE for GET.
_REQ_METHOD_HEADER: Final = "X-Bughunter-Req-Method"
_REQ_CTYPE_HEADER: Final = "X-Bughunter-Req-Content-Type"
_REQ_INPUTS_HEADER: Final = "X-Bughunter-Req-Inputs"
_INPUTS_TRUNCATED: Final = "(truncated)"  # the literal written when inputs exceed REQ_INPUTS_MAX

# Frozen refusal reasons for the conditional (POST-only) attributability check (PLAN §S19B.4).
_REASON_CTYPE: Final = "content-type differs between the two POST artefacts"
_REASON_INPUTS: Final = "POST inputs missing or unattributable (truncated/unparsable)"
_REASON_FIELDSET: Final = "POST requests differ in their field set, not in one injected field"
_REASON_MARKER: Final = "the marker is not carried by the single differing POST field"
_REASON_TRIAL: Final = (
    "a trial's TRUE/FALSE POST requests are not attributable to one injected field"
)
# Appended to ``diff`` on success when the attributability branch was ACTIVE (anti-leak: NO field
# name, NO value — only this fixed label).
_ATTR_SUFFIX: Final = "; request attributable (same POST, one input field differs)"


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


def _head_value(path: Path, header: str) -> str | None:
    """The stripped value on the first ``<header>:`` HEAD line (before ``\\r\\n\\r\\n``), or
    ``None`` when absent. Only ``partition`` on the FIRST ``:`` so a JSON value that itself
    contains ``:`` (the inputs line) is returned whole. Pure (reads only ``path``)."""
    data = path.read_bytes()
    idx = data.find(_HEAD_SEP)
    head = data if idx == -1 else data[:idx]
    for line in head.decode("utf-8", errors="replace").splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip() == header:
            return value.strip()
    return None


def request_method(path: Path) -> str:
    """The POST artefact's ``X-Bughunter-Req-Method`` value, or ``"GET"`` when the line is absent
    (a GET artefact, v1.78.1-exact). Exposed for ``emit_finding`` (records ``Endpoint.method``)."""
    value = _head_value(path, _REQ_METHOD_HEADER)
    return value if value is not None else "GET"


def request_content_type(path: Path) -> str | None:
    """The ``X-Bughunter-Req-Content-Type`` value (``form``/``json``), or ``None`` when absent."""
    return _head_value(path, _REQ_CTYPE_HEADER)


def request_inputs(path: Path) -> dict[str, object] | None:
    """The ``X-Bughunter-Req-Inputs`` line parsed as a JSON object, or ``None`` when absent, the
    exact literal ``(truncated)``, not valid JSON, or not a JSON object at the root."""
    raw = _head_value(path, _REQ_INPUTS_HEADER)
    if raw is None or raw == _INPUTS_TRUNCATED:
        return None
    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _attributable(a: Path, b: Path) -> tuple[bool, str, str | None]:
    """Conditional (POST-only) attributability of a differential between two artefacts.

    Returns ``(ok, reason, key)``:

    - **INACTIVE** — either artefact is NOT a POST (``request_method != "POST"``): ``(True, "",
      None)``; the caller behaves EXACTLY as v1.78.1 (GET / no-metadata unchanged).
    - **structural refusal** — both POST but content-type differs, inputs is ``None`` on either,
      or the input field-SETS differ: ``(False, <frozen reason>, None)``.
    - **active, EXACTLY one field differs**: ``(True, "", <the one differing key>)``.
    - **active, 0 or >1 fields differ**: ``(False, "", None)`` — the caller supplies its own
      count-failure reason (marker vs trial).

    Pure: reads only the two head-metadata lines of ``a`` and ``b``."""
    if request_method(a) != "POST" or request_method(b) != "POST":
        return (True, "", None)
    if request_content_type(a) != request_content_type(b):
        return (False, _REASON_CTYPE, None)
    ia, ib = request_inputs(a), request_inputs(b)
    if ia is None or ib is None:
        return (False, _REASON_INPUTS, None)
    if set(ia) != set(ib):
        return (False, _REASON_FIELDSET, None)
    diff_keys = [k for k in ia if ia[k] != ib[k]]
    if len(diff_keys) == 1:
        return (True, "", diff_keys[0])
    return (False, "", None)


def _attributable_pairs(
    pairs: tuple[tuple[Path, Path], ...], count_reason: str
) -> tuple[bool, VerifyResult | None]:
    """Run ``_attributable`` over each ``(a, b)`` pair (boolean/timing trials). Returns
    ``(active_any, refusal)``: ``refusal`` is a ``_refuse(...)`` ``VerifyResult`` as soon as a POST
    pair fails (structural reason, or ``count_reason`` when 0/>1 fields differ), else ``None``;
    ``active_any`` is True when at least one pair was an ACTIVE (POST) attributable check."""
    active_any = False
    for a, b in pairs:
        ok, reason, key = _attributable(a, b)
        if reason:
            return (active_any, _refuse(reason))
        if not (ok and key is None):  # this trial is an ACTIVE (POST) check
            active_any = True
            if key is None:  # both POST but 0 or >1 fields differ
                return (active_any, _refuse(count_reason))
    return (active_any, None)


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
    # ADDITIVE (PLAN §S19B.4): after the v1.78.1 checks, prove — for a POST pair ONLY — that the
    # baseline and the marker-bearing response are the SAME request bar one injected field, and
    # that the marker is carried by THAT field. GET / no-metadata => INACTIVE => unchanged.
    ok, reason, key = _attributable(base, resp)
    if reason:
        return _refuse(reason)
    active = not (ok and key is None)
    if active:
        if key is None:  # both POST but 0 or >1 fields differ
            return _refuse(_REASON_MARKER)
        ir, ib = request_inputs(resp), request_inputs(base)
        if (
            ir is None
            or ib is None
            or marker not in str(ir[key])
            or marker in str(ib[key])
        ):
            return _refuse(_REASON_MARKER)
    diff = (
        f"marker_raw_reflection: marker present raw in {resp.name}, "
        f"absent from baseline {base.name}"
    ) + (_ATTR_SUFFIX if active else "")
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
    # ADDITIVE (PLAN §S19B.4): for any POST trial, the TRUE/FALSE pair must differ in EXACTLY one
    # injected field (NoSQLi $ne/$eq, body markers). GET trials are INACTIVE (v1.78.1 exact).
    active, refusal = _attributable_pairs(((f1, t1), (f2, t2)), _REASON_TRIAL)
    if refusal is not None:
        return refusal
    diff = (
        "boolean_differential: TRUE vs FALSE differ reproducibly over 2 trials "
        f"(dir={'+' if d1 > 0 else '-'})"
    ) + (_ATTR_SUFFIX if active else "")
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
    # ADDITIVE (PLAN §S19B.4): uniform POST-only attributability on each (fast, slow) trial.
    active, refusal = _attributable_pairs(((fast1, slow1), (fast2, slow2)), _REASON_TRIAL)
    if refusal is not None:
        return refusal
    diff = (
        f"timing_differential: slow-fast >= {min_delta} ms reproduced over 2 trials"
    ) + (_ATTR_SUFFIX if active else "")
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
