"""sqli_probe: boolean/error/timing injectability signals, true negatives, and the mutation
("test des tests") checks proving each guard is load-bearing.

A small, honest SQL emulator stands in for a quoted string sink (``WHERE user_id='<v>'``): it
respects quote balance, strips ``-- ``/``#`` comments, and evaluates top-level ``AND``
conditions, so the benign payloads behave as they would against a real vulnerable/safe sink.
Timing uses a VIRTUAL clock (the mock advances it on a real ``SLEEP``) so the time-based signal
is tested deterministically with no wall-clock sleeping.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

import bughunter.tools.vuln.sqli_probe as sqli_mod
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.sqli_probe import (
    SqliProbe,
    boolean_trial,
    build_variants,
    error_signal,
    error_signature,
    similar,
    timing_signal,
)

_URL = "https://api.test/vulnerabilities/sqli/"
_MYSQL_ERROR = (
    "You have an error in your SQL syntax; check the manual that corresponds to your "
    "MySQL server version for the right syntax to use near '''' at line 1"
)
# Two long, structurally distinct bodies so the normalized boolean comparison is robust: ROW ~=
# baseline even after a reflected payload is stripped; NOROW clearly diverges.
_ROW = (
    "<html><body><h2>Vulnerability: SQL Injection</h2>"
    "<pre>ID: {v}<br />First name: admin<br />Surname: administrator</pre>"
    "</body></html>"
)
_NOROW = (
    "<html><body><h2>Vulnerability: SQL Injection</h2>"
    "<pre>ID: {v}</pre><p>No results were returned for that identifier.</p>"
    "</body></html>"
)


# --- a small, honest quoted-string-sink SQL emulator -------------------------


def _strip_sql_comment(stmt: str) -> str:
    out: list[str] = []
    in_q = False
    i = 0
    while i < len(stmt):
        ch = stmt[i]
        if ch == "'":
            in_q = not in_q
            out.append(ch)
            i += 1
            continue
        if not in_q and (stmt.startswith("--", i) or ch == "#"):
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_and(stmt: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_q = False
    i = 0
    while i < len(stmt):
        ch = stmt[i]
        if ch == "'":
            in_q = not in_q
            cur.append(ch)
            i += 1
            continue
        if not in_q and stmt[i : i + 5].upper() == " AND ":
            parts.append("".join(cur))
            cur = []
            i += 5
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _eval_cond(cond: str) -> bool:
    m = re.fullmatch(r"\s*(.+?)\s*=\s*(.+?)\s*", cond)
    if not m:
        return True  # a non-equality clause (e.g. SLEEP(n)) does not falsify the row
    left = m.group(1).strip().strip("'")
    right = m.group(2).strip().strip("'")
    if left.lower() == "user_id":
        return right == "1"  # the baseline row
    return left == right


def _classify(v: str) -> str:
    """Return 'error' | 'row' | 'norow' for ``WHERE user_id='<v>'``."""
    stripped = _strip_sql_comment(f"user_id='{v}'")
    if stripped.count("'") % 2 != 0:
        return "error"
    conds = _split_top_and(stripped)
    return "row" if all(_eval_cond(c) for c in conds) else "norow"


def _id_of(request: httpx.Request) -> str:
    if request.method == "GET":
        return request.url.params.get("id", "")
    if (request.headers.get("content-type") or "").startswith("application/json"):
        return str(json.loads(request.content or b"{}").get("id", ""))
    return parse_qs(request.content.decode()).get("id", [""])[0]


# --- sinks -------------------------------------------------------------------


def _vuln_inband_sink() -> httpx.MockTransport:
    """In-band sink: leaks a MySQL error on a syntax break AND is boolean-differential."""

    def handle(request: httpx.Request) -> httpx.Response:
        v = _id_of(request)
        cat = _classify(v)
        if cat == "error":
            body = f"<html><body><pre>ID: {v}</pre><p>{_MYSQL_ERROR}</p></body></html>"
        else:
            body = (_ROW if cat == "row" else _NOROW).format(v=v)
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _blind_boolean_sink() -> httpx.MockTransport:
    """Fully blind: no error ever; only a boolean true/false difference in the body."""

    def handle(request: httpx.Request) -> httpx.Response:
        cat = _classify(_id_of(request))
        exists = cat == "row"  # a syntax break is swallowed → behaves like 'no row'
        msg = (
            "User ID exists in the database."
            if exists
            else "User ID is MISSING from the database."
        )
        return httpx.Response(200, text=f"<html><body><p>{msg}</p></body></html>",
                              headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _safe_sink() -> httpx.MockTransport:
    """Parameterised (prepared) sink: the value is bound, never interpreted as SQL."""

    def handle(request: httpx.Request) -> httpx.Response:
        v = _id_of(request)
        body = (_ROW if v == "1" else _NOROW).format(v=v)  # literal match only; no error ever
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _error_in_baseline_sink() -> httpx.MockTransport:
    """A noisy sink that ALWAYS shows a SQL error (even on the baseline) and is NOT
    boolean-differential — the hard false-positive bar for the error signal."""

    def handle(request: httpx.Request) -> httpx.Response:
        v = _id_of(request)
        body = f"<html><body><pre>ID: {v}</pre><p>{_MYSQL_ERROR}</p></body></html>"
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _flaky_sink() -> httpx.MockTransport:
    """The string FALSE payload diverges only on the FIRST trial, then stops (flaky page).

    No SQL error, and every other payload is non-differential, so the ONLY way to a finding is
    the string-context boolean differential — which does not reproduce across both trials.
    """
    state = {"false_calls": 0}
    false_payload = "1' AND '1'='2"

    def handle(request: httpx.Request) -> httpx.Response:
        v = _id_of(request)
        if v == false_payload:
            state["false_calls"] += 1
            cat = "norow" if state["false_calls"] == 1 else "row"  # diverges only once
        elif v == "1" or v == "1' AND '1'='1":
            cat = "row"
        else:
            cat = "row"  # numeric/comment/error payloads: non-differential, no error
        body = (_ROW if cat == "row" else _NOROW).format(v=v)
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _static_sink() -> httpx.MockTransport:
    """A static page that ignores the parameter (always the baseline row, never an error).

    Not injectable: TRUE and FALSE both look like the baseline, so the boolean divergence guard
    must reject it. Used to prove that guard is load-bearing.
    """

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=_ROW.format(v=_id_of(request)),
                              headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _classify_numeric(v: str) -> str:
    """Numeric context ``WHERE user_id = <v>`` with mysqli_real_escape_string-style quoting:
    a quote is backslash-escaped so it can never break out (never an error), and a quoted value
    cannot match the numeric column — so only an unquoted numeric payload injects."""
    s = _strip_sql_comment(v)
    if "'" in s:
        return "norow"  # escaped quote is inert → string/comment payloads neutralised, no error
    conds = _split_top_and(f"user_id = {s}")
    return "row" if all(_eval_cond(c) for c in conds) else "norow"


def _classify_trailing_or(v: str) -> str:
    """String sink with an always-true trailing clause: ``WHERE user_id='<v>' OR username='admin'``.
    The trailing OR makes every un-commented payload return a row, so ONLY a comment that cuts
    the trailing clause exposes the boolean differential."""
    stripped = _strip_sql_comment(f"user_id='{v}' OR username='admin'")
    if stripped.count("'") % 2 != 0:
        return "error"
    if " OR username='admin'" in stripped:
        return "row"  # the always-true OR branch survived (no comment removed it)
    return "row" if all(_eval_cond(c) for c in _split_top_and(stripped)) else "norow"


def _classify_string_limit(v: str) -> str:
    """String sink with a trailing ``LIMIT 1`` (DVWA-high shape); still leaks errors."""
    stripped = _strip_sql_comment(f"user_id='{v}' LIMIT 1")
    if stripped.count("'") % 2 != 0:
        return "error"
    stripped = re.sub(r"\s+LIMIT\s+\d+\s*$", "", stripped, flags=re.IGNORECASE)
    return "row" if all(_eval_cond(c) for c in _split_top_and(stripped)) else "norow"


def _numeric_sink() -> httpx.MockTransport:
    """DVWA-'medium'-style: numeric context, quotes escaped, submitted via POST. No error ever."""

    def handle(request: httpx.Request) -> httpx.Response:
        v = _id_of(request)
        body = (_ROW if _classify_numeric(v) == "row" else _NOROW).format(v=v)
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _trailing_or_filter_sink() -> httpx.MockTransport:
    """A blind sink whose always-true trailing clause defeats every un-commented payload — only
    the comment variant (``-- -`` / ``#``) exposes the differential."""

    def handle(request: httpx.Request) -> httpx.Response:
        exists = _classify_trailing_or(_id_of(request)) == "row"  # errors swallowed (blind)
        msg = ("User ID exists in the database." if exists
               else "User ID is MISSING from the database.")
        return httpx.Response(200, text=f"<html><body><p>{msg}</p></body></html>",
                              headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _string_limit_sink() -> httpx.MockTransport:
    """DVWA-'high'-style: string context with a trailing ``LIMIT 1``; leaks a MySQL error."""

    def handle(request: httpx.Request) -> httpx.Response:
        v = _id_of(request)
        cat = _classify_string_limit(v)
        if cat == "error":
            body = f"<html><body><pre>ID: {v}</pre><p>{_MYSQL_ERROR}</p></body></html>"
        else:
            body = (_ROW if cat == "row" else _NOROW).format(v=v)
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


class _Clock:
    """A virtual monotonic clock; the mock advances it to simulate a SLEEP with no real wait."""

    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def _timing_sink(clock: _Clock, *, slow_on: str) -> httpx.MockTransport:
    """Blind-timing sink. ``slow_on`` controls which SLEEP requests advance the clock:
    'sleep' (only SLEEP(n>0) — genuinely injectable), 'any-sleep' (SLEEP(0) too — a host that
    is slow on every SLEEP), or 'all' (every request — a uniformly slow host).
    """

    def handle(request: httpx.Request) -> httpx.Response:
        v = _id_of(request)
        m = re.search(r"SLEEP\((\d+)\)", v)
        is_sleep = m is not None
        is_positive_sleep = is_sleep and int(m.group(1)) > 0  # type: ignore[union-attr]
        should_delay = (
            slow_on == "all"
            or (slow_on == "any-sleep" and is_sleep)
            or (slow_on == "sleep" and is_positive_sleep)
        )
        if should_delay:
            clock.advance(2.0)
        # fully blind, non-differential, no error: timing is the only possible signal
        return httpx.Response(200, text="<html><body><p>ok</p></body></html>",
                              headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def _env(
    transport: httpx.MockTransport, tmp_path: Path, *,
    sleep_seconds: float = 2.0, monotonic: object | None = None,
) -> tuple[SqliProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    kwargs: dict[str, object] = {"sleep_seconds": sleep_seconds}
    if monotonic is not None:
        kwargs["monotonic"] = monotonic
    return SqliProbe(http, sessions, **kwargs), guard, ctx  # type: ignore[arg-type]


def _args(method: str = "GET", **extra: object) -> dict[str, object]:
    return {"url": _URL, "param": "id", "method": method, "identity": "A", **extra}


# --- positive signals --------------------------------------------------------


def test_error_based_confirmed_with_evidence(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_vuln_inband_sink(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["signal_type"] == "error"
    assert facts["engine"] == "mysql"
    assert facts["captured"] is True
    assert Path(facts["response_ref"]).exists()
    assert Path(facts["request_ref"]).exists()
    # the session cookie never leaks into the captured evidence
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_boolean_blind_confirmed(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_blind_boolean_sink(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["signal_type"] == "boolean"
    assert facts["variant_used"] == "string"


def test_boolean_blind_confirmed_post(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_blind_boolean_sink(), tmp_path)
    facts = probe.run(_args(method="POST"), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["signal_type"] == "boolean"


# --- S11-B: opt-in JSON body mode (primary _send only) -----------------------


def _recording_inband_sink(reqs: list[tuple[str | None, bytes]]) -> httpx.MockTransport:
    """The in-band sink, recording each request's content-type + body (id read JSON-aware)."""

    def handle(request: httpx.Request) -> httpx.Response:
        reqs.append((request.headers.get("content-type"), request.content))
        v = _id_of(request)
        cat = _classify(v)
        if cat == "error":
            body = f"<html><body><pre>ID: {v}</pre><p>{_MYSQL_ERROR}</p></body></html>"
        else:
            body = (_ROW if cat == "row" else _NOROW).format(v=v)
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def test_json_body_off_post_is_urlencoded(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_inband_sink(reqs), tmp_path)
    probe.run(_args(method="POST", extra_params={"q": "test"}), guard, ctx)
    assert reqs
    for ct, body in reqs:
        assert ct == "application/x-www-form-urlencoded"
        assert body.startswith(b"q=test&id=")  # extra first, injected param last


def test_json_body_on_post_emits_application_json(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_inband_sink(reqs), tmp_path)
    facts = probe.run(
        _args(method="POST", extra_params={"q": "test"}, json_body=True), guard, ctx
    ).facts
    assert facts["confirmed"] is True  # same decision, regardless of encoding
    assert facts["signal_type"] == "error"
    assert reqs
    for ct, body in reqs:
        assert ct == "application/json"
        data = json.loads(body)
        assert data["q"] == "test"
        assert "id" in data


def test_json_body_ignored_on_get(tmp_path: Path) -> None:
    reqs: list[tuple[str | None, bytes]] = []
    probe, guard, ctx = _env(_recording_inband_sink(reqs), tmp_path)
    facts = probe.run(_args(method="GET", json_body=True), guard, ctx).facts
    assert facts["confirmed"] is True
    assert reqs
    for ct, body in reqs:
        assert body == b""
        assert ct != "application/json"


# --- DVWA-style regimes: the variant cycling beats each level (low/medium/high/blind) ---------


def test_dvwa_medium_numeric_context_confirmed_via_numeric_variant(tmp_path: Path) -> None:
    # DVWA 'medium': numeric sink, quotes escaped, POST. The string/comment variants (all carry a
    # quote) are neutralised; only the quote-free NUMERIC variant injects.
    probe, guard, ctx = _env(_numeric_sink(), tmp_path)
    facts = probe.run(_args(method="POST"), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["signal_type"] == "boolean"
    assert facts["variant_used"] == "numeric"


def test_dvwa_high_string_with_limit_confirmed(tmp_path: Path) -> None:
    # DVWA 'high': string context with a trailing LIMIT 1; still injectable (error leaks).
    probe, guard, ctx = _env(_string_limit_sink(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True


def test_comment_variant_beats_trailing_clause_filter(tmp_path: Path) -> None:
    # A blind sink whose always-true trailing OR clause defeats every un-commented payload;
    # only the comment variant (which cuts the trailing clause) exposes the differential.
    probe, guard, ctx = _env(_trailing_or_filter_sink(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["signal_type"] == "boolean"
    assert facts["variant_used"] in ("comment-dash", "comment-hash")


# --- true negatives (zero false positive) ------------------------------------


def test_parameterised_sink_is_a_true_negative(tmp_path: Path) -> None:
    # A prepared statement is not injectable: TRUE and FALSE both fail to match the baseline row,
    # and no SQL error ever surfaces → zero findings.
    probe, guard, ctx = _env(_safe_sink(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is False
    assert facts["signal_type"] is None


def test_error_already_in_baseline_is_not_a_finding(tmp_path: Path) -> None:
    # A page that always shows a SQL error (baseline included) must NOT be reported.
    probe, guard, ctx = _env(_error_in_baseline_sink(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is False


def test_flaky_differential_is_not_a_finding(tmp_path: Path) -> None:
    # The differential appears on trial 1 but not trial 2 → not reproducible → no finding.
    probe, guard, ctx = _env(_flaky_sink(), tmp_path)
    facts = probe.run(_args(), guard, ctx).facts
    assert facts["confirmed"] is False


# --- timing (gated) ----------------------------------------------------------


def test_timing_off_by_default_sends_no_sleep(tmp_path: Path) -> None:
    clock = _Clock()
    probe, guard, ctx = _env(_timing_sink(clock, slow_on="sleep"), tmp_path, monotonic=clock)
    facts = probe.run(_args(), guard, ctx).facts  # enable_timing not set
    assert facts["timing_attempted"] is False
    assert facts["confirmed"] is False


def test_timing_confirmed_when_enabled(tmp_path: Path) -> None:
    clock = _Clock()
    probe, guard, ctx = _env(_timing_sink(clock, slow_on="sleep"), tmp_path, monotonic=clock)
    facts = probe.run(_args(enable_timing=True), guard, ctx).facts
    assert facts["timing_attempted"] is True
    assert facts["confirmed"] is True
    assert facts["signal_type"] == "timing"


def test_timing_uniformly_slow_host_is_not_a_finding(tmp_path: Path) -> None:
    # Every request is slow (baseline included) → the delay is the server, not an injection.
    clock = _Clock()
    probe, guard, ctx = _env(_timing_sink(clock, slow_on="all"), tmp_path, monotonic=clock)
    facts = probe.run(_args(enable_timing=True), guard, ctx).facts
    assert facts["confirmed"] is False


# --- clean error handling ----------------------------------------------------


def test_missing_url_or_param_is_a_clean_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_blind_boolean_sink(), tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        probe.run({"param": "id"}, guard, ctx)


# --- module-level decision contracts -----------------------------------------


def test_error_signature_recognises_each_engine() -> None:
    assert error_signature("You have an error in your SQL syntax near") == "mysql"
    assert error_signature("ERROR: syntax error at or near \"'\"") == "postgresql"
    assert error_signature("Unclosed quotation mark after the character string") == "mssql"
    assert error_signature("ORA-00933: SQL command not properly ended") == "oracle"
    assert error_signature("sqlite3.OperationalError: unrecognized token:") == "sqlite"
    assert error_signature("just a normal page, nothing to see") is None


def test_error_signal_requires_absence_from_baseline() -> None:
    assert error_signal(_MYSQL_ERROR, "clean baseline") == "mysql"
    assert error_signal(_MYSQL_ERROR, _MYSQL_ERROR) is None  # pre-existing ⇒ not a signal


def test_boolean_trial_contract() -> None:
    assert boolean_trial("same page here", "same page here", "same page here") is False
    assert boolean_trial(
        "the baseline body", "a totally different body!!", "the baseline body"
    ) is True


def test_timing_signal_contract() -> None:
    # sleep slow, control+baseline fast → True; any of the fast-guards failing → False
    assert timing_signal(10, 10, 2000, 2.0) is True
    assert timing_signal(10, 2000, 2000, 2.0) is False   # control slow
    assert timing_signal(2000, 10, 2000, 2.0) is False   # baseline slow
    assert timing_signal(10, 10, 100, 2.0) is False      # sleep not slow enough


# --- mutation tests ("test des tests"): each guard is load-bearing --------------------------
# For every guard, the FALSE-POSITIVE scenario yields NO finding with the real code; disabling
# just that guard (via a module-level seam) flips the SAME scenario to a (false) finding —
# proving the guard is exactly what prevents it.


def test_error_absent_from_baseline_guard_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe, guard, ctx = _env(_error_in_baseline_sink(), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["confirmed"] is False  # real: guard holds

    # Mutant: an error_signal that ignores the baseline (reports any error in the attempt).
    monkeypatch.setattr(
        sqli_mod, "error_signal", lambda attempt, baseline: error_signature(attempt)
    )
    probe2, guard2, ctx2 = _env(_error_in_baseline_sink(), tmp_path)
    assert probe2.run(_args(), guard2, ctx2).facts["confirmed"] is True  # false positive


def test_reproducibility_guard_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe, guard, ctx = _env(_flaky_sink(), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["confirmed"] is False  # real: 2 trials required

    # Mutant: a single boolean trial accepts the one-off coincidence.
    monkeypatch.setattr(sqli_mod, "_BOOLEAN_TRIALS", 1)
    probe2, guard2, ctx2 = _env(_flaky_sink(), tmp_path)
    assert probe2.run(_args(), guard2, ctx2).facts["confirmed"] is True  # false positive


def test_boolean_divergence_guard_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe, guard, ctx = _env(_static_sink(), tmp_path)
    assert probe.run(_args(), guard, ctx).facts["confirmed"] is False  # real: FALSE must diverge

    # Mutant: a trial that drops the FALSE-diverges / TRUE≠FALSE checks (TRUE≈baseline alone).
    monkeypatch.setattr(sqli_mod, "boolean_trial", lambda t, f, b: similar(t, b))
    probe2, guard2, ctx2 = _env(_static_sink(), tmp_path)
    assert probe2.run(_args(), guard2, ctx2).facts["confirmed"] is True  # false positive


def test_timing_control_fast_guard_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A host that is slow on EVERY SLEEP (control included) but fast on the baseline.
    clock = _Clock()
    probe, guard, ctx = _env(_timing_sink(clock, slow_on="any-sleep"), tmp_path, monotonic=clock)
    assert probe.run(_args(enable_timing=True), guard, ctx).facts["confirmed"] is False  # real

    # Mutant: a timing decision that drops the SLEEP(0)-control-must-be-fast guard.
    clock2 = _Clock()
    monkeypatch.setattr(
        sqli_mod, "timing_signal",
        lambda base, ctrl, sleep, n: sleep >= n * 1000.0 * 0.6 and base < n * 1000.0 * 0.5,
    )
    probe2, guard2, ctx2 = _env(
        _timing_sink(clock2, slow_on="any-sleep"), tmp_path, monotonic=clock2
    )
    assert probe2.run(_args(enable_timing=True), guard2, ctx2).facts["confirmed"] is True  # FP


def _assert_benign(payload: str) -> None:
    low = payload.lower()
    assert "union" not in low                       # never a UNION read
    assert "information_schema" not in low           # no schema/column enumeration
    assert "or 1=1" not in low and "or '1'='1" not in low  # no auth-bypass predicate
    assert ";" not in payload                        # no stacked queries
    for bad in ("drop", "delete", "update", "insert", "outfile", "load_file"):
        assert bad not in low                        # nothing destructive


def test_build_variants_are_benign() -> None:
    labels = [v.label for v in build_variants()]
    assert labels == ["string", "numeric", "comment-dash", "comment-hash"]
    for v in build_variants():
        _assert_benign(v.true_payload)
        _assert_benign(v.false_payload)


def test_error_and_timing_payloads_are_benign() -> None:
    # Lock the benign contract for ALL three signal families, not only the boolean variants.
    assert sqli_mod._ERROR_PAYLOADS == ("1'", "1')")
    for payload in sqli_mod._ERROR_PAYLOADS:
        _assert_benign(payload)
    # The exact SLEEP forms the timing branch constructs (single-statement, bounded).
    for payload in (
        f"1' AND SLEEP({sqli_mod._fmt_seconds(2.0)})-- -",
        "1' AND SLEEP(0)-- -",
    ):
        _assert_benign(payload)
