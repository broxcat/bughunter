"""SECOND-ORDER SQL injection: setter (POST, state WRITE) -> reader (distinct endpoint).

A stateful mock mimics DVWA-high's two-step flow: ``POST /vulnerabilities/sqli/session-input.php``
stores ``id`` server-side, then ``GET /vulnerabilities/sqli/`` runs ``WHERE user_id='<stored>'
LIMIT 1`` and renders the result. The probe writes a benign payload via the setter, reads the
reader, and applies the SAME error/boolean confirmation to the READER's response.

Proven (not asserted):
- second-order high (blind reader) -> CONFIRMED via the boolean differential on the reader;
- second-order high (in-band reader) -> CONFIRMED via the SQL-error signal on the reader;
- a PDO/prepared reader -> NO finding (true negative; zero false positive);
- a setter configured but --enable-second-order NOT passed -> the point is skipped, nothing is
  written, no finding (and single-request points are untouched → see test_cli_sqli.py for
  backward-compat of the single-request flow).

Mutation tests ("test des tests") reintroduce a second-order false positive and show the guard
that prevents it: a flaky reader (reproducibility), an error already in the reader's baseline
(error-absent-from-baseline), and a setter with no effect on the reader (boolean divergence).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

import bughunter.tools.vuln.sqli_probe as sqli_mod
from bughunter import cli, config
from bughunter.cli import main
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.sqli_probe import SqliProbe, similar

_MYSQL_ERROR = (
    "You have an error in your SQL syntax; check the manual that corresponds to your "
    "MySQL server version for the right syntax to use near '''' at line 1"
)


# --- quoted-sink emulator (WHERE user_id='<v>' LIMIT 1) ---------------------------------------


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


_EXISTING_IDS = {"1", "2", "3", "4", "5"}  # the reader's user_id column holds 1..5


def _split_top_or(stmt: str) -> list[str]:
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
        if not in_q and stmt[i : i + 4].upper() == " OR ":
            parts.append("".join(cur))
            cur = []
            i += 4
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _eval_cond(cond: str) -> bool:
    m = re.fullmatch(r"\s*(.+?)\s*=\s*(.+?)\s*", cond)
    if not m:
        return True
    left = m.group(1).strip().strip("'")
    right = m.group(2).strip().strip("'")
    if left.lower() == "user_id":
        return right in _EXISTING_IDS  # the query matches a real row only for an existing id
    return left == right


def _matches(where: str) -> bool:
    """Does the WHERE clause (OR of AND-groups) select at least one row?"""
    return any(
        all(_eval_cond(c) for c in _split_top_and(group))
        for group in _split_top_or(where)
    )


def _classify_limit(v: str) -> str:
    """'error' | 'row' | 'norow' for WHERE user_id='<v>' LIMIT 1 (supports AND and OR)."""
    stripped = _strip_sql_comment(f"user_id='{v}' LIMIT 1")
    if stripped.count("'") % 2 != 0:
        return "error"
    stripped = re.sub(r"\s+LIMIT\s+\d+\s*$", "", stripped, flags=re.IGNORECASE)
    return "row" if _matches(stripped) else "norow"


SETTER_PATH = "/vulnerabilities/sqli/session-input.php"
READER_PATH = "/vulnerabilities/sqli/"

# A real DVWA reader page is ~4 KB of nav/menu/footer chrome that is IDENTICAL across requests; the
# only thing a widening boolean oracle changes is at most ONE result row (~40 chars). We reproduce
# that here with ~2 KB of identical chrome so a one-row delta is a tiny fraction of the page — the
# exact condition under which the old whole-page similarity RATIO reads the real divergence as "same
# page" (ratio stays ~0.99, above the threshold). A size-independent differing-character count sees
# it; this mock makes the probe prove it, not just assert it.
_CHROME = (
    "<html><head><title>Damn Vulnerable Web Application (DVWA) :: SQL Injection</title></head>"
    "<body><div id='header'><h1>DVWA</h1></div><div id='nav'><ul>"
    + "".join(f"<li><a href='/vulnerabilities/x{i}/'>Module number {i} in the left menu</a></li>"
            for i in range(24))
    + "</ul></div><div id='main_body'><div class='body_padded'>"
    "<h1>Vulnerability: SQL Injection</h1><div class='vulnerable_code_area'>"
    "<form action='#' method='GET'><p>User ID:</p></form>"
)
_CHROME_FOOT = (
    "</div></div></div><div id='system_info'></div>"
    "<div class='footer'><p>Damn Vulnerable Web Application (DVWA) v1.10 *Development*</p></div>"
    "</body></html>"
)
# The ONE result row a matched (widening) query renders — absent from a zero-row page. It is pulled
# from the DB, NOT an echo of the submitted id, so a zero-row page is byte-identical to the baseline
# (diff == 0), exactly like the real reader.
_RESULT_ROW = "<pre>First name: admin\nSurname: admin</pre>"


def _reader_page(*, row: bool = False, error: bool = False) -> str:
    """A reader response: the large common chrome + the result row and/or SQL error if present."""
    middle = (_RESULT_ROW if row else "") + (f"<p>{_MYSQL_ERROR}</p>" if error else "")
    return _CHROME + middle + _CHROME_FOOT


# DVWA's level is carried by a NON-session identity cookie (``security=high``). It is NOT the PHP
# session cookie and is NOT minted by any Set-Cookie — it only ever rides on the identity header, so
# it is exactly the cookie the old jar-only fix risked dropping on the reader.
_LEVEL_COOKIE = "security"


def _session_of(request: httpx.Request) -> str | None:
    """The PHPSESSID value the request presents (the server's session key), or None."""
    for part in str(request.headers.get("cookie", "")).split(";"):
        name, _sep, value = part.strip().partition("=")
        if name == "PHPSESSID":
            return value
    return None


def _has_cookie(request: httpx.Request, want: str) -> bool:
    """True iff the request's ``Cookie`` header carries a cookie named ``want``."""
    for part in str(request.headers.get("cookie", "")).split(";"):
        name, _sep, _value = part.strip().partition("=")
        if name == want:
            return True
    return False


def _second_order_transport(
    reader: str, *, flaky: bool = False, error_always: bool = False, setter_noop: bool = False,
    calls: dict[str, int] | None = None, posted: list[str] | None = None,
    setter_cookies: list[str | None] | None = None,
    reader_cookies: list[str | None] | None = None,
) -> httpx.MockTransport:
    """Stateful, COOKIE-SENSITIVE setter→reader mock modelling DVWA's PHP session continuity.

    ``session-input.php`` writes ``$_SESSION['id']`` into the PHP session identified by the
    request's ``PHPSESSID``. We model that faithfully: the write is stored under the setter's
    session, and the reader only sees it if it presents the SAME ``PHPSESSID``. When the setter POST
    arrives WITHOUT a ``PHPSESSID`` (the identity cookie alone is not a session yet), the setter
    ESTABLISHES one and returns it via ``Set-Cookie`` — so the reader sees the stored value only if
    the probe reuses that cookie (session continuity). A probe that lets the setter's session cookie
    drop on the reader reads an empty/other session → no divergence → false negative.

    The reader also requires a SECOND, NON-session identity cookie (``security``, DVWA's level): a
    reader missing it reads at the wrong (parameterised/PDO) level → no divergence → true negative.
    So the mock only confirms when the FULL identity (session cookie + ``security`` + the
    setter-minted session) reaches the reader — modelling the real DVWA-high miss the jar-only fix
    left behind (it propagated only the session cookie).

    ``reader`` ∈ {blind, inband, safe}. Optional captures: ``calls`` counts setter POSTs; ``posted``
    records each written id value; ``setter_cookies``/``reader_cookies`` record each request's raw
    ``Cookie`` header so a test can prove the identity cookie travels and the session is reused."""
    store: dict[str, str] = {}
    flip = {"done": False}
    minted = {"n": 0}

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == SETTER_PATH and request.method == "POST":
            if calls is not None:
                calls["setter"] = calls.get("setter", 0) + 1
            if setter_cookies is not None:
                setter_cookies.append(request.headers.get("cookie"))
            resp_headers = {"content-type": "text/html"}
            sid = _session_of(request)
            if sid is None:  # no PHP session yet → establish one (session_start) and hand it back
                minted["n"] += 1
                sid = f"PHPSESS-{minted['n']}"
                resp_headers["set-cookie"] = f"PHPSESSID={sid}; path=/; HttpOnly"
            posted_id = parse_qs(request.content.decode()).get("id", [""])[0]
            if posted is not None:
                posted.append(posted_id)
            if not setter_noop:  # setter_noop models a write with no effect on the reader
                store[sid] = posted_id
            return httpx.Response(200, text="<html><body>stored</body></html>",
                                  headers=resp_headers)
        if path == READER_PATH and request.method == "GET":
            if reader_cookies is not None:
                reader_cookies.append(request.headers.get("cookie"))
            sid = _session_of(request)
            v = store.get(sid, "") if sid is not None else ""  # only this session's stored value
            if not _has_cookie(request, _LEVEL_COOKIE):
                # TWO cookies are required to see the injection: the PHP session cookie (above) AND
                # the non-session identity cookie that selects DVWA's level. A reader that loses the
                # non-session cookie reads at the WRONG level — DVWA falls back to the parameterised
                # (PDO) default — so the stored payload is bound, never injected: zero divergence, a
                # true negative. This is the regression the jar-only fix missed (it modelled only
                # the session cookie): it confirms only when the FULL identity reaches the reader.
                return httpx.Response(200, text=_reader_page(row=v in _EXISTING_IDS),
                                      headers={"content-type": "text/html"})
            if error_always:  # the reader ALWAYS shows a SQL error (baseline included)
                return httpx.Response(200, text=_reader_page(error=True),
                                      headers={"content-type": "text/html"})
            cat = _classify_limit(v)
            # PDO reader: the bound value matches only an existing literal id; else the query runs.
            exists = (v in _EXISTING_IDS) if reader == "safe" else (cat == "row")
            if flaky and exists:
                # The widening (diverging) read succeeds on the FIRST trial only, then stops: the
                # differential is a one-off, so no variant reproduces across both trials.
                exists = not flip["done"]
                flip["done"] = True
            if reader == "inband" and cat == "error":
                body = _reader_page(error=True)
            else:
                # A matched (widening) query renders ONE result row; a zero-row page is the bare
                # chrome — byte-identical to the baseline, so only a genuine divergence shows up.
                body = _reader_page(row=exists)
            return httpx.Response(200, text=body, headers={"content-type": "text/html"})
        return httpx.Response(404)

    return httpx.MockTransport(handle)


# --- probe-level env ---------------------------------------------------------------------------

_HOST = "api.test"
_READER_URL = f"https://{_HOST}{READER_PATH}"
_SETTER_URL = f"https://{_HOST}{SETTER_PATH}"


def _env(transport: httpx.MockTransport, tmp_path: Path) -> tuple[SqliProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset(_HOST)],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN; security=high"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return SqliProbe(http, sessions), guard, ctx


def _so_args() -> dict[str, object]:
    return {
        "url": _READER_URL, "param": "id", "method": "GET", "identity": "A",
        "setter": {"url": _SETTER_URL, "param": "id", "method": "POST",
                   "extra_params": {"Submit": "Submit"}},
    }


# --- probe-level: positive, true negative, mutation --------------------------------------------


def test_second_order_blind_reader_confirmed_boolean(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_second_order_transport("blind"), tmp_path)
    facts = probe.run(_so_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["second_order"] is True
    assert facts["signal_type"] == "boolean"
    assert facts["setter_endpoint"] == _SETTER_URL
    assert facts["reader_endpoint"] == _READER_URL
    # the stored payload is executed by the reader; the session cookie never leaks to evidence
    assert "SECRET-TOKEN" not in Path(facts["response_ref"]).read_text(encoding="utf-8")


def test_second_order_dvwa_high_differential(tmp_path: Path) -> None:
    # DVWA-high second-order validation, decided on the READER, with the brief's exact differential:
    # pose 999 (reader → 0 rows) then the INLINE widening oracle 999' OR '1'='1 (reader → 1
    # LIMIT-bounded row) vs 999' OR '1'='2 (reader → 0 rows) ⇒ reproducible divergence = CONFIRMED.
    posted: list[str] = []
    probe, guard, ctx = _env(_second_order_transport("blind", posted=posted), tmp_path)
    facts = probe.run(_so_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["second_order"] is True
    assert facts["signal_type"] == "boolean"  # the reproducible widening differential on the reader
    # the INLINE variant is the primary oracle: it preserves the reader's LIMIT 1 (one bounded row,
    # no broad disclosure) so it wins before the comment fallback is ever tried.
    assert facts["variant_used"] == "or-inline"
    # the exact DVWA-high payloads were written to the setter (the non-existent-id baseline + the
    # inline widening OR oracle, bounded by the reader's LIMIT 1):
    assert "999" in posted
    assert "999' OR '1'='1" in posted
    assert "999' OR '1'='2" in posted
    # the LIMIT-commenting fallback was NOT needed (it would unbound the result set):
    assert "999' OR '1'='1'-- -" not in posted
    # still benign: never a column-reading / dumping / stacked payload
    joined = " ".join(posted).lower()
    assert "union" not in joined and "information_schema" not in joined
    assert ";" not in joined  # no stacked queries
    for bad in ("drop", "delete", "update", "insert", "outfile", "load_file"):
        assert bad not in joined


def test_second_order_propagates_identity_and_reuses_setter_session(tmp_path: Path) -> None:
    # The fix, made load-bearing by the cookie-sensitive mock: the setter→reader pair must run in
    # ONE session context. (1) every setter POST must carry the identity cookie; (2) the reader must
    # reuse the session the setter established (Set-Cookie) — otherwise it reads an empty/other PHP
    # session and the genuinely injectable stored sink is missed. BEFORE the fix the probe let the
    # setter's Set-Cookie drop on the reader (httpx will not merge its jar into a request that
    # already carries an explicit Cookie header), so this would NOT confirm.
    setter_cookies: list[str | None] = []
    reader_cookies: list[str | None] = []
    probe, guard, ctx = _env(
        _second_order_transport("blind", setter_cookies=setter_cookies,
                                reader_cookies=reader_cookies),
        tmp_path,
    )
    facts = probe.run(_so_args(), guard, ctx).facts
    assert facts["confirmed"] is True  # continuity restored → the stored write is seen
    # (1) identity propagated to EVERY setter POST (the state write runs as the authenticated user):
    assert setter_cookies and all(
        c is not None and "session=SECRET-TOKEN" in c for c in setter_cookies
    )
    # (2) the reader REUSED the session the setter established (continuity), alongside the identity:
    assert reader_cookies and all(
        c is not None and "PHPSESSID=PHPSESS-" in c and "session=SECRET-TOKEN" in c
        for c in reader_cookies
    )


def test_second_order_propagates_all_identity_cookies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The actual DVWA-high regression: it is NOT enough to propagate only the SESSION cookie — the
    # reader must ALSO carry the NON-session identity cookie (``security``) that selects DVWA's
    # level, or it reads at the parameterised (PDO) default and never diverges. The cookie-sensitive
    # mock now REQUIRES both, so this only confirms when the FULL identity reaches the reader.
    setter_cookies: list[str | None] = []
    reader_cookies: list[str | None] = []
    probe, guard, ctx = _env(
        _second_order_transport("blind", setter_cookies=setter_cookies,
                                reader_cookies=reader_cookies),
        tmp_path,
    )
    facts = probe.run(_so_args(), guard, ctx).facts
    assert facts["confirmed"] is True  # confirmed ONLY because the full identity reached the reader

    # (1) the raw requests carried the non-session identity cookie on the setter AND the reader:
    assert setter_cookies and all(c is not None and "security=high" in c for c in setter_cookies)
    assert reader_cookies and all(c is not None and "security=high" in c for c in reader_cookies)
    # (2) redaction-safe self-verification: the NAMES (never values) are reported in facts, and the
    # non-session identity cookie is present on both legs. This FAILS the moment ``security`` is
    # dropped from the reader/setter — the exact signal a real DVWA-high run needs to see.
    assert facts["setter_cookie_names"] is not None and "security" in facts["setter_cookie_names"]
    assert facts["reader_cookie_names"] is not None and "security" in facts["reader_cookie_names"]
    assert "PHPSESSID" in facts["reader_cookie_names"]  # + the setter-minted session (continuity)
    # names only — no value ever leaks into the (redactable) facts:
    assert "high" not in str(facts["reader_cookie_names"])
    assert "SECRET-TOKEN" not in str(facts["setter_cookie_names"])

    # Mutation ("test des tests"): drop ONLY the non-session identity cookie from the emitted header
    # (keep the session + the setter's minted session) → the reader reads at the wrong DVWA level →
    # zero divergence → a (false) NEGATIVE. Proves the non-session cookie is load-bearing.
    _orig_headers_with_jar = sqli_mod._headers_with_jar

    def _drop_security(base: dict[str, str], jar: sqli_mod._CookieJar) -> dict[str, str]:
        merged = _orig_headers_with_jar(base, jar)
        cookie = merged.get("Cookie", "")
        kept = "; ".join(
            p.strip() for p in cookie.split(";")
            if p.strip() and not p.strip().startswith("security=")
        )
        if kept:
            merged["Cookie"] = kept
        else:
            merged.pop("Cookie", None)
        return merged

    monkeypatch.setattr(sqli_mod, "_headers_with_jar", _drop_security)
    probe2, guard2, ctx2 = _env(_second_order_transport("blind"), tmp_path)
    assert probe2.run(_so_args(), guard2, ctx2).facts["confirmed"] is False  # wrong level → miss


def test_second_order_setter_without_identity_cookie_misses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Mutation ("test des tests"): if the probe did NOT thread the identity + session cookie onto
    # the setter→reader pair (reverting the fix — send only the raw identity headers, no jar), the
    # setter's established session is lost on the reader → the injectable sink is MISSED. Proves the
    # cookie threading is what makes the confirmation possible.
    import bughunter.tools.vuln.sqli_probe as mod

    # a no-op jar whose header never carries the setter's Set-Cookie back to the reader
    monkeypatch.setattr(mod, "_headers_with_jar", lambda base, jar: dict(base))
    probe, guard, ctx = _env(_second_order_transport("blind"), tmp_path)
    assert probe.run(_so_args(), guard, ctx).facts["confirmed"] is False  # false negative w/o fix


def test_second_order_inband_reader_confirmed_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_second_order_transport("inband"), tmp_path)
    facts = probe.run(_so_args(), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["second_order"] is True
    assert facts["signal_type"] == "error"
    assert facts["engine"] == "mysql"


def test_second_order_pdo_reader_is_true_negative(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_second_order_transport("safe"), tmp_path)
    facts = probe.run(_so_args(), guard, ctx).facts
    assert facts["confirmed"] is False
    assert facts["second_order"] is True


def test_second_order_reproducibility_guard_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reader diverges on trial 1 only (flaky): real code needs BOTH trials → no finding.
    probe, guard, ctx = _env(_second_order_transport("blind", flaky=True), tmp_path)
    assert probe.run(_so_args(), guard, ctx).facts["confirmed"] is False
    monkeypatch.setattr(sqli_mod, "_BOOLEAN_TRIALS", 1)
    probe2, guard2, ctx2 = _env(_second_order_transport("blind", flaky=True), tmp_path)
    assert probe2.run(_so_args(), guard2, ctx2).facts["confirmed"] is True  # false positive


def test_second_order_error_in_reader_baseline_guard_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The reader always shows a SQL error (baseline included) → real code: NO finding.
    probe, guard, ctx = _env(_second_order_transport("blind", error_always=True), tmp_path)
    assert probe.run(_so_args(), guard, ctx).facts["confirmed"] is False
    monkeypatch.setattr(
        sqli_mod, "error_signal",
        lambda attempt, baseline: sqli_mod.error_signature(attempt),
    )
    probe2, guard2, ctx2 = _env(_second_order_transport("blind", error_always=True), tmp_path)
    assert probe2.run(_so_args(), guard2, ctx2).facts["confirmed"] is True  # false positive


def test_second_order_setter_no_effect_guard_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The setter write has NO effect on the reader (reader stays at the zero-row baseline) → the
    # widening TRUE never diverges → real code: NO finding. Dropping the TRUE-diverges guard → FP.
    probe, guard, ctx = _env(_second_order_transport("blind", setter_noop=True), tmp_path)
    assert probe.run(_so_args(), guard, ctx).facts["confirmed"] is False
    monkeypatch.setattr(sqli_mod, "widening_trial", lambda t, f, b: similar(f, b))
    probe2, guard2, ctx2 = _env(_second_order_transport("blind", setter_noop=True), tmp_path)
    assert probe2.run(_so_args(), guard2, ctx2).facts["confirmed"] is True  # false positive


def test_second_order_divergence_is_size_independent(tmp_path: Path) -> None:
    # The REAL DVWA-high miss behind this fix: the widening oracle surfaces ONE result row (~40
    # chars) inside ~2 KB of identical page chrome, so the whole-page similarity RATIO stays ABOVE
    # _SIM_THRESHOLD — the old metric reads the genuine divergence as "same page" and misses a
    # genuinely injectable sink. First prove the mock reproduces that condition:
    from difflib import SequenceMatcher
    base_norm = " ".join(_reader_page(row=False).split())
    true_norm = " ".join(_reader_page(row=True).split())
    ratio = SequenceMatcher(None, true_norm, base_norm).ratio()
    assert ratio >= sqli_mod._SIM_THRESHOLD, (
        f"ratio {ratio} must be >= {sqli_mod._SIM_THRESHOLD}: the old whole-page ratio would call "
        "the one-row divergence 'same page' — that IS the real-DVWA bug this guards"
    )
    # …yet the probe CONFIRMS, because the second-order metric counts DIFFERING characters (a count
    # that is independent of how much identical chrome surrounds the row):
    probe, guard, ctx = _env(_second_order_transport("blind"), tmp_path)
    assert probe.run(_so_args(), guard, ctx).facts["confirmed"] is True


def test_second_order_diff_floor_is_load_bearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Raise the differing-char floor far above the one-row delta → the real divergence no longer
    # clears it → NO finding. Proves the floor/size-independent metric is what makes detection work
    # (and that a too-coarse threshold, like the old page-size-dependent ratio, misses the signal).
    monkeypatch.setattr(sqli_mod, "_DIFF_FLOOR", 1_000_000)
    probe, guard, ctx = _env(_second_order_transport("blind"), tmp_path)
    assert probe.run(_so_args(), guard, ctx).facts["confirmed"] is False


# --- CLI end-to-end ----------------------------------------------------------------------------

TARGET = "http://localhost:3000"
CARD = "tests/fixtures/offline-card.yaml"


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


def _balanced(text: str, marker: str) -> dict[str, object] | None:
    idx = text.find(marker)
    if idx == -1 or text.find("{", idx) == -1:
        return None
    start = text.find("{", idx)
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                obj = json.loads(text[start : i + 1])
                return obj if isinstance(obj, dict) else None
    return None


class _Brain:
    """Deterministic stand-in: drives sqli_probe from the state slice / claim, incl. setter."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(
            m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages
        )
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or _balanced(user, "CLAIM:") or {}
        if done or "param" not in state:
            action: dict[str, object] = {"tool": "final", "args": {}}
        else:
            action = {
                "tool": "sqli_probe",
                "args": {
                    k: state.get(k)
                    for k in ("url", "param", "method", "identity", "extra_params",
                              "enable_timing", "setter")
                },
            }
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": action}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None,
        )


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _wire(monkeypatch: pytest.MonkeyPatch, transport: httpx.MockTransport) -> None:
    def _fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))

    def _fast_guard(scope: object, target: str) -> ScopeGuard:
        return ScopeGuard(
            scope.assets,  # type: ignore[attr-defined]
            ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000),
        )

    monkeypatch.setattr(cli, "make_provider", lambda card: _Brain())
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", _fake_http)
    monkeypatch.setattr(config, "build_guard", _fast_guard)


def _write_scope_and_accounts() -> None:
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [TARGET], "exclusions": []}), encoding="utf-8")
    accounts = {
        "identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice; security=high"}},
        "model_hunt_identities": {"alice": [TARGET]},
        "sqli": {
            "identity": "alice",
            "points": [{
                "endpoint": READER_PATH, "param": "id", "method": "GET",
                "setter": {"endpoint": SETTER_PATH, "param": "id", "method": "POST",
                           "extra_params": {"Submit": "Submit"}},
            }],
        },
    }
    (config.target_dir(TARGET) / "accounts.json").write_text(
        json.dumps(accounts), encoding="utf-8"
    )


def _findings() -> list[dict[str, object]]:
    path = config.target_dir(TARGET) / "findings.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_cli_second_order_hunt_then_validate_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _second_order_transport("blind"))
    _write_scope_and_accounts()

    assert main(["--model", CARD, "hunt", TARGET, "--enable-second-order"]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "cmd_hunt did not wire second-order run_hunt_sqli"
    d = drafts[0]
    assert d["title"] == f"Second-order SQL injection on {READER_PATH} [id]"
    assert d["cwe"] == ["CWE-89"] and d["wstg"] == ["WSTG-INPV-05"]
    assert any("setter" in step.lower() and "read" in step.lower() for step in d["repro_steps"])

    assert main(["--model", CARD, "validate", TARGET, "--enable-second-order"]) == 0
    validated = [r for r in {x["id"]: x for x in _findings()}.values()
                 if r["status"] == "validated"]
    assert len(validated) == 1
    assert validated[0]["validator"]["verdict"] == "CONFIRMED"
    evidence = Path(validated[0]["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "TOK-alice" not in evidence  # the session cookie never leaked


def test_cli_second_order_pdo_reader_zero_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _second_order_transport("safe"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET, "--enable-second-order"]) == 0
    assert _findings() == []


def test_cli_second_order_disabled_by_default_writes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Without --enable-second-order a setter-bearing point is SKIPPED: no finding, and the setter
    # is never POSTed (no state write). A real confirmable reader is used to prove the skip is the
    # reason for zero findings (not a dud sink), and the setter POST count must be exactly 0.
    calls: dict[str, int] = {}
    _wire(monkeypatch, _second_order_transport("blind", calls=calls))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0  # flag omitted
    assert _findings() == []
    assert calls.get("setter", 0) == 0  # the setter (a state WRITE) was never POSTed


def test_sqli_config_rejects_malformed_setter() -> None:
    # A present-but-malformed setter must reject the WHOLE sqli config (fail closed), never
    # silently downgrade an intended second-order point to single-request.
    base = {"sqli": {"identity": "A", "points": [
        {"endpoint": READER_PATH, "param": "id", "method": "GET", "setter": None},
    ]}}
    # a valid point with setter=None parses (single-request):
    assert cli._sqli_config(base) is not None
    for bad in ({"param": "id"}, {"endpoint": "/s"}, {"endpoint": "/s", "param": "id",
                "method": "PUT"}, {"endpoint": "/s", "param": "id", "extra_params": "x"}, "nope"):
        cfg = {"sqli": {"points": [
            {"endpoint": READER_PATH, "param": "id", "method": "GET", "setter": bad},
        ]}}
        assert cli._sqli_config(cfg) is None, f"malformed setter not rejected: {bad!r}"
