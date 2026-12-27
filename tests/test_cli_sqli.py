"""CLI-level SQL-injection vertical: `hunt`/`validate` on a fake DVWA-style sink.

Drives the real ``bughunter.cli.main([...])`` end to end. Only the live-infra seams are stubbed
(LLM provider, network transport, tokenizer) plus a fast rate limit; everything under test runs
for real — sqli config parsing, endpoint seeding, run_hunt_sqli/run_validate_sqli wiring, the
REAL scope guard, the memory ledgers, no-evidence-no-finding, and the independent validation.
SQLi is read-only, so (unlike csrf) it needs NO --enable-mutation; only the gated timing signal
needs --enable-timing (not exercised here).

Expected results per sink:
- in-band (SQL error leaks)       -> CONFIRMED via the error signal;
- blind (boolean true/false)      -> CONFIRMED via the boolean signal;
- parameterised (prepared stmt)   -> NO finding (true negative; zero false positive is the bar).

Code-mutation check: reverting ``cmd_hunt`` so it never calls ``run_hunt_sqli`` (or dropping
``include_sqli`` from ``build_runtime_tools``) creates no draft finding, so
``test_cli_sqli_*`` fails.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from bughunter import cli, config
from bughunter.cli import main
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient

TARGET = "http://localhost:3000"
CARD = "tests/fixtures/offline-card.yaml"
PATH = "/vulnerabilities/sqli/"
_MYSQL_ERROR = (
    "You have an error in your SQL syntax; check the manual that corresponds to your "
    "MySQL server version for the right syntax to use near '''' at line 1"
)
_ROW = (
    "<html><body><pre>ID: {v}<br />First name: admin<br />Surname: administrator</pre>"
    "</body></html>"
)
_NOROW = (
    "<html><body><pre>ID: {v}</pre><p>No results were returned for that identifier.</p>"
    "</body></html>"
)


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
    """Deterministic stand-in: drives sqli_probe from the state slice / claim."""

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
                              "enable_timing")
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


# --- a tiny honest quoted-sink emulator (mirrors the probe unit test) --------------------------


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
        return True
    left = m.group(1).strip().strip("'")
    right = m.group(2).strip().strip("'")
    if left.lower() == "user_id":
        return right == "1"
    return left == right


def _classify(v: str) -> str:
    stripped = _strip_sql_comment(f"user_id='{v}'")
    if stripped.count("'") % 2 != 0:
        return "error"
    conds = _split_top_and(stripped)
    return "row" if all(_eval_cond(c) for c in conds) else "norow"


def _classify_numeric(v: str) -> str:
    # DVWA-'medium'-style numeric context, quotes escaped (inert): only a quote-free numeric
    # payload injects, and no error ever surfaces.
    s = _strip_sql_comment(v)
    if "'" in s:
        return "norow"
    conds = _split_top_and(f"user_id = {s}")
    return "row" if all(_eval_cond(c) for c in conds) else "norow"


def _id_of(request: httpx.Request) -> str:
    if request.method == "GET":
        return request.url.params.get("id", "")
    return parse_qs(request.content.decode()).get("id", [""])[0]


def _mock_sink(kind: str) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != PATH:
            return httpx.Response(404)
        v = _id_of(request)
        cat = _classify(v)
        if kind == "inband":
            if cat == "error":
                body = f"<html><body><pre>ID: {v}</pre><p>{_MYSQL_ERROR}</p></body></html>"
            else:
                body = (_ROW if cat == "row" else _NOROW).format(v=v)
        elif kind == "numeric":
            body = (_ROW if _classify_numeric(v) == "row" else _NOROW).format(v=v)
        elif kind == "blind":
            exists = cat == "row"
            msg = ("User ID exists in the database." if exists
                   else "User ID is MISSING from the database.")
            body = f"<html><body><p>{msg}</p></body></html>"
        else:  # safe / parameterised
            body = (_ROW if v == "1" else _NOROW).format(v=v)
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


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


def _write_scope_and_accounts(method: str = "GET") -> None:
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [TARGET], "exclusions": []}), encoding="utf-8")
    accounts = {
        "identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
        "model_hunt_identities": {"alice": [TARGET]},
        "sqli": {
            "identity": "alice",
            "points": [{"endpoint": PATH, "param": "id", "method": method,
                        "extra_params": {"Submit": "Submit"}}],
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


def test_cli_sqli_inband_hunt_then_validate_yields_one_validated_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch, _mock_sink("inband"))
    _write_scope_and_accounts()

    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "cmd_hunt did not wire run_hunt_sqli (no draft finding)"
    d = drafts[0]
    assert d["title"] == f"SQL injection on {PATH} [id]"
    assert d["status"] == "draft"
    assert d["cwe"] == ["CWE-89"] and d["wstg"] == ["WSTG-INPV-05"]
    assert d["severity"] == "HIGH"
    assert d["evidence"]["captured"] is True
    # honesty: the finding states it is injectability, not data extraction
    assert any("no data" in step.lower() or "injectability" in step.lower()
               for step in d["repro_steps"])

    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "SQL syntax" in evidence        # the captured SQL error signature
    assert "TOK-alice" not in evidence     # the session cookie never leaked


def test_cli_sqli_blind_boolean_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _mock_sink("blind"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1
    assert any("boolean" in step.lower() for step in drafts[0]["repro_steps"])


def test_cli_sqli_medium_numeric_context_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    # DVWA 'medium': numeric context, quotes escaped, POST — confirmed via the numeric variant.
    _wire(monkeypatch, _mock_sink("numeric"))
    _write_scope_and_accounts(method="POST")
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1
    assert any("numeric" in step.lower() for step in drafts[0]["repro_steps"])


def test_cli_sqli_parameterised_yields_no_finding_zero_false_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The hard bar: a prepared-statement sink is not injectable, so there must be ZERO findings.
    _wire(monkeypatch, _mock_sink("safe"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []
