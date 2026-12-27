"""CLI-level CSRF vertical: `hunt`/`validate` on a fake password-change sink.

Drives the real ``bughunter.cli.main([...])`` end to end. Only the live-infra seams are
stubbed (LLM provider, network transport, tokenizer) plus a fast rate limit; everything under
test runs for real — csrf config parsing, the --enable-mutation gate, endpoint seeding,
run_hunt_csrf/run_validate_csrf wiring, the REAL scope guard, the memory ledgers,
no-evidence-no-finding, and the independent validation.

Expected results per regime (DIFFERENT):
- low    (no token)            -> CONFIRMED;
- medium (weak Referer check)  -> CONFIRMED via a forged Referer;
- high   (unpredictable token) -> NO finding (true negative; zero false positive is the bar).

Code-mutation check: reverting ``cmd_hunt`` so it never calls ``run_hunt_csrf`` (or dropping
``include_csrf`` from ``build_runtime_tools``, or forgetting ``--enable-mutation``) creates no
draft finding, so ``test_cli_csrf_low_hunt_then_validate_*`` fails. The mutation gate is
pinned by ``test_cli_csrf_requires_enable_mutation``.
"""

from __future__ import annotations

import json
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
HOST = "localhost"
CARD = "tests/fixtures/offline-card.yaml"
PATH = "/vulnerabilities/csrf/"
URL = f"{TARGET}{PATH}"
VALID_TOKEN = "a1b2c3d4e5f6a7b8c9d0VALIDTOKEN"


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
    """Deterministic stand-in: drives csrf_probe from the state slice / claim."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(
            m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages
        )
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or _balanced(user, "CLAIM:") or {}
        if done or "fields" not in state:
            action: dict[str, object] = {"tool": "final", "args": {}}
        else:
            action = {
                "tool": "csrf_probe",
                "args": {
                    k: state.get(k)
                    for k in ("url", "method", "fields", "success", "restore", "identity")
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


def _form_page(level: str) -> str:
    token = (
        f"<input type='hidden' name='user_token' value='{VALID_TOKEN}'>"
        if level == "high" else ""
    )
    return (
        "<form method='GET'>"
        f"{token}"
        "<input name='password_new' value=''>"
        "<input name='password_conf' value=''>"
        "<input type='submit' name='Change' value='Change'>"
        "</form>"
    )


def _mock_dvwa_csrf(level: str) -> httpx.MockTransport:
    state = {"password": "ORIG-pass"}

    def fields_of(request: httpx.Request) -> dict[str, str]:
        if request.method == "GET":
            return {k: v for k, v in request.url.params.items()}
        parsed = parse_qs(request.content.decode())
        return {k: vals[0] for k, vals in parsed.items()}

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != PATH:
            return httpx.Response(404)
        fields = fields_of(request)
        if "password_new" not in fields:
            return httpx.Response(200, text=_form_page(level))
        if level == "medium" and HOST not in request.headers.get("referer", ""):
            return httpx.Response(200, text=_form_page(level))
        if level == "high" and fields.get("user_token") != VALID_TOKEN:
            return httpx.Response(200, text=_form_page(level))
        if fields.get("password_new") and fields["password_new"] == fields.get("password_conf"):
            state["password"] = fields["password_new"]
            return httpx.Response(200, text="<p>Password Changed.</p>")
        return httpx.Response(200, text=_form_page(level))

    return httpx.MockTransport(handle)


def _wire(monkeypatch: pytest.MonkeyPatch, transport: httpx.MockTransport) -> None:
    def _fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))

    def _fast_guard(scope: object, target: str) -> ScopeGuard:
        return ScopeGuard(
            scope.assets,  # type: ignore[attr-defined]
            ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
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
        "identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
        "model_hunt_identities": {"alice": [TARGET]},
        "csrf": {
            "identity": "alice",
            "points": [
                {
                    "endpoint": PATH,
                    "method": "GET",
                    "fields": {
                        "password_new": "bhx-Benign-1",
                        "password_conf": "bhx-Benign-1",
                        "Change": "Change",
                    },
                    "success": "Password Changed",
                    "restore": {
                        "password_new": "ORIG-pass",
                        "password_conf": "ORIG-pass",
                        "Change": "Change",
                    },
                }
            ],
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


def test_cli_csrf_low_hunt_then_validate_yields_one_validated_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch, _mock_dvwa_csrf("low"))
    _write_scope_and_accounts()

    assert main(["--model", CARD, "hunt", "--enable-mutation", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "cmd_hunt did not wire run_hunt_csrf (no draft finding)"
    d = drafts[0]
    assert d["title"] == f"CSRF on {PATH}"
    assert d["status"] == "draft"
    assert d["cwe"] == ["CWE-352"] and d["wstg"] == ["WSTG-SESS-05"]
    assert d["evidence"]["captured"] is True
    # the probe restored the state it changed (reversibility is in the repro steps)
    assert any("restored" in step for step in d["repro_steps"])

    assert main(["--model", CARD, "validate", "--enable-mutation", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "Password Changed." in evidence   # a real state change was captured
    assert "TOK-alice" not in evidence        # the session cookie never leaked


def test_cli_csrf_medium_confirmed_via_referer(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _mock_dvwa_csrf("medium"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", "--enable-mutation", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1
    assert any("forged Referer" in step for step in drafts[0]["repro_steps"])

    assert main(["--model", CARD, "validate", "--enable-mutation", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    assert [r for r in folded.values() if r["status"] == "validated"]


def test_cli_csrf_high_yields_no_finding_zero_false_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The hard bar: an unpredictable token is required; the tokenless request is rejected, so
    # there must be ZERO findings. No false positive at high.
    _wire(monkeypatch, _mock_dvwa_csrf("high"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", "--enable-mutation", TARGET]) == 0
    assert _findings() == []


def test_cli_csrf_requires_enable_mutation(monkeypatch: pytest.MonkeyPatch) -> None:
    # CSRF is MUTATING: without --enable-mutation the vertical does not run and the csrf_probe
    # tool is not even wired, so a low (otherwise-vulnerable) sink yields no finding.
    _wire(monkeypatch, _mock_dvwa_csrf("low"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []


def test_cli_csrf_requires_restore_for_reversibility(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Reversibility is mandatory for this mutating vertical: a csrf point with NO 'restore'
    # is an invalid config, so the vertical is skipped and nothing is mutated-without-restore.
    _wire(monkeypatch, _mock_dvwa_csrf("low"))
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [TARGET], "exclusions": []}), encoding="utf-8")
    accounts = {
        "identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
        "model_hunt_identities": {"alice": [TARGET]},
        "csrf": {
            "identity": "alice",
            "points": [{
                "endpoint": PATH, "method": "GET",
                "fields": {"password_new": "bhx-Pw-1", "password_conf": "bhx-Pw-1",
                           "Change": "Change"},
                "success": "Password Changed",
                # no "restore" -> invalid for a mutating vertical
            }],
        },
    }
    (config.target_dir(TARGET) / "accounts.json").write_text(
        json.dumps(accounts), encoding="utf-8"
    )
    assert main(["--model", CARD, "hunt", "--enable-mutation", TARGET]) == 0
    assert _findings() == []
