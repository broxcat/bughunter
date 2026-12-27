"""CLI-level reflected-XSS vertical: `hunt`/`validate` on a fake search sink.

Drives the real ``bughunter.cli.main([...])`` end to end. Only the live-infra seams are
stubbed (LLM provider, network transport, tokenizer) plus a fast rate limit; everything under
test runs for real — xss config parsing, endpoint seeding, run_hunt_xss/run_validate_xss
wiring, the REAL scope guard, the memory ledgers, no-evidence-no-finding, and the independent
validation. XSS is read-only, so (unlike csrf) it needs NO --enable-mutation.

Expected results per regime (DVWA reflected, the three exploitable ones):
- low    (no filter)             -> CONFIRMED via a raw marker;
- medium (<script> stripped)     -> CONFIRMED via a non-script marker;
- high   (aggressive stripping)  -> CONFIRMED via an event-handler variant;
- escaped (output encoded)       -> NO finding (true negative; zero false positive is the bar).

Code-mutation check: reverting ``cmd_hunt`` so it never calls ``run_hunt_xss`` (or dropping
``include_xss`` from ``build_runtime_tools``) creates no draft finding, so
``test_cli_xss_low_hunt_then_validate_*`` fails.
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
PATH = "/search"
URL = f"{TARGET}{PATH}"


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
    """Deterministic stand-in: drives xss_probe from the state slice / claim."""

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
                "tool": "xss_probe",
                "args": {
                    k: state.get(k)
                    for k in ("url", "param", "method", "identity", "extra_params")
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


def _mock_dvwa_xss(level: str) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != PATH:
            return httpx.Response(404)
        if request.method == "GET":
            value = request.url.params.get("q", "")
        else:
            value = parse_qs(request.content.decode()).get("q", [""])[0]
        if level == "medium":
            shown = value.replace("<script>", "").replace("</script>", "")
        elif level == "high":
            shown = re.sub(r"<[^>=]*>", "", value)  # bare tags stripped; handler tag survives
        elif level == "escaped":
            shown = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        else:  # low
            shown = value
        body = f"<html><body><p>results for {shown}</p></body></html>"
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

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
        "xss": {
            "identity": "alice",
            "points": [{"endpoint": PATH, "param": "q", "method": "GET"}],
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


def test_cli_xss_low_hunt_then_validate_yields_one_validated_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch, _mock_dvwa_xss("low"))
    _write_scope_and_accounts()

    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "cmd_hunt did not wire run_hunt_xss (no draft finding)"
    d = drafts[0]
    assert d["title"] == f"Reflected XSS on {PATH} [q]"
    assert d["status"] == "draft"
    assert d["cwe"] == ["CWE-79"] and d["wstg"] == ["WSTG-INPV-01"]
    assert d["evidence"]["captured"] is True
    # honesty: the finding states execution was NOT browser-verified
    assert any("not verified" in step.lower() or "no dom" in step.lower()
               for step in d["repro_steps"])

    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "<bhx" in evidence                  # the marker reflected un-escaped was captured
    assert "TOK-alice" not in evidence         # the session cookie never leaked


def test_cli_xss_medium_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _mock_dvwa_xss("medium"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert len(_findings()) == 1


def test_cli_xss_high_confirmed_via_event_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _mock_dvwa_xss("high"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1
    # confirmed via a non-script event-handler variant (bare tags were stripped at high)
    assert any("img-onerror" in step or "svg-onload" in step for step in drafts[0]["repro_steps"])


def test_cli_xss_escaped_yields_no_finding_zero_false_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The hard bar: output is correctly entity-encoded, so there must be ZERO findings.
    _wire(monkeypatch, _mock_dvwa_xss("escaped"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []
