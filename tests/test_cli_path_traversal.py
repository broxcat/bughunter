"""CLI-level path-traversal vertical: `hunt`/`validate` on a fake sink.

Drives the real ``bughunter.cli.main([...])`` end to end. Only the live-infra seams are
stubbed (LLM provider, network transport, tokenizer) plus a fast rate limit; everything under
test runs for real — path_traversal config parsing, endpoint seeding,
run_hunt_path_traversal/run_validate_path_traversal wiring, the REAL scope guard, the memory
ledgers, no-evidence-no-finding, and the independent validation. Path traversal is read-only,
so (unlike csrf) it needs NO --enable-mutation.

Expected results per regime:
- vuln   (a '../' sequence returns the PUBLIC marker file's bytes, baseline differs)
          -> CONFIRMED via octet-for-octet match;
- healthy (the sink never serves the marker file)                 -> NO finding (true neg);
- always  (the sink ALWAYS serves the marker file, so the baseline already matches it, so a
          variant match is not attributable to '../')              -> NO finding (zero FP).

Benign-by-construction: the ONLY file ever targeted is the caller-declared PUBLIC marker
(/robots.txt); no sensitive path is read.

Code-mutation check: reverting ``cmd_hunt`` so it never calls ``run_hunt_path_traversal`` (or
dropping ``include_path_traversal`` from ``build_runtime_tools``) creates no draft finding, so
``test_cli_path_traversal_vuln_hunt_then_validate_*`` fails.
"""

from __future__ import annotations

import json
from pathlib import Path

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
PATH = "/download"
KNOWN_FILE = "/robots.txt"
REF = "User-agent: *\nDisallow: /secret\n"
BASELINE = "<html><body>default page</body></html>"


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
    """Deterministic stand-in: drives path_traversal_probe from the state slice / claim."""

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
                "tool": "path_traversal_probe",
                "args": {
                    k: state.get(k)
                    for k in ("url", "param", "method", "identity", "known_file",
                              "extra_params")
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


def _mock_path_traversal(level: str) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == KNOWN_FILE:
            return httpx.Response(200, text=REF)
        if request.url.path != PATH:
            return httpx.Response(404)
        value = request.url.params.get("file", "")
        if level == "always":
            # The sink always serves the marker file (even the non-traversing baseline), so a
            # variant match is NOT attributable to the '../' sequence -> no finding.
            return httpx.Response(200, text=REF)
        if level == "vuln" and "../" in value:
            return httpx.Response(200, text=REF)
        return httpx.Response(200, text=BASELINE)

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
        "path_traversal": {
            "identity": "alice",
            "points": [{"endpoint": PATH, "param": "file", "known_file": KNOWN_FILE,
                        "method": "GET"}],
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


def test_cli_path_traversal_vuln_hunt_then_validate_yields_one_validated_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch, _mock_path_traversal("vuln"))
    _write_scope_and_accounts()

    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "cmd_hunt did not wire run_hunt_path_traversal (no draft finding)"
    d = drafts[0]
    assert d["title"] == f"Path traversal on {PATH} [file]"
    assert d["status"] == "draft"
    assert d["cwe"] == ["CWE-22"] and d["wstg"] == ["WSTG-ATHZ-01"]
    assert d["evidence"]["captured"] is True

    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "Disallow: /secret" in evidence   # the public marker file's bytes were captured
    assert "TOK-alice" not in evidence        # the session cookie never leaked


def test_cli_path_traversal_healthy_yields_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    # The sink never serves the marker file: no variant matches the reference -> zero findings.
    _wire(monkeypatch, _mock_path_traversal("healthy"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []


def test_cli_path_traversal_always_serving_file_yields_no_finding_zero_false_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The sink ALWAYS returns the marker file, so the baseline already matches it and a variant
    # match is not attributable to the '../' sequence -> NO finding (zero false positive).
    _wire(monkeypatch, _mock_path_traversal("always"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []
