"""CLI-level IDOR vertical: `hunt` then `validate` must produce one validated finding.

This is the test the shakedown showed was MISSING: the pipeline functions (`run_hunt`/
`run_validate`) were covered directly, but NO test drove them through the CLI commands,
so the fact that `cmd_hunt` never called `run_hunt` slipped past a green suite.

Here we drive the real ``bughunter.cli.main(["hunt", ...])`` and ``main(["validate", ...])``
end to end. Only the three pieces that need live infrastructure are stubbed at their CLI
seams — the LLM provider, the network transport, and the server tokenizer — plus a fast
rate-limit policy so the two commands don't trip the real-time limiter. Everything under
test (accounts parsing, id_map seeding, run_hunt wiring, scope enforcement, the memory
ledgers, no-evidence-no-finding, independent validation) runs for real.

Mutation check: reverting ``cmd_hunt`` to the generic ReAct loop (dropping the
``run_hunt`` wiring) creates no draft finding, so ``validate`` returns nothing and
``test_cli_hunt_then_validate_yields_one_validated_idor`` fails — see the test body.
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
    """Deterministic stand-in for the LLM (picks the tool from the prompt)."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(
            m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages
        )
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or _balanced(user, "CLAIM:") or {}
        if done:
            action: dict[str, object] = {"tool": "final", "args": {}}
        elif "url_template" in state:
            action = {
                "tool": "idor_probe",
                "args": {
                    k: state[k]
                    for k in (
                        "url_template", "id_self", "id_other",
                        "identity_self", "identity_other",
                    )
                },
            }
        else:
            action = {"tool": "final", "args": {}}
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": action}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None,
        )


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _mock_shop() -> httpx.MockTransport:
    """/rest/basket/{id}: auth required but NO ownership check -> a real IDOR."""

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        auth = request.headers.get("authorization", "")
        if path.startswith("/rest/basket/"):
            if not auth:
                return httpx.Response(401, json={"error": "login first"})
            bid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"bid": bid, "items": [f"item-of-{bid}"]})
        return httpx.Response(404)

    return httpx.MockTransport(handle)


def _wire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub the live-infra seams; leave the command logic and scope guard real."""
    mock = _mock_shop()

    def _fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(
            guard, client=httpx.Client(transport=mock, follow_redirects=False)
        )

    def _fast_guard(scope: object, target: str) -> ScopeGuard:
        # Real scope assets (origin lock enforced); only the real-time rate limit relaxed
        # so two back-to-back commands don't trip the shared sliding window.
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
    scope_file.write_text(
        json.dumps({"assets": [TARGET], "exclusions": []}), encoding="utf-8"
    )
    accounts = {
        "attacker": "alice",
        "victim": "bob",
        "identities": {
            "alice": {"Authorization": "Bearer TOK-alice"},
            "bob": {"Authorization": "Bearer TOK-bob"},
        },
        "model_hunt_identities": {"alice": [TARGET], "bob": [TARGET]},
        "id_map": {"/rest/basket/{id}": [10, 11]},
    }
    (config.target_dir(TARGET) / "accounts.json").write_text(
        json.dumps(accounts), encoding="utf-8"
    )


def test_cli_hunt_then_validate_yields_one_validated_idor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch)
    _write_scope_and_accounts()
    card = "tests/fixtures/offline-card.yaml"

    assert main(["--model", card, "hunt", TARGET]) == 0
    # hunt must have created EXACTLY one draft finding through run_hunt.
    memory = config.target_dir(TARGET)
    findings_path = memory / "findings.jsonl"
    assert findings_path.exists(), "cmd_hunt did not wire run_hunt (no findings.jsonl)"
    drafts = [json.loads(line) for line in findings_path.read_text().splitlines()]
    assert len(drafts) == 1
    assert drafts[0]["title"] == "IDOR on /rest/basket/{id}"
    assert drafts[0]["status"] == "draft"
    assert drafts[0]["evidence"]["captured"] is True

    assert main(["--model", card, "validate", TARGET]) == 0
    # validate must have independently CONFIRMED the single draft.
    records = [json.loads(line) for line in findings_path.read_text().splitlines()]
    # fold append-only by id, last wins
    folded = {r["id"]: r for r in records}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["title"] == "IDOR on /rest/basket/{id}"
    assert v["cwe"] == ["CWE-639"] and v["wstg"] == ["WSTG-ATHZ-04"]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    # evidence bytes are on disk and carry no leaked token
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "item-of-11" in evidence  # victim's object, read cross-user
    assert "Bearer" not in evidence


def test_cli_hunt_without_id_map_falls_back_to_generic_probe(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # No accounts.json -> no id_map -> generic probe loop, and NO IDOR finding created.
    _wire(monkeypatch)
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(
        json.dumps({"assets": [TARGET], "exclusions": []}), encoding="utf-8"
    )
    assert main(["--model", "tests/fixtures/offline-card.yaml", "hunt", TARGET]) == 0
    out = capsys.readouterr().out
    assert "mode=idor" not in out
    assert not (config.target_dir(TARGET) / "findings.jsonl").exists()
