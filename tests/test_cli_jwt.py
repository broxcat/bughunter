"""CLI-level JWT signature-verification vertical: `hunt`/`validate` on a fake API endpoint.

Drives the real ``bughunter.cli.main([...])`` end to end. Only the live-infra seams are
stubbed (LLM provider, network transport, tokenizer) plus a fast rate limit; everything under
test runs for real — jwt config parsing, endpoint seeding, run_hunt_jwt/run_validate_jwt
wiring, the REAL scope guard, the memory ledgers, no-evidence-no-finding, and the independent
validation. The jwt vertical is read-only, so (unlike csrf) it needs NO --enable-mutation.
The identity is PER POINT (the probe manipulates that identity's token).

Expected results per regime:
- vuln    (a signature-broken variant is still accepted)            -> CONFIRMED;
- healthy (the endpoint verifies the signature: broken variant 401) -> NO finding (true neg);
- cookie  (the endpoint ignores the token / keys off a cookie, so even NO token is accepted)
          -> NO finding (the mandatory no-token control eliminates this false positive).

Benign-by-construction: the token payload is never modified and no secret is cracked.

Code-mutation check: reverting ``cmd_hunt`` so it never calls ``run_hunt_jwt`` (or dropping
``include_jwt`` from ``build_runtime_tools``) creates no draft finding, so
``test_cli_jwt_vuln_hunt_then_validate_*`` fails.
"""

from __future__ import annotations

import base64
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
PATH = "/api/me"
URL = f"{TARGET}{PATH}"


def _b64url(obj: object) -> str:
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


ORIGINAL = ".".join([
    _b64url({"alg": "HS256", "typ": "JWT"}),
    _b64url({"sub": "alice", "role": "user"}),
    _b64url(b"original-signature-bytes"),
])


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
    """Deterministic stand-in: drives jwt_probe from the state slice / claim."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(
            m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages
        )
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or _balanced(user, "CLAIM:") or {}
        if done or "url" not in state:
            action: dict[str, object] = {"tool": "final", "args": {}}
        else:
            action = {
                "tool": "jwt_probe",
                "args": {k: state.get(k) for k in ("url", "method", "identity")},
            }
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": action}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None,
        )


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _mock_jwt(level: str) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != PATH:
            return httpx.Response(404)
        if level == "cookie":
            # The endpoint ignores the token entirely (keys off a session cookie): it accepts
            # EVERY request, even one with no token. The probe's no-token control catches this.
            return httpx.Response(200, text="ok")
        auth = request.headers.get("Authorization", "")
        token = auth[len("Bearer ") :] if auth.startswith("Bearer ") else None
        if token is None:
            return httpx.Response(401, text="no token")
        if token == ORIGINAL:
            return httpx.Response(200, text="ok")
        # A signature-broken variant: accepted only by the vulnerable endpoint.
        return httpx.Response(200 if level == "vuln" else 401, text="variant")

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
        "identities": {"alice": {"Authorization": f"Bearer {ORIGINAL}"}},
        "model_hunt_identities": {"alice": [TARGET]},
        "jwt": {"points": [{"endpoint": PATH, "identity": "alice", "method": "GET"}]},
    }
    (config.target_dir(TARGET) / "accounts.json").write_text(
        json.dumps(accounts), encoding="utf-8"
    )


def _findings() -> list[dict[str, object]]:
    path = config.target_dir(TARGET) / "findings.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_cli_jwt_vuln_hunt_then_validate_yields_one_validated_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch, _mock_jwt("vuln"))
    _write_scope_and_accounts()

    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "cmd_hunt did not wire run_hunt_jwt (no draft finding)"
    d = drafts[0]
    assert d["title"] == f"JWT signature not verified on {PATH}"
    assert d["status"] == "draft"
    assert d["cwe"] == ["CWE-347"] and d["wstg"] == ["WSTG-SESS-10"]
    assert d["evidence"]["captured"] is True

    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert ORIGINAL not in evidence     # the token is never echoed into captured evidence


def test_cli_jwt_healthy_yields_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    # The endpoint verifies the signature (broken variant -> 401): no finding (true negative).
    _wire(monkeypatch, _mock_jwt("healthy"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []


def test_cli_jwt_cookie_keyed_endpoint_yields_no_finding_zero_false_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The endpoint ignores the token (accepts even with NO token): the mandatory no-token
    # control rejects this as a false positive -> NO finding.
    _wire(monkeypatch, _mock_jwt("cookie"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []
