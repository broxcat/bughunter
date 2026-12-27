"""CLI-level command-injection vertical: `hunt` then `validate` on a fake shell sink.

Drives the real ``bughunter.cli.main(["hunt", ...])`` / ``main(["validate", ...])`` end to
end. Only the live-infra seams are stubbed (LLM provider, network transport, tokenizer) plus
a fast rate limit; everything under test runs for real — cmdi config parsing, endpoint
seeding, run_hunt_cmdi/run_validate_cmdi wiring, the REAL scope guard, the memory ledgers,
no-evidence-no-finding, and the independent validation.

Behavioural mutation coverage (the three the task calls for):
- reflection-only server  -> NO finding (execution is distinguished from reflection);
- fully filtered server    -> NO finding (a WAF block is not a confirmation);
- partially filtered server -> finding via the surviving separator (echelonnement).

Code-mutation check: reverting ``cmd_hunt`` so it never calls ``run_hunt_cmdi`` (or
``build_runtime_tools(..., include_cmdi=False)``) creates no draft finding, so
``test_cli_cmdi_hunt_then_validate_yields_one_validated_finding`` fails.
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
from bughunter.tools.vuln.cmdi_probe import compute_markers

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
    """Deterministic stand-in: drives cmdi_probe from the state slice / claim."""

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
                "tool": "cmdi_probe",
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


def _mock_shop(*, blocked: frozenset[str] = frozenset(), mode: str = "vuln") -> httpx.MockTransport:
    """/api/ping?host=… reaches a shell. See test_cmdi_probe._make_target for the modes."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/ping":
            return httpx.Response(404)
        # Read WHICHEVER parameter carries the injection (the probe sends one at a time),
        # so the sink works for any configured param name.
        if request.method == "GET":
            value = " ".join(v for _, v in request.url.params.multi_items())
        else:
            parsed = parse_qs(request.content.decode())
            value = " ".join(x for vals in parsed.values() for x in vals)
        if mode == "reflect":
            return httpx.Response(200, text=f"PING {value}")
        if any(sep in value for sep in blocked):
            return httpx.Response(403, text="blocked by WAF")
        products = compute_markers(value)
        if products:
            return httpx.Response(200, text="PING output\n" + "\n".join(products))
        return httpx.Response(200, text=f"PING {value}")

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
        "identities": {"alice": {"Cookie": "session=TOK-alice"}},
        "model_hunt_identities": {"alice": [TARGET]},
        "cmdi": {
            "identity": "alice",
            "points": [{"endpoint": "/api/ping", "param": "host", "method": "GET"}],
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


def test_cli_cmdi_hunt_then_validate_yields_one_validated_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch, _mock_shop())
    _write_scope_and_accounts()

    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "cmd_hunt did not wire run_hunt_cmdi (no draft finding)"
    d = drafts[0]
    assert d["title"] == "Command injection on /api/ping [host]"
    assert d["status"] == "draft"
    assert d["severity"] == "CRITICAL"
    assert d["cwe"] == ["CWE-78"] and d["wstg"] == ["WSTG-INPV-12"]
    assert d["evidence"]["captured"] is True

    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "PING output" in evidence         # the server executed the benign command
    assert "TOK-alice" not in evidence       # the session cookie never leaked


def test_cli_cmdi_reflection_only_yields_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _mock_shop(mode="reflect"))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []  # reflection is not execution


def test_cli_cmdi_fully_filtered_yields_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire(monkeypatch, _mock_shop(blocked=frozenset({";", "|", "&", "\n", "$(", "`"})))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []  # a WAF block is not a confirmation


def _mock_dvwa_high() -> httpx.MockTransport:
    """GET /api/ping behind a DVWA-high filter: echo-arith can't confirm; expr must."""

    def _high(value: str) -> str:
        for s in ("&&", "||", "| ", "&", ";", "$", "(", ")", "`"):
            value = value.replace(s, "")
        return value

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/ping":
            return httpx.Response(404)
        filtered = _high(request.url.params.get("host", ""))
        products = compute_markers(filtered)
        if products:
            return httpx.Response(200, text="PING\n" + "\n".join(products))
        return httpx.Response(200, text=f"PING {filtered}")

    return httpx.MockTransport(handle)


def test_cli_cmdi_confirms_under_dvwa_high_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    # End-to-end on a hard filter: the vertical must still produce a validated finding,
    # which is only possible via the $()-free expr marker added for this regime.
    _wire(monkeypatch, _mock_dvwa_high())
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "DVWA-high sink not confirmed (expr escalation missing?)"
    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    assert "PING" in Path(validated[0]["evidence"]["response_ref"]).read_text(encoding="utf-8")


def _mock_dvwa() -> httpx.MockTransport:
    """POST /api/exec runs the shell ONLY when the co-required field Submit=Submit is present.

    Models DVWA /vulnerabilities/exec/: without $_POST['Submit'] the handler never runs, so
    no separator can execute — exactly the case the extra_params fix exists for.
    """

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/exec":
            return httpx.Response(404)
        parsed = parse_qs(request.content.decode())
        if "Submit" not in parsed:
            return httpx.Response(200, text="form page (press submit)")
        value = " ".join(x for k, vals in parsed.items() if k != "Submit" for x in vals)
        products = compute_markers(value)
        if products:
            return httpx.Response(200, text="ping output\n" + "\n".join(products))
        return httpx.Response(200, text=f"ping {value}")

    return httpx.MockTransport(handle)


def _write_cmdi_point(point: dict[str, object]) -> None:
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [TARGET], "exclusions": []}), encoding="utf-8")
    accounts = {"cmdi": {"points": [point]}}
    (config.target_dir(TARGET) / "accounts.json").write_text(
        json.dumps(accounts), encoding="utf-8"
    )


def test_cli_cmdi_co_required_field_confirms_submit_gated_sink(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire(monkeypatch, _mock_dvwa())
    _write_cmdi_point(
        {
            "endpoint": "/api/exec", "param": "ip", "method": "POST",
            "extra_params": {"Submit": "Submit"},
        }
    )
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1, "extra_params not merged: Submit-gated handler never ran"
    assert drafts[0]["title"] == "Command injection on /api/exec [ip]"

    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    assert [r for r in folded.values() if r["status"] == "validated"]


def test_cli_cmdi_without_co_required_field_misses_the_sink(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Same Submit-gated server, but the config omits extra_params: the handler never runs,
    # so there is no finding. This is what made the vuln invisible before the fix, and it
    # pins that the fix (not luck) is what produces the finding in the test above.
    _wire(monkeypatch, _mock_dvwa())
    _write_cmdi_point({"endpoint": "/api/exec", "param": "ip", "method": "POST"})
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    assert _findings() == []


def test_cli_cmdi_two_params_same_path_both_tested(monkeypatch: pytest.MonkeyPatch) -> None:
    # Two injection points share the endpoint path but differ by param: BOTH must be
    # seeded and tested (no silent shadowing), yielding two distinct findings.
    _wire(monkeypatch, _mock_shop())
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [TARGET], "exclusions": []}), encoding="utf-8")
    accounts = {
        "cmdi": {
            "points": [
                {"endpoint": "/api/ping", "param": "host", "method": "GET"},
                {"endpoint": "/api/ping", "param": "cmd", "method": "GET"},
            ]
        }
    }
    (config.target_dir(TARGET) / "accounts.json").write_text(
        json.dumps(accounts), encoding="utf-8"
    )
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    titles = sorted(f["title"] for f in _findings())
    assert titles == [
        "Command injection on /api/ping [cmd]",
        "Command injection on /api/ping [host]",
    ]


def test_cli_cmdi_separator_escalation_still_found(monkeypatch: pytest.MonkeyPatch) -> None:
    # ';' and '&' filtered, '|' survives -> the vertical must still confirm via '|'.
    _wire(monkeypatch, _mock_shop(blocked=frozenset({";", "&"})))
    _write_scope_and_accounts()
    assert main(["--model", CARD, "hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) == 1
    assert "separator '|'" in " ".join(drafts[0]["repro_steps"])

    assert main(["--model", CARD, "validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    assert [r for r in folded.values() if r["status"] == "validated"]
