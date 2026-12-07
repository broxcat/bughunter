"""End-to-end P1 demo: a REAL IDOR on OWASP Juice Shop, found then independently validated.

The LLM is stood in for by a deterministic ``_DemoBrain`` (no LLM endpoint is ever contacted): it
reads the task/claim state from the prompt and emits the tool call a model would. The
exploit, the cross-user HTTP evidence and the validator's re-test are all REAL. Skipped
unless Juice Shop is reachable at JUICE_SHOP_URL (default http://localhost:3000).
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import httpx
import pytest

from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.budget import Budget
from bughunter.llm.model_card import load_model_card
from bughunter.llm.templates import get_template
from bughunter.memory import Memory
from bughunter.orchestrator.pipeline import RuntimeDeps, run_hunt, run_recon, run_validate
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.auth import add_basket_item, login_juiceshop, register_juiceshop
from bughunter.tools.base import RunCtx, SessionStore
from bughunter.tools.http import HttpClient

BASE = os.environ.get("JUICE_SHOP_URL", "http://localhost:3000").rstrip("/")
_HOST = httpx.URL(BASE).host
_CARD = Path(__file__).resolve().parents[1] / "fixtures" / "offline-card.yaml"


def _reachable() -> bool:
    try:
        return httpx.get(f"{BASE}/rest/admin/application-version", timeout=3.0).status_code == 200
    except httpx.HTTPError:
        return False


pytestmark = pytest.mark.skipif(not _reachable(), reason=f"Juice Shop not reachable at {BASE}")


def _balanced(text: str, marker: str) -> dict[str, object] | None:
    idx = text.find(marker)
    if idx == -1:
        return None
    start = text.find("{", idx)
    if start == -1:
        return None
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                obj = json.loads(text[start : i + 1])
                return obj if isinstance(obj, dict) else None
    return None


class _DemoBrain:
    """Deterministic stand-in for the local model: picks the tool from the prompt state."""

    def __init__(self) -> None:
        self.calls = 0

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        done = any(m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages)
        user = [m for m in req.messages if m.role == "user"][-1].content
        state = _balanced(user, "STATE SLICE:") or _balanced(user, "CLAIM:") or {}
        if done:
            action: dict[str, object] = {"tool": "final", "args": {"summary": "done"}}
        elif "base" in state:
            action = {"tool": "recon_probe", "args": {"base": state["base"]}}
        elif "url_template" in state:
            action = {
                "tool": "idor_probe",
                "args": {k: state[k] for k in (
                    "url_template", "id_self", "id_other", "identity_self", "identity_other"
                )},
            }
        else:
            action = {"tool": "final", "args": {"summary": "nothing to do"}}
        text = json.dumps({"thought": "demo", "action": action})
        return CompletionResult(
            text=text, prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None
        )


class _WordCounter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _setup_identities(
    http: HttpClient,
) -> tuple[SessionStore, str, str, dict[str, tuple[int, int]]]:
    tag = uuid.uuid4().hex[:8]
    ea, eb, pw = f"alice-{tag}@test.local", f"bob-{tag}@test.local", "Pass123!x"
    for email in (ea, eb):
        register_juiceshop(http, BASE, email, pw)
    id_a, bid_a = login_juiceshop(http, BASE, ea, pw)
    id_b, bid_b = login_juiceshop(http, BASE, eb, pw)
    add_basket_item(http, BASE, id_b, bid_b, 6)  # give B's basket a distinguishing item
    sessions = SessionStore()
    sessions.set(id_a)
    sessions.set(id_b)
    return sessions, id_a.label, id_b.label, {"/rest/basket/{id}": (bid_a, bid_b)}


def test_idor_end_to_end(tmp_path: Path) -> None:
    card = load_model_card(_CARD)
    guard = ScopeGuard(
        [detect_scope_asset(_HOST)],
        ExecutionPolicy(required_user_agent="bughunter-demo/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(timeout=10.0, follow_redirects=False))
    sessions, attacker, victim, id_map = _setup_identities(http)
    tools, specs = build_runtime_tools(http, sessions)

    state_dir = tmp_path / "state"
    memory = Memory(state_dir)
    pkg_root = Path("src/bughunter").resolve()
    deps = RuntimeDeps(
        card=card, provider=_DemoBrain(), template=get_template(card.chat_template),
        budget=Budget(card, _WordCounter()), guard=guard,
        ctx=RunCtx(target="juiceshop", raw_dir=state_dir / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split())),
        memory=memory,
        logger=TrajectoryLogger(state_dir / "traj.jsonl", run_id="demo", model_id=card.id),
        tools=tools, tool_specs=specs, pkg_root=pkg_root, skills_root=pkg_root / "skills",
    )

    with http, deps.logger:
        endpoints = run_recon(deps, BASE)
        findings = run_hunt(deps, attacker=attacker, victim=victim, id_map=id_map)
        validated = run_validate(deps, attacker=attacker, victim=victim, id_map=id_map)

    # recon found the auth basket endpoint
    assert any(e.path == "/rest/basket/{id}" and e.auth for e in endpoints)
    # a real IDOR finding with CAPTURED evidence
    assert len(findings) == 1
    finding = findings[0]
    assert finding.evidence.captured is True
    assert finding.cwe == ["CWE-639"] and finding.wstg == ["WSTG-ATHZ-04"]
    assert Path(finding.evidence.response_ref).exists()
    evidence = Path(finding.evidence.response_ref).read_text(encoding="utf-8")
    assert "Banana Juice" in evidence  # the victim's basket item, read cross-user
    assert "Bearer" not in evidence  # no token leaked into evidence
    # independently validated
    assert len(validated) == 1
    assert validated[0].validator is not None
    assert validated[0].validator.verdict == "CONFIRMED"
    assert validated[0].validator.independent is True
    assert validated[0].status == "validated"
    # persisted to the ledger with captured evidence
    stored = memory.findings()
    assert len(stored) == 1 and stored[0].status == "validated" and stored[0].evidence.captured
