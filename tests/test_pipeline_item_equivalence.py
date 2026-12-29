"""S1a-1 — IDOR orchestration golden (PLAN §S1.2 / §S1.13 I12 / §S1.14).

Records, on today's ``run_hunt`` / ``run_validate``, the EXACT sequence of provider requests
(every ``CompletionRequest`` field) and the global sequence of ledger appends, and compares
them with ``tests/golden/pipeline_idor_orchestration.json``. It checks the WIRING of the
orchestration (hunt -> validate, positive / negative / unprobed paths), not per-family
coverage: IDOR only (cross-user read, no injection payload anywhere). The per-item refactor
(S1a-2) must keep this green WITHOUT regenerating it.

One small ledger, one mock server (``httpx.MockTransport``), two identities, a scripted
provider (``test_pipeline._Brain``). Seeded endpoints and what each one exercises:

* ``/api/notes/{id}``   — positive: cross-user read in hunt, CONFIRMED by the validator;
* ``/api/profile/{id}`` — negative: owner-only (403) -> rejected hypothesis, no finding;
* ``/api/orders/{id}``  — positive, then fixed before validate -> validator REJECTS;
* ``/api/files/{id}``   — positive, then unreachable at validate (no facts) -> kept, no_result;
* ``https://other.test/api/docs/{id}`` — scope-denied host: unprobed, no hypothesis, not frozen;
* ``/api/misc/{id}`` (not in ``id_map``) and ``/api/open/{id}`` (``auth=False``) — never
  selected: zero provider request.

Determinism without touching ``src/``: strictly increasing fake clocks (``Memory``, ``RunCtx``,
``ScopeGuard``), ledger ids replaced by placeholders in order of first appearance, ``ts``
dropped, raw evidence paths replaced by placeholders, and the large static prompt parts
(AGENTS.md, skill bodies, skill manifest, tool catalogue) replaced by named placeholders —
an exact-string substitution, so any byte change AROUND them still shows up.

Regenerate ONLY on purpose (never in the gate): ``BUGHUNTER_REGEN_GOLDEN=1 uv run pytest
tests/test_pipeline_item_equivalence.py``. With the switch set the file is rewritten and the
test fails on purpose, so a forgotten switch can never turn the gate green. Without it, any
difference fails the test.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.budget import Budget
from bughunter.llm.model_card import load_model_card
from bughunter.llm.templates import get_template
from bughunter.memory import Endpoint, Finding, Hypothesis, Memory
from bughunter.orchestrator.context import (
    load_agents_md,
    load_manifest,
    load_skill_md,
    render_manifest,
)
from bughunter.orchestrator.pipeline import RuntimeDeps, run_hunt, run_validate
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from test_pipeline import _balanced, _Brain, _Counter

_REPO = Path(__file__).resolve().parents[1]
_CARD = _REPO / "tests" / "fixtures" / "offline-card.yaml"
_GOLDEN = Path(__file__).resolve().parent / "golden" / "pipeline_idor_orchestration.json"
_REGEN_ENV = "BUGHUNTER_REGEN_GOLDEN"

BASE = "https://shop.test"
ATTACKER, VICTIM = "alice", "bob"
ID_MAP: dict[str, tuple[int, int]] = {
    "/api/notes/{id}": (10, 11),
    "/api/profile/{id}": (20, 21),
    "/api/orders/{id}": (30, 31),
    "/api/files/{id}": (40, 41),
    "/api/docs/{id}": (50, 51),
    "/api/open/{id}": (60, 61),
}
# (url, auth) in seed order; /api/misc is deliberately absent from ID_MAP.
_SEED: list[tuple[str, bool]] = [
    (f"{BASE}/api/notes/{{id}}", True),
    (f"{BASE}/api/profile/{{id}}", True),
    (f"{BASE}/api/orders/{{id}}", True),
    (f"{BASE}/api/files/{{id}}", True),
    ("https://other.test/api/docs/{id}", True),
    (f"{BASE}/api/misc/{{id}}", True),
    (f"{BASE}/api/open/{{id}}", False),
]


class _Clock:
    """Strictly increasing fake clock (one second per read)."""

    def __init__(self, start: float) -> None:
        self._now = start

    def __call__(self) -> float:
        self._now += 1.0
        return self._now


class _RecordingMemory(Memory):
    """Memory that records every ledger append, in global order."""

    def __init__(self, target_dir: Path, *, clock: _Clock) -> None:
        super().__init__(target_dir, clock=clock)
        self.writes: list[tuple[str, dict[str, Any]]] = []

    def add_endpoint(self, ep: Endpoint) -> Endpoint:
        out = super().add_endpoint(ep)
        self.writes.append(("endpoint", out.to_record()))
        return out

    def add_hypothesis(self, h: Hypothesis) -> Hypothesis:
        out = super().add_hypothesis(h)
        self.writes.append(("hypothesis", out.to_record()))
        return out

    def add_finding(self, f: Finding) -> Finding:
        out = super().add_finding(f)
        self.writes.append(("finding", out.to_record()))
        return out


class _RecordingProvider:
    """The scripted ``_Brain`` from test_pipeline, recording every request it receives."""

    def __init__(self) -> None:
        self._brain = _Brain()
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        return self._brain.complete(req)


@dataclass
class _Server:
    """Benign mock API: per-id JSON records behind auth; flags flip between phases."""

    orders_fixed: bool = False
    files_down: bool = False
    owners: dict[int, str] = field(
        default_factory=lambda: {
            i: (ATTACKER if i % 2 == 0 else VICTIM) for i in range(10, 62)
        }
    )

    def handle(self, request: httpx.Request) -> httpx.Response:
        path, auth = request.url.path, request.headers.get("authorization", "")
        parts = path.strip("/").split("/")  # ["api", "<kind>", "<id>"]
        if len(parts) != 3 or parts[0] != "api" or not parts[2].isdigit():
            return httpx.Response(404)
        kind, oid = parts[1], int(parts[2])
        if kind == "files" and self.files_down:
            raise httpx.ConnectError("mock: files service unreachable", request=request)
        if not auth:
            return httpx.Response(401, json={"error": "login required"})
        owner = self.owners.get(oid, "")
        owner_only = kind == "profile" or (kind == "orders" and self.orders_fixed)
        if owner_only and owner not in auth:
            return httpx.Response(403, json={"error": "forbidden"})
        if kind in ("notes", "profile", "orders", "files"):
            return httpx.Response(200, json={"kind": kind, "id": oid, "owner": owner})
        return httpx.Response(404)


@dataclass
class _Run:
    requests: list[CompletionRequest]
    writes: list[tuple[str, dict[str, Any]]]
    phases: dict[str, tuple[int, int, int, int]]  # name -> (req_lo, req_hi, wr_lo, wr_hi)
    returned: dict[str, list[Finding]]
    substitutions: list[tuple[str, str]]
    raw_root: str


def _run_scenarios(tmp_path: Path) -> _Run:
    card = load_model_card(_CARD)
    guard = ScopeGuard(
        [detect_scope_asset("shop.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
        clock=_Clock(3_000_000_000.0),
    )
    server = _Server()
    http = HttpClient(
        guard, client=httpx.Client(transport=httpx.MockTransport(server.handle),
                                   follow_redirects=False),
    )
    sessions = SessionStore()
    sessions.set(Identity(ATTACKER, {"Authorization": f"Bearer TOK-{ATTACKER}"}))
    sessions.set(Identity(VICTIM, {"Authorization": f"Bearer TOK-{VICTIM}"}))
    tools, specs = build_runtime_tools(http, sessions)
    state = tmp_path / "state"
    memory = _RecordingMemory(state, clock=_Clock(1_700_000_000.0))
    provider = _RecordingProvider()
    template = get_template(card.chat_template)
    pkg = (_REPO / "src" / "bughunter").resolve()
    skills = pkg / "skills"
    deps = RuntimeDeps(
        card=card, provider=provider, template=template,
        budget=Budget(card, _Counter()), guard=guard,
        ctx=RunCtx(target="t", raw_dir=state / "raw",
                   tool_output_max_tokens=card.tool_output_max_tokens,
                   count_tokens=lambda s: len(s.split()), clock=_Clock(2_000_000_000.0)),
        memory=memory, logger=TrajectoryLogger(state / "t.jsonl", run_id="r", model_id=card.id),
        tools=tools, tool_specs=specs, pkg_root=pkg, skills_root=skills,
    )

    for url, auth in _SEED:
        path = "/" + url.split("/", 3)[3]
        memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=url,
            host=url.split("/")[2], path=path, params=[{"name": "id", "in": "path"}],
            auth=auth, source="test", tested_for=[],
        ))

    phases: dict[str, tuple[int, int, int, int]] = {}
    returned: dict[str, list[Finding]] = {}
    with http, deps.logger:
        r0, w0 = len(provider.requests), len(memory.writes)
        returned["hunt"] = run_hunt(deps, attacker=ATTACKER, victim=VICTIM, id_map=ID_MAP)
        phases["hunt"] = (r0, len(provider.requests), w0, len(memory.writes))
        # Between the phases: the orders IDOR gets fixed, the files service goes down.
        server.orders_fixed = True
        server.files_down = True
        r0, w0 = len(provider.requests), len(memory.writes)
        returned["validate"] = run_validate(deps, attacker=ATTACKER, victim=VICTIM,
                                            id_map=ID_MAP)
        phases["validate"] = (r0, len(provider.requests), w0, len(memory.writes))
    phases["seed"] = (0, 0, 0, len(_SEED))

    substitutions = [
        ("<AGENTS_MD>", load_agents_md(pkg)),
        ("<SKILL_MANIFEST>", render_manifest(load_manifest(skills))),
        ("<SKILL:idor>", load_skill_md(skills, "idor")),
        ("<SKILL:validate>", load_skill_md(skills, "validate")),
        ("<TOOL_CATALOG>", template.wrap_tool_catalog(specs)),
    ]
    return _Run(provider.requests, memory.writes, phases, returned,
                [(k, v) for k, v in substitutions if v], str(state / "raw"))


# --- normalisation -------------------------------------------------------------------

_ID_RE = re.compile(r"\b(ep|hy|fd)_[0-9a-f]{24}\b")


class _Normaliser:
    """Replace volatile values with placeholders numbered in order of first appearance."""

    def __init__(self, run: _Run) -> None:
        self._subs = sorted(run.substitutions, key=lambda kv: -len(kv[1]))
        self._raw_re = re.compile(re.escape(run.raw_root) + r"/[A-Za-z0-9_./-]+")
        self._ids: dict[str, str] = {}
        self._raws: dict[str, str] = {}

    def _id(self, m: re.Match[str]) -> str:
        key = m.group(0)
        if key not in self._ids:
            n = sum(1 for v in self._ids.values() if v.startswith(f"<{m.group(1)}_")) + 1
            self._ids[key] = f"<{m.group(1)}_{n}>"
        return self._ids[key]

    def _raw(self, m: re.Match[str]) -> str:
        key = m.group(0)
        if key not in self._raws:
            ext = key.rsplit(".", 1)[-1]
            self._raws[key] = f"<raw_{len(self._raws) + 1}.{ext}>"
        return self._raws[key]

    def text(self, s: str) -> str:
        for placeholder, value in self._subs:
            s = s.replace(value, placeholder)
        s = self._raw_re.sub(self._raw, s)
        return _ID_RE.sub(self._id, s)

    def value(self, v: Any) -> Any:
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, list):
            return [self.value(x) for x in v]
        if isinstance(v, dict):
            return {k: self.value(x) for k, x in v.items()}
        return v

    def record(self, rec: dict[str, Any]) -> dict[str, Any]:
        out = self.value({k: v for k, v in rec.items() if k != "ts"})
        assert isinstance(out, dict)
        return out


def _request_dict(req: CompletionRequest, norm: _Normaliser) -> dict[str, Any]:
    return {
        "messages": [
            {"role": m.role, "content": norm.text(m.content), "name": m.name,
             "tool_call_id": m.tool_call_id}
            for m in req.messages
        ],
        "max_tokens": req.max_tokens,
        "stop": list(req.stop),
        "temperature": req.temperature,
        "top_p": req.top_p,
        "tools": norm.value(req.tools),
    }


def _snapshot(run: _Run) -> dict[str, Any]:
    """The comparable, normalised view of one run (what the golden file stores)."""
    norm = _Normaliser(run)
    out: dict[str, Any] = {}
    for phase in ("seed", "hunt", "validate"):
        rlo, rhi, wlo, whi = run.phases[phase]
        out[phase] = {
            "requests": [_request_dict(r, norm) for r in run.requests[rlo:rhi]],
            "ledger_writes": [
                {"ledger": kind, "record": norm.record(rec)} for kind, rec in run.writes[wlo:whi]
            ],
        }
        if phase in run.returned:
            out[phase]["returned"] = [norm.record(f.to_record()) for f in run.returned[phase]]
    return out


def _dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True) + "\n"


# --- tests ---------------------------------------------------------------------------


def test_idor_orchestration_matches_golden(tmp_path: Path) -> None:
    snapshot = {
        "_doc": "S1a-1 IDOR orchestration golden (tests/test_pipeline_item_equivalence.py). "
        f"Regenerate only on purpose: {_REGEN_ENV}=1 uv run pytest "
        "tests/test_pipeline_item_equivalence.py",
        **_snapshot(_run_scenarios(tmp_path)),
    }
    rendered = _dump(snapshot)
    if os.environ.get(_REGEN_ENV) == "1":
        _GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        _GOLDEN.write_text(rendered, encoding="utf-8")
        pytest.fail(f"{_GOLDEN.name} regenerated ({_REGEN_ENV}=1); unset it and re-run")
    assert _GOLDEN.exists(), f"missing golden {_GOLDEN}; record it with {_REGEN_ENV}=1"
    expected = json.loads(_GOLDEN.read_text(encoding="utf-8"))
    for phase in ("seed", "hunt", "validate"):
        for key in ("requests", "ledger_writes", "returned"):
            if key in expected[phase] or key in snapshot[phase]:
                assert snapshot[phase].get(key) == expected[phase].get(key), (
                    f"{phase}.{key} drifted from {_GOLDEN.name}"
                )
    assert snapshot == expected


def test_run_is_deterministic(tmp_path: Path) -> None:
    # Two independent runs (different tmp dirs, fresh uuids) normalise to the same snapshot:
    # the golden comparison above can only fail on a real behaviour change.
    assert _snapshot(_run_scenarios(tmp_path / "a")) == _snapshot(_run_scenarios(tmp_path / "b"))


def _hunter_slices(run: _Run) -> list[dict[str, Any]]:
    slices: list[dict[str, Any]] = []
    for req in run.requests:
        user = [m for m in req.messages if m.role == "user"][0].content
        if user.startswith("TASK (hunter / skill:idor)"):
            state = _balanced(user, "STATE SLICE:")
            assert state is not None
            slices.append(state)
    return slices


def test_hunter_state_slice_has_no_feedback_key(tmp_path: Path) -> None:
    slices = _hunter_slices(_run_scenarios(tmp_path))
    # one probe + one final request per selected endpoint (notes, profile, orders, files, docs)
    assert len(slices) == 10
    for state in slices:
        assert "feedback" not in state
        assert sorted(state) == [
            "endpoint", "family", "id_other", "id_self", "identity_other", "identity_self",
            "url_template",
        ]


def test_scenarios_cover_positive_negative_fixed_and_unprobed(tmp_path: Path) -> None:
    # Sanity on the recorded behaviour itself (independent of the golden bytes).
    run = _run_scenarios(tmp_path)
    hunt = {f.title: f for f in run.returned["hunt"]}
    assert sorted(hunt) == [
        "IDOR on /api/files/{id}", "IDOR on /api/notes/{id}", "IDOR on /api/orders/{id}",
    ]
    verdicts = {f.title: (f.status, f.validator.verdict if f.validator else None)
                for f in run.returned["validate"]}
    assert verdicts == {
        "IDOR on /api/notes/{id}": ("validated", "CONFIRMED"),
        "IDOR on /api/orders/{id}": ("retracted", "REJECTED"),
        "IDOR on /api/files/{id}": ("draft", "INCONCLUSIVE:no_result"),
    }
    hyps = [rec for kind, rec in run.writes if kind == "hypothesis"]
    assert sorted(h["state"] for h in hyps) == ["confirmed", "confirmed", "confirmed", "rejected"]
    frozen = {rec["path"] for kind, rec in run.writes
              if kind == "endpoint" and "idor" in rec["tested_for"]}
    # the scope-denied host is NOT frozen; unselected endpoints are never touched
    assert frozen == {"/api/notes/{id}", "/api/profile/{id}", "/api/orders/{id}",
                      "/api/files/{id}"}
