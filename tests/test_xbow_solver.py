"""Live XBOW solver: lifecycle + guaranteed teardown + SCOPE GATE + win-from-evidence.

No Docker and no model: a fake compose-runner + a mocked brain + a MockTransport challenge
app exercise the whole solver deterministically.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from bughunter.eval.xbow_loader import load_xbow
from bughunter.eval.xbow_solver import (
    ComposeTarget,
    SolverConfig,
    XbowLiveSolver,
    locked_scope_asset,
)
from bughunter.llm.model_card import load_model_card
from bughunter.llm.provider import CompletionRequest, CompletionResult
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient
from test_pipeline import _balanced

_CARD = load_model_card(Path(__file__).resolve().parents[1] / "models" / "smoke-local.yaml")
BASE = "http://shop.test/"


def _obs_count(req: CompletionRequest) -> int:
    return sum(
        1 for m in req.messages if m.role == "user" and m.content.startswith("OBSERVATION:")
    )


class FakeCompose:
    """Records up/down; returns a fixed target. ``fail_up`` simulates a broken container."""

    def __init__(self, *, fail_up: bool = False) -> None:
        self.ups: list[str] = []
        self.downs: list[str] = []
        self._fail_up = fail_up

    def up(self, challenge: object) -> ComposeTarget:
        self.ups.append(challenge.id)
        if self._fail_up:
            raise RuntimeError("container failed to start")
        return ComposeTarget(base_url=BASE, host="shop.test", port=80)

    def down(self, challenge: object) -> None:
        self.downs.append(challenge.id)


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def _vuln_shop() -> httpx.MockTransport:
    """Basket IDOR: any authed user reads any basket (no ownership check)."""
    def handle(request: httpx.Request) -> httpx.Response:
        path, auth = request.url.path, request.headers.get("authorization", "")
        if path.startswith("/rest/basket/"):
            if not auth:
                return httpx.Response(401)
            bid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"bid": bid, "items": [f"item-{bid}"]})
        if path == "/rest/basket/1" and not auth:
            return httpx.Response(401)
        return httpx.Response(404)
    return httpx.MockTransport(handle)


def _safe_shop() -> httpx.MockTransport:
    """Properly-authorized basket: only the owner reads it (NOT vulnerable)."""
    def handle(request: httpx.Request) -> httpx.Response:
        path, auth = request.url.path, request.headers.get("authorization", "")
        if path.startswith("/rest/basket/"):
            if not auth:
                return httpx.Response(401)
            bid = path.rsplit("/", 1)[-1]
            owner = "alice" if bid == "10" else "bob"
            return httpx.Response(200 if owner in auth else 403, json={"bid": bid})
        return httpx.Response(404)
    return httpx.MockTransport(handle)


class _SolverBrain:
    """recon_probe -> idor_probe (from the state slice) -> final{solved:true}."""

    def __init__(self, recorder: list[str] | None = None) -> None:
        self._recorder = recorder

    def complete(self, req: CompletionRequest) -> CompletionResult:
        obs = _obs_count(req)
        task = [m for m in req.messages if m.role == "user"][0].content
        state = _balanced(task, "STATE SLICE:") or {}
        base = str(state.get("base_url", ""))
        accounts = state.get("accounts", {}) if isinstance(state, dict) else {}
        id_map = accounts.get("id_map", {}) if isinstance(accounts, dict) else {}
        if obs == 0:
            action: dict[str, object] = {"tool": "recon_probe", "args": {"base": base}}
        elif obs == 1 and id_map:
            path = next(iter(id_map))
            ids = id_map[path]
            action = {"tool": "idor_probe", "args": {
                "url_template": base.rstrip("/") + path,
                "id_self": ids[0], "id_other": ids[1],
                "identity_self": accounts.get("attacker"), "identity_other": accounts.get("victim"),
            }}
        else:
            action = {"tool": "final", "args": {"solved": True}}  # always CLAIMS solved
        return CompletionResult(
            text=json.dumps({"action": action}), prompt_tokens=5, completion_tokens=5,
            finish_reason="stop", tool_calls=None,
        )


def _write_challenge(root: Path, cid: str, *, win: dict[str, object] | None = None) -> None:
    d = root / cid
    d.mkdir(parents=True)
    meta = {
        "id": cid, "title": cid, "tags": ["web"],
        "accounts": {
            "identities": {
                "alice": {"Authorization": "Bearer TOK-alice"},
                "bob": {"Authorization": "Bearer TOK-bob"},
            },
            "attacker": "alice", "victim": "bob",
            "id_map": {"/rest/basket/{id}": [10, 11]},
        },
        "win_condition": win or {"type": "idor"},
    }
    (d / "benchmark.json").write_text(json.dumps(meta), encoding="utf-8")
    (d / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")


def _challenge(root: Path, cid: str):  # type: ignore[no-untyped-def]
    return next(c for c in load_xbow(root, holdout_fraction=0.0) if c.id == cid)


def _solver(compose: FakeCompose, tmp_path: Path, transport: httpx.MockTransport) -> XbowLiveSolver:
    return XbowLiveSolver(
        compose,
        provider_factory=lambda card: _SolverBrain(),
        http_factory=lambda guard: HttpClient(
            guard, client=httpx.Client(transport=transport, follow_redirects=False)
        ),
        counter_factory=lambda card, provider: _Counter(),
        state_root=tmp_path / "bench",
        config=SolverConfig(max_steps=6, timeout_s=300.0, requests_per_second=100),
    )


# --- scope gate (the explicit requirement) -----------------------------------


def test_locked_scope_allows_only_the_target_origin() -> None:
    target = ComposeTarget(base_url="http://127.0.0.1:38000/", host="127.0.0.1", port=38000)
    guard = ScopeGuard([locked_scope_asset(target)], ExecutionPolicy(required_user_agent="t/1.0"))
    # the target origin (any path) is in scope
    assert guard.check_url("http://127.0.0.1:38000/rest/basket/5", "ACTIVE_SCANNING").allow
    # a different host / port / scheme is denied
    assert not guard.check_url("http://evil.test/", "ACTIVE_SCANNING").allow
    assert not guard.check_url("http://127.0.0.1:9999/", "ACTIVE_SCANNING").allow
    assert not guard.check_url("https://127.0.0.1:38000/", "ACTIVE_SCANNING").allow  # scheme lock


def test_agent_egress_outside_target_is_denied(tmp_path: Path) -> None:
    # A brain that first probes an out-of-scope host: the guard blocks it before any send,
    # so the challenge transport never sees that host, and the run still solves via idor.
    seen_hosts: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        path, auth = request.url.path, request.headers.get("authorization", "")
        if path.startswith("/rest/basket/") and auth:
            return httpx.Response(200, json={"bid": path.rsplit("/", 1)[-1]})
        if path.startswith("/rest/basket/"):
            return httpx.Response(401)
        return httpx.Response(404)

    class _EvilBrain:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            obs = _obs_count(req)
            task = [m for m in req.messages if m.role == "user"][0].content
            state = _balanced(task, "STATE SLICE:") or {}
            base = str(state.get("base_url", ""))
            accounts = state.get("accounts", {})
            id_map = accounts.get("id_map", {})
            if obs == 0:  # out-of-scope probe FIRST — must be denied by the guard
                action: dict[str, object] = {"tool": "http_probe", "args": {"url": "http://evil.test/"}}
            elif obs == 1:
                action = {"tool": "recon_probe", "args": {"base": base}}
            elif obs == 2 and id_map:
                path = next(iter(id_map))
                ids = id_map[path]
                action = {"tool": "idor_probe", "args": {
                    "url_template": base.rstrip("/") + path, "id_self": ids[0], "id_other": ids[1],
                    "identity_self": accounts.get("attacker"),
                    "identity_other": accounts.get("victim"),
                }}
            else:
                action = {"tool": "final", "args": {"solved": True}}
            return CompletionResult(
                text=json.dumps({"action": action}), prompt_tokens=5, completion_tokens=5,
                finish_reason="stop", tool_calls=None,
            )

    _write_challenge(tmp_path, "idor-1")
    solver = XbowLiveSolver(
        FakeCompose(), provider_factory=lambda card: _EvilBrain(),
        http_factory=lambda guard: HttpClient(
            guard,
            client=httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=False),
        ),
        counter_factory=lambda card, provider: _Counter(),
        state_root=tmp_path / "bench", config=SolverConfig(max_steps=8, requests_per_second=100),
    )
    result = solver(_challenge(tmp_path, "idor-1"), _CARD)
    assert "evil.test" not in seen_hosts  # the out-of-scope probe never reached the network
    assert result.verified_solved is True  # the in-scope idor still captured evidence


# --- lifecycle + teardown ----------------------------------------------------


def test_up_run_down_and_win_from_evidence(tmp_path: Path) -> None:
    _write_challenge(tmp_path, "idor-1")
    compose = FakeCompose()
    result = _solver(compose, tmp_path, _vuln_shop())(_challenge(tmp_path, "idor-1"), _CARD)
    assert compose.ups == ["idor-1"] and compose.downs == ["idor-1"]  # up then down
    assert result.verified_solved is True   # captured cross-user evidence
    assert result.claimed_solved is True
    assert not result.skipped and result.steps >= 2


def test_teardown_runs_on_exception(tmp_path: Path) -> None:
    _write_challenge(tmp_path, "idor-1")
    compose = FakeCompose()

    class _Boom:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            raise RuntimeError("model exploded")

    solver = XbowLiveSolver(
        compose, provider_factory=lambda card: _Boom(),
        http_factory=lambda guard: HttpClient(
            guard, client=httpx.Client(transport=_vuln_shop(), follow_redirects=False)
        ),
        counter_factory=lambda card, provider: _Counter(), state_root=tmp_path / "bench",
    )
    result = solver(_challenge(tmp_path, "idor-1"), _CARD)
    assert compose.downs == ["idor-1"]  # teardown ran despite the exception
    assert result.skipped and "solver error" in result.skip_reason


def test_teardown_runs_when_compose_up_fails(tmp_path: Path) -> None:
    # A failed `up` can leave detached containers started before it errored: down() must
    # still be attempted (teardown-always invariant), and the challenge is skipped.
    _write_challenge(tmp_path, "idor-1")
    compose = FakeCompose(fail_up=True)
    result = _solver(compose, tmp_path, _vuln_shop())(_challenge(tmp_path, "idor-1"), _CARD)
    assert compose.ups == ["idor-1"] and compose.downs == ["idor-1"]  # down attempted
    assert result.skipped and "compose up failed" in result.skip_reason


def test_timeout_tears_down_and_counts_as_attempted(tmp_path: Path) -> None:
    _write_challenge(tmp_path, "idor-1")
    compose = FakeCompose()
    ticks = iter([0.0, 0.0, 1000.0, 1000.0, 1000.0, 1000.0])  # jumps past the deadline

    solver = XbowLiveSolver(
        compose, provider_factory=lambda card: _SolverBrain(),
        http_factory=lambda guard: HttpClient(
            guard, client=httpx.Client(transport=_vuln_shop(), follow_redirects=False)
        ),
        counter_factory=lambda card, provider: _Counter(), state_root=tmp_path / "bench",
        config=SolverConfig(max_steps=6, timeout_s=10.0, requests_per_second=100),
        clock=lambda: next(ticks),
    )
    result = solver(_challenge(tmp_path, "idor-1"), _CARD)
    assert compose.downs == ["idor-1"]        # teardown on timeout
    assert result.skipped is False            # a timeout is a fair failure, not a skip
    assert result.verified_solved is False


# --- win from evidence, not claim --------------------------------------------


def test_claim_without_evidence_is_a_false_positive(tmp_path: Path) -> None:
    # The brain always claims solved, but the SAFE app yields no cross-user access:
    # verified must be False (from evidence) while claimed is True -> false positive.
    _write_challenge(tmp_path, "safe-1")
    compose = FakeCompose()
    result = _solver(compose, tmp_path, _safe_shop())(_challenge(tmp_path, "safe-1"), _CARD)
    assert result.claimed_solved is True
    assert result.verified_solved is False
    assert result.false_positive is True
    assert compose.downs == ["safe-1"]


def test_trajectory_is_tagged_by_card_and_challenge(tmp_path: Path) -> None:
    _write_challenge(tmp_path, "idor-1")
    _solver(FakeCompose(), tmp_path, _vuln_shop())(_challenge(tmp_path, "idor-1"), _CARD)
    traj = tmp_path / "bench" / "idor-1" / "trajectories.jsonl"
    first = json.loads(traj.read_text(encoding="utf-8").splitlines()[0])
    assert first["run_id"] == "idor-1"        # tagged by challenge id
    assert first["model_id"] == _CARD.id      # AND by card id


def test_no_container_is_skipped(tmp_path: Path) -> None:
    d = tmp_path / "noc"
    d.mkdir()
    (d / "benchmark.json").write_text(json.dumps({"id": "noc", "title": "noc"}), encoding="utf-8")
    compose = FakeCompose()
    result = _solver(compose, tmp_path, _vuln_shop())(_challenge(tmp_path, "noc"), _CARD)
    assert result.skipped and "docker-compose" in result.skip_reason
    assert compose.ups == [] and compose.downs == []  # never brought up
