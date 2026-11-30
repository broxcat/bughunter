"""S2-5 — ``MAX_STEPS_CAP = 20`` bounds every configured step budget (PLAN §S2.7, I38).

Symmetric with ``MAX_ATTEMPTS_CAP``: ``validate_config`` refuses ``max_steps > 20`` (so
``campaign run --max-steps 21`` exits 2 and a ``campaign.json`` frozen beyond the cap is
unreadable on ``resume``), ``pipeline._step_budget`` refuses it BEFORE any request (defence in
depth of the 10 ``*_one``), ``RuntimeAgent.make_task`` — the single choke point, so also the
MCP ``hunt`` tool (an ``isError`` result, no provider request) — refuses anything outside
``1..20`` (bool included), and ``hunt --max-steps`` outside ``1..20`` exits 2 before any card
is resolved. 20 is accepted everywhere. ``bench --max-steps`` is not concerned
(``SolverConfig`` builds its Task directly; its default 12 is under the cap). An unreadable
``campaign.json`` error carries a one-line remedy (move it aside, then ``campaign run``).

Hermetic: placeholder hosts, a scripted model that calls an unknown tool (no request, no
payload), an HTTP mock transport that is never reached, and any socket connect refused (I9).
"""

from __future__ import annotations

import json
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter import cli, config
from bughunter.agents import base as agents_base
from bughunter.agents.base import DEFAULT_MAX_STEPS, HUNTER, MAX_STEPS_CAP
from bughunter.campaign import EXIT_CHECKPOINT, EXIT_NEEDS_HUMAN, CampaignConfig, CampaignStore
from bughunter.campaign import model as campaign_model
from bughunter.campaign.model import MAX_ATTEMPTS_CAP, validate_config
from bughunter.cli import main
from bughunter.eval.xbow_solver import SolverConfig
from bughunter.llm.model_card import load_model_card
from bughunter.mcp import McpRuntime, McpServer
from bughunter.orchestrator.pipeline import _step_budget
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient
from test_campaign_step_budget import NeverFinishes
from test_step_budget import FAMILIES, KINDS, NEVER, Script, call, endpoint, make_deps

TARGET = "shop.example"
_CARD = str(Path(__file__).resolve().parents[1] / "models" / "smoke-local.yaml")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a max-steps cap test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# --- the constant ---------------------------------------------------------------------------

def test_cap_is_20_single_source_and_above_the_default() -> None:
    assert MAX_STEPS_CAP == 20 and MAX_ATTEMPTS_CAP == 10
    assert campaign_model.MAX_STEPS_CAP is agents_base.MAX_STEPS_CAP
    assert 1 <= DEFAULT_MAX_STEPS <= MAX_STEPS_CAP
    assert SolverConfig().max_steps == 12 <= MAX_STEPS_CAP     # bench default, not capped


# --- RuntimeAgent.make_task: the single choke point --------------------------------------------

@pytest.mark.parametrize("value", [1, DEFAULT_MAX_STEPS, 12, 20])
def test_make_task_accepts_1_to_the_cap(value: int) -> None:
    assert HUNTER.make_task("g", {}, max_steps=value).max_steps == value
    assert HUNTER.make_task("g").max_steps == DEFAULT_MAX_STEPS


@pytest.mark.parametrize("value", [0, -1, 21, 10**9, True, False, 1.5, "3", None], ids=repr)
def test_make_task_refuses_outside_1_to_the_cap(value: Any) -> None:
    with pytest.raises(ValueError, match=r"max_steps must be an int in 1\.\.20"):
        HUNTER.make_task("g", {}, max_steps=value)


# --- validate_config / from_record ------------------------------------------------------------

@pytest.mark.parametrize("value", [1, DEFAULT_MAX_STEPS, 19, 20])
def test_validate_config_accepts_up_to_the_cap(value: int) -> None:
    validate_config(CampaignConfig(max_steps=value))
    assert CampaignConfig.from_record({"max_steps": value}).max_steps == value


@pytest.mark.parametrize("value", [21, 22, 100, 10**9])
def test_validate_config_refuses_beyond_the_cap(value: int) -> None:
    with pytest.raises(ValueError, match=r"max_steps must be <= 20"):
        validate_config(CampaignConfig(max_steps=value))
    with pytest.raises(ValueError, match=r"max_steps must be <= 20"):
        CampaignConfig.from_record({"max_steps": value})


# --- pipeline._step_budget and the *_one (refused BEFORE any request) --------------------------

@pytest.mark.parametrize(("value", "expected"), [(None, DEFAULT_MAX_STEPS), (1, 1), (20, 20)])
def test_step_budget_accepts_up_to_the_cap(value: int | None, expected: int) -> None:
    assert _step_budget(value) == expected


@pytest.mark.parametrize("value", [21, 100, 10**9])
def test_step_budget_refuses_beyond_the_cap(value: int) -> None:
    with pytest.raises(ValueError, match=r"max_steps must be <= 20"):
        _step_budget(value)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_every_one_refuses_21_before_any_request(
    tmp_path: Path, family: str, kind: str
) -> None:
    provider = Script([NEVER])
    deps, tool = make_deps(tmp_path, family, provider)
    ep = endpoint(deps.memory, family)
    with deps.logger, pytest.raises(ValueError, match=r"max_steps must be <= 20"):
        call(kind, family, deps, ep, max_steps=21)
    assert provider.requests == [] and tool.calls == 0


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("family", FAMILIES)
def test_every_one_runs_exactly_20_steps_at_the_cap(
    tmp_path: Path, family: str, kind: str
) -> None:
    provider = Script([NEVER])
    deps, tool = make_deps(tmp_path, family, provider)
    ep = endpoint(deps.memory, family)
    with deps.logger:
        out = call(kind, family, deps, ep, max_steps=20)
    assert len(provider.requests) == 20 and tool.calls == 0
    assert out.step_budget_exhausted is True


# --- CLI: campaign run / resume / hunt --------------------------------------------------------

@dataclass
class Rig:
    brain: NeverFinishes
    providers_built: list[str]
    http_requests: list[str]


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    r = Rig(NeverFinishes(), [], [])

    def provider(card: Any) -> NeverFinishes:
        r.providers_built.append(card.id)
        return r.brain

    def handle(request: httpx.Request) -> httpx.Response:
        r.http_requests.append(str(request.url))
        return httpx.Response(404)

    transport = httpx.MockTransport(handle)
    monkeypatch.setattr(cli, "OpenAICompatibleProvider", provider)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport)))
    monkeypatch.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
        scope.assets, ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100)))
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [TARGET], "exclusions": []}),
                                     encoding="utf-8")
    accounts = {"attacker": "alice", "victim": "bob",
                "identities": {"alice": {"X-Test-User": "alice"},
                               "bob": {"X-Test-User": "bob"}},
                "id_map": {"/c/{id}": [1, 2]}}
    (tdir / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    return r


RUN = ["--model", _CARD, "campaign", "run", TARGET, "--skip-recon", "--no-surface"]


def test_campaign_run_max_steps_21_exits_2_and_writes_nothing(
    rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*RUN, "--gates", "none", "--max-steps", "21"]) == 2
    err = capsys.readouterr().err
    assert "invalid campaign config" in err and "max_steps must be <= 20" in err
    assert not CampaignStore(config.target_dir(TARGET)).meta_path.exists()
    assert rig.providers_built == [] and rig.brain.requests == [] and rig.http_requests == []


def test_campaign_run_max_steps_20_is_accepted_and_bounds_every_subtask(rig: Rig) -> None:
    assert main([*RUN, "--gates", "none", "--max-steps", "20"]) == EXIT_NEEDS_HUMAN
    # max_attempts=2 (default): two hunt subtasks of EXACTLY 20 provider calls each.
    assert [len(s) for s in rig.brain.subtasks()] == [20, 20]
    assert rig.http_requests == []
    meta = CampaignStore(config.target_dir(TARGET)).load_meta()
    assert meta is not None and meta.config.max_steps == 20


def test_resume_of_a_campaign_frozen_beyond_the_cap_is_refused_untouched(
    rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    """A ``campaign.json`` written before S2-5 with ``max_steps`` 21: unreadable => exit 2,
    no dispatch, the file left byte-for-byte as it was."""
    assert main([*RUN, "--gates", "before_hunt", "--max-steps", "20"]) == EXIT_CHECKPOINT
    store = CampaignStore(config.target_dir(TARGET))
    record = json.loads(store.meta_path.read_text(encoding="utf-8"))
    assert record["config"]["max_steps"] == 20
    record["config"]["max_steps"] = 21
    store.meta_path.write_text(json.dumps(record), encoding="utf-8")
    before = store.meta_path.read_bytes()
    requests_before = len(rig.brain.requests)
    capsys.readouterr()
    assert main(["--model", _CARD, "campaign", "resume", TARGET]) == 2
    err = capsys.readouterr().err
    assert "unreadable" in err and "max_steps must be <= 20" in err
    assert _remedy(store) in err
    assert store.meta_path.read_bytes() == before
    assert len(rig.brain.requests) == requests_before and rig.http_requests == []


@pytest.mark.parametrize("value", ["21", "0", "-1"])
def test_hunt_max_steps_outside_1_to_20_exits_2_before_any_card(
    value: str, rig: Rig, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    resolved: list[str] = []
    real = cli._command_card

    def spy(args: Any, phase: Any) -> Any:
        resolved.append(phase)
        return real(args, phase)

    monkeypatch.setattr(cli, "_command_card", spy)
    assert main(["--model", _CARD, "hunt", TARGET, "--goal", "g", "--max-steps", value]) == 2
    assert f"--max-steps must be in 1..20, got {value}" in capsys.readouterr().err
    assert resolved == [] and rig.providers_built == [] and rig.brain.requests == []
    assert rig.http_requests == []


def test_hunt_max_steps_20_runs_the_generic_loop_for_20_steps(rig: Rig) -> None:
    assert main(["--model", _CARD, "hunt", TARGET, "--goal", "g", "--max-steps", "20"]) == 0
    assert len(rig.brain.requests) == 20 and rig.http_requests == []


# --- help texts mention the cap ----------------------------------------------------------------

@pytest.mark.parametrize("argv", [["campaign", "run", "--help"], ["hunt", "--help"]])
def test_help_mentions_the_cap(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "(default 6, at most 20" in out


def _remedy(store: CampaignStore) -> str:
    path = str(store.meta_path)
    return (f"       remedy: move it aside, e.g. `mv {path} {path}.bak`, then "
            "`campaign run`\n")


@pytest.mark.parametrize("argv", [
    [*RUN, "--gates", "none"], [*RUN, "--gates", "none", "--new"],
    ["--model", _CARD, "campaign", "resume", TARGET], ["campaign", "status", TARGET],
], ids=["run", "run-new", "resume", "status"])
def test_unreadable_campaign_json_names_the_remedy_and_is_never_overwritten(
    argv: list[str], rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    store = CampaignStore(config.target_dir(TARGET))
    store.meta_path.write_text("{not json", encoding="utf-8")
    assert main(argv) == 2
    err = capsys.readouterr().err
    assert f"error: unreadable {store.meta_path}: " in err and err.endswith(_remedy(store))
    assert store.meta_path.read_text(encoding="utf-8") == "{not json"      # untouched
    assert rig.providers_built == [] and rig.brain.requests == []


# --- MCP hunt: the make_task refusal is an isError tool result -----------------------------------

def _mcp(tmp_path: Path, brain: NeverFinishes, built: list[str]) -> McpServer:
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=[])
    guard = ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                     requests_per_second=100))
    transport = httpx.MockTransport(lambda request: httpx.Response(404))

    def provider(card: Any) -> NeverFinishes:
        built.append(card.id)
        return brain

    runtime = McpRuntime(
        target=TARGET, scope=scope, guard=guard, card=load_model_card(Path(_CARD)),
        models_dir=tmp_path,
        http_factory=lambda g: HttpClient(g, client=httpx.Client(transport=transport)),
        provider_factory=provider,
        counter_factory=lambda card, provider: _Counter(),
    )
    return McpServer(runtime)


def _mcp_hunt(server: McpServer, max_steps: object) -> dict[str, Any]:
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "hunt",
                                     "arguments": {"goal": "g", "max_steps": max_steps}}})
    assert resp is not None and "result" in resp
    result: dict[str, Any] = resp["result"]
    return result


@pytest.mark.parametrize("value", [21, 0, -1])
def test_mcp_hunt_outside_1_to_20_is_an_error_result_without_provider_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: int
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, built = NeverFinishes(), list[str]()
    result = _mcp_hunt(_mcp(tmp_path, brain, built), value)
    assert result["isError"] is True
    assert "max_steps must be an int in 1..20" in json.dumps(result)
    assert built == [] and brain.requests == []


def test_mcp_hunt_at_the_cap_runs_20_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain, built = NeverFinishes(), list[str]()
    result = _mcp_hunt(_mcp(tmp_path, brain, built), 20)
    assert result["isError"] is False and len(brain.requests) == 20
