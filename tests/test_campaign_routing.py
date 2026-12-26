"""S2-3 — campaign routing frozen per campaign, with a card-use history (PLAN §S2.4, §S2.5,
§S2.8 I29–I31, I33, I35, I36; §S2.9).

Through the REAL ``cli.main`` (one fake recording provider per card — the real
``OpenAICompatibleProvider`` on a ``MockTransport`` LLM —, ``MockTransport`` target, autouse
socket blocker, cards under ``tmp_path`` with ``*.invalid`` endpoints):

* I30 (engine): a multi-card campaign run/resume through the three default gates sends
  surface requests ONLY to the surface card, hunter ones to the hunt card, validator ones
  to the validate card (request fields, endpoint, model, thinking switch of that card);
  ``Hypothesis.model_id`` = hunt card, ``ValidatorVerdict.model_id`` = validate card.
* I33: ``meta.routing`` frozen (total) + ``CardUse("run")``; resume with another routing =>
  exit 2, nothing built, nothing written (the lock's diagnostic file aside), frozen vs given
  per phase + a command hint from the last card use's sources; ``--reroute`` accepted and
  recorded (card_id / config / lead_key_version intact); pre-S2 campaign + another
  ``--model`` => exit 2 unless ``--reroute``; engine precondition on the card id.
* I31: engine precondition ``deps.memory is env.memory``.
* I36: one logger per distinct card per execution, run ids pairwise distinct, each card use
  maps every card to ITS logger's run id, no step lost by the Training reader; every logger
  closed at the end, exception included.
* I35: validate on another card than hunt — no hunter feedback / thought in any request of
  the validate card, and the validator requests are those of a single-card run.
* I29 (campaign part): a single card keeps ``campaign.json`` without ``routing`` and still
  appends its ``CardUse``.
* Review advisories A2 (RoutingError chaining), A3 (all-or-nothing runtime build), A4 (empty
  flag values refused), A5 (all loggers closed, resume hints echo the routing flags).

IDOR only, benign placeholder data, no payload anywhere.
"""

from __future__ import annotations

import argparse
import json
import shlex
import socket
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

import test_routing_single_card_golden as golden
from _campaign_fakes import FakeDeps, FakeVertical
from _campaign_fakes import world as engine_world
from _routing_cards import write_card, write_routing
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_INTERRUPTED,
    CampaignConfig,
    CampaignMeta,
    CampaignStore,
    CardUse,
    effective_routing,
    new_campaign,
)
from bughunter.llm import CompletionRequest, TokenizerUnavailable
from bughunter.llm.model_card import ModelCard, load_model_card
from bughunter.llm.routing import (
    ROUTABLE_PHASES,
    RoutablePhase,
    RoutingError,
    load_phase_routing,
    resolve_routing,
)
from bughunter.memory import Memory
from bughunter.tools.http import HttpClient
from bughunter.training.export import read_steps
from test_cli_routing import _CARD_FIELDS, _NESTED, _ROOMY, ROUTING_3, Run, files
from test_routing_single_card_golden import (
    CAMPAIGN,
    CARD_ID,
    CARD_YAML,
    Normaliser,
    Rig,
    _install,
    _RecordingProvider,
    _request,
    _setup_target,
    _static_parts,
    record_golden,
)

C = CAMPAIGN
LOCK = ".campaign.lock"
_PHASE_CARD = {"surface": "sf-card", "hunt": "hn-card", "validate": "vd-card"}
_AGENT_PHASE = {"surface": "surface", "hunter": "hunt", "validator": "validate"}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign routing test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# --- the world ---------------------------------------------------------------------------

class _ClosingProvider(_RecordingProvider):
    """The recording provider + a close() spy (A3: providers closed on a failed build)."""

    def __init__(self, rig: Rig, card: ModelCard, closed: list[str]) -> None:
        super().__init__(rig, card)
        self._closed, self.card_id = closed, card.id

    def close(self) -> None:
        self._closed.append(self.card_id)


@dataclass
class CW:
    tmp: Path
    state: Path
    rig: Rig
    cards: dict[str, ModelCard]
    paths: dict[str, Path]
    closed: list[str]
    capsys: pytest.CaptureFixture[str]

    def p(self, cid: str) -> str:
        return str(self.paths[cid])

    def routing(self, name: str, body: str) -> str:
        return str(write_routing(self.tmp / "routing" / name, body))

    def run(self, argv: list[str]) -> Run:
        before, n_calls = files(self.state), len(self.rig.calls)
        traj = config.trajectories_path(C)
        n_traj = len(traj.read_text("utf-8").splitlines()) if traj.exists() else 0
        self.rig.built.clear()
        code = cli.main(argv)
        cap = self.capsys.readouterr()
        lines = traj.read_text("utf-8").splitlines() if traj.exists() else []
        return Run(code, cap.out, cap.err, dict(self.rig.built), self.rig.calls[n_calls:],
                   [json.loads(x) for x in lines[n_traj:]], before, files(self.state))

    def store(self) -> CampaignStore:
        return CampaignStore(config.target_dir(C))

    def meta(self) -> CampaignMeta:
        meta = self.store().load_meta()
        assert meta is not None
        return meta

    def meta_json(self) -> dict[str, Any]:
        data = json.loads((config.target_dir(C) / "campaign.json").read_text("utf-8"))
        assert isinstance(data, dict)
        return data

    def uses(self) -> list[CardUse]:
        return self.store().card_uses(self.meta().id)

    def pending(self) -> str:
        ck = self.store().pending_checkpoint(self.meta().id)
        assert ck is not None
        return ck.id


@pytest.fixture
def cw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
       capsys: pytest.CaptureFixture[str]) -> Iterator[CW]:
    monkeypatch.chdir(tmp_path)  # load_dotenv() reads ./.env: never the checkout's
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    paths = {cid: write_card(tmp_path / "cards" / f"{cid[:2]}.yaml", cid, **_ROOMY, **f)
             for cid, f in _CARD_FIELDS.items()}
    cards = {cid: load_model_card(p) for cid, p in paths.items()}
    rig = Rig()
    _install(monkeypatch, rig)
    closed: list[str] = []
    fakes: list[tuple[ModelCard, _ClosingProvider]] = []

    def provider(card: ModelCard) -> _ClosingProvider:  # ONE fake provider per card value
        rig.bump(f"provider:{card.id}")
        for known, fake in fakes:
            if known == card:
                return fake
        fakes.append((card, _ClosingProvider(rig, card, closed)))
        return fakes[-1][1]

    monkeypatch.setattr(cli, "make_provider", provider)
    _setup_target(C, [C, f"*.{C}"])
    capsys.readouterr()
    yield CW(tmp_path, state, rig, cards, paths, closed, capsys)


def no_lock(snapshot: dict[str, bytes | None]) -> dict[str, bytes | None]:
    """The lock file holds a pid + ts diagnostic rewritten by every locked command."""
    return {k: v for k, v in snapshot.items() if not k.endswith(LOCK)}


def agent_of(request: CompletionRequest) -> str:
    users = "\n".join(m.content for m in request.messages if m.role == "user")
    if "CLAIM:" in users:
        return "validator"
    if "url_template" in users:
        return "hunter"
    if '"endpoints"' in users:
        return "surface"
    return "?"


def assert_payload_of(call: Any, card: ModelCard) -> None:
    """The request AND the POSTed payload carry this card's fields (I30)."""
    assert call.card_id == card.id
    req = call.request
    assert (req.max_tokens, list(req.stop), req.temperature, req.top_p) == (
        card.max_output_tokens, card.stop, card.temperature, card.top_p)
    ((url, raw),) = call.http
    assert url == f"{card.endpoint}/chat/completions"
    body = json.loads(raw)
    assert (body["model"], body["max_tokens"], body["stop"]) == (
        card.model, card.max_output_tokens, card.stop)
    if card.disable_thinking:
        assert body["chat_template_kwargs"] == {"enable_thinking": False}
    else:
        assert "chat_template_kwargs" not in body


def drive(cw: CW, flags: list[str]) -> list[Run]:
    """run -> (approve --all, resume) x3 through after_recon / before_hunt / before_report.

    Also pins, for every resume, ``CardUse.iteration`` = ``meta.iterations`` when it
    started (the run's is 0)."""
    runs = [cw.run([*flags, "campaign", "run", C])]
    assert runs[0].code == EXIT_CHECKPOINT, runs[0].err
    assert cw.uses()[-1].iteration == 0
    for final in (EXIT_CHECKPOINT, EXIT_CHECKPOINT, EXIT_DONE):
        approve = cw.run(["campaign", "approve", C, cw.pending(), "--all"])
        assert approve.code == EXIT_DONE, approve.err
        runs.append(approve)
        started_at = cw.meta().iterations
        resume = cw.run([*flags, "campaign", "resume", C])
        assert resume.code == final, resume.err
        runs.append(resume)
        assert started_at > 0 and cw.uses()[-1].iteration == started_at
    return runs


THREE: dict[str, str] = {"surface": "sf-card", "hunt": "hn-card", "validate": "vd-card"}
EVERY_CARD_BUILT = {"provider:sf-card": 1, "provider:hn-card": 1, "provider:vd-card": 1,
                    "make_counter": 3, "build_guard": 1, "HttpClient": 1,
                    "TrajectoryLogger": 3}
# BH33 (PLAN §BH33.6): clients built by the four executions of ``drive``: one per command, plus one
# per recon (the two scope assets, then the discovered one)
CLIENTS = (3, 2, 1, 1)


# --- I30 / I33 / I36: a multi-card campaign through the three gates ------------------------

def test_multi_card_campaign_each_phase_on_its_card_through_the_gates(cw: CW) -> None:
    r = cw.routing("three.yaml", ROUTING_3)
    runs = drive(cw, ["--routing", r])
    executions = runs[0::2]  # run, resume, resume, resume (approvals in between)
    for run, clients in zip(executions, CLIENTS, strict=True):
        assert run.built == {**EVERY_CARD_BUILT, "HttpClient": clients}, run.built  # eager
    for approve in runs[1::2]:
        assert approve.built == {} and approve.calls == []

    calls = [c for run in executions for c in run.calls]
    seen: set[str] = set()
    for call in calls:
        agent = agent_of(call.request)
        assert agent in _AGENT_PHASE, agent
        seen.add(agent)
        assert_payload_of(call, cw.cards[_PHASE_CARD[_AGENT_PHASE[agent]]])
    assert seen == {"surface", "hunter", "validator"}

    # provenance in the ledgers
    memory = Memory(config.target_dir(C))
    assert {h.model_id for h in memory.hypotheses()} == {"hn-card"}
    verdicts = [f.validator for f in memory.findings() if f.validator is not None]
    assert verdicts and {v.model_id for v in verdicts} == {"vd-card"}

    # frozen routing: total, card_id = the hunt card (display field)
    meta = cw.meta_json()
    assert meta["routing"] == THREE and meta["card_id"] == "hn-card"

    # I36: one card use per execution, each card -> ITS logger's run id
    uses = cw.uses()
    assert [u.event for u in uses] == ["run", "resume", "resume", "resume"]
    assert uses[0].iteration == 0
    assert [u.iteration for u in uses] == sorted(u.iteration for u in uses)
    all_run_ids: list[str] = []
    for use, run in zip(uses, executions, strict=True):
        assert dict(use.routing) == THREE
        assert [cid for cid, _ in use.run_ids] == ["sf-card", "hn-card", "vd-card"]
        all_run_ids += [rid for _, rid in use.run_ids]
        assert {(t["model_id"], t["run_id"]) for t in run.traj} <= set(use.run_ids)
        assert dict(use.sources) == {cid: str(cw.paths[cid].resolve()) for cid in THREE.values()}
    assert len(set(all_run_ids)) == len(all_run_ids) == 12
    traj = [t for run in executions for t in run.traj]
    assert {(t["agent"], t["model_id"]) for t in traj} == {
        ("surface", "sf-card"), ("hunter", "hn-card"), ("validator", "vd-card")}
    # the Training reader keeps every step: (run_id, step) unique across the routed loggers
    steps, malformed = read_steps(config.trajectories_path(C))
    assert malformed == 0 and len(steps) == len(traj)
    assert len({(t["run_id"], t["step"]) for t in traj}) == len(traj)

    # headers and next: hints
    assert ("routing=surface:sf-card(thinking=off),hunt:hn-card(thinking=on),"
            "validate:vd-card(thinking=on) gates=") in runs[0].out
    assert f"bughunter --routing {r} campaign resume {C}" in runs[0].out
    flags = " ".join(f"--model-{p} {shlex.quote(str(cw.paths[c].resolve()))}"
                     for p, c in THREE.items())
    assert f"next: bughunter {flags} campaign resume {C}" in runs[1].out

    # status: per-phase cards
    status = cw.run(["campaign", "status", C])
    assert "routing=surface:sf-card,hunt:hn-card,validate:vd-card" in status.out
    assert "model=" not in status.out.splitlines()[0] and "reroutes" not in status.out
    payload = json.loads(cw.run(["campaign", "status", C, "--json"]).out)
    assert (payload["routing"], payload["card_uses"], payload["reroutes"]) == (THREE, 4, 0)


def test_two_phases_on_one_card_share_one_logger_and_run_id(cw: CW) -> None:
    run = cw.run(["--model", cw.p("hn-card"), "--model-surface", cw.p("sf-card"),
                  "campaign", "run", C])
    assert run.code == EXIT_CHECKPOINT, run.err
    assert run.built == {"provider:sf-card": 1, "provider:hn-card": 1, "make_counter": 2,
                         "build_guard": 1, "HttpClient": CLIENTS[0], "TrajectoryLogger": 2}
    (use,) = cw.uses()
    assert dict(use.routing) == {"surface": "sf-card", "hunt": "hn-card", "validate": "hn-card"}
    assert [cid for cid, _ in use.run_ids] == ["sf-card", "hn-card"]
    assert cw.meta_json()["routing"] == dict(use.routing)
    hint = (f"--model {cw.p('hn-card')} --model-surface {cw.p('sf-card')} campaign resume {C}")
    assert hint in run.out


# --- I29 (campaign part): a single card ----------------------------------------------------

@pytest.mark.parametrize("how", ["--model", "per-phase flags to one card"])
def test_single_card_campaign_json_unchanged_and_card_use_recorded(cw: CW, how: str) -> None:
    hn = cw.p("hn-card")
    flags = (["--model", hn] if how == "--model" else
             ["--model-surface", hn, "--model-hunt", hn, "--model-validate", hn])
    runs = drive(cw, flags)
    meta = cw.meta_json()
    assert "routing" not in meta and meta["card_id"] == "hn-card"
    uses = cw.uses()
    assert [u.event for u in uses] == ["run", "resume", "resume", "resume"]
    for use, run, clients in zip(uses, runs[0::2], CLIENTS, strict=True):
        assert dict(use.routing) == dict.fromkeys(ROUTABLE_PHASES, "hn-card")
        ((cid, rid),) = use.run_ids
        assert cid == "hn-card" and {t["run_id"] for t in run.traj} <= {rid}
        assert use.sources == (("hn-card", str(cw.paths["hn-card"].resolve())),)
        assert run.built == {"provider:hn-card": 1, "make_counter": 1, "build_guard": 1,
                             "HttpClient": clients, "TrajectoryLogger": 1}
    # unchanged single-card output (header, hints, status)
    assert "model=hn-card thinking=on gates=" in runs[0].out
    assert f"bughunter --model <card.yaml> campaign resume {C}" in runs[0].out
    assert f"next: bughunter --model <card.yaml> campaign resume {C}" in runs[1].out
    status = cw.run(["campaign", "status", C])
    assert "model=hn-card" in status.out and "reroutes" not in status.out
    payload = json.loads(cw.run(["campaign", "status", C, "--json"]).out)
    assert payload["routing"] == dict.fromkeys(ROUTABLE_PHASES, "hn-card")
    assert (payload["card_uses"], payload["reroutes"]) == (4, 0)


# --- I33: resume with another routing -------------------------------------------------------

def _mismatches(cw: CW, r3: str) -> dict[str, tuple[list[str], dict[str, str]]]:
    """case -> (card flags, the routing they resolve to)."""
    sf, hn, vd, xx = (cw.p(c) for c in ("sf-card", "hn-card", "vd-card", "xx-card"))
    return {
        "single --model": (["--model", hn], dict.fromkeys(ROUTABLE_PHASES, "hn-card")),
        "one phase overridden": (["--routing", r3, "--model-validate", xx],
                                 {**THREE, "validate": "xx-card"}),
        "two phases swapped": (["--model-surface", hn, "--model-hunt", sf,
                                "--model-validate", vd],
                               {"surface": "hn-card", "hunt": "sf-card",
                                "validate": "vd-card"}),
        "no file, other surface": (["--model", vd, "--model-hunt", hn, "--model-surface", xx],
                                   {"surface": "xx-card", "hunt": "hn-card",
                                    "validate": "vd-card"}),
    }


@pytest.mark.parametrize("case", ["single --model", "one phase overridden",
                                  "two phases swapped", "no file, other surface"])
def test_resume_with_another_routing_exits_2_and_writes_nothing(cw: CW, case: str) -> None:
    r3 = cw.routing("three.yaml", ROUTING_3)
    assert cw.run(["--routing", r3, "campaign", "run", C]).code == EXIT_CHECKPOINT
    flags, given = _mismatches(cw, r3)[case]
    run = cw.run([*flags, "campaign", "resume", C, "--extend", "3"])
    assert run.code == 2, (run.out, run.err)
    assert "runs a FROZEN model routing" in run.err
    assert run.built == {} and run.calls == []                 # no provider, no logger
    assert no_lock(run.after) == no_lock(run.before)           # nothing written
    for phase in ROUTABLE_PHASES:
        assert f"{phase}: frozen {THREE[phase]}, given {given[phase]}" in run.err
    flags_hint = " ".join(f"--model-{p} {cw.paths[c].resolve()}" for p, c in THREE.items())
    assert f"bughunter {flags_hint} campaign resume {C}" in run.err
    assert "--reroute" in run.err


def test_reroute_with_an_unchanged_routing_is_a_noted_plain_resume(cw: CW) -> None:
    r3 = cw.routing("three.yaml", ROUTING_3)
    assert cw.run(["--routing", r3, "campaign", "run", C]).code == EXIT_CHECKPOINT
    before = cw.meta_json()
    run = cw.run(["--routing", r3, "campaign", "resume", C, "--reroute"])
    assert run.code == EXIT_CHECKPOINT, run.err
    assert "note: routing unchanged" in run.err and "--reroute ignored" in run.err
    assert "rerouted" not in run.err
    assert cw.meta_json() == before and [u.event for u in cw.uses()] == ["run", "resume"]
    plain = cw.run(["--routing", r3, "campaign", "resume", C])
    assert "routing unchanged" not in plain.err


def test_resume_with_the_same_routing_spelled_otherwise_is_accepted(cw: CW) -> None:
    r3 = cw.routing("three.yaml", ROUTING_3)
    assert cw.run(["--routing", r3, "campaign", "run", C]).code == EXIT_CHECKPOINT
    flags = [x for p, c in THREE.items() for x in (f"--model-{p}", cw.p(c))]
    run = cw.run([*flags, "campaign", "resume", C])
    assert run.code == EXIT_CHECKPOINT, run.err
    assert [u.event for u in cw.uses()] == ["run", "resume"]
    assert cw.meta_json()["routing"] == THREE


def test_pre_s2_campaign_resumed_with_another_model_needs_reroute(cw: CW) -> None:
    hn, vd = cw.p("hn-card"), cw.p("vd-card")
    assert cw.run(["--model", hn, "campaign", "run", C]).code == EXIT_CHECKPOINT
    before_meta = cw.meta_json()
    refused = cw.run(["--model", vd, "campaign", "resume", C])
    assert refused.code == 2 and refused.built == {}
    assert no_lock(refused.after) == no_lock(refused.before)
    assert f"bughunter --model {cw.paths['hn-card'].resolve()} campaign resume {C}" in refused.err
    # the same card: unchanged behaviour
    same = cw.run(["--model", hn, "campaign", "resume", C])
    assert same.code == EXIT_CHECKPOINT and "note:" not in same.err
    # --reroute: accepted and recorded; card_id/config/lead_key_version intact
    rerouted = cw.run(["--model", vd, "campaign", "resume", C, "--reroute"])
    assert rerouted.code == EXIT_CHECKPOINT, rerouted.err
    meta = cw.meta_json()
    assert meta["routing"] == dict.fromkeys(ROUTABLE_PHASES, "vd-card")
    for key in ("card_id", "config", "lead_key_version", "id", "created_ts"):
        assert meta[key] == before_meta[key], key
    assert [u.event for u in cw.uses()] == ["run", "resume", "reroute"]
    status = cw.run(["campaign", "status", C])
    assert "model=vd-card" in status.out and "  reroutes: 1" in status.out
    # the old card is now refused in turn
    assert cw.run(["--model", hn, "campaign", "resume", C]).code == 2


def test_reroute_multi_card_is_recorded_and_the_new_routing_runs(cw: CW) -> None:
    r3 = cw.routing("three.yaml", ROUTING_3)
    assert cw.run(["--routing", r3, "campaign", "run", C]).code == EXIT_CHECKPOINT
    before_meta = cw.meta_json()
    new = ["--routing", r3, "--model-validate", cw.p("xx-card")]
    run = cw.run([*new, "campaign", "resume", C, "--reroute", "--extend", "2"])
    assert run.code == EXIT_CHECKPOINT, run.err
    meta = cw.meta_json()
    assert meta["routing"] == {**THREE, "validate": "xx-card"}
    assert meta["config"]["max_iterations"] == before_meta["config"]["max_iterations"] + 2
    for key in ("card_id", "lead_key_version", "id"):
        assert meta[key] == before_meta[key], key
    last = cw.uses()[-1]
    assert (last.event, dict(last.routing)) == ("reroute", {**THREE, "validate": "xx-card"})
    payload = json.loads(cw.run(["campaign", "status", C, "--json"]).out)
    assert (payload["card_uses"], payload["reroutes"]) == (2, 1)
    # the rerouted campaign runs to the end on the NEW validate card, without --reroute
    for final in (EXIT_CHECKPOINT, EXIT_CHECKPOINT, EXIT_DONE):
        assert cw.run(["campaign", "approve", C, cw.pending(), "--all"]).code == EXIT_DONE
        resumed = cw.run([*new, "campaign", "resume", C])
        assert resumed.code == final, resumed.err
        for call in resumed.calls:
            phase = _AGENT_PHASE[agent_of(call.request)]
            assert call.card_id == {**THREE, "validate": "xx-card"}[phase]
    verdicts = [f.validator for f in Memory(config.target_dir(C)).findings() if f.validator]
    assert verdicts and {v.model_id for v in verdicts} == {"xx-card"}
    # reroute back to card_id everywhere => the ONE representation: no "routing" key
    back = cw.run(["--model", cw.p("hn-card"), "campaign", "resume", C, "--reroute"])
    assert back.code == EXIT_DONE, back.err
    assert "routing" not in cw.meta_json() and cw.meta_json()["card_id"] == "hn-card"
    assert [u.event for u in cw.uses()].count("reroute") == 2


def test_resume_of_a_campaign_without_any_card_is_accepted_with_a_note(cw: CW) -> None:
    hn = cw.p("hn-card")
    assert cw.run(["--model", hn, "campaign", "run", C]).code == EXIT_CHECKPOINT
    store = cw.store()
    with store.lock():
        store.save_meta(replace(cw.meta(), card_id=""))
    r3 = cw.routing("three.yaml", ROUTING_3)
    run = cw.run(["--routing", r3, "campaign", "resume", C])
    assert run.code == EXIT_CHECKPOINT and "has no recorded model card" in run.err
    assert "routing" not in cw.meta_json() and cw.uses()[-1].event == "resume"
    run = cw.run(["--routing", r3, "campaign", "resume", C, "--reroute"])
    assert run.code == EXIT_CHECKPOINT
    assert cw.meta_json()["routing"] == THREE and cw.uses()[-1].event == "reroute"


# --- engine preconditions (I31, I33) ---------------------------------------------------------

def _engine_files(root: Path) -> dict[str, bytes | None]:
    return no_lock(files(root))


def test_engine_refuses_deps_with_another_memory(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = engine_world(tmp_path, [v])
    other = Memory(tmp_path / "elsewhere")
    w.env.deps_for = lambda p: cast(Any, FakeDeps(w.guard, str(p),
                                                  other if p == "hunt" else w.memory))
    before = _engine_files(tmp_path)
    with pytest.raises(RuntimeError, match="hunt.*another Memory"):
        w.run()
    assert _engine_files(tmp_path) == before and v.hunt_calls == []


def _card_deps(w: Any, ids: dict[str, str]) -> Any:
    def deps_for(phase: str) -> Any:
        return SimpleNamespace(guard=w.guard, memory=w.memory, card=SimpleNamespace(
            id=ids[phase]))
    return deps_for


def test_engine_refuses_a_card_other_than_the_frozen_routing(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = engine_world(tmp_path, [v], config=CampaignConfig(surface=False, gates=frozenset()))
    frozen: tuple[tuple[RoutablePhase, str], ...] = (
        ("surface", "c-a"), ("hunt", "c-b"), ("validate", "c-b"))
    with w.store.lock():
        w.store.save_meta(replace(w.meta(), routing=frozen))
    w.env.deps_for = _card_deps(w, {"surface": "c-a", "hunt": "c-b", "validate": "c-x"})
    before = _engine_files(tmp_path)
    with pytest.raises(RuntimeError, match="'validate'.*'c-x'.*freezes 'c-b'"):
        w.run()
    assert _engine_files(tmp_path) == before and v.hunt_calls == []
    # the frozen cards: the campaign runs
    w.env.deps_for = _card_deps(w, dict(frozen))
    assert w.run().exit_code == EXIT_DONE and v.hunt_calls


def test_engine_without_frozen_routing_does_not_constrain_the_card(tmp_path: Path) -> None:
    v = FakeVertical("idor")
    w = engine_world(tmp_path, [v], config=CampaignConfig(surface=False, gates=frozenset()))
    assert w.meta().routing == () and w.meta().card_id == "card-x"
    w.env.deps_for = _card_deps(w, dict.fromkeys(ROUTABLE_PHASES, "any-card"))
    assert w.run().exit_code == EXIT_DONE


# --- model / store units ---------------------------------------------------------------------

def _meta(**kw: Any) -> CampaignMeta:
    base: dict[str, Any] = {"id": "cp_1", "target": "t", "created_ts": "x",
                            "config": CampaignConfig(), "state": "running", "card_id": "a"}
    return CampaignMeta(**{**base, **kw})


GOOD = (("surface", "s"), ("hunt", "a"), ("validate", "a"))


@pytest.mark.parametrize(("routing", "error"), [
    ((("surface", "s"), ("hunt", "a")), ValueError),                       # not total
    ((("hunt", "a"), ("surface", "s"), ("validate", "a")), ValueError),     # wrong order
    ((("surface", ""), ("hunt", "a"), ("validate", "a")), ValueError),      # empty id
    ((("surface", "a"), ("hunt", "a"), ("validate", "a")), ValueError),     # == card_id
    ((("surface", "s"), ("hunt", "a"), ("validate", "a"), ("report", "a")), ValueError),
    ((("surface", "s"), ("hunt", "a"), ("validate", 3)), TypeError),
    ([("surface", "s"), ("hunt", "a"), ("validate", "a")], TypeError),     # a list
    ((("surface", "s", "x"), ("hunt", "a"), ("validate", "a")), TypeError),
])
def test_meta_routing_is_validated_on_every_construction(routing: Any, error: type) -> None:
    with pytest.raises(error):
        _meta(routing=routing)
    with pytest.raises(error):
        replace(_meta(), routing=routing)


def test_meta_routing_record_round_trip_and_single_representation() -> None:
    single = _meta()
    assert "routing" not in single.to_record()
    assert CampaignMeta.from_record(single.to_record()) == single
    multi = _meta(routing=GOOD)
    record = multi.to_record()
    assert record["routing"] == {"surface": "s", "hunt": "a", "validate": "a"}
    assert CampaignMeta.from_record(json.loads(json.dumps(record, sort_keys=True))) == multi
    for bad in ({}, None, [["surface", "s"]], {"surface": "s", "hunt": "a"},
                {"surface": "s", "hunt": "a", "validate": "a", "triage": "s"},
                {"surface": "a", "hunt": "a", "validate": "a"}):
        with pytest.raises((ValueError, TypeError)):
            CampaignMeta.from_record({**record, "routing": bad})
    assert effective_routing(single) == dict.fromkeys(ROUTABLE_PHASES, "a")
    assert effective_routing(multi) == dict(GOOD)
    assert effective_routing(_meta(card_id="")) is None


def test_new_campaign_freezes_routing_only_for_several_cards(tmp_path: Path) -> None:
    store = CampaignStore(tmp_path / "bughunter_t")
    with store.lock():
        meta = new_campaign(store, "t", CampaignConfig(), card_id="a",
                            routing=dict.fromkeys(ROUTABLE_PHASES, "a"))
        assert meta.routing == () and "routing" not in json.loads(
            store.meta_path.read_text("utf-8"))
        store.save_meta(replace(meta, state="done"))
        meta = new_campaign(store, "t", CampaignConfig(), card_id="a",
                            routing={"validate": "b", "surface": "s", "hunt": "a"})
        assert meta.routing == (("surface", "s"), ("hunt", "a"), ("validate", "b"))
        assert store.load_meta() == meta
        store.save_meta(replace(meta, state="done"))
        before = store.meta_path.read_bytes()
        with pytest.raises(ValueError, match="exactly"):
            new_campaign(store, "t", CampaignConfig(), card_id="a", routing={"hunt": "b"})
        assert store.meta_path.read_bytes() == before


def _use(**kw: Any) -> CardUse:
    base: dict[str, Any] = {"campaign_id": "cp_1", "ts": "", "event": "run", "iteration": 0,
                            "routing": GOOD, "run_ids": (("s", "r1"), ("a", "r2")),
                            "sources": (("s", "/x/s.yaml"),)}
    return CardUse(**{**base, **kw})


@pytest.mark.parametrize(("field", "value", "error"), [
    ("campaign_id", "", ValueError),
    ("event", "resumed", ValueError),
    ("iteration", -1, ValueError),
    ("iteration", True, ValueError),
    ("routing", GOOD[:2], ValueError),
    ("run_ids", (("s", "r1"),), ValueError),                       # a card without run id
    ("run_ids", (("a", "r2"), ("s", "r1")), ValueError),           # not distinct() order
    ("run_ids", (("s", "r1"), ("a", "r2"), ("z", "r3")), ValueError),
    ("run_ids", (("s", ""), ("a", "r2")), TypeError),
    ("run_ids", (("s", "r1"), ("s", "r2")), ValueError),
    ("sources", (("z", "/x"),), ValueError),
    ("sources", (("a", "/a"), ("s", "/s")), ValueError),
    ("sources", [("s", "/s")], TypeError),
])
def test_card_use_is_strict(field: str, value: Any, error: type) -> None:
    with pytest.raises(error):
        _use(**{field: value})


def test_card_use_record_round_trip_and_strict_reader() -> None:
    use = _use()
    record = json.loads(json.dumps(use.to_record(), sort_keys=True))
    assert record == {"type": "card_use", "campaign_id": "cp_1", "ts": "", "event": "run",
                      "iteration": 0, "routing": {"surface": "s", "hunt": "a", "validate": "a"},
                      "run_ids": {"s": "r1", "a": "r2"}, "sources": {"s": "/x/s.yaml"}}
    assert CardUse.from_record(record) == use                    # sort_keys-proof order
    assert CardUse.from_record({k: v for k, v in record.items() if k != "sources"}) == replace(
        use, sources=())
    for bad in ({"type": "work_item"}, {"extra": 1}, {"iteration": "0"}, {"iteration": None},
                {"campaign_id": 1}, {"routing": {"hunt": "a"}}, {"run_ids": {"s": "r1"}},
                {"run_ids": {"s": "r1", "a": "r2", "z": "r3"}}, {"sources": {"z": "/z"}},
                {"run_ids": ["s", "r1"]}):
        with pytest.raises((ValueError, TypeError)):
            CardUse.from_record({**record, **bad})


def test_store_card_uses_lock_order_filter_and_torn_tail(tmp_path: Path) -> None:
    store = CampaignStore(tmp_path / "t", clock=lambda: 1_700_000_000.0)
    with pytest.raises(RuntimeError, match="not locked"):
        store.append_card_use(_use())
    assert not store.cards_path.exists()
    with store.lock():
        first = store.append_card_use(_use())
        store.append_card_use(_use(campaign_id="cp_other"))
        second = store.append_card_use(_use(event="resume", iteration=3))
    assert first.ts and store.cards_path == tmp_path / "t" / "campaign_cards.jsonl"
    assert store.card_uses("cp_1") == [first, second]
    # a torn last line (kill -9 during an append) is skipped, then repaired by the next append
    with store.cards_path.open("ab") as fh:
        fh.write(b'{"type": "card_use", "campaign_id": "cp_1", "ev')
    assert store.card_uses("cp_1") == [first, second]
    with store.lock():
        third = store.append_card_use(_use(event="reroute", iteration=4))
    assert store.card_uses("cp_1") == [first, second, third]
    store.cards_path.write_bytes(store.cards_path.read_bytes() + b"not json\n")
    with pytest.raises(ValueError):
        store.card_uses("cp_1")


def test_status_tolerates_a_torn_card_use_and_refuses_a_corrupt_one(cw: CW) -> None:
    assert cw.run(["--model", cw.p("hn-card"), "campaign", "run", C]).code == EXIT_CHECKPOINT
    path = config.target_dir(C) / "campaign_cards.jsonl"
    path.write_bytes(path.read_bytes() + b'{"type": "card_')
    payload = json.loads(cw.run(["campaign", "status", C, "--json"]).out)
    assert payload["card_uses"] == 1
    path.write_bytes(path.read_bytes() + b'\n{"bad"\n')
    run = cw.run(["campaign", "status", C])
    assert run.code == 2 and "unreadable" in run.err


# --- A2: RoutingError chaining -----------------------------------------------------------------

def test_recursion_and_loader_errors_become_chained_routing_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nested = write_routing(tmp_path / "routing" / "nested.yaml", _NESTED)
    with pytest.raises(RoutingError, match="RecursionError") as exc:
        load_phase_routing(nested)
    assert isinstance(exc.value.__cause__, RecursionError)
    (tmp_path / "cards").mkdir()
    (tmp_path / "cards" / "nested.yaml").write_text(_NESTED, encoding="utf-8")
    r = write_routing(tmp_path / "routing" / "r.yaml",
                      "kind: routing\nversion: 1\ndefault: ../cards/nested.yaml\n")
    with pytest.raises(RoutingError, match="invalid model card") as exc:
        load_phase_routing(r)
    assert isinstance(exc.value.__cause__, RecursionError)
    write_card(tmp_path / "cards" / "ok.yaml", "ok-card")
    r = write_routing(tmp_path / "routing" / "ok.yaml",
                      "kind: routing\nversion: 1\ndefault: ../cards/ok.yaml\n")
    for error in (TypeError("unhashable"), AttributeError("no attribute")):
        def broken(_path: object, error: Exception = error) -> ModelCard:
            raise error
        monkeypatch.setattr("bughunter.llm.routing.load_model_card", broken)
        with pytest.raises(RoutingError, match=type(error).__name__) as exc:
            load_phase_routing(r)
        assert exc.value.__cause__ is error


# --- A3: all-or-nothing runtime build ------------------------------------------------------------

class _ClosedSpy:
    def __init__(self) -> None:
        self.clients: list[HttpClient] = []
        self.closed: list[HttpClient] = []


def _http_spy(monkeypatch: pytest.MonkeyPatch) -> _ClosedSpy:
    """Record every HttpClient the CLI builds and whether it was closed."""
    real_http, spy = vars(cli)["HttpClient"], _ClosedSpy()

    def http(guard: Any, **kw: Any) -> HttpClient:
        client: HttpClient = real_http(guard, **kw)
        spy.clients.append(client)
        setattr(client, "close", lambda: spy.closed.append(client))  # noqa: B010
        return client

    monkeypatch.setattr(cli, "HttpClient", http)
    return spy


def _failing_second_counter(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception] = TokenizerUnavailable
) -> _ClosedSpy:
    real_counter, n = vars(cli)["make_counter"], [0]

    def counter(card: ModelCard, provider: object = None) -> Any:
        n[0] += 1
        if n[0] == 2:
            raise error("tokenizer unavailable for the second card")
        return real_counter(card, cast(Any, provider))

    monkeypatch.setattr(cli, "make_counter", counter)
    return _http_spy(monkeypatch)


@pytest.mark.parametrize("command", ["run --new", "resume --reroute --extend 5"])
def test_failing_second_card_exits_2_and_writes_nothing(
    cw: CW, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    assert cw.run(["--model", cw.p("hn-card"), "campaign", "run", C]).code == EXIT_CHECKPOINT
    spy = _failing_second_counter(monkeypatch)
    r3 = cw.routing("three.yaml", ROUTING_3)
    run = cw.run(["--routing", r3, "campaign", *command.split()[:1], C,
                  *command.split()[1:]])
    assert run.code == 2, (run.out, run.err)
    assert "cannot build the model runtime" in run.err and "second card" in run.err
    assert run.calls == []
    # previous campaign NOT abandoned, no new campaign, no reroute/extend, no card use
    assert no_lock(run.after) == no_lock(run.before)
    assert spy.closed == spy.clients and len(spy.clients) == 1      # HTTP client closed
    assert sorted(cw.closed) == ["hn-card", "sf-card"]              # both providers closed


def test_an_unexpected_build_error_keeps_its_traceback_and_still_closes(
    cw: CW, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A2 (review): only the EXPECTED build errors become exit 2; a programming bug
    # propagates (traceback) — after the runtime already built was closed, nothing written.
    spy = _failing_second_counter(monkeypatch, ZeroDivisionError)
    r3 = cw.routing("three.yaml", ROUTING_3)
    config.resolve_scope(C, create=False)   # S5: its scope.md view, as any command makes it
    before = files(cw.state)
    with pytest.raises(ZeroDivisionError, match="second card"):
        cli.main(["--routing", r3, "campaign", "run", C])
    assert no_lock(files(cw.state)) == no_lock(before)
    assert spy.closed == spy.clients and len(spy.clients) == 1
    assert sorted(cw.closed) == ["hn-card", "sf-card"]


@pytest.mark.parametrize("failing", ["append_card_use", "save_meta"])
def test_a_write_error_after_the_build_closes_the_runtime_and_counts_the_reroute_first(
    cw: CW, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    # A3 (review): the runtime is closed when anything fails between its build and
    # _drive_campaign; the reroute card use is appended BEFORE the single campaign.json
    # rewrite (reroute + extend), so a reroute is never applied without being counted.
    r3 = cw.routing("three.yaml", ROUTING_3)
    assert cw.run(["--routing", r3, "campaign", "run", C]).code == EXIT_CHECKPOINT
    meta_before = (config.target_dir(C) / "campaign.json").read_bytes()
    uses_before = cw.uses()
    http_spy = _http_spy(monkeypatch)
    saves: list[CampaignMeta] = []
    real = getattr(CampaignStore, failing)

    def broken(self: CampaignStore, record: Any) -> Any:
        saves.append(record)
        raise OSError("disk full")

    monkeypatch.setattr(CampaignStore, failing, broken)
    cw.closed.clear()
    with pytest.raises(OSError, match="disk full"):
        cli.main(["--routing", r3, "--model-validate", cw.p("xx-card"), "campaign", "resume",
                  C, "--reroute", "--extend", "2"])
    monkeypatch.setattr(CampaignStore, failing, real)
    assert (config.target_dir(C) / "campaign.json").read_bytes() == meta_before
    uses = cw.uses()
    if failing == "append_card_use":
        assert uses == uses_before                         # nothing applied, nothing counted
    else:
        assert [u.event for u in uses] == ["run", "reroute"]   # counted before the rewrite
        (saved,) = saves                                    # ONE rewrite: reroute + extend
        assert dict(saved.routing) == {**THREE, "validate": "xx-card"}
        assert saved.config.max_iterations == cw.meta().config.max_iterations + 2
    assert http_spy.closed == http_spy.clients and len(http_spy.clients) == 1
    assert sorted(cw.closed) == ["hn-card", "sf-card", "xx-card"]


def test_routed_deps_closes_what_it_built_when_a_later_card_fails(
    cw: CW, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = _failing_second_counter(monkeypatch)
    resolved = resolve_routing(required=ROUTABLE_PHASES, global_card=None,
                               overrides={p: cw.cards[THREE[p]] for p in ROUTABLE_PHASES})
    scope = config.resolve_scope(C, create=False)
    with pytest.raises(TokenizerUnavailable, match="second card"):
        cli._routed_deps(argparse.Namespace(target=C, enable_mutation=False), scope, resolved)
    assert spy.closed == spy.clients and len(spy.clients) == 1
    assert sorted(cw.closed) == ["hn-card", "sf-card"]


# --- A4: empty flag values ---------------------------------------------------------------------

_EMPTY_COMMANDS: dict[str, tuple[list[str], str]] = {
    "surface": (["surface", C], "empty value for"),
    "hunt": (["hunt", C], "empty value for"),
    "validate": (["validate", C], "empty value for"),
    "campaign run": (["campaign", "run", C], "empty value for"),
    "campaign resume": (["campaign", "resume", C], "empty value for"),
    "bench": (["bench"], "routing is not supported by bench"),
    "mcp serve": (["mcp", "serve", C], "routing is not supported by mcp serve"),
    "mcp doctor": (["mcp", "doctor", C], "routing is not supported by mcp doctor"),
    "export-dataset": (["export-dataset", "--target", C, "--format", "sft"],
                       "routing is not supported by export-dataset"),
}


@pytest.mark.parametrize("flag", ["--routing", "--model-surface", "--model-hunt",
                                  "--model-validate"])
@pytest.mark.parametrize("command", sorted(_EMPTY_COMMANDS))
def test_empty_flag_values_fail_closed(cw: CW, command: str, flag: str) -> None:
    argv, fragment = _EMPTY_COMMANDS[command]
    run = cw.run(["--model", cw.p("hn-card"), flag, "", *argv])
    assert run.code == 2, (run.out, run.err)
    assert fragment in run.err and (flag in run.err)
    assert run.built == {} and run.calls == [] and run.after == run.before


@pytest.mark.parametrize("command", ["hunt", "campaign run"])
def test_empty_model_with_routing_flags_fails_closed(cw: CW, command: str) -> None:
    argv = _EMPTY_COMMANDS[command][0]
    r3 = cw.routing("three.yaml", ROUTING_3)
    run = cw.run(["--model", "", "--routing", r3, *argv])
    assert run.code == 2 and "empty value for --model" in run.err
    assert run.built == {} and run.after == run.before


# --- A5 / I36: every logger closed -------------------------------------------------------------

@pytest.mark.parametrize("raised", [RuntimeError("engine bug"), KeyboardInterrupt()])
def test_every_per_card_logger_is_opened_then_closed_even_on_exception(
    cw: CW, monkeypatch: pytest.MonkeyPatch, raised: BaseException
) -> None:
    opened: list[Any] = []
    base = vars(cli)["TrajectoryLogger"]

    class Spy(base):  # type: ignore[misc, valid-type]
        def open(self) -> Any:
            opened.append(self)
            return super().open()

    def boom(env: Any, meta: Any) -> Any:
        assert len(opened) == 3 and all(lg._fh is not None for lg in opened)
        raise raised

    monkeypatch.setattr(cli, "TrajectoryLogger", Spy)
    monkeypatch.setattr(cli, "run_campaign", boom)
    r3 = cw.routing("three.yaml", ROUTING_3)
    if isinstance(raised, KeyboardInterrupt):
        assert cli.main(["--routing", r3, "campaign", "run", C]) == EXIT_INTERRUPTED
    else:
        with pytest.raises(RuntimeError, match="engine bug"):
            cli.main(["--routing", r3, "campaign", "run", C])
    assert len(opened) == 3 and all(lg._fh is None for lg in opened)
    assert sorted(lg.model_id for lg in opened) == ["hn-card", "sf-card", "vd-card"]


# --- I35: validator independence across cards ------------------------------------------------

THOUGHT_SENTINEL = "HUNTER-THOUGHT-SENTINEL-7f3a"
HUNT_CARD_ID = "golden-hunt-card"


def _routed_golden_flags(card_path: Path) -> list[str]:
    hunt = card_path.parent / "hunt.yaml"
    hunt.write_text(CARD_YAML.replace(f"id: {CARD_ID}", f"id: {HUNT_CARD_ID}")
                    .replace("model: golden-model-x", "model: golden-model-h"),
                    encoding="utf-8")
    r = write_routing(card_path.parent.parent / "routing" / "i35.yaml",
                      "kind: routing\nversion: 1\nphases:\n  surface: ../cards/golden.yaml\n"
                      "  hunt: ../cards/hunt.yaml\n  validate: ../cards/golden.yaml\n")
    return ["--routing", str(r)]


def _validator_view(rec: golden.Recording) -> list[Any]:
    norm = Normaliser(rec.tmp_root, rec.state_root, _static_parts())
    return [_request(c.request, norm) for s in [*rec.standalone, *rec.campaign]
            for c in s.calls if agent_of(c.request) == "validator"]


def _feedback(rec: golden.Recording) -> set[str]:
    lines = (rec.state_root / f"bughunter_{C}" / "campaign.jsonl").read_text("utf-8").splitlines()
    return {e for line in lines for e in json.loads(line).get("feedback", [])}


def test_validator_on_another_card_sees_exactly_the_single_card_validator_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_brain = golden._brain
    emitted: list[str] = []

    def brain(messages: list[dict[str, Any]]) -> str:  # the hunter "thinks" a sentinel
        out = json.loads(real_brain(messages))
        if out["action"]["tool"] == "idor_probe":
            out["thought"] = THOUGHT_SENTINEL
            emitted.append(out["action"]["args"]["url_template"])
        return json.dumps(out)

    monkeypatch.setattr(golden, "_brain", brain)
    routed = record_golden(tmp_path / "routed", monkeypatch, capsys, flags=_routed_golden_flags)
    single = record_golden(tmp_path / "single", monkeypatch, capsys)

    calls = [c for s in [*routed.standalone, *routed.campaign] for c in s.calls]
    by_agent: dict[str, set[str]] = {}
    for c in calls:
        by_agent.setdefault(agent_of(c.request), set()).add(c.card_id)
    assert by_agent == {"surface": {CARD_ID}, "hunter": {HUNT_CARD_ID},
                        "validator": {CARD_ID}}
    feedback = _feedback(routed)
    assert feedback, "no hunter feedback was produced (the check below would be vacuous)"
    hunter_text = ["\n".join(m.content for m in c.request.messages) for c in calls
                   if c.card_id == HUNT_CARD_ID]
    assert any(any(f in t for f in feedback) for t in hunter_text)  # positive control
    # THOUGHT_SENTINEL: the hunter card's model DID return it (positive control) ...
    assert emitted, "the hunter never produced its thought (the check below would be vacuous)"
    # ... and the ONLY place it could travel is the hunter's own next turn, whose assistant
    # message react rebuilds from the CANONICAL action (orchestrator/react.py keeps
    # ``canonical_action_json(call)`` in history, never the free-text thought) and the
    # trajectory, which logs no thought field: assert exactly that, so a react change
    # carrying the thought forward shows up here before it could reach another card.
    replayed = [m.content for c in calls if c.card_id == HUNT_CARD_ID
                for m in c.request.messages if m.role == "assistant"]
    assert any('"idor_probe"' in m for m in replayed)
    assert not any(THOUGHT_SENTINEL in m for m in replayed)
    for target in (golden.STANDALONE, C):
        traj = (routed.state_root / f"bughunter_{target}" / "trajectories.jsonl").read_text("utf-8")
        assert THOUGHT_SENTINEL not in traj
    for c in calls:
        if c.card_id != CARD_ID:
            continue
        text = "\n".join(m.content for m in c.request.messages)
        body = b"".join(raw for _, raw in c.http).decode("utf-8")
        for secret in (THOUGHT_SENTINEL, *feedback):
            assert secret not in text and secret not in body
    # same ledger state => the validate card gets the very same validator requests
    view = _validator_view(routed)
    assert view and view == _validator_view(single)


# --- misc: the frozen routing is a check, not a source ------------------------------------------

def test_resume_without_any_card_flag_still_needs_a_card(cw: CW) -> None:
    r3 = cw.routing("three.yaml", ROUTING_3)
    assert cw.run(["--routing", r3, "campaign", "run", C]).code == EXIT_CHECKPOINT
    run = cw.run(["campaign", "resume", C])
    assert run.code == 2 and "need a model card" in run.err
    assert run.built == {} and run.after == run.before
