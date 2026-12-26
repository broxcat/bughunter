"""S2-2 — standalone ``surface``/``hunt``/``validate`` routed to per-phase model cards through
``cli.main`` (PLAN §S2.3, §S2.4, §S2.8, §S2.9).

* I30 (command level): with a routing file sending surface/hunt/validate to three different
  test cards, each command talks ONLY to its phase's card — one fake provider per card
  (the real ``OpenAICompatibleProvider`` on a ``MockTransport``): every ``CompletionRequest``
  carries that card's ``max_tokens``/``stop``/``temperature``/``top_p``, every POST goes to
  that card's endpoint with its ``model`` and thinking fields; ``Hypothesis.model_id`` = hunt
  card, ``ValidatorVerdict.model_id`` = validate card; ``--model-<phase>`` beats the file.
* I31: ``_routed_deps`` shares guard / memory / tools / tool_specs by identity and
  ``ctx.raw_dir`` by equality; ``config.build_guard`` and ``HttpClient`` built once.
* I36: one trajectory logger per distinct card, pairwise distinct ``run_id``, ``model_id``
  = that card; standalone commands log one run per command under the routed card's id.
* I32 via ``main``: every load/resolution error (bad file, bad card, RecursionError on a
  pathological YAML, id collision, missing phase) => exit 2 with ZERO seam construction
  (provider, counter, guard, HTTP client, logger), zero request, nothing written under
  ``state/``. bench / mcp / export-dataset refuse routing flags (exit 2).
* I29 (b): routing files leading every phase to the single card (by tier, by path, by
  default, and with ``--model`` alongside) replay the S2-0 golden unchanged.
* Reviewer decisions pinned: (a) a ``--model-<phase>`` flag for a phase the command does
  not run => exit 2; (b) a ``--model`` card shadowed by a routed card of the same id but a
  different content => warning on stderr; (c) ``overrides`` only from flags actually given;
  (d) errors caught before ``build_guard`` and any state write.

Hermetic: autouse socket blocker, cards under ``tmp_path`` (``*.invalid`` endpoints), LLM and
target are ``MockTransport``s; IDOR only, benign placeholder data, no payload anywhere.
"""

from __future__ import annotations

import argparse
import json
import socket
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from _routing_cards import write_card, write_routing
from bughunter import cli, config
from bughunter.llm.model_card import ModelCard, load_model_card
from bughunter.llm.routing import ROUTABLE_PHASES, RoutablePhase, resolve_routing
from bughunter.memory import Memory
from test_routing_single_card_golden import (
    CARD_ID,
    STANDALONE,
    Rig,
    _install,
    _RecordingProvider,
    _setup_target,
    compare_with_golden,
    record_golden,
    snapshot,
)

T = STANDALONE

# Three test cards, every request-relevant field distinct; only the surface one switches
# thinking off (its template's switch must appear in ITS payloads only).
_CARD_FIELDS: dict[str, dict[str, Any]] = {
    "sf-card": {"model": "m-surface", "temperature": 0.11, "top_p": 0.81,
                "max_output_tokens": 301, "stop": ["<s-stop>"], "disable_thinking": True},
    "hn-card": {"model": "m-hunt", "temperature": 0.22, "top_p": 0.72,
                "max_output_tokens": 402, "stop": ["<h-stop>"]},
    "vd-card": {"model": "m-validate", "temperature": 0.33, "top_p": 0.63,
                "max_output_tokens": 503, "stop": ["<v-stop>"]},
    "xx-card": {"model": "m-extra", "temperature": 0.44, "top_p": 0.54,
                "max_output_tokens": 604, "stop": ["<x-stop>"]},
}
_ROOMY = {"chat_template": "qwen3", "context_window": 16384,
          "kv_cache_budget_tokens": 12000, "tool_output_max_tokens": 900}
_NESTED = "[" * 20000 + "]" * 20000  # pathological YAML: RecursionError in the composer


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a CLI routing test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# --- the world ---------------------------------------------------------------------------

@dataclass
class World:
    tmp: Path
    state: Path
    rig: Rig
    cards: dict[str, ModelCard]
    paths: dict[str, Path]
    capsys: pytest.CaptureFixture[str]

    def routing(self, name: str, body: str) -> Path:
        return write_routing(self.tmp / "routing" / name, body)

    def run(self, argv: list[str]) -> Run:
        before, n_calls = files(self.state), len(self.rig.calls)
        traj = config.trajectories_path(T)
        n_traj = len(traj.read_text("utf-8").splitlines()) if traj.exists() else 0
        self.rig.built.clear()
        code = cli.main(argv)
        cap = self.capsys.readouterr()
        lines = traj.read_text("utf-8").splitlines() if traj.exists() else []
        return Run(code, cap.out, cap.err, dict(self.rig.built), self.rig.calls[n_calls:],
                   [json.loads(x) for x in lines[n_traj:]], before, files(self.state))


@dataclass
class Run:
    code: int
    out: str
    err: str
    built: dict[str, int]
    calls: list[Any]
    traj: list[dict[str, Any]]
    before: dict[str, bytes | None]
    after: dict[str, bytes | None]


def files(root: Path) -> dict[str, bytes | None]:
    """Every file (bytes) and directory (None) under ``root``."""
    if not root.exists():
        return {}
    return {str(p): (p.read_bytes() if p.is_file() else None) for p in sorted(root.rglob("*"))}


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
          capsys: pytest.CaptureFixture[str]) -> Iterator[World]:
    monkeypatch.chdir(tmp_path)  # load_dotenv() reads ./.env: never the checkout's
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    paths = {cid: write_card(tmp_path / "cards" / f"{cid[:2]}.yaml", cid, **_ROOMY, **f)
             for cid, f in _CARD_FIELDS.items()}
    cards = {cid: load_model_card(p) for cid, p in paths.items()}
    rig = Rig()
    _install(monkeypatch, rig)
    # ONE fake provider per card (PLAN §S2.9), looked up by card VALUE (a same-id twin card
    # gets its own): the CLI must ask for the routed card's own provider.
    fakes = [(card, _RecordingProvider(rig, card)) for card in cards.values()]

    def provider(card: ModelCard) -> _RecordingProvider:
        rig.bump(f"provider:{card.id}")
        for known, fake in fakes:
            if known == card:
                return fake
        fakes.append((card, _RecordingProvider(rig, card)))
        return fakes[-1][1]

    monkeypatch.setattr(cli, "make_provider", provider)
    _setup_target(T, [T])
    capsys.readouterr()
    yield World(tmp_path, state, rig, cards, paths, capsys)


ROUTING_3 = """\
kind: routing
version: 1
tiers:
  zz: ../cards/sf.yaml
  t1: ../cards/hn.yaml
phases:
  surface: zz
  hunt: t1
  validate: ../cards/vd.yaml
"""

_PHASE_CARD = {"surface": "sf-card", "hunt": "hn-card", "validate": "vd-card"}
_AGENT = {"surface": "surface", "hunt": "hunter", "validate": "validator"}


def _assert_talks_only_to(run: Run, card: ModelCard) -> None:
    assert run.code == 0, run.err
    assert run.calls, "the command made no LLM call"
    assert run.built == {f"provider:{card.id}": 1, "make_counter": 1, "build_guard": 1,
                         "HttpClient": 1, "TrajectoryLogger": 1}
    for call in run.calls:
        assert call.card_id == card.id
        req = call.request
        assert (req.max_tokens, list(req.stop), req.temperature, req.top_p) == (
            card.max_output_tokens, card.stop, card.temperature, card.top_p)
        ((url, raw),) = call.http
        assert url == f"{card.endpoint}/chat/completions"
        body = json.loads(raw)
        assert (body["model"], body["max_tokens"], body["stop"]) == (
            card.model, card.max_output_tokens, card.stop)
        assert (body["temperature"], body["top_p"]) == (card.temperature, card.top_p)
        if card.disable_thinking:
            assert body["chat_template_kwargs"] == {"enable_thinking": False}
        else:
            assert "chat_template_kwargs" not in body
    # I36 (standalone): one run per command, stamped with the routed card
    assert run.traj and {r["model_id"] for r in run.traj} == {card.id}
    assert len({r["run_id"] for r in run.traj}) == 1


# --- I30: each standalone phase talks to ITS card ----------------------------------------

def test_each_standalone_phase_talks_only_to_its_routed_card(world: World) -> None:
    r = str(world.routing("three.yaml", ROUTING_3))
    assert world.run(["recon", T]).code == 0  # deterministic: no card, no LLM
    runs = {}
    for phase in ROUTABLE_PHASES:
        run = world.run(["--routing", r, phase, T])
        card = world.cards[_PHASE_CARD[phase]]
        _assert_talks_only_to(run, card)
        assert {rec["agent"] for rec in run.traj} == {_AGENT[phase]}
        # header unchanged for a single card: model=<routed id> thinking=…
        on = "off" if card.disable_thinking else "on"
        assert run.out.splitlines()[0].startswith(f"target={T} model={card.id} thinking={on}")
        runs[phase] = run
    # I36: pairwise distinct run ids across the three commands
    run_ids = [run.traj[0]["run_id"] for run in runs.values()]
    assert len(set(run_ids)) == 3
    # hunt's next: hint echoes the routing flag given
    assert f"next: bughunter --routing {r} validate {T}" in runs["hunt"].out
    # provenance in the ledgers: hunter = hunt card, validator = validate card
    memory = Memory(config.target_dir(T))
    assert {h.model_id for h in memory.hypotheses()} == {"hn-card"}
    verdicts = [f.validator for f in memory.findings() if f.validator is not None]
    assert verdicts and {v.model_id for v in verdicts} == {"vd-card"}


@pytest.mark.parametrize(
    ("flags", "routing_body", "expected"),
    [
        # --model-<phase> > routing phases > routing default > --model (S2.3)
        (["--model-hunt", "xx"], ROUTING_3, "xx-card"),
        (["--model", "xx"], ROUTING_3, "hn-card"),
        (["--model", "xx"], "kind: routing\nversion: 1\ndefault: ../cards/vd.yaml\n",
         "vd-card"),
        (["--model", "xx"], "kind: routing\nversion: 1\nphases:\n  surface: ../cards/sf.yaml\n",
         "xx-card"),
        (["--model", "vd", "--model-hunt", "sf"], None, "sf-card"),
        (["--model-hunt", "hn"], None, "hn-card"),
    ],
)
def test_hunt_card_precedence_through_main(
    world: World, flags: list[str], routing_body: str | None, expected: str
) -> None:
    argv = [world.paths[f"{v}-card"].as_posix() if v in ("sf", "hn", "vd", "xx") else v
            for v in flags]
    if routing_body is not None:
        argv += ["--routing", str(world.routing("p.yaml", routing_body))]
    _assert_talks_only_to(world.run([*argv, "hunt", T]), world.cards[expected])


# --- I31 / I36 / I29: shared runtime vs card-bound deps ----------------------------------

def _routed(world: World, mapping: dict[RoutablePhase, str]) -> Any:
    resolved = resolve_routing(required=ROUTABLE_PHASES, global_card=None,
                               overrides={p: world.cards[c] for p, c in mapping.items()})
    scope = config.resolve_scope(T, create=False)
    args = argparse.Namespace(target=T, enable_mutation=False)
    return resolved, cli._routed_deps(args, scope, resolved)


def test_routed_deps_share_runtime_by_identity_one_logger_per_card(world: World) -> None:
    world.rig.built.clear()
    resolved, (deps_for, http, loggers) = _routed(
        world, {"surface": "sf-card", "hunt": "hn-card", "validate": "vd-card"})
    with ExitStack() as stack:
        stack.enter_context(http)
        for lg in loggers:
            stack.enter_context(lg)
        deps = [deps_for(p) for p in ROUTABLE_PHASES]
        # one scope authority, one rate limit; one provider / counter / logger per card
        assert world.rig.built == {"build_guard": 1, "HttpClient": 1, "make_counter": 3,
                                   "TrajectoryLogger": 3, "provider:sf-card": 1,
                                   "provider:hn-card": 1, "provider:vd-card": 1}
        first = deps[0]
        for d, phase in zip(deps, ROUTABLE_PHASES, strict=True):
            assert d.card == world.cards[_PHASE_CARD[phase]]
            assert d.guard is first.guard
            assert d.memory is first.memory
            assert d.tools is first.tools
            assert d.tool_specs is first.tool_specs
            assert d.ctx.raw_dir == first.ctx.raw_dir
            assert d.ctx.tool_output_max_tokens == d.card.tool_output_max_tokens
            assert d.budget is not first.budget or d is first
            assert d.logger.model_id == d.card.id                   # I36: tagged
        assert len({id(d.provider) for d in deps}) == 3
        assert len({id(d.ctx) for d in deps}) == 3                  # RunCtx is card-bound
        # I36: loggers in distinct() order, each its deps' logger, run ids pairwise distinct
        assert [lg.model_id for lg in loggers] == [c.id for c in resolved.distinct()]
        assert list(loggers) == [d.logger for d in deps]
        assert len({lg.run_id for lg in loggers}) == 3
        assert all(lg.path == config.trajectories_path(T) for lg in loggers)
        # the tools' HTTP client is the one returned (one rate limit for every phase)
        assert {id(getattr(t, "_http", http)) for t in first.tools.values()} == {id(http)}


def test_routed_deps_two_phases_on_one_card_get_the_same_deps(world: World) -> None:
    world.rig.built.clear()
    _, (deps_for, http, loggers) = _routed(
        world, {"surface": "sf-card", "hunt": "hn-card", "validate": "hn-card"})
    assert deps_for("hunt") is deps_for("validate")
    assert deps_for("surface") is not deps_for("hunt")
    assert [lg.model_id for lg in loggers] == ["sf-card", "hn-card"]
    assert world.rig.built["TrajectoryLogger"] == 2 and world.rig.built["provider:hn-card"] == 1
    with pytest.raises(ValueError, match="no LLM call"):
        deps_for("recon")
    http.close()


def test_routed_deps_single_card_is_exactly_one_of_everything(world: World) -> None:
    # I29: a routing whose three phases lead to one card builds today's single deps
    world.rig.built.clear()
    _, (deps_for, http, loggers) = _routed(
        world, {"surface": "hn-card", "hunt": "hn-card", "validate": "hn-card"})
    assert deps_for("surface") is deps_for("hunt") is deps_for("validate")
    assert len(loggers) == 1 and loggers[0] is deps_for("hunt").logger
    assert world.rig.built == {"build_guard": 1, "HttpClient": 1, "make_counter": 1,
                               "TrajectoryLogger": 1, "provider:hn-card": 1}
    http.close()


def test_build_deps_is_one_shared_runtime_plus_one_card(world: World) -> None:
    world.rig.built.clear()
    scope = config.resolve_scope(T, create=False)
    deps, http = cli._build_deps(argparse.Namespace(target=T, enable_mutation=False), scope,
                                 world.cards["vd-card"])
    assert world.rig.built == {"build_guard": 1, "HttpClient": 1, "make_counter": 1,
                               "TrajectoryLogger": 1, "provider:vd-card": 1}
    assert deps.logger.model_id == "vd-card" and deps.card == world.cards["vd-card"]
    http.close()


# --- I32 / (d): rejected before anything is built or written -----------------------------

_HDR = "kind: routing\nversion: 1\n"
BAD_ROUTINGS: dict[str, tuple[str, str]] = {
    "recon key": (_HDR + "phases:\n  recon: ../cards/hn.yaml\n", "without any LLM call"),
    "report key": (_HDR + "phases:\n  report: ../cards/hn.yaml\n", "without any LLM call"),
    "triage key": (_HDR + "phases:\n  triage: ../cards/sf.yaml\n", "use `surface`"),
    "unknown phase": (_HDR + "phases:\n  scan: ../cards/hn.yaml\n", "unknown phase"),
    "undefined tier": (_HDR + "default: nope\n", "undefined tier"),
    "neither tier nor card": (_HDR + "default: Heavy.json\n", "neither a tier"),
    "unknown top-level key": (_HDR + "default: ../cards/hn.yaml\nextra: 1\n",
                              "unknown top-level"),
    "bad kind": ("kind: card\nversion: 1\ndefault: ../cards/hn.yaml\n", "'kind' must be"),
    "bad version": ("kind: routing\nversion: 2\ndefault: ../cards/hn.yaml\n",
                    "'version' must be"),
    "missing card": (_HDR + "default: ../cards/absent.yaml\n", "invalid model card"),
    "invalid card": (_HDR + "default: ../cards/broken.yaml\n", "invalid model card"),
    "pathological card": (_HDR + "default: ../cards/nested.yaml\n", "RecursionError"),
    "pathological routing": (_NESTED, "RecursionError"),
    "same id, two cards": (_HDR + "tiers:\n  a: ../cards/hn.yaml\n  b: ../cards/twin.yaml\n"
                           "default: a\n", "share the id"),
    "no card for the phase": (_HDR, "no model card for phase"),
}
COMMANDS: dict[str, list[str]] = {
    "surface": ["surface", T], "hunt": ["hunt", T], "validate": ["validate", T],
    "campaign run": ["campaign", "run", T],
}


def _broken_cards(world: World) -> None:
    (world.tmp / "cards" / "broken.yaml").write_text("id: broken\n", encoding="utf-8")
    (world.tmp / "cards" / "nested.yaml").write_text(_NESTED, encoding="utf-8")
    write_card(world.tmp / "cards" / "twin.yaml", "hn-card",
               **{**_ROOMY, **_CARD_FIELDS["hn-card"], "temperature": 0.99})


def _assert_refused(run: Run, fragment: str) -> None:
    assert run.code == 2, (run.code, run.out, run.err)
    assert fragment in run.err, run.err
    assert run.built == {}                    # no provider, counter, guard, HTTP, logger
    assert run.calls == []                    # no request
    assert run.after == run.before            # nothing written (no campaign.json, no dir)


@pytest.mark.parametrize("command", sorted(COMMANDS))
@pytest.mark.parametrize("case", sorted(BAD_ROUTINGS))
def test_bad_routing_exits_2_before_anything_is_built(
    world: World, case: str, command: str
) -> None:
    _broken_cards(world)
    body, fragment = BAD_ROUTINGS[case]
    r = str(world.routing("bad.yaml", body))
    if command == "campaign run":
        _setup_target("cp.example", ["cp.example"])  # a campaign needs an explicit scope
        argv = ["--routing", r, "campaign", "run", "cp.example"]
    else:
        argv = ["--routing", r, *COMMANDS[command]]
    _assert_refused(world.run(argv), fragment)


def _flag_cases(world: World) -> dict[str, tuple[list[str], str]]:
    hn, nested = str(world.paths["hn-card"]), str(world.tmp / "cards" / "nested.yaml")
    absent = str(world.tmp / "cards" / "absent.yaml")
    r3 = str(world.routing("three.yaml", ROUTING_3))
    twin_surface = str(world.routing("ts.yaml", _HDR + "phases:\n  surface: ../cards/twin.yaml\n"))
    return {
        "pathological --model-hunt": (["--model-hunt", nested, "hunt", T], "RecursionError"),
        "pathological --model": (["--model", nested, "--routing", r3, "hunt", T],
                                 "RecursionError"),
        "missing --model-hunt": (["--model-hunt", absent, "hunt", T], "cannot load model card"),
        "missing --routing": (["--routing", absent, "hunt", T], "invalid routing file"),
        # (a) a --model-<phase> flag for a phase the command does not run
        "hunt --model-validate": (["--model-validate", absent, "hunt", T],
                                  "--model-validate not used by `hunt`"),
        "surface --model-hunt": (["--model", hn, "--model-hunt", hn, "surface", T],
                                 "--model-hunt not used by `surface`"),
        "validate --model-surface,--model-hunt": (
            ["--model-surface", hn, "--model-hunt", hn, "validate", T],
            "--model-surface, --model-hunt not used by `validate`"),
        # --model vs routing: same id, different content, BOTH in the resolved set
        "campaign --model vs routing id collision": (
            ["--model", hn, "--routing", twin_surface, "campaign", "run", "cp.example"],
            "share the id"),
        # S2-3 (named exception): a multi-card campaign run is now legal (covered by
        # tests/test_campaign_routing.py); resuming a single-card campaign with another
        # routing is refused by the FROZEN routing check (exit 2, nothing built/written).
        "campaign resume multi-card": (
            ["--model", hn, "--model-validate", str(world.paths["vd-card"]),
             "campaign", "resume", "cp.example"],
            "runs a FROZEN model routing"),
    }


_FLAG_CASE_IDS = [
    "pathological --model-hunt", "pathological --model", "missing --model-hunt",
    "missing --routing", "hunt --model-validate", "surface --model-hunt",
    "validate --model-surface,--model-hunt", "campaign --model vs routing id collision",
    "campaign resume multi-card",
]


@pytest.mark.parametrize("case", _FLAG_CASE_IDS)
def test_bad_flags_exit_2_before_anything_is_built(world: World, case: str) -> None:
    _broken_cards(world)
    _setup_target("cp.example", ["cp.example"])
    argv, fragment = _flag_cases(world)[case]
    run_ = None
    if argv[-3:-1] == ["campaign", "resume"]:
        # an existing campaign to resume (started with one card, like before S2)
        started = world.run(["--model", str(world.paths["hn-card"]), "campaign", "run",
                             "cp.example", "--skip-recon"])
        assert started.code not in (1, 2), started.err
        # S2-3: the frozen-routing check runs under the campaign lock, whose diagnostic
        # file (pid + ts) is rewritten; every OTHER byte under state/ is unchanged.
        run_ = world.run(argv)
        run_.before = {k: v for k, v in run_.before.items() if not k.endswith(".campaign.lock")}
        run_.after = {k: v for k, v in run_.after.items() if not k.endswith(".campaign.lock")}
    _assert_refused(run_ or world.run(argv), fragment)
    assert sorted(_FLAG_CASE_IDS) == sorted(_flag_cases(world))


_SINGLE_CARD_COMMANDS: dict[str, list[str]] = {
    "bench": ["bench"],
    "mcp serve": ["mcp", "serve", T],
    "mcp doctor": ["mcp", "doctor", T],
    "export-dataset": ["export-dataset", "--target", T, "--format", "sft"],
}


@pytest.mark.parametrize("flag", ["--routing", "--model-surface", "--model-hunt",
                                  "--model-validate"])
@pytest.mark.parametrize("command", sorted(_SINGLE_CARD_COMMANDS))
def test_single_card_commands_refuse_routing_flags(
    world: World, command: str, flag: str
) -> None:
    # the value is never read: refused before any file access, even a valid card
    argv = ["--model", str(world.paths["hn-card"]), flag, str(world.paths["hn-card"]),
            *_SINGLE_CARD_COMMANDS[command]]
    _assert_refused(world.run(argv), f"routing is not supported by {command}")


@pytest.mark.parametrize("argv", [["report", T], ["campaign", "status", T]])
def test_non_llm_commands_ignore_routing_flags(world: World, argv: list[str]) -> None:
    # like --model today: recon/report/status/campaign status… ignore the routing flags,
    # even a broken file (no LLM phase => nothing to route)
    plain = world.run(argv)
    routed = world.run(["--routing", str(world.tmp / "absent.yaml"), "--model-hunt", "x.yaml",
                        *argv])
    assert (routed.code, routed.out, routed.err) == (plain.code, plain.out, plain.err)
    assert routed.after == routed.before


# --- (b) shadowed --model warning ----------------------------------------------------------

def test_shadowed_model_card_with_same_id_warns(world: World) -> None:
    _broken_cards(world)  # twin: id hn-card, other temperature
    twin = load_model_card(world.tmp / "cards" / "twin.yaml")
    r = str(world.routing("twin.yaml", _HDR + "default: ../cards/twin.yaml\n"))
    world.rig.built.clear()
    run = world.run(["--model", str(world.paths["hn-card"]), "--routing", r, "hunt", T])
    # legal (the resolved set holds ONE card for that id) but the user is warned
    assert run.code == 0, run.err
    assert "warning: --model" in run.err and "is not used" in run.err
    assert "'hn-card'" in run.err and "hunt" in run.err
    assert {c.request.temperature for c in run.calls} == {twin.temperature}


@pytest.mark.parametrize("body", [
    _HDR + "default: ../cards/hn.yaml\n",     # same card, same content: no ambiguity
    _HDR + "phases:\n  surface: ../cards/twin.yaml\n",  # --model is the one used for hunt
    _HDR + "default: ../cards/vd.yaml\n",     # shadowed, but by a card of ANOTHER id
])
def test_no_shadow_warning_otherwise(world: World, body: str) -> None:
    _broken_cards(world)
    r = str(world.routing("ok.yaml", body))
    run = world.run(["--model", str(world.paths["hn-card"]), "--routing", r, "hunt", T])
    assert run.code == 0, run.err
    assert "warning" not in run.err


# --- (c) overrides only from given flags ---------------------------------------------------

def test_overrides_hold_only_the_flags_given(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[dict[str, Any]] = []

    def spy(**kwargs: Any) -> Any:
        seen.append(kwargs)
        return resolve_routing(**kwargs)

    monkeypatch.setattr(cli, "resolve_routing", spy)
    r = str(world.routing("three.yaml", ROUTING_3))
    assert world.run(["--routing", r, "hunt", T]).code == 0
    assert world.run(["--routing", r, "--model-hunt", str(world.paths["xx-card"]),
                      "hunt", T]).code == 0
    assert [dict(s["overrides"]) for s in seen] == [{}, {"hunt": world.cards["xx-card"]}]
    assert [tuple(s["required"]) for s in seen] == [("hunt",), ("hunt",)]


# --- next: hints ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("given", "routing_body", "expected"),
    [
        ({"model_hunt": "H.yaml"}, None, "--model-validate <card.yaml>"),
        ({"model": "G.yaml", "model_hunt": "H.yaml"}, None, "--model G.yaml"),
        ({"model_hunt": "H.yaml", "model_validate": "V.yaml"}, None, "--model-validate V.yaml"),
        ({"routing": "R.yaml"}, ROUTING_3, "--routing R.yaml"),
        ({"routing": "R.yaml"}, _HDR + "default: ../cards/hn.yaml\n", "--routing R.yaml"),
        ({"routing": "R.yaml", "model_hunt": "H.yaml"},
         _HDR + "phases:\n  surface: ../cards/sf.yaml\n",
         "--routing R.yaml --model-validate <card.yaml>"),
        ({"model": "a b.yaml", "routing": "R.yaml"}, _HDR, "--model 'a b.yaml' --routing R.yaml"),
    ],
)
def test_validate_hint_flags(
    world: World, given: dict[str, str], routing_body: str | None, expected: str
) -> None:
    from bughunter.llm.routing import load_phase_routing

    routing = None
    if routing_body is not None:
        routing = load_phase_routing(world.routing("hint.yaml", routing_body))
    args = argparse.Namespace(**{"model": None, "routing": None, "model_surface": None,
                                 "model_hunt": None, "model_validate": None, **given})
    assert cli._card_flags_for(args, "validate", routing) == expected


def test_hunt_hint_through_main_drops_the_hunt_only_flag(world: World) -> None:
    run = world.run(["--model-hunt", str(world.paths["hn-card"]), "hunt", T])
    assert run.code == 0, run.err
    assert f"next: bughunter --model-validate <card.yaml> validate {T}" in run.out


# --- I29 (b): routing to the single card replays the S2-0 golden ---------------------------

def _routing_flags(body: Callable[[Path], str], *, with_model: bool) -> Callable[[Path],
                                                                                list[str]]:
    def flags(card_path: Path) -> list[str]:
        r = write_routing(card_path.parent.parent / "routing" / "single.yaml", body(card_path))
        head = ["--model", str(card_path)] if with_model else []
        return [*head, "--routing", str(r)]

    return flags


SINGLE_CARD_ROUTINGS: dict[str, Callable[[Path], list[str]]] = {
    "by tier": _routing_flags(lambda _c: _HDR + "tiers:\n  t1: ../cards/golden.yaml\n"
                              "phases:\n  surface: t1\n  hunt: t1\n  validate: t1\n",
                              with_model=False),
    "by path": _routing_flags(lambda c: _HDR + f"phases:\n  surface: {c}\n"
                              "  hunt: ../cards/golden.yaml\n  validate: ../cards/golden.yaml\n",
                              with_model=False),
    "by default": _routing_flags(lambda c: _HDR + f"default: {c}\n", with_model=False),
    "with --model": _routing_flags(lambda _c: _HDR + "tiers:\n  zz: ../cards/golden.yaml\n"
                                   "phases:\n  hunt: zz\n", with_model=True),
}


@pytest.mark.parametrize("case", sorted(SINGLE_CARD_ROUTINGS))
def test_single_card_routing_replays_the_golden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    case: str
) -> None:
    rec = record_golden(tmp_path, monkeypatch, capsys, flags=SINGLE_CARD_ROUTINGS[case])
    assert "--routing" in rec.card_flags
    compare_with_golden(snapshot(rec))
    # explicit: one of each seam per LLM command, every request on the one card
    llm_steps = [s for s in [*rec.standalone, *rec.campaign] if s.argv[:len(rec.card_flags)]
                 == rec.card_flags]
    assert len(llm_steps) == 7
    # BH33 (PLAN §BH33.6): one HttpClient per command, plus one per recon (2 assets, then the
    # discovered one)
    for s, clients in zip(llm_steps, (1, 1, 1, 3, 2, 1, 1), strict=True):
        assert s.built == {f"provider:{CARD_ID}": 1, "make_counter": 1, "build_guard": 1,
                           "HttpClient": clients, "TrajectoryLogger": 1}, s.argv
        assert {c.card_id for c in s.calls} <= {CARD_ID}
    meta_path = rec.state_root / "bughunter_shop.example" / "campaign.json"
    meta = json.loads(meta_path.read_text("utf-8"))
    assert "routing" not in meta and meta["card_id"] == CARD_ID

