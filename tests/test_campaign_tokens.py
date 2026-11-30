"""S2-4 — per-card token totals in ``campaign status --tokens`` (PLAN §S2.6, I37; §S2.9),
plus three S2-3 review gaps (R1–R3: the runtime is closed on every failure path of
``campaign run``/``resume``).

I37: the totals are the sums of the ``tokens`` of the trajectory records of THIS campaign
(run ids of its card uses), grouped by ``model_id`` — other campaigns and standalone runs of
the same target ignored, a malformed line counted (never fatal), a torn last line skipped as
the durable readers do, a missing file => zeros; without ``--tokens`` the ``status`` output
is unchanged and nothing more is read; neither lock, nor model, nor network.

Hermetic: unit tests on synthetic trajectories (the real ``TrajectoryLogger``); command
tests through the real ``cli.main`` with the S2-3 world (one fake recording provider per
card — the real ``OpenAICompatibleProvider`` on a ``MockTransport`` LLM returning usage
numbers —, ``MockTransport`` target, socket blocker, cards with ``*.invalid`` endpoints).
IDOR only, benign placeholder data, no payload anywhere.
"""

from __future__ import annotations

import ast
import json
import socket
from collections.abc import Iterable
from pathlib import Path
from typing import Any, cast

import pytest

from _campaign_routing_fixtures import make_cw
from _routing_cards import write_card
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_LOCKED,
    CampaignConfig,
    CampaignStore,
    CardUse,
    CardUseEvent,
    new_campaign,
)
from bughunter.campaign.usage import (
    CampaignTokenUsage,
    TokenTotals,
    campaign_run_ids,
    card_token_totals,
    read_token_usage,
)
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger
from bughunter.llm.routing import ROUTABLE_PHASES
from test_campaign_routing import CW, THREE, _failing_second_counter, _http_spy, no_lock
from test_cli_routing import _ROOMY, ROUTING_3, Run, files
from test_routing_single_card_golden import CAMPAIGN

C = CAMPAIGN
_DEEP_TORN = (b"[" * 100_000, b'{"a":' * 100_000)   # torn tails too nested to decode


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign tokens test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def cw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
       capsys: pytest.CaptureFixture[str]) -> CW:
    """The S2-3 world (shared ``_campaign_routing_fixtures.make_cw``)."""
    return make_cw(tmp_path, monkeypatch, capsys)


# --- helpers ---------------------------------------------------------------------------------

def _use(campaign_id: str, run_ids: dict[str, str], *, event: str = "run") -> CardUse:
    """A valid card use: 1 card => every phase; 2 => surface on the first; 3 => in order."""
    cards = list(run_ids)
    phases = cards if len(cards) == 3 else [cards[0], cards[-1], cards[-1]]
    return CardUse(campaign_id=campaign_id, ts="", event=cast(CardUseEvent, event),
                   iteration=0, routing=tuple(zip(ROUTABLE_PHASES, phases, strict=True)),
                   run_ids=tuple(run_ids.items()))


def _log(path: Path, run_id: str, model_id: str, usage: Iterable[tuple[int, int]],
         start_step: int = 0) -> None:
    """Real logger records (benign placeholder action, no payload)."""
    with TrajectoryLogger(path, run_id=run_id, model_id=model_id,
                          start_step=start_step) as log:
        for prompt, completion in usage:
            log.log_step(agent="hunter", action=Action("http_get", {"url": "https://t.invalid/"}),
                         observation_summary="200", observation_raw_ref="", result="",
                         tokens=TokenUsage(prompt, completion), latency_ms=1,
                         outcome="observed")


def _line(run_id: str, model_id: str, prompt: Any, completion: Any, step: Any = 0) -> bytes:
    rec = {"run_id": run_id, "step": step, "model_id": model_id,
           "tokens": {"prompt": prompt, "completion": completion}}
    return json.dumps(rec).encode() + b"\n"


def _expected(runs: Iterable[Run], cards: Iterable[str]) -> dict[str, dict[str, int]]:
    """Independent oracle: the trajectory records each command appended, grouped by card."""
    out = {cid: {"prompt": 0, "completion": 0, "steps": 0} for cid in cards}
    for run in runs:
        for t in run.traj:
            bucket = out[t["model_id"]]
            bucket["prompt"] += t["tokens"]["prompt"]
            bucket["completion"] += t["tokens"]["completion"]
            bucket["steps"] += 1
    return out


# --- I37: the pure reader --------------------------------------------------------------------

def test_totals_are_this_campaigns_run_ids_grouped_by_model_id(tmp_path: Path) -> None:
    traj = tmp_path / "trajectories.jsonl"
    _log(traj, "r1", "a", [(10, 1), (20, 2)])
    _log(traj, "r8", "a", [(1000, 1000)])          # standalone command, same card: ignored
    _log(traj, "r2", "b", [(5, 7)])
    _log(traj, "r9", "b", [(2000, 2000)])          # another campaign: ignored
    _log(traj, "r3", "a", [(300, 30)])
    uses = [
        _use("cp_1", {"a": "r1", "b": "r2"}),
        _use("cp_1", {"c": "r4", "a": "r3"}, event="reroute"),   # c never logged a step
    ]
    usage = read_token_usage(uses, traj)
    assert usage == CampaignTokenUsage({
        "a": TokenTotals(prompt=330, completion=33, steps=3),
        "b": TokenTotals(prompt=5, completion=7, steps=1),
        "c": TokenTotals(),
    }, 0)
    assert list(usage.totals) == ["a", "b", "c"]          # first-use order, deterministic
    assert card_token_totals(uses, traj) == usage.totals
    assert campaign_run_ids(uses) == {"r1", "r2", "r3", "r4"}
    assert usage.totals["a"].to_record() == {"prompt": 330, "completion": 33, "steps": 3}
    assert read_token_usage(uses, traj) == usage           # pure: same bytes, same result


def test_a_record_of_a_campaign_run_under_another_model_id_gets_its_own_line(
    tmp_path: Path
) -> None:
    traj = tmp_path / "trajectories.jsonl"
    _log(traj, "r1", "zz-other", [(4, 2)])
    _log(traj, "r1", "a", [(1, 1)], start_step=1)
    _log(traj, "r1", "aa-other", [(3, 3)], start_step=2)
    usage = read_token_usage([_use("cp_1", {"a": "r1"})], traj)
    assert list(usage.totals) == ["a", "aa-other", "zz-other"]   # grouped by model_id
    assert usage.totals["zz-other"] == TokenTotals(4, 2, 1)


def test_missing_file_is_zeros_and_no_card_use_is_empty(tmp_path: Path) -> None:
    uses = [_use("cp_1", {"a": "r1", "b": "r2"})]
    missing = tmp_path / "nope" / "trajectories.jsonl"
    assert read_token_usage(uses, missing) == CampaignTokenUsage(
        {"a": TokenTotals(), "b": TokenTotals()}, 0)
    traj = tmp_path / "trajectories.jsonl"
    _log(traj, "r1", "a", [(1, 1)])
    assert read_token_usage([], traj) == CampaignTokenUsage({}, 0)


def test_malformed_lines_are_counted_and_a_torn_last_line_is_skipped(tmp_path: Path) -> None:
    traj = tmp_path / "trajectories.jsonl"
    _log(traj, "r1", "a", [(10, 1)])
    bad = [
        b"not json\n",
        b"\xff\xfe\n",                                # not UTF-8
        b"[1, 2]\n",                                  # not an object
        b'{"step": 0, "model_id": "a"}\n',            # no run_id: cannot be attributed
        b'{"run_id": "", "model_id": "a"}\n',
        b"[" * 100_000 + b"]" * 100_000 + b"\n",      # RecursionError in the decoder
        _line("r1", "a", "10", 1),                    # ours, tokens not ints
        _line("r1", "a", -1, 1),
        _line("r1", "a", 1, True),
        _line("r1", "", 1, 1),                        # ours, empty model_id
        b'{"run_id": "r1", "model_id": "a"}\n',       # ours, no tokens
        b'{"run_id": "r1", "model_id": "a", "tokens": [1, 2]}\n',
        _line("r1", "a", 1, 1, step=None),           # ours, invalid step
        _line("r1", "a", 1, 1, step=-1),
        _line("r1", "a", 1, 1, step=True),
    ]
    ignored = [
        b"\n", b"   \n",                              # blank
        _line("r9", "a", "junk", None),               # another run: never inspected
        b'{"run_id": "r9"}\n',
    ]
    with traj.open("ab") as fh:
        fh.write(b"".join(bad + ignored))
    _log(traj, "r1", "a", [(20, 2)], start_step=1)
    uses = [_use("cp_1", {"a": "r1"})]
    expected = CampaignTokenUsage({"a": TokenTotals(30, 3, 2)}, len(bad))
    assert read_token_usage(uses, traj) == expected
    # a torn LAST line (append in progress / killed): skipped, NOT counted as malformed
    complete = traj.read_bytes()
    with traj.open("ab") as fh:
        fh.write(_line("r1", "a", 500, 500, step=2)[:25])
    assert read_token_usage(uses, traj) == expected
    # BLOCK fix: a torn last line too deeply nested to decode is torn too (no traceback)
    for deep in _DEEP_TORN:
        traj.write_bytes(complete + deep)
        assert read_token_usage(uses, traj) == expected
    # a complete last record that only lost its newline IS counted
    traj.write_bytes(complete + _line("r1", "a", 500, 500, step=2).rstrip(b"\n"))
    assert read_token_usage(uses, traj) == CampaignTokenUsage(
        {"a": TokenTotals(530, 503, 3)}, len(bad))


def test_a_repeated_run_step_is_counted_once_first_occurrence_wins(tmp_path: Path) -> None:
    traj = tmp_path / "trajectories.jsonl"
    _log(traj, "r1", "a", [(10, 1), (20, 2)])                  # steps 0, 1
    with traj.open("ab") as fh:
        fh.write(_line("r1", "a", 999, 999, step=1))          # hand-duplicated step 1
        fh.write(_line("r1", "a", "bad", 1, step=2))           # invalid: malformed, not "seen"
        fh.write(_line("r1", "a", 5, 5, step=2))               # so this step 2 counts
        fh.write(_line("r2", "a", 7, 7, step=0))               # same step, other run: counts
    uses = [_use("cp_1", {"a": "r1"}), _use("cp_1", {"a": "r2"}, event="resume")]
    assert read_token_usage(uses, traj) == CampaignTokenUsage(
        {"a": TokenTotals(42, 15, 4)}, 1)


def test_an_unreadable_trajectory_path_raises_oserror(tmp_path: Path) -> None:
    traj = tmp_path / "trajectories.jsonl"
    traj.mkdir()
    with pytest.raises(OSError):
        read_token_usage([_use("cp_1", {"a": "r1"})], traj)


def test_usage_module_imports_nothing_model_lock_or_network_related() -> None:
    src = Path(cli.__file__).parent / "campaign" / "usage.py"
    tree = ast.parse(src.read_text("utf-8"))
    imported = {(n.module or "") if isinstance(n, ast.ImportFrom) else a.name
                for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in n.names}
    assert imported == {"__future__", "json", "collections.abc", "dataclasses", "pathlib",
                        "bughunter.memory.durable", "model"}


# --- I37 through the CLI -----------------------------------------------------------------

def _status(cw: CW, *extra: str) -> Run:
    run = cw.run(["campaign", "status", C, *extra])
    assert run.code == EXIT_DONE, run.err
    return run


def _main(cw: CW, *extra: str) -> tuple[int, str, str]:
    """``campaign status`` without CW.run's trajectory snapshot (the path may be a dir)."""
    code = cli.main(["campaign", "status", C, *extra])
    cap = cw.capsys.readouterr()
    return code, cap.out, cap.err


def _routed_campaign_with_neighbours(cw: CW) -> dict[str, dict[str, int]]:
    """Same target dir: campaign A (single card, steps logged, then abandoned), a standalone
    record, a forged card use + steps of another campaign id, then campaign B (ROUTED, run
    to done) and a final ``--reroute`` resume of B that logs no step. Returns B's totals,
    computed independently from the records each B command appended."""
    hn = ["--model", cw.p("hn-card")]
    a_run = cw.run([*hn, "campaign", "run", C])
    assert a_run.code == EXIT_CHECKPOINT and {t["model_id"] for t in a_run.traj} == {"hn-card"}
    traj = config.trajectories_path(C)
    _log(traj, "standalone-run", "hn-card", [(7777, 7777)])
    store = cw.store()
    with store.lock():
        store.append_card_use(_use("cp_other", {"hn-card": "other-run"}))
    _log(traj, "other-run", "hn-card", [(5555, 5555)])
    r3 = ["--routing", cw.routing("three.yaml", ROUTING_3)]
    runs = [cw.run([*r3, "campaign", "run", C, "--new"])]
    while runs[-1].code == EXIT_CHECKPOINT:
        assert cw.run(["campaign", "approve", C, cw.pending(), "--all"]).code == EXIT_DONE
        runs.append(cw.run([*r3, "campaign", "resume", C]))
    assert runs[-1].code == EXIT_DONE, runs[-1].err
    reroute = cw.run([*r3, "--model-validate", cw.p("xx-card"), "campaign", "resume", C,
                      "--reroute"])
    assert reroute.code == EXIT_DONE, reroute.err
    assert reroute.traj == [] and cw.uses()[-1].event == "reroute"
    assert len(cw.uses()) == len(runs) + 1                 # B's own card uses only
    return _expected([*runs, reroute], ["sf-card", "hn-card", "vd-card", "xx-card"])


def test_status_tokens_sums_only_this_campaign_per_card(cw: CW) -> None:
    expected = _routed_campaign_with_neighbours(cw)
    for cid in THREE.values():
        assert expected[cid]["prompt"] > 0 and expected[cid]["completion"] > 0, expected
    assert expected["xx-card"] == {"prompt": 0, "completion": 0, "steps": 0}
    plain_json = json.loads(_status(cw, "--json").out)
    payload = json.loads(_status(cw, "--json", "--tokens").out)
    assert payload["tokens"] == expected
    assert payload["tokens_malformed"] == 0
    assert {k: v for k, v in payload.items()
            if k not in ("tokens", "tokens_malformed")} == plain_json     # keys ADDED only
    # text: the plain status, then one line per card (first-use order) + the usage note
    plain = _status(cw).out
    text = _status(cw, "--tokens").out
    assert text.startswith(plain)
    assert text[len(plain):].splitlines() == [
        *(f"  tokens: {cid} prompt={t['prompt']} completion={t['completion']} "
          f"steps={t['steps']}" for cid, t in expected.items()),
        "  tokens: server-reported usage (0 when the server omits it)",
    ]


def test_without_tokens_status_reads_no_trajectory_and_is_unchanged(
    cw: CW, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cw.run(["--routing", cw.routing("three.yaml", ROUTING_3), "campaign", "run",
                   C]).code == EXIT_CHECKPOINT
    plain, plain_json = _status(cw).out, _status(cw, "--json").out
    assert "tokens" not in plain and "tokens" not in plain_json

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("status without --tokens read the trajectories")

    monkeypatch.setattr(cli, "read_token_usage", boom)
    traj = config.trajectories_path(C)
    traj.write_bytes(b"garbage\n" * 3)           # content has no effect on plain status
    assert _status(cw).out == plain and _status(cw, "--json").out == plain_json
    traj.unlink()
    traj.mkdir()                                 # even an unreadable path: not touched
    assert _main(cw) == (EXIT_DONE, plain, "")
    assert _main(cw, "--json") == (EXIT_DONE, plain_json, "")


def test_status_tokens_takes_no_lock_builds_no_model_and_writes_nothing(
    cw: CW, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cw.run(["--routing", cw.routing("three.yaml", ROUTING_3), "campaign", "run",
                   C]).code == EXIT_CHECKPOINT

    def no_model(*_a: object, **_k: object) -> None:
        raise AssertionError("status --tokens built a model runtime")

    for name in ("OpenAICompatibleProvider", "make_counter", "HttpClient"):
        monkeypatch.setattr(cli, name, no_model)
    monkeypatch.setattr(config, "build_guard", no_model)
    holder = CampaignStore(config.target_dir(C))
    with holder.lock():                          # a running campaign holds the lock
        before = files(cw.state)
        for extra in ((), ("--json",)):
            run = cw.run(["campaign", "status", C, "--tokens", *extra])
            assert run.code == EXIT_DONE, run.err
            assert run.code != EXIT_LOCKED
            assert run.after == before and run.calls == []   # read-only, no request


def test_status_tokens_tolerates_torn_and_malformed_lines_and_a_missing_file(cw: CW) -> None:
    run = cw.run(["--routing", cw.routing("three.yaml", ROUTING_3), "campaign", "run", C])
    assert run.code == EXIT_CHECKPOINT
    traj = config.trajectories_path(C)
    base = json.loads(_status(cw, "--json", "--tokens").out)
    assert base["tokens"] == _expected([run], THREE.values())
    (use,) = cw.uses()
    hunt_run = dict(use.run_ids)["hn-card"]
    # a torn last line of THIS campaign: skipped, not counted, not an error
    clean = traj.read_bytes()
    with traj.open("ab") as fh:
        fh.write(_line(hunt_run, "hn-card", 9, 9, step=10_000)[:30])
    torn = json.loads(_status(cw, "--json", "--tokens").out)
    assert (torn["tokens"], torn["tokens_malformed"]) == (base["tokens"], 0)
    # BLOCK fix: a torn tail too deeply nested to decode: skipped, exit 0, no traceback
    torn_bytes = traj.read_bytes()
    for deep in _DEEP_TORN:
        traj.write_bytes(clean + deep)
        for extra in (("--json",), ()):
            code, out, err = _main(cw, "--tokens", *extra)
            assert (code, err) == (EXIT_DONE, ""), err
        assert json.loads(_main(cw, "--json", "--tokens")[1])["tokens"] == base["tokens"]
    traj.write_bytes(torn_bytes)
    # glued by a later append => a malformed MIDDLE line: counted, never fatal
    with traj.open("ab") as fh:
        fh.write(b"\n" + _line(hunt_run, "hn-card", 9, 1, step=10_001))
    glued = json.loads(_status(cw, "--json", "--tokens").out)
    want = {**base["tokens"], "hn-card": {
        k: base["tokens"]["hn-card"][k] + d for k, d in (("prompt", 9), ("completion", 1),
                                                         ("steps", 1))}}
    assert (glued["tokens"], glued["tokens_malformed"]) == (want, 1)
    text = _status(cw, "--tokens").out.splitlines()
    assert text[-1] == "  tokens: 1 malformed trajectory line(s) not counted"
    # no trajectory file at all: every card of the campaign at zero
    traj.unlink()
    gone = json.loads(_status(cw, "--json", "--tokens").out)
    zero = {"prompt": 0, "completion": 0, "steps": 0}
    assert (gone["tokens"], gone["tokens_malformed"]) == (
        {cid: zero for cid in THREE.values()}, 0)
    # an unreadable path is a usage error, reported
    traj.mkdir()
    code, out, err = _main(cw, "--tokens")
    assert code == 2 and "unreadable" in err and out == ""


def test_status_tokens_of_a_campaign_without_card_use(cw: CW) -> None:
    store = CampaignStore(config.target_dir(C))
    with store.lock():
        new_campaign(store, C, CampaignConfig(), card_id="hn-card")   # pre-S2: no card use
    _log(config.trajectories_path(C), "old-run", "hn-card", [(3, 3)])  # unattributable
    payload = json.loads(_status(cw, "--json", "--tokens").out)
    assert (payload["tokens"], payload["tokens_malformed"]) == ({}, 0)
    text = _status(cw, "--tokens").out.splitlines()
    assert text[-2:] == ["  tokens: (no card use recorded)",
                         "  tokens: server-reported usage (0 when the server omits it)"]


# --- R1: `campaign run --new` closes the runtime when a write after the build fails --------

@pytest.mark.parametrize("failing", ["new_campaign", "append_card_use"])
def test_run_new_closes_the_runtime_when_a_write_after_the_build_fails(
    cw: CW, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    assert cw.run(["--model", cw.p("hn-card"), "campaign", "run", C]).code == EXIT_CHECKPOINT
    http_spy = _http_spy(monkeypatch)

    def broken(*_a: object, **_k: object) -> Any:
        raise OSError("disk full")

    if failing == "new_campaign":
        monkeypatch.setattr(cli, "new_campaign", broken)
    else:
        monkeypatch.setattr(CampaignStore, "append_card_use", broken)
    cw.closed.clear()
    with pytest.raises(OSError, match="disk full"):
        cli.main(["--routing", cw.routing("three.yaml", ROUTING_3), "campaign", "run", C,
                  "--new"])
    assert http_spy.closed == http_spy.clients and len(http_spy.clients) == 1
    assert sorted(cw.closed) == sorted(THREE.values())


# --- R2 / R3: the expected build errors are exit 2 with everything closed -----------------

@pytest.mark.parametrize("command", ["run --new", "resume --reroute"])
def test_an_unknown_chat_template_at_build_is_exit_2_with_everything_closed(
    cw: CW, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    assert cw.run(["--model", cw.p("hn-card"), "campaign", "run", C]).code == EXIT_CHECKPOINT
    odd = write_card(cw.tmp / "cards" / "odd.yaml", "odd-card", **{
        **_ROOMY, "chat_template": "no-such-template"})
    spy = _http_spy(monkeypatch)
    cw.closed.clear()
    verb, *flags = command.split()
    run = cw.run(["--routing", cw.routing("three.yaml", ROUTING_3), "--model-validate",
                  str(odd), "campaign", verb, C, *flags])
    assert run.code == 2, (run.out, run.err)
    assert "cannot build the model runtime" in run.err and "UnknownTemplateError" in run.err
    assert run.calls == [] and no_lock(run.after) == no_lock(run.before)
    assert spy.closed == spy.clients and len(spy.clients) == 1
    assert sorted(cw.closed) == ["hn-card", "odd-card", "sf-card"]


@pytest.mark.parametrize("command", ["run --new", "resume --reroute"])
def test_a_value_error_at_build_is_exit_2_with_everything_closed(
    cw: CW, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    assert cw.run(["--model", cw.p("hn-card"), "campaign", "run", C]).code == EXIT_CHECKPOINT
    spy = _failing_second_counter(monkeypatch, ValueError)
    cw.closed.clear()
    verb, *flags = command.split()
    run = cw.run(["--routing", cw.routing("three.yaml", ROUTING_3), "campaign", verb, C,
                  *flags])
    assert run.code == 2, (run.out, run.err)
    assert "cannot build the model runtime: ValueError" in run.err and "second card" in run.err
    assert run.calls == [] and no_lock(run.after) == no_lock(run.before)
    assert spy.closed == spy.clients and len(spy.clients) == 1
    assert sorted(cw.closed) == ["hn-card", "sf-card"]
