"""S4-2 — ``campaign resume --unattended`` (PLAN « Incrément S4 » §S4.4.6, §S4.4.9, I68 child
half, pre-flight 14–17 without writing).

FROZEN order: (1) ``--extend``/``--reroute``/config flags ⇒ 2, target absent from the runner
config ⇒ 2; (2) pre-flight WITHOUT the campaign lock and without writing anything: kill ⇒ 14,
outside the window ⇒ 17, ``meter.admit`` false ⇒ 16, hourly headroom < ``dispatch_reserve`` ⇒
15; (3) under the lock, before the ``CardUse`` append: meta unreadable/absent/abandoned ⇒ 2,
frozen gates ⊉ ``UNATTENDED_REQUIRED_GATES`` ⇒ 2, pending checkpoint ⇒ 10 — nothing written
(but the ``.campaign.lock`` diagnostic, hyp. 112); (4) SIGTERM ⇒ stop, SIGUSR1 ⇒ drain (flags
only; SIGINT unchanged); (5) the guard, the provider and the dispatch check share ONE
unattended halt source; (6) today's resume path.

The runner config: unknown keys refused at every level (so no key can relax the gates or the
budget), no secret-shaped key, bounds, duplicates, exactly one of model/routing.

Hermetic: the ``_unattended_rig`` (frozen clock, MockTransport, fake recon), signal handlers
called directly (no real signal), sockets refused, placeholder IDOR data.
"""

from __future__ import annotations

import json
import signal
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from _unattended_rig import (
    CARD,
    CLOSED_WINDOW,
    HOST,
    RESERVE,
    RUN_FLAGS,
    URig,
    changed,
    make_rig,
    no_network,
    runner_files,
)
from bughunter import cli
from bughunter.campaign import DEFAULT_GATES, CampaignStore
from bughunter.llm.halting import HaltingProvider
from bughunter.runner import (
    UNATTENDED_REQUIRED_GATES,
    RunnerConfigError,
    load_runner_config,
    parse_runner_config,
    resolve_runner_config_path,
)
from bughunter.runner import config as runner_config_mod
from bughunter.security import HourlyCap, StopFlag, hourly_cap_path

LOCK = ".campaign.lock"
EXAMPLE = Path(__file__).resolve().parents[1] / "configs" / "runner.example.yaml"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from no_network(monkeypatch)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> URig:
    return make_rig(tmp_path, monkeypatch)


def cards_bytes(rig: URig) -> bytes:
    path = rig.tdir / "campaign_cards.jsonl"
    return path.read_bytes() if path.exists() else b""


# --- (1) flags and runner config: exit 2, nothing written --------------------------------------

@pytest.mark.parametrize("extra", [
    ["--extend", "3"], ["--reroute"], ["--gates", "none"], ["--max-attempts", "1"],
    ["--families", "idor"], ["--enable-mutation"], ["--max-iterations", "200"],
])
def test_human_decisions_and_config_flags_are_refused(
    rig: URig, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    rig.ready_to_hunt()
    before = rig.tree()
    capsys.readouterr()
    assert rig.unattended(*extra) == 2
    assert rig.tree() == before                            # not even the lock diagnostic
    assert "nothing written" in capsys.readouterr().err
    assert rig.brain.requests == [] and rig.guards[-1][1] is None   # no unattended guard


def test_a_target_absent_from_the_runner_config_is_refused(rig: URig) -> None:
    rig.ready_to_hunt()
    before = rig.tree()
    cfg = rig.config(target={"target": "other.example"})
    assert rig.unattended(cfg=cfg) == 2 and rig.tree() == before


@pytest.mark.parametrize("content", [b"version: 2\ntargets: []\n", b"::", b"\xff",
                                     b"version: 1\ntargets: [{target: x}]\n"])
def test_an_invalid_runner_config_is_refused(rig: URig, content: bytes) -> None:
    rig.ready_to_hunt()
    cfg = rig.tmp / "bad.yaml"
    cfg.write_bytes(content)
    before = rig.tree()
    assert rig.unattended(cfg=cfg) == 2 and rig.tree() == before


def test_the_runner_config_path_comes_from_the_flag_or_the_env_never_a_default(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    before = rig.tree()
    argv = ["--model", CARD, "campaign", "resume", HOST, "--unattended"]
    assert cli.main(argv) == 2 and rig.tree() == before    # neither flag nor env
    monkeypatch.setenv("BUGHUNTER_RUNNER_CONFIG", str(rig.config()))
    assert cli.main(argv) in (0, 11)                       # the env var is honoured
    with pytest.raises(RunnerConfigError):
        resolve_runner_config_path("   ", {})


def test_runner_config_without_unattended_is_refused(rig: URig) -> None:
    rig.ready_to_hunt()
    before = rig.tree()
    assert cli.main(["--model", CARD, "campaign", "resume", HOST, "--runner-config",
                     str(rig.config())]) == 2
    assert rig.tree() == before


def test_routing_drift_is_refused_never_rerouted(rig: URig, tmp_path: Path) -> None:
    rig.ready_to_hunt()
    other = tmp_path / "other.yaml"
    other.write_text(Path(CARD).read_text(encoding="utf-8").replace(
        "id: test-offline", "id: other-card"), encoding="utf-8")
    before = rig.tree()
    cfg = rig.config()
    assert cli.main(["--model", str(other), "campaign", "resume", HOST, "--unattended",
                     "--runner-config", str(cfg)]) == 2
    assert changed(before, rig.tree()) <= {f"bughunter_{HOST}/{LOCK}"} and rig.brain.requests == []


# --- (2) pre-flight: 14 / 17 / 16 / 15, NOTHING written (no lock, no .runner) ------------------

def _kill(rig: URig) -> None:
    assert cli.main(["runner", "kill", "--target", HOST]) == 0


def _window(rig: URig) -> None:
    rig.scope([CLOSED_WINDOW])


def _budget(rig: URig) -> dict[str, Any]:
    return {"budget": {"tokens_per_24h": RESERVE - 1, "llm_calls_per_24h": 10}}


def _headroom(rig: URig) -> dict[str, Any]:
    HourlyCap(hourly_cap_path(rig.state, HOST), limit=10, clock=rig.clock).charge(5)
    return {"dispatch_reserve": 6, "recon_reserve": 6, "target": {"requests_per_hour": 10}}


@pytest.mark.parametrize(("causes", "code"), [
    (["kill"], 14), (["window"], 17), (["budget"], 16), (["headroom"], 15),
    (["kill", "window", "budget", "headroom"], 14), (["window", "budget", "headroom"], 17),
    (["budget", "headroom"], 16),
])
def test_preflight_order_and_nothing_written(
    rig: URig, capsys: pytest.CaptureFixture[str], causes: list[str], code: int
) -> None:
    rig.ready_to_hunt()
    over: dict[str, Any] = {}
    for cause in causes:
        if cause == "kill":
            _kill(rig)
        elif cause == "window":
            _window(rig)
        elif cause == "budget":
            over.update(_budget(rig))
        else:
            over.update(_headroom(rig))
    cfg = rig.config(**over)
    before, cards = rig.tree(), cards_bytes(rig)
    capsys.readouterr()
    assert rig.unattended(cfg=cfg) == code
    assert rig.tree() == before                            # the lock diagnostic included
    assert cards_bytes(rig) == cards
    assert "unattended pre-flight; nothing written" in capsys.readouterr().err
    assert rig.brain.requests == [] and rig.target.seen == [] and rig.signals == []
    if "headroom" not in causes:                           # the test itself made reqcap
        assert runner_files(rig.state) == []               # the child created no .runner


def test_preflight_under_a_global_kill_writes_nothing(rig: URig) -> None:
    rig.ready_to_hunt()
    assert cli.main(["runner", "kill"]) == 0
    before = rig.tree()
    assert rig.unattended() == 14 and rig.tree() == before


@pytest.mark.parametrize("which", ["reqcap", "meter"])
def test_an_unreadable_cap_fails_closed_in_preflight(rig: URig, which: str) -> None:
    rig.ready_to_hunt()
    path = (hourly_cap_path(rig.state, HOST) if which == "reqcap"
            else rig.state / ".runner" / "meter.json")
    path.parent.mkdir(parents=True)
    path.write_bytes(b"{torn")
    before = rig.tree()
    assert rig.unattended() == (15 if which == "reqcap" else 16)
    assert rig.tree() == before


# --- (3) under the lock: gates, pending, meta — nothing written --------------------------------

@pytest.mark.parametrize("missing", sorted(DEFAULT_GATES))
def test_a_campaign_missing_a_required_gate_is_refused(
    rig: URig, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    gates = ",".join(sorted(DEFAULT_GATES - {missing}))
    code = rig.run(*RUN_FLAGS, "--gates", gates)
    if code == 10:
        rig.approve_pending()
    before, cards = rig.tree(), cards_bytes(rig)
    capsys.readouterr()
    assert rig.unattended() == 2
    # hyp. 112: lock diagnostic only
    assert changed(before, rig.tree()) <= {f"bughunter_{HOST}/{LOCK}"}
    assert cards_bytes(rig) == cards
    assert missing in capsys.readouterr().err
    assert rig.brain.requests[len(rig.brain.requests):] == [] and rig.signals == []


def test_a_campaign_without_any_gate_is_refused(rig: URig) -> None:
    assert rig.run(*RUN_FLAGS, "--gates", "none", "--max-iterations", "1") in (0, 11, 12)
    before = rig.tree()
    assert rig.unattended() == 2
    assert changed(before, rig.tree()) <= {f"bughunter_{HOST}/{LOCK}"}


def test_required_gates_are_the_default_gates_and_not_configurable() -> None:
    assert UNATTENDED_REQUIRED_GATES == DEFAULT_GATES == frozenset(
        {"after_recon", "before_hunt", "before_report"})
    base = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    for key, value in (("unattended_required_gates", []), ("required_gates", []),
                       ("gates", "none"), ("on_breach", "wait")):
        with pytest.raises(RunnerConfigError, match="unknown key"):
            parse_runner_config({**base, key: value}, source=EXAMPLE)
    with pytest.raises(RunnerConfigError, match="unknown key"):
        parse_runner_config({**base, "budget": {**base["budget"], "on_breach": "wait"}},
                            source=EXAMPLE)
    with pytest.raises(RunnerConfigError, match="unknown key"):
        parse_runner_config({**base, "targets": [{**base["targets"][0], "gates": "none"}]},
                            source=EXAMPLE)


def test_a_pending_checkpoint_is_10_without_any_card_use(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rig.run(*RUN_FLAGS) == 10
    ck = rig.store().pending_checkpoint(rig.meta().id)
    assert ck is not None
    before, cards = rig.tree(), cards_bytes(rig)
    capsys.readouterr()
    for _ in range(3):                                     # K launches: never a CardUse
        assert rig.unattended() == 10
    assert changed(before, rig.tree()) <= {f"bughunter_{HOST}/{LOCK}"}
    assert cards_bytes(rig) == cards
    out = capsys.readouterr().out
    assert ck.id in out and "waits for a human" in out
    assert rig.store().pending_checkpoint(rig.meta().id) == ck   # never decided
    assert rig.brain.requests == [] and rig.signals == []


def test_unreadable_abandoned_or_absent_meta_is_2(rig: URig) -> None:
    rig.ready_to_hunt()
    meta_path = rig.tdir / "campaign.json"
    good = meta_path.read_bytes()
    meta_path.write_bytes(b"{not json")
    before = rig.tree()
    assert rig.unattended() == 2
    assert changed(before, rig.tree()) <= {f"bughunter_{HOST}/{LOCK}"}
    record = json.loads(good)
    record["state"] = "abandoned"
    meta_path.write_text(json.dumps(record), encoding="utf-8")
    before = rig.tree()
    assert rig.unattended() == 2
    assert changed(before, rig.tree()) <= {f"bughunter_{HOST}/{LOCK}"}
    meta_path.unlink()
    before = rig.tree()
    assert rig.unattended() == 2 and rig.tree() == before


def test_the_lock_held_elsewhere_is_13(rig: URig) -> None:
    rig.ready_to_hunt()
    with CampaignStore(rig.tdir).lock():
        before = rig.tree()
        assert rig.unattended() == 13
        assert rig.tree() == before


# --- (4)+(5) signals and ONE unattended halt source --------------------------------------------

def test_one_unattended_source_for_guard_provider_and_signals(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    providers: list[Any] = []
    real = cli._card_deps

    def card_deps(shared: Any, card: Any, target: str) -> Any:
        deps = real(shared, card, target)
        providers.append(deps.provider)
        return deps

    monkeypatch.setattr(cli, "_card_deps", card_deps)
    assert rig.unattended() in (0, 11)
    (halts,) = rig.unattended_guards()
    assert halts.window_halts and halts.stop is not None and halts.hourly is not None
    assert halts.hourly.path == hourly_cap_path(rig.state, HOST)
    assert halts.meter is not None and halts.meter.path == rig.state / ".runner" / "meter.json"
    assert halts.hourly.limit == 1200 and halts.meter.max_tokens == 10 * RESERVE
    assert providers and all(isinstance(p, HaltingProvider) and p.halts is halts
                             for p in providers)
    assert rig.signals == [halts.stop] and rig.restored == [halts.stop]


def test_signal_installation_flips_flags_only_and_restores(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    installed: dict[int, Any] = {}
    previous: dict[int, Any] = {signal.SIGTERM: "term-before", signal.SIGUSR1: None}

    def fake_signal(sig: int, handler: Any) -> Any:
        old = installed.get(sig, previous.get(sig))
        installed[sig] = handler
        return old

    monkeypatch.setattr(signal, "signal", fake_signal)
    stop = StopFlag()
    restore = cli._install_unattended_signals(stop)
    assert set(installed) == {signal.SIGTERM, signal.SIGUSR1}  # SIGINT untouched
    installed[signal.SIGUSR1](signal.SIGUSR1, None)
    assert (stop.drain, stop.stop) == (True, False)
    for _ in range(2):                                     # idempotent, never raises
        assert installed[signal.SIGTERM](signal.SIGTERM, None) is None
    assert stop.stop and stop.drain
    restore()
    assert installed == {signal.SIGTERM: "term-before", signal.SIGUSR1: signal.SIG_DFL}


def _handler(rig: URig) -> StopFlag:
    assert rig.signals, "signals not installed yet"
    return rig.signals[-1]


def test_sigterm_mid_subtask_stops_at_the_next_request_130_paused(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    rig.brain.on_call = lambda n: _handler(rig).request_stop() if n == 1 else None
    capsys.readouterr()
    assert rig.unattended() == 130
    assert "exit=130" in capsys.readouterr().out
    assert len(rig.brain.requests) == 1 and rig.target.seen == []
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 130, 1)
    (item,) = rig.items()
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())


def test_drain_finishes_the_subtask_and_stops_at_the_next_dispatch(rig: URig) -> None:
    accounts = json.loads((rig.tdir / "accounts.json").read_text(encoding="utf-8"))
    accounts["id_map"]["/d/{id}"] = [3, 4]                # two leads: two dispatches
    (rig.tdir / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    rig.ready_to_hunt()
    assert [i.status for i in rig.items()] == ["to_hunt", "to_hunt"]
    rig.brain.on_call = lambda n: _handler(rig).request_drain() if n == 1 else None
    assert rig.unattended() == 130
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 130, 1)
    statuses = sorted((i.status, i.attempts) for i in rig.items())
    assert statuses[-1] == ("to_hunt", 0)                  # the 2nd lead never dispatched
    assert statuses[0] != ("to_hunt", 0)                   # the 1st one's transition written
    assert rig.target.seen                                 # the drained subtask DID run


def test_drain_after_a_recon_lets_the_gate_open(rig: URig, monkeypatch: pytest.MonkeyPatch,
                                                ) -> None:
    # a drain stops at a DISPATCH boundary only: nothing dispatchable left => the gate
    # opens normally (exit 10), the recon having completed
    rig.ready_to_recon()
    real = rig.recon.run

    def run(argv: list[str], **kw: Any) -> Any:
        _handler(rig).request_drain()
        return real(argv, **kw)

    monkeypatch.setattr(rig.recon, "run", run)
    assert rig.unattended() == 10
    # S6-2 (hyp. 395): a DOMAIN asset feeds httpx + katana only (no subfinder / gau)
    assert len(rig.recon.runs) == 2 and rig.meta().iterations == 1


def test_the_result_line_names_the_stop(rig: URig, capsys: pytest.CaptureFixture[str]) -> None:
    rig.ready_to_hunt()
    rig.brain.on_call = lambda n: _handler(rig).request_stop()
    capsys.readouterr()
    assert rig.unattended() == 130
    assert "stopped (stop request, drain or interruption)" in capsys.readouterr().out
    assert cli.main(["campaign", "status", HOST]) == 0
    assert "last stop: stop request or interruption" in capsys.readouterr().out


# --- (6) the resume path: one CardUse, today's codes --------------------------------------------

def test_a_normal_unattended_resume_appends_one_card_use_and_runs(rig: URig) -> None:
    rig.ready_to_hunt()
    cards = cards_bytes(rig)
    code = rig.unattended()
    assert code in (0, 11) and rig.target.seen
    new = cards_bytes(rig)[len(cards):].decode("utf-8").splitlines()
    assert cards_bytes(rig).startswith(cards) and len(new) == 1
    assert json.loads(new[0])["event"] == "resume"
    assert sorted(runner_files(rig.state)) == [
        ".runner/meter.json", ".runner/meter.lock", ".runner/reqcap", f".runner/reqcap/{HOST}.json",
        f".runner/reqcap/{HOST}.lock", ".runner/requests", f".runner/requests/{HOST}.jsonl"]


def test_the_unattended_child_never_approves(rig: URig) -> None:
    # after the hunt, the next gate is left pending for the human (no auto-approval)
    rig.brain.on_call = None
    assert rig.run(*RUN_FLAGS, "--max-attempts", "2") == 10
    rig.approve_pending()
    decided = [c for c in rig.store().checkpoints(rig.meta().id) if c.state == "decided"]
    code = rig.unattended()
    after = rig.store().checkpoints(rig.meta().id)
    assert [c for c in after if c.state == "decided"] == decided
    if code == 10:
        assert rig.store().pending_checkpoint(rig.meta().id) is not None


# --- runner config schema -----------------------------------------------------------------------

def base_doc() -> dict[str, Any]:
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    return doc


def test_the_example_loads_with_the_documented_defaults() -> None:
    cfg = load_runner_config(EXAMPLE)
    (t,) = cfg.targets
    assert (t.target, t.alias, t.requests_per_hour, t.routing) == ("acme.example", "t1", 1200,
                                                                   None)
    assert (cfg.dispatch_reserve, cfg.recon_reserve, cfg.max_concurrent_campaigns) == (60, 300, 1)
    assert (cfg.budget.tokens_per_24h, cfg.budget.llm_calls_per_24h) == (15_000_000, 2000)
    assert cfg.notify.channels == ("log",) and cfg.target("acme.example") is t
    assert cfg.target("ACME.example") is None


def test_minimal_config_gets_the_defaults(tmp_path: Path) -> None:
    cfg = parse_runner_config({"version": 1, "targets": [{"target": "a.example",
                                                          "routing": "r.yaml"}]},
                              source=tmp_path / "runner.yaml")
    (t,) = cfg.targets
    assert t.alias == "t1" and t.routing == tmp_path / "r.yaml" and t.model is None
    assert t.requests_per_hour == 1200 and cfg.dispatch_reserve == 60


def _with(path: str, value: Any) -> dict[str, Any]:
    doc = base_doc()
    node: Any = doc
    keys = path.split(".")
    for key in keys[:-1]:
        node = node[int(key)] if isinstance(node, list) else node[key]
    last = keys[-1]
    if value is _DELETE:
        del node[last]
    else:
        node[last] = value
    return doc


_DELETE = object()


@pytest.mark.parametrize(("path", "value", "match"), [
    ("version", 2, "version"), ("version", True, "version"), ("version", _DELETE, "version"),
    ("bogus", 1, "unknown key"), ("budget.bogus", 1, "unknown key"),
    ("targets.0.bogus", 1, "unknown key"), ("logs.bogus", 1, "unknown key"),
    ("max_concurrent_campaigns", 5, "at most 4"), ("max_concurrent_campaigns", 0, "> 0"),
    ("dispatch_reserve", 0, "> 0"), ("recon_reserve", -1, "> 0"), ("recon_reserve", 1.5, "> 0"),
    ("poll_interval_s", 0, "> 0"), ("stop_grace_s", float("nan"), "> 0"),
    ("error_backoff_s", [], "error_backoff_s"), ("error_backoff_s", [60, 0], "> 0"),
    ("budget.tokens_per_24h", 0, "> 0"), ("budget.llm_calls_per_24h", True, "> 0"),
    ("notify.channels", ["webhook"], "channels"), ("notify.channels", [], "channels"),
    ("notify.channels", ["log", "log"], "channels"), ("targets", [], "targets"),
    ("targets.0.target", "", "target"), ("targets.0.target", " a.example", "target"),
    ("targets.0.alias", "acme.example", "alias"), ("targets.0.alias", "", "alias"),
    ("targets.0.model", _DELETE, "exactly one"), ("targets.0.routing", "r.yaml", "exactly one"),
    ("targets.0.requests_per_hour", 0, "> 0"), ("targets.0.requests_per_hour", 299, "below"),
    ("runner_label", "a b", "runner_label"), ("logs.events_keep", 101, "at most"),
])
def test_invalid_configs_are_refused(path: str, value: Any, match: str) -> None:
    with pytest.raises(RunnerConfigError, match=match):
        parse_runner_config(_with(path, value), source=EXAMPLE)


@pytest.mark.parametrize("key", ["url", "webhook_url", "api_key", "token", "auth_token",
                                 "password", "smtp_password", "secret", "client_secret",
                                 "KEY", "Webhook_URL"])
def test_no_secret_shaped_key_anywhere(key: str) -> None:
    for doc in (_with(key, "s3cr3t"), _with(f"notify.{key}", "s3cr3t"),
                _with(f"targets.0.{key}", "s3cr3t")):
        with pytest.raises(RunnerConfigError, match="secret") as info:
            parse_runner_config(doc, source=EXAMPLE)
        assert "s3cr3t" not in str(info.value)             # never the value


def test_env_named_and_legit_token_counters_are_not_secret_shaped() -> None:
    parse_runner_config(base_doc(), source=EXAMPLE)        # tokens_per_24h, events_keep…
    with pytest.raises(RunnerConfigError, match="unknown key"):  # *_env: not in this slice
        parse_runner_config(_with("notify.webhook_url_env", "HOOK"), source=EXAMPLE)


def test_duplicate_targets_and_aliases_are_refused() -> None:
    doc = base_doc()
    first = doc["targets"][0]
    for second in ({**first, "alias": "t2"}, {**first, "target": "acme.example.", "alias": "t2"},
                   {**first, "target": "b.example"}):
        with pytest.raises(RunnerConfigError, match="duplicate"):
            parse_runner_config({**doc, "targets": [first, second]}, source=EXAMPLE)


def test_duplicate_yaml_keys_and_oversized_files_are_refused(tmp_path: Path) -> None:
    dup = tmp_path / "dup.yaml"
    dup.write_text("version: 1\nversion: 1\ntargets: []\n", encoding="utf-8")
    with pytest.raises(RunnerConfigError, match="duplicate key"):
        load_runner_config(dup)
    big = tmp_path / "big.yaml"
    big.write_text("#" * (64 * 1024 + 1), encoding="utf-8")
    with pytest.raises(RunnerConfigError, match="larger"):
        load_runner_config(big)
    with pytest.raises(RunnerConfigError, match="cannot read"):
        load_runner_config(tmp_path / "absent.yaml")


def test_loading_writes_nothing(tmp_path: Path) -> None:
    before = sorted(tmp_path.rglob("*"))
    load_runner_config(EXAMPLE)
    assert sorted(tmp_path.rglob("*")) == before



def test_an_alias_bomb_is_walked_in_linear_time(monkeypatch: pytest.MonkeyPatch,
                                                tmp_path: Path) -> None:
    # 9 levels of 9 aliases = 9**9 paths but 10 distinct containers: each visited ONCE
    levels = ["a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    for i in range(1, 10):
        refs = ", ".join([f"*a{i - 1}"] * 9)
        levels.append(f"a{i}: &a{i} [{refs}]")
    bomb = tmp_path / "bomb.yaml"
    bomb.write_text("bomb:\n" + "\n".join(f"  {line}" for line in levels)
                    + "\nversion: 1\ntargets: [{target: a.example, model: m.yaml}]\n",
                    encoding="utf-8")
    calls = {"n": 0}
    real = runner_config_mod._secret_keys

    def counted(node: object, seen: Any = None) -> None:
        calls["n"] += 1
        if calls["n"] > 10_000:                            # bounded: never a hang
            raise AssertionError("secret-key walk is not linear")
        real(node, seen)

    monkeypatch.setattr(runner_config_mod, "_secret_keys", counted)
    with pytest.raises(RunnerConfigError, match="unknown key"):
        load_runner_config(bomb)
    assert calls["n"] < 200


def test_a_deeply_nested_config_is_an_error_not_a_crash(tmp_path: Path) -> None:
    nested: Any = []
    for _ in range(5000):
        nested = [nested]
    with pytest.raises(RunnerConfigError):
        parse_runner_config({"version": 1, "x": nested}, source=tmp_path / "r.yaml")


# --- S4-3 (hyp. 147, I66): the child refuses to start under the runner's budget HALT ----------

def _halt(rig: URig) -> Path:
    from bughunter.security import budget_halt_path

    path = budget_halt_path(rig.state)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"kind": "TOKEN_BUDGET", "ts": 0}\n', encoding="utf-8")
    return path


def test_s4_3_under_halt_the_child_exits_16_and_writes_nothing(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    _halt(rig)
    before, cards = rig.tree(), cards_bytes(rig)
    capsys.readouterr()
    assert rig.unattended() == 16
    assert rig.tree() == before and cards_bytes(rig) == cards
    err = capsys.readouterr().err
    assert "budget halted" in err and "runner release --budget" in err
    assert "unattended pre-flight; nothing written" in err
    assert rig.brain.requests == [] and rig.target.seen == [] and rig.signals == []


@pytest.mark.parametrize(("causes", "code"), [
    (["kill", "halt"], 14), (["halt", "window"], 16), (["halt", "headroom"], 16),
])
def test_s4_3_halt_is_checked_right_after_the_kill(rig: URig, causes: list[str],
                                                   code: int) -> None:
    rig.ready_to_hunt()
    over: dict[str, Any] = {}
    for cause in causes:
        if cause == "kill":
            _kill(rig)
        elif cause == "halt":
            _halt(rig)
        elif cause == "window":
            _window(rig)
        else:
            over.update(_headroom(rig))
    cfg = rig.config(**over)
    before = rig.tree()
    assert rig.unattended(cfg=cfg) == code
    assert rig.tree() == before and rig.brain.requests == []


def test_s4_3_an_unreadable_halt_engages(rig: URig, monkeypatch: pytest.MonkeyPatch) -> None:
    import os as os_mod

    from bughunter.security import budget_halt_engaged, budget_halt_path

    target = budget_halt_path(rig.state)
    real = os_mod.lstat

    def lstat(path: Any, *a: Any, **k: Any) -> Any:
        if Path(path) == target:
            raise PermissionError("EACCES")
        return real(path, *a, **k)

    assert budget_halt_engaged(rig.state) is False             # absent: not engaged
    (rig.state / ".runner").write_text("a file")               # ENOTDIR: still absent
    assert budget_halt_engaged(rig.state) is False
    (rig.state / ".runner").unlink()
    monkeypatch.setattr(os_mod, "lstat", lstat)
    assert budget_halt_engaged(rig.state) is True              # fail closed
    rig.ready_to_hunt()
    assert rig.unattended() == 16 and rig.brain.requests == []
