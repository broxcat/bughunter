"""S4-9a — the monetary cap end to end (PLAN §S4.18.2, I97, I98, I99).

* Config: ``budget.cost_per_24h`` + ``budget.cost_currency``, both or neither, strict amounts.
* Child (``campaign resume --unattended``): every routed card must carry a tariff in the cap's
  currency, else 2, nothing written, zero call; cap reached (pre-flight, dispatch check, call)
  => 20 ``paused``, item intact, nothing resumed by itself.
* Runner: ``HALT`` -> journal -> notification, ``kind: COST_BUDGET``, exact integer ``counts``,
  payload keys unchanged; no relaunch before a HUMAN ``runner release --budget``; an
  unwritable ``HALT`` => ``memory_halt``; its meter access is read-only (AST).
* Disabled: no ``CostMeter`` is ever built, no ``cost.json``, no changed text; attended
  commands and ``mcp serve`` are never metered, whatever the card declares.

Hermetic: the S4-2 / S4-3 rigs (frozen clocks, scripted model and launcher), sockets refused.
"""

from __future__ import annotations

import ast
import errno
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from _runner_rig import (
    T0,
    FakeClock,
    FakeSleep,
    FakeSpawner,
    Rig,
    SpyNotifier,
    make_campaign,
    no_popen,
    tree,
)
from _runner_rig import make_rig as make_runner_rig
from _runner_rig import no_network as no_runner_network
from _unattended_rig import (
    CARD,
    CLOSED_WINDOW,
    HOST,
    RUN_FLAGS,
    URig,
    changed,
    make_rig,
    runner_files,
)
from bughunter import cli, config
from bughunter.campaign import engine as engine_mod
from bughunter.llm import load_model_card
from bughunter.llm.cost import call_cost, call_reserve
from bughunter.llm.halting import HaltingProvider
from bughunter.memory import durable
from bughunter.runner import RunnerConfigError, load_runner_config, parse_runner_config
from bughunter.runner import plan as plan_mod
from bughunter.runner import supervisor as sup
from bughunter.runner.config import CostCap
from bughunter.runner.notify import PAYLOAD_KEYS
from bughunter.runner.plan import CampaignView, Snapshot, TargetState, on_exit, plan_tick
from bughunter.runner.state import write_stop
from bughunter.runner.supervisor import run_runner
from bughunter.security import (
    HALT_EXIT,
    CostMeter,
    CostUsage,
    HourlyCap,
    Scope,
    StopFlag,
    TokenMeter,
    cost_meter_path,
    hourly_cap_path,
)
from bughunter.security import cost as cost_mod
from bughunter.security import halt as halt_mod
from test_cost_tariff import TARIFF, UNQUOTED, with_tariff

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
IN, OUT = 250_000, 1_000_000
RESERVE = 6000 * IN + 1024 * OUT       # the CARD's bounds (pre-flight / dispatch)
RESERVE_MICRO = 2524                   # 2_524_000_000 picos exactly
POLL = 10.0
DAY = 86400


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    no_runner_network(monkeypatch)
    no_popen(monkeypatch)
    yield


def money(micro: int) -> str:
    return f"{micro // 10**6}.{micro % 10**6:06d}"


# --- configuration ----------------------------------------------------------------------------

def parse(**budget: Any) -> Any:
    return parse_runner_config({"version": 1, "budget": budget, "targets": [
        {"target": "a.example", "model": "/c.yaml"}]}, source=Path("/etc/runner.yaml"))


@pytest.mark.parametrize(("amount", "cap"), [
    ("5.00", 5 * 10**12), ("0.000001", 10**6), ("3", 3 * 10**12),
    ("999999.999999", 999_999_999_999 * 10**6)])
def test_the_cap_is_parsed_exactly(amount: Any, cap: int) -> None:
    cfg = parse(cost_per_24h=amount, cost_currency="EUR")
    assert cfg.budget.cost == CostCap(cap=cap, currency="EUR")
    assert (cfg.budget.tokens_per_24h, cfg.budget.llm_calls_per_24h) == (15_000_000, 2000)


def test_no_cap_by_default() -> None:
    assert parse().budget.cost is None
    assert parse(tokens_per_24h=5).budget.cost is None


@pytest.mark.parametrize("budget", [
    {"cost_per_24h": "5"}, {"cost_currency": "EUR"},                          # one alone
    {"cost_per_24h": None, "cost_currency": None}, {"cost_per_24h": None, "cost_currency": "EUR"},
    {"cost_per_24h": "5", "cost_currency": None},
    *({"cost_per_24h": v, "cost_currency": "EUR"} for v in (
        0, 3, 5, "010", "08", "00.5",
        "0", "0.0", "0.000000", -1, "-1", 1.5, 5.0, True, "1e3", " 5", "5 ", "", "1000000",
        1_000_000, "5.0000001", [], {}, "5 EUR")),
    *({"cost_per_24h": "5", "cost_currency": v} for v in ("eur", "EURO", "EU", "", 5, True)),
    {"cost_per_24h": "5", "cost_currency": "EUR", "cost_per_target": "1"},
    {"cost_per_24h": "5", "cost_currency": "EUR", "on_breach": "wait"},
], ids=repr)
def test_a_bad_cap_is_refused(budget: dict[str, Any]) -> None:
    with pytest.raises(RunnerConfigError, match="budget") as info:
        parse(**budget)
    assert "5 EUR" not in str(info.value) and "-1" not in str(info.value)


CAP_ERROR = ("budget.cost_per_24h must be a quoted decimal string, > 0 and at most "
             "999999.999999 (quote the amount)")


@pytest.mark.parametrize("raw", [*UNQUOTED, '"010"', '"0"', '"0.0"', '" 5"', "|\n    5"],
                         ids=repr)
def test_raw_yaml_that_is_not_a_quoted_cap_is_2_and_nothing_written(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        raw: str) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    rig.ready_to_hunt()
    card = priced(rig)
    cfg = rig.tmp / "etc" / "raw.yaml"
    cfg.parent.mkdir(exist_ok=True)
    cfg.write_text("version: 1\ntargets:\n"
                   f"  - {{target: {HOST}, model: {card}}}\n"
                   f"budget:\n  cost_currency: EUR\n  cost_per_24h: {raw}\n", encoding="utf-8")
    with pytest.raises(RunnerConfigError) as info:
        load_runner_config(cfg)
    assert str(info.value) == CAP_ERROR                       # so never the value
    before = rig.tree()
    capsys.readouterr()
    assert resume(rig, cfg, card) == 2
    assert CAP_ERROR + "; nothing written" in capsys.readouterr().err
    assert cli.main(["runner", "run", "--once", "--config", str(cfg)]) == 2
    assert rig.tree() == before and rig.brain.requests == []


@pytest.mark.parametrize(("raw", "cap"), [
    ('"10"', 10**13), ("!!str 10", 10**13), ("|-\n    0.5", 5 * 10**11)])
def test_a_string_cap_is_read_in_base_ten(tmp_path: Path, raw: str, cap: int) -> None:
    cfg = tmp_path / "raw.yaml"
    cfg.write_text("version: 1\ntargets:\n  - {target: a.example, model: /c.yaml}\n"
                   f"budget:\n  cost_currency: EUR\n  cost_per_24h: {raw}\n", encoding="utf-8")
    assert load_runner_config(cfg).budget.cost == CostCap(cap=cap, currency="EUR")


def test_the_example_config_documents_the_cap_but_sets_none() -> None:
    path = Path(__file__).resolve().parents[1] / "configs" / "runner.example.yaml"
    text = path.read_text(encoding="utf-8")
    assert "# cost_per_24h:" in text and "# cost_currency:" in text
    assert load_runner_config(path).budget.cost is None


# --- the unattended child ---------------------------------------------------------------------

@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> URig:
    return make_rig(tmp_path, monkeypatch)


def priced(rig: URig, block: str = TARIFF, name: str = "priced.yaml", *,
           card_id: str | None = None) -> str:
    path = rig.tmp / name
    text = Path(CARD).read_text(encoding="utf-8") + block
    if card_id is not None:
        text = text.replace("id: test-offline", f"id: {card_id}")
    path.write_text(text, encoding="utf-8")
    return str(path)


def capped(rig: URig, micro: int = 10**6, *, currency: str = "EUR", **budget: Any) -> Path:
    return rig.config(budget={"tokens_per_24h": 10**9, "llm_calls_per_24h": 1000,
                              "cost_per_24h": money(micro), "cost_currency": currency,
                              **budget})


def resume(rig: URig, cfg: Path, card: str, flag: str = "--model") -> int:
    return cli.main([flag, card, "campaign", "resume", HOST, "--unattended",
                     "--runner-config", str(cfg)])


def meter_of(rig: URig, cap: int = 10**15, currency: str = "EUR") -> CostMeter:
    return CostMeter(cost_meter_path(rig.state), cap=cap, currency=currency, clock=rig.clock)


def first_reserve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> int:
    """``call_reserve`` of the first model call of the rig's campaign, measured on a separate
    rig (build the test's own rig AFTER)."""
    rig = make_rig(tmp_path / "probe", monkeypatch)
    rig.ready_to_hunt()
    card = priced(rig)
    assert resume(rig, capped(rig), card) in (0, 11)
    first = call_reserve(load_model_card(card), rig.brain.requests[0])
    assert first > RESERVE                                  # the request is bounded by bytes
    return first


NO_TARIFF = {
    "absent": "", "null": "tariff: null\n",
    "other-currency": with_tariff(currency="USD"),
    "misspelt": TARIFF.replace("tariff:", "tarif:"),
}


@pytest.mark.parametrize("case", sorted(NO_TARIFF))
def test_an_uncountable_card_under_a_cap_is_2_and_nothing_written(
    rig: URig, capsys: pytest.CaptureFixture[str], case: str
) -> None:
    rig.ready_to_hunt()
    before, guards = rig.tree(), len(rig.guards)
    capsys.readouterr()
    assert resume(rig, capped(rig), priced(rig, NO_TARIFF[case])) == 2
    err = capsys.readouterr().err
    assert ("cost_per_24h" in err and "`tariff` in budget.cost_currency" in err
            and "nothing written" in err)
    assert rig.tree() == before                           # not even .runner nor a lock
    assert rig.brain.requests == [] and len(rig.guards) == guards and rig.signals == []


def test_the_check_comes_before_the_preflight(rig: URig) -> None:
    rig.ready_to_hunt()
    rig.scope([CLOSED_WINDOW])                             # the pre-flight would say 17
    assert cli.main(["runner", "kill"]) == 0               # ... or 14
    before = rig.tree()
    assert resume(rig, capped(rig), priced(rig, "")) == 2 and rig.tree() == before
    assert resume(rig, capped(rig), priced(rig)) == 14


@pytest.mark.parametrize("phase", ["surface", "hunt", "validate"])
@pytest.mark.parametrize("block", ["", with_tariff(currency="USD")], ids=["absent", "USD"])
def test_every_distinct_card_of_the_routing_is_checked(
    rig: URig, capsys: pytest.CaptureFixture[str], phase: str, block: str
) -> None:
    rig.ready_to_hunt()
    priced(rig, TARIFF, "good.yaml")
    priced(rig, block, "bad.yaml", card_id="other-card")
    routing = rig.tmp / "routing.yaml"
    routing.write_text(f"kind: routing\nversion: 1\ndefault: good.yaml\nphases:\n"
                       f"  {phase}: bad.yaml\n", encoding="utf-8")
    before = rig.tree()
    capsys.readouterr()
    assert resume(rig, capped(rig), str(routing), "--routing") == 2
    err = capsys.readouterr().err
    assert f"model card(s) of {phase} need a `tariff`" in err and "other-card" not in err
    assert rig.tree() == before and rig.brain.requests == []


def test_a_bad_tariff_is_a_usage_error_without_its_value(
    rig: URig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.ready_to_hunt()
    before = rig.tree()
    card = priced(rig, with_tariff(input_per_mtok="73519.246"))
    assert resume(rig, capped(rig), card) == 2 and rig.tree() == before
    out = capsys.readouterr()
    assert ("73519" not in out.out + out.err
            and "the model card(s) or the routing file given are missing" in out.err)


def test_the_cap_reached_mid_subtask_pauses_20_then_nothing_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    first = first_reserve(tmp_path, monkeypatch)
    rig = make_rig(tmp_path / "main", monkeypatch)
    rig.ready_to_hunt()
    card = priced(rig)
    # the scripted model reports no usage: each call books its reservation; room for 1.5
    cap = 3 * first // 2 // 10**6
    cfg = capped(rig, cap)
    capsys.readouterr()
    assert resume(rig, cfg, card) == 20
    out = capsys.readouterr().out
    assert "exit=20" in out and "cost cap reached" in out and "runner release --budget" in out
    assert "global token budget" not in out
    assert len(rig.brain.requests) == 1
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 20, 1)
    (item,) = rig.items()
    assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
    spent = call_reserve(load_model_card(card), rig.brain.requests[0])
    assert meter_of(rig).usage() == CostUsage(spent, 0, 1, 1)
    # nothing releases it: the next resume stops in pre-flight, nothing written
    meter_of(rig).settle("f" * 32, max(0, cap * 10**6 - spent - RESERVE + 1), estimated=False)
    before = rig.tree()
    rig.clock.advance(3600)
    capsys.readouterr()
    assert resume(rig, cfg, card) == 20
    assert "unattended pre-flight; nothing written" in capsys.readouterr().err
    assert rig.tree() == before and len(rig.brain.requests) == 1
    assert cli.main(["campaign", "status", HOST]) == 0
    status = capsys.readouterr().out
    assert "last stop: cost cap (COST_BUDGET, exit 20)" in status
    assert "token budget" not in status


def test_a_reservation_refused_while_admit_1_passes_is_still_a_cost_halt(rig: URig) -> None:
    rig.ready_to_hunt()
    cfg = capped(rig, RESERVE_MICRO - 1)                   # not even one worst-case call fits
    assert meter_of(rig, (RESERVE_MICRO - 1) * 10**6).admit(1) is True
    before = rig.tree()
    assert resume(rig, cfg, priced(rig)) == 20
    assert rig.tree() == before and rig.brain.requests == []


def test_an_explicitly_free_model_runs_under_a_cap(rig: URig) -> None:
    rig.ready_to_hunt()
    card = priced(rig, with_tariff(input_per_mtok='"0"', output_per_mtok='"0"'))
    assert resume(rig, capped(rig, 1), card) in (0, 11)    # the campaign ran to its end
    assert len(rig.brain.requests) >= 2
    used = meter_of(rig).usage()
    assert (used.used, used.reserved) == (0, 0) and used.calls == len(rig.brain.requests)


def test_the_meter_is_shared_and_survives_a_restart(rig: URig) -> None:
    """The cap is GLOBAL: another target's process already reserved (and died with) it all."""
    rig.ready_to_hunt()
    card = priced(rig)
    assert meter_of(rig).reserve(5 * RESERVE) is not None
    cfg = capped(rig, 6 * RESERVE_MICRO - 1)
    before = rig.tree()
    assert resume(rig, cfg, card) == 20 and rig.tree() == before
    rig.clock.advance(DAY - 120)
    assert resume(rig, cfg, card) == 20
    rig.clock.advance(240)                                  # out of the window
    assert resume(rig, cfg, card) in (0, 11, 20) and rig.brain.requests != []


def test_the_dispatch_check_stops_before_the_iteration_counter_moves(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    real = cli._unattended_preflight

    def preflight(u: Any, scope: Any, target: str) -> None:   # spent after the pre-flight
        real(u, scope, target)
        meter_of(rig).settle("f" * 32, 10**12, estimated=False)

    monkeypatch.setattr(cli, "_unattended_preflight", preflight)
    assert resume(rig, capped(rig), priced(rig)) == 20
    meta = rig.meta()
    assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 20, 0)
    (item,) = rig.items()
    assert (item.status, item.attempts) == ("to_hunt", 0) and rig.brain.requests == []


def test_the_dispatch_check_uses_the_costliest_card(rig: URig) -> None:
    rig.ready_to_hunt()
    priced(rig, with_tariff(input_per_mtok='"0"', output_per_mtok='"0"'), "free.yaml")
    priced(rig, TARIFF, "paid.yaml", card_id="paid-card")
    routing = rig.tmp / "routing.yaml"
    routing.write_text("kind: routing\nversion: 1\ndefault: free.yaml\nphases:\n"
                       "  validate: paid.yaml\n", encoding="utf-8")
    before = rig.tree()
    assert resume(rig, capped(rig, RESERVE_MICRO - 1), str(routing), "--routing") == 20
    assert rig.tree() == before


def test_at_dispatch_the_token_budget_comes_before_the_cost_cap(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    real = cli._unattended_preflight

    def preflight(u: Any, scope: Any, target: str) -> None:   # both spent after the pre-flight
        real(u, scope, target)
        meter_of(rig).settle("f" * 32, 10**12, estimated=False)
        TokenMeter(rig.state / ".runner" / "meter.json", max_tokens=1, max_calls=1,
                   clock=rig.clock).record(10**9, 0, estimated=False)

    monkeypatch.setattr(cli, "_unattended_preflight", preflight)
    assert resume(rig, capped(rig), priced(rig)) == 16
    meta = rig.meta()
    assert (meta.last_exit, meta.iterations) == (16, 0) and rig.brain.requests == []


def test_a_native_call_without_usage_is_counted_at_least_at_its_real_cost(rig: URig) -> None:
    """Reviewer probe a2 through the real ``run_react``: native tools, usage absent. « Real »:
    4 bytes per token (the probe's), then the worst tokenizer of the contract (one token per
    byte of the text and of the compact schema)."""
    rig.ready_to_hunt()
    path = Path(priced(rig))
    path.write_text(path.read_text(encoding="utf-8").replace(
        "tool_calling: prompted", "tool_calling: native"), encoding="utf-8")
    card = load_model_card(path)
    assert card.tool_calling == "native" and card.tariff is not None
    rig.brain.on_call = lambda n: rig.clock.advance(60.0)      # one bucket per call
    assert resume(rig, capped(rig, 10**9), str(path)) in (0, 11)
    buckets = json.loads(cost_meter_path(rig.state).read_text())["buckets"]
    counted = [b[0] for _, b in sorted(buckets.items())]
    assert len(counted) == len(rig.brain.requests) >= 2
    for req, amount in zip(rig.brain.requests, counted, strict=True):
        assert req.tools
        texts = sum(len(m.content.encode()) for m in req.messages)
        schema = len(json.dumps(req.tools, separators=(",", ":")))
        worst = call_cost(card.tariff, texts + schema, req.max_tokens)
        probe = call_cost(card.tariff, (texts + schema) // 4 + 1, req.max_tokens)
        assert amount == call_reserve(card, req) >= worst > probe
        assert worst > RESERVE                                  # the card's bounds were not one


def test_a_call_refused_after_the_preflight_passed_halts_without_a_loop(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The card's bounds fit, this call's do not: 20, item untouched, ``HALT``, no relaunch;
    each HUMAN release costs one iteration, never a loop (real child, real supervisor)."""
    rig.ready_to_hunt()
    card, cfg_path = priced(rig), capped(rig, RESERVE_MICRO)     # == reserve_cost(card)
    sleep_clock = FakeClock(rig.clock.now)
    codes: list[int] = []

    def script(_target: str, _n: int) -> tuple[float, int, dict[int, int]]:
        codes.append(resume(rig, cfg_path, card))
        return 0.0, codes[-1], {}

    runner_rig = Rig(tmp=rig.tmp, state=rig.state, clock=sleep_clock,
                     sleep=FakeSleep(sleep_clock), spawner=FakeSpawner(sleep_clock, script),
                     notifier=SpyNotifier())
    halt = rig.state / ".runner" / "HALT"
    monkeypatch.setattr(cli, "_runner_now", sleep_clock)
    cfg = load_runner_config(cfg_path)
    for n in (1, 2):                                            # once per human release
        runner_rig.sleep.total = 0.0
        runner_rig.stop_after(5 * cfg.poll_interval_s)
        assert run_runner(cfg, runner_rig.deps()) == 0
        assert codes == [20] * n and runner_rig.spawner.launches() == n
        assert json.loads(halt.read_text())["kind"] == "COST_BUDGET"
        meta = rig.meta()
        assert (meta.state, meta.last_exit, meta.iterations) == ("paused", 20, n)
        (item,) = rig.items()
        assert (item.status, item.attempts, item.feedback) == ("to_hunt", 0, ())
        assert rig.brain.requests == [] and not cost_meter_path(rig.state).exists()
        assert len(halts_sent(runner_rig)) == n
        assert cli.main(["runner", "release", "--config", str(cfg_path), "--budget"]) == 0
    assert len(rig.store().card_uses(rig.meta().id)) == 1 + 2   # the run, then one per launch


@pytest.mark.parametrize(("causes", "code"), [
    (["cost", "tokens"], 16), (["cost", "window"], 17), (["cost", "headroom"], 20),
    (["cost", "kill"], 14), (["cost", "halt"], 16)])
def test_the_precedence_of_the_preflight(rig: URig, causes: list[str], code: int) -> None:
    rig.ready_to_hunt()
    meter_of(rig).settle("f" * 32, 10**12, estimated=False)
    budget: dict[str, Any] = {}
    target: dict[str, Any] = {}
    if "tokens" in causes:
        budget["tokens_per_24h"] = 1
    if "window" in causes:
        rig.scope([CLOSED_WINDOW])
    if "kill" in causes:
        assert cli.main(["runner", "kill"]) == 0
    if "halt" in causes:
        (rig.state / ".runner" / "HALT").write_text("x", encoding="utf-8")
    if "headroom" in causes:
        target = {"requests_per_hour": 30}                  # recon_reserve fits, then spent
        HourlyCap(hourly_cap_path(rig.state, HOST), limit=30, clock=rig.clock).charge(30)
    cfg = rig.config(target=target, budget={
        "tokens_per_24h": 10**9, "llm_calls_per_24h": 1000, "cost_per_24h": "1",
        "cost_currency": "EUR", **budget})
    before = rig.tree()
    assert resume(rig, cfg, priced(rig)) == code and rig.tree() == before


@pytest.mark.parametrize("raw", [b"{torn", b"null", b'{"v":1,"currency":"USD","buckets":{},'
                                 b'"open":{}}'])
def test_an_unreadable_cost_meter_is_20_in_preflight(rig: URig, raw: bytes) -> None:
    rig.ready_to_hunt()
    path = cost_meter_path(rig.state)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    before = rig.tree()
    assert resume(rig, capped(rig), priced(rig)) == 20
    assert rig.tree() == before and rig.brain.requests == []


def test_enospc_on_the_reservation_is_20_paused_with_zero_call(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    real = durable.os.replace

    def full(src: Any, dst: Any) -> None:
        if str(dst).endswith("cost.json"):
            raise OSError(errno.ENOSPC, "No space left on device")
        real(src, dst)

    monkeypatch.setattr(durable.os, "replace", full)
    assert resume(rig, capped(rig), priced(rig)) == 20
    meta = rig.meta()
    assert (meta.state, meta.last_exit) == ("paused", 20) and rig.brain.requests == []
    (item,) = rig.items()
    assert (item.status, item.attempts) == ("to_hunt", 0)
    assert not cost_meter_path(rig.state).exists()


@pytest.mark.parametrize(("exc", "code"), [(KeyboardInterrupt(), 130), (RuntimeError("x"), 1)])
def test_a_call_that_dies_in_the_child_is_counted(rig: URig, exc: BaseException,
                                                  code: int) -> None:
    rig.ready_to_hunt()

    def die(_n: int) -> None:
        raise exc

    rig.brain.on_call = die
    card = priced(rig)
    assert resume(rig, capped(rig), card) == code
    spent = call_reserve(load_model_card(card), rig.brain.requests[0])
    assert meter_of(rig).usage() == CostUsage(spent, 0, 1, 1)


def test_one_meter_for_the_halt_source_the_preflight_and_the_provider(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.ready_to_hunt()
    seen: list[Any] = []
    real = cli._unattended_halt_check

    def spy(guard: Any, u: Any, store: Any) -> Any:
        seen.append((u.cost, u.halts.cost, guard.halts.cost, u.reserve_cost))
        return real(guard, u, store)

    monkeypatch.setattr(cli, "_unattended_halt_check", spy)
    resume(rig, capped(rig), priced(rig))
    ((cost, halts_cost, guard_cost, reserve),) = seen
    assert isinstance(cost, CostMeter) and cost is halts_cost is guard_cost
    assert (cost.cap, cost.currency, cost.window_s, reserve) == (10**12, "EUR", DAY, RESERVE)
    assert cost.path == cost_meter_path(config.runner_state_root())


# --- attended, mcp serve: never metered -------------------------------------------------------

def test_attended_commands_and_mcp_are_never_metered(
    rig: URig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Q7 (accepted): even a priced card and an exhausted meter change nothing attended."""
    meter_of(rig).settle("f" * 32, 10**20, estimated=False)
    before = cost_meter_path(rig.state).read_bytes()
    rig.config(budget={"cost_per_24h": "1", "cost_currency": "EUR"})
    monkeypatch.setenv("BUGHUNTER_RUNNER_CONFIG", str(rig.tmp / "etc" / "runner.yaml"))
    card = priced(rig)
    assert cli.main(["--model", card, "campaign", "run", HOST, *RUN_FLAGS]) == 10
    rig.approve_pending()
    assert cli.main(["--model", card, "campaign", "resume", HOST]) in (0, 11)
    assert len(rig.brain.requests) >= 2
    assert cost_meter_path(rig.state).read_bytes() == before
    assert all(halts is None for _, halts in rig.guards)
    assert config.default_halts(HOST).cost is None
    scope = cli._resolve_scope(HOST, create=False)
    assert isinstance(scope, Scope)
    guard = config.build_guard(scope, HOST)
    with cli._mcp_runtime(HOST, scope, guard, load_model_card(card),
                          enable_mutation=False) as runtime:
        provider = runtime.provider_factory(load_model_card(card))
    assert isinstance(provider, HaltingProvider) and provider.halts.cost is None


# --- I99: no cap configured -------------------------------------------------------------------

def test_without_a_cap_no_cost_meter_is_ever_built(
    rig: URig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("a CostMeter was built without a cap")

    monkeypatch.setattr(cost_mod.CostMeter, "__init__", boom)
    rig.ready_to_hunt()
    card = priced(rig)                                       # a tariff alone changes nothing
    cfg = rig.config()
    assert resume(rig, cfg, card) in (0, 11)
    assert "cost" not in capsys.readouterr().out
    assert not any("cost" in f for f in runner_files(rig.state))
    halts = config.unattended_halts(HOST, stop=StopFlag(), requests_per_hour=1,
                                    tokens_per_24h=1, llm_calls_per_24h=1)
    assert halts.cost is None
    monkeypatch.setattr(cli, "_runner_now", rig.clock)
    assert cli.main(["runner", "status", "--config", str(cfg)]) == 0
    assert "cost" not in capsys.readouterr().out
    assert cli.main(["runner", "status", "--config", str(cfg), "--json"]) == 0
    assert "cost" not in json.loads(capsys.readouterr().out)


def test_the_code_16_texts_are_unchanged() -> None:
    assert engine_mod.EXIT_BUDGET == 16 and cli._HALT_MOTIVES[16] == (
        "global token budget (TOKEN_BUDGET, exit 16) — a human releases it: "
        "`bughunter runner release --budget`")
    text = (SRC / "cli.py").read_text(encoding="utf-8")
    assert ('        print(f"  global token budget reached: no further model call; a human '
            'releases it "\n'
            '              f"(`bughunter runner release --budget`), then `campaign resume '
            '{t}`")\n') in text


def test_the_exit_code_20_constants() -> None:
    assert HALT_EXIT["COST_BUDGET"] == engine_mod.EXIT_COST == plan_mod.EXIT_COST == 20
    assert "COST_BUDGET" in halt_mod.HALT_KINDS
    assert "EXIT_COST" in engine_mod.__all__ and "EXIT_COST" in plan_mod.__all__
    assert cost_meter_path(Path("/s")) == Path("/s/.runner/cost.json")


# --- the pure planner -------------------------------------------------------------------------

def _view(target: str = "a.example") -> CampaignView:
    return CampaignView(target=target, campaign_id="cp_1", state="paused", last_exit=20,
                        iterations=1, max_iterations=9,
                        gates=frozenset({"after_recon", "before_hunt", "before_report"}),
                        pending=None, needs_human=0, confirmed=0, readable=True,
                        fingerprint="f", dispatchable=True)


COUNTS = {"cost_used_micro": 7, "cost_cap_micro": 5}


def _snap(**over: Any) -> Snapshot:
    base: dict[str, Any] = {
        "now": T0, "views": {"a.example": _view()}, "targets": {}, "running": frozenset(),
        "kill": None, "halted": None, "stop": False, "headroom": {"a.example": 1000},
        "in_window": {"a.example": True}, "budget_ok": True}
    base.update(over)
    return Snapshot(**base)


CFG = parse()


def test_plan_without_a_cost_input_is_unchanged() -> None:
    plan = plan_tick(CFG, _snap())
    assert plan.spawn == ("a.example",) and plan.write_halt is False
    assert plan.halt_kind == "TOKEN_BUDGET" and plan.events == ()


def test_plan_halts_once_on_a_cost_cap() -> None:
    plan = plan_tick(CFG, _snap(cost_ok=False, cost_counts=COUNTS))
    assert plan.spawn == () and plan.write_halt is True and plan.halt_kind == "COST_BUDGET"
    (event,) = plan.events
    assert (event.event, event.level, event.target) == ("budget_halted", "critical", None)
    assert event.counts == COUNTS and event.detail == "cost cap reached or unreadable"


def test_plan_the_token_budget_comes_first_and_reports_no_cost() -> None:
    plan = plan_tick(CFG, _snap(budget_ok=False, cost_ok=False, cost_counts=COUNTS))
    (event,) = plan.events
    assert plan.halt_kind == "TOKEN_BUDGET" and event.counts is None
    assert event.detail == "token budget exhausted or unreadable"


@pytest.mark.parametrize("over", [{"halted": "/s/HALT"}, {"kill": "/s/KILL"}, {"stop": True}])
def test_plan_an_engaged_halt_kill_or_stop_writes_no_second_one(over: dict[str, Any]) -> None:
    plan = plan_tick(CFG, _snap(cost_ok=False, cost_counts=COUNTS, **over))
    assert plan.spawn == () and not plan.write_halt
    assert [e for e in plan.events if e.event == "budget_halted"] == []


def test_on_exit_20_is_progress_and_one_budget_event() -> None:
    st = TargetState(consecutive_errors=3)
    for counts in (None, COUNTS):
        new, (event,) = on_exit(CFG, "a.example", 20, _view(), st, T0, cost_counts=counts)
        assert (new.last_exit, new.consecutive_errors, new.suspended) == (20, 0, None)
        assert (event.event, event.exit, event.counts, event.target) == (
            "budget_halted", 20, counts, "a.example")
    new16, (event16,) = on_exit(CFG, "a.example", 16, _view(), st, T0, cost_counts=COUNTS)
    assert event16.counts is None and new16.last_exit == 16   # 16 reports no cost


# --- the supervisor ---------------------------------------------------------------------------

@pytest.fixture
def runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return make_runner_rig(tmp_path, monkeypatch)


def rcfg(rig: Rig, targets: Any = ("a.example",), *, micro: int = 1000, **over: Any) -> Any:
    return rig.config(targets, budget={
        "tokens_per_24h": 100000, "llm_calls_per_24h": 100, "cost_per_24h": money(micro),
        "cost_currency": "EUR"}, **over)


def rmeter(rig: Rig, cap: int = 10**15) -> CostMeter:
    return CostMeter(cost_meter_path(rig.state), cap=cap, currency="EUR", clock=rig.clock)


def halts_sent(rig: Rig) -> list[dict[str, object]]:
    return [p for p in rig.notifier.payloads if p["event"] == "budget_halted"]


def spy_order(rig: Rig) -> list[tuple[bool, bool]]:
    seen: list[tuple[bool, bool]] = []

    def check(payload: Any) -> None:
        if payload["event"] == "budget_halted":
            seen.append(((rig.runner_dir() / "HALT").is_file(),
                         "budget_halted" in rig.event_names()))

    rig.notifier.on_send = check
    return seen


def test_the_cap_reached_writes_halt_then_the_journal_then_the_notification(
        runner: Rig) -> None:
    make_campaign(runner.state, "a.example")
    m = rmeter(runner)
    m.settle("f" * 32, 900 * 10**6 + 1, estimated=False)      # settled + reserved, rounded UP
    assert m.reserve(100 * 10**6) is not None
    seen = spy_order(runner)
    runner.stop_after(3 * POLL)
    assert run_runner(rcfg(runner), runner.deps()) == 0
    assert seen == [(True, True)] and runner.spawner.launches() == 0
    assert json.loads((runner.runner_dir() / "HALT").read_text()) == {
        "kind": "COST_BUDGET", "ts": T0}
    (payload,) = halts_sent(runner)                            # once in three ticks
    assert payload["counts"] == {"cost_used_micro": 1001, "cost_cap_micro": 1000}
    assert tuple(sorted(payload)) == tuple(sorted(PAYLOAD_KEYS))
    assert payload["severity"] == "critical" and payload["alias"] is None
    assert "EUR" not in json.dumps(payload) and "a.example" not in json.dumps(payload)
    (record,) = [e for e in runner.events() if e["event"] == "budget_halted"]
    assert record["detail"] == "cost cap reached or unreadable"
    assert record["counts"] == payload["counts"]


@pytest.mark.parametrize(("micro_spent", "launched"), [(999, 1), (1000, 0), (1001, 0)])
def test_nothing_is_launched_at_the_cap(runner: Rig, micro_spent: int, launched: int) -> None:
    make_campaign(runner.state, "a.example")
    rmeter(runner).settle("f" * 32, micro_spent * 10**6, estimated=False)
    runner.spawner.script = lambda t, n: (None, 0, {15: 0})
    runner.stop_after(POLL)
    assert run_runner(rcfg(runner), runner.deps()) == 0
    assert runner.spawner.launches() == launched
    assert (runner.runner_dir() / "HALT").is_file() is (launched == 0)


@pytest.mark.parametrize("raw", [b"{torn", b"null", b"", b'{"v":1,"currency":"USD","buckets":{}'
                                 b',"open":{}}'])
def test_an_unreadable_cost_meter_halts_with_null_counts(runner: Rig, raw: bytes) -> None:
    make_campaign(runner.state, "a.example")
    path = cost_meter_path(runner.state)
    path.parent.mkdir(parents=True)
    path.write_bytes(raw)
    runner.stop_after(2 * POLL)
    assert run_runner(rcfg(runner), runner.deps()) == 0
    assert runner.spawner.launches() == 0
    assert json.loads((runner.runner_dir() / "HALT").read_text())["kind"] == "COST_BUDGET"
    (payload,) = halts_sent(runner)
    assert payload["counts"] is None and path.read_bytes() == raw


def test_a_child_exiting_20_halts_every_target_until_a_human_release(
        runner: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    """``admit(1)`` still passes here: only the exit code tells the cause (v1.25.1)."""
    for name in ("a.example", "b.example"):
        make_campaign(runner.state, name)
    rmeter(runner).settle("f" * 32, 5, estimated=False)
    runner.spawner.script = lambda t, n: (1.0, 20, {})
    cfg = rcfg(runner, ["a.example", "b.example"], error_backoff_s=[1])
    seen = spy_order(runner)
    runner.stop_after(6 * POLL)
    assert run_runner(cfg, runner.deps()) == 0
    assert runner.spawner.launches() == 1 and seen == [(True, True)]
    halt = runner.runner_dir() / "HALT"
    assert json.loads(halt.read_text())["kind"] == "COST_BUDGET"
    (payload,) = halts_sent(runner)
    assert (payload["exit"], payload["alias"]) == (20, "t1")
    assert payload["counts"] == {"cost_used_micro": 1, "cost_cap_micro": 1000}
    st = runner.runner_json()["targets"]["a.example"]
    assert (st["last_exit"], st["suspended"], st["consecutive_errors"]) == (20, None, 0)
    # a day later the whole window is free: STILL nothing starts (human release only)
    runner.clock.now += 2 * DAY
    runner.sleep.total = 0.0
    runner.stop_after(3 * POLL)
    assert run_runner(cfg, runner.deps()) == 0
    assert runner.spawner.launches() == 1 and halt.is_file()
    # the human release, the existing command: launches again
    monkeypatch.setattr(cli, "_runner_now", runner.clock)
    assert cli.main(["runner", "release", "--config", str(runner.tmp / "etc" / "runner.yaml"),
                     "--budget"]) == 0
    assert not halt.exists()
    runner.sleep.total = 0.0
    runner.stop_after(2 * POLL)
    assert run_runner(cfg, runner.deps()) == 0
    assert runner.spawner.launches() >= 2


def test_a_release_while_still_over_the_cap_is_halted_again(
        runner: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    make_campaign(runner.state, "a.example")
    rmeter(runner).settle("f" * 32, 10**12, estimated=False)
    cfg = rcfg(runner)
    monkeypatch.setattr(cli, "_runner_now", runner.clock)
    for _ in range(2):
        runner.sleep.total = 0.0
        runner.stop_after(POLL)
        assert run_runner(cfg, runner.deps()) == 0
        assert (runner.runner_dir() / "HALT").is_file()
        assert cli.main(["runner", "release", "--config",
                         str(runner.tmp / "etc" / "runner.yaml"), "--budget"]) == 0
    assert runner.spawner.launches() == 0 and len(halts_sent(runner)) == 2


def test_a_token_exit_in_the_same_tick_wins_the_cause(runner: Rig) -> None:
    for name in ("a.example", "b.example"):
        make_campaign(runner.state, name)
    for codes in ((20, 16), (16, 20)):
        (runner.runner_dir() / "HALT").unlink(missing_ok=True)
        runner.spawner.started.clear()
        by = dict(zip(("a.example", "b.example"), codes, strict=True))
        runner.spawner.script = lambda t, n, by=by: (1.0, by[t], {})  # type: ignore[misc]
        runner.sleep.total = 0.0
        runner.stop_after(3 * POLL)
        assert run_runner(rcfg(runner, ["a.example", "b.example"], max_concurrent_campaigns=2),
                          runner.deps()) == 0
        assert runner.spawner.launches() == 2
        assert json.loads((runner.runner_dir() / "HALT").read_text())["kind"] == "TOKEN_BUDGET"


def test_both_budgets_exhausted_is_one_token_halt(runner: Rig) -> None:
    make_campaign(runner.state, "a.example")
    rmeter(runner).settle("f" * 32, 10**12, estimated=False)
    TokenMeter(runner.runner_dir() / "meter.json", max_tokens=1, max_calls=1,
               clock=runner.clock).record(200_000, 0, estimated=False)
    runner.stop_after(2 * POLL)
    assert run_runner(rcfg(runner), runner.deps()) == 0
    assert json.loads((runner.runner_dir() / "HALT").read_text())["kind"] == "TOKEN_BUDGET"
    (payload,) = halts_sent(runner)
    assert payload["counts"] is None


@pytest.mark.parametrize("cause", ["cap", "child"])
def test_an_unwritable_halt_stops_every_launch_in_memory(
        runner: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        cause: str) -> None:
    make_campaign(runner.state, "a.example")
    if cause == "cap":
        rmeter(runner).settle("f" * 32, 10**12, estimated=False)
    runner.spawner.script = lambda t, n: (1.0, 20, {})
    calls: list[tuple[Any, ...]] = []

    def refuse(*args: Any) -> None:
        calls.append(args)
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(sup, "_write_budget_halt", refuse)

    def hook(total: float) -> None:
        if total == 2 * POLL:
            cost_meter_path(runner.state).unlink(missing_ok=True)   # frees up: no launch
        if total >= 6 * POLL:
            runner.flags[-1].request_stop()

    runner.sleep.hook = hook
    assert run_runner(rcfg(runner), runner.deps()) == 0
    assert runner.spawner.launches() == (0 if cause == "cap" else 1)
    assert not (runner.runner_dir() / "HALT").exists()
    assert len(calls) == 1 and calls[0][2] == "COST_BUDGET"
    assert len(halts_sent(runner)) == 1 and runner.runner_json()["memory_halt"] is True
    assert capsys.readouterr().err.count("cannot write the budget halt") == 1


def test_the_token_halt_call_keeps_its_two_arguments(
        runner: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    make_campaign(runner.state, "a.example")
    runner.spawner.script = lambda t, n: (1.0, 16, {})
    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(sup, "_write_budget_halt", lambda *a: calls.append(a))
    runner.stop_after(2 * POLL)
    run_runner(rcfg(runner), runner.deps())
    assert calls and all(len(a) == 2 for a in calls)


@pytest.mark.parametrize(("code", "kind"), [(16, "TOKEN_BUDGET"), (20, "COST_BUDGET"),
                                          (130, None)])
@pytest.mark.parametrize("how", ["signal", "STOP"])
def test_a_child_that_hits_a_budget_during_a_stop_still_poses_halt(
        runner: Rig, code: int, kind: str | None, how: str) -> None:
    """Its exit is reaped by the shutdown path, not by a tick."""
    make_campaign(runner.state, "a.example")
    runner.spawner.script = lambda t, n: (None, 0, {15: code})
    halt = runner.runner_dir() / "HALT"
    if how == "signal":
        runner.stop_after(2 * POLL)
    else:
        runner.sleep.hook = lambda total: (
            write_stop(runner.state, runner.clock.now) if total == 2 * POLL else None)
    assert run_runner(rcfg(runner), runner.deps()) == 0
    assert runner.spawner.launches() == 1 and runner.spawner.children[0].signals[0] == 15
    assert runner.runner_json()["targets"]["a.example"]["last_exit"] == code
    if kind is None:
        assert not halt.exists()
    else:
        assert json.loads(halt.read_text())["kind"] == kind and len(halts_sent(runner)) == 1


def test_an_untariffed_target_is_suspended_and_the_others_continue(runner: Rig) -> None:
    for name in ("a.example", "b.example"):
        make_campaign(runner.state, name)
    runner.spawner.script = lambda t, n: (1.0, 2 if t == "a.example" else 13, {})
    runner.stop_after(20 * POLL)
    assert run_runner(rcfg(runner, ["a.example", "b.example"], locked_backoff_s=1),
                      runner.deps()) == 0
    assert runner.runner_json()["targets"]["a.example"]["suspended"] == "usage"
    assert runner.spawner.launches("a.example") == 1
    assert runner.spawner.launches("b.example") >= 3
    assert not (runner.runner_dir() / "HALT").exists()
    assert runner.notifier.events().count("target_suspended") == 1


def test_the_runner_without_a_cap_still_halts_on_an_unexpected_20(runner: Rig) -> None:
    """A child that read a newer config: fail closed, no counts."""
    make_campaign(runner.state, "a.example")
    runner.spawner.script = lambda t, n: (1.0, 20, {})
    runner.stop_after(4 * POLL)
    assert run_runner(runner.config(["a.example"]), runner.deps()) == 0
    assert runner.spawner.launches() == 1 and halts_sent(runner)[0]["counts"] is None
    assert json.loads((runner.runner_dir() / "HALT").read_text())["kind"] == "COST_BUDGET"


def test_the_runner_without_a_cap_builds_no_meter_and_leaves_no_file(
        runner: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("a CostMeter was built without a cap")

    monkeypatch.setattr(cost_mod.CostMeter, "__init__", boom)
    make_campaign(runner.state, "a.example")
    runner.spawner.script = lambda t, n: (1.0, 16, {})
    runner.stop_after(3 * POLL)
    assert run_runner(runner.config(["a.example"]), runner.deps()) == 0
    assert (runner.runner_dir() / "HALT").read_text() == (
        json.dumps({"kind": "TOKEN_BUDGET", "ts": T0 + POLL}) + "\n")
    (payload,) = halts_sent(runner)
    assert payload["counts"] is None
    assert not any("cost" in k for k in tree(runner.state))


def test_the_supervisor_never_writes_the_cost_meter(
        runner: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    make_campaign(runner.state, "a.example")
    rmeter(runner).settle("f" * 32, 5, estimated=False)
    before = cost_meter_path(runner.state).read_bytes()

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("the runner wrote the cost meter")

    for name in ("reserve", "settle"):
        monkeypatch.setattr(cost_mod.CostMeter, name, boom)
    runner.spawner.script = lambda t, n: (1.0, 20, {})
    runner.stop_after(3 * POLL)
    assert run_runner(rcfg(runner), runner.deps()) == 0
    assert cost_meter_path(runner.state).read_bytes() == before
    cost_files = {k for k in tree(runner.state) if "cost" in k}
    assert cost_files == {".runner/cost.json", ".runner/cost.lock"}


def test_ast_runner_code_never_reserves_nor_settles() -> None:
    calls: set[str] = set()
    for path in sorted((SRC / "runner").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute):
                calls.add(node.attr)
    assert not calls & {"reserve", "settle", "_load", "_save"}
    assert {"admit", "usage"} <= calls
    tree_ = ast.parse((SRC / "cli.py").read_text(encoding="utf-8"))   # the CLI reads only too
    assert not {n.attr for n in ast.walk(tree_) if isinstance(n, ast.Attribute)} & {
        "settle", "reserve"}


# --- runner status ----------------------------------------------------------------------------

def status(rig: Rig, capsys: pytest.CaptureFixture[str], *extra: str) -> str:
    capsys.readouterr()
    assert cli.main(["runner", "status", "--config", str(rig.tmp / "etc" / "runner.yaml"),
                     *extra]) == 0
    return capsys.readouterr().out


def test_runner_status_shows_the_cost_only_when_capped(
        runner: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
        ) -> None:
    monkeypatch.setattr(cli, "_runner_now", runner.clock)
    make_campaign(runner.state, "a.example")
    runner.config(["a.example"])
    plain, plain_json = status(runner, capsys), json.loads(status(runner, capsys, "--json"))
    rcfg(runner, micro=5_000_000)
    before = tree(runner.state)
    assert "  cost (24 h): 0.000000/5.000000 EUR (estimated 0, reserved 0.000000)\n" in status(
        runner, capsys)
    assert tree(runner.state) == before                       # status creates nothing
    m = rmeter(runner)
    m.settle("f" * 32, 1_200_000 * 10**6 + 1, estimated=True)
    assert m.reserve(300_000 * 10**6) is not None
    out = status(runner, capsys)
    line = "  cost (24 h): 1.500001/5.000000 EUR (estimated 1, reserved 0.300000)\n"
    assert line in out and out.replace(line, "") == plain     # every other byte unchanged
    payload = json.loads(status(runner, capsys, "--json"))
    assert payload.pop("cost") == {
        "currency": "EUR", "used_micro": 1_500_001, "reserved_micro": 300_000,
        "cap_micro": 5_000_000, "calls": 1, "estimated_calls": 1}
    assert payload == plain_json
    cost_meter_path(runner.state).write_bytes(b"{torn")
    assert "  cost (24 h): unreadable (fail closed: no launch)\n" in status(runner, capsys)
    assert json.loads(status(runner, capsys, "--json"))["cost"] is None


def test_a_capped_resume_writes_only_the_documented_files(rig: URig) -> None:
    rig.ready_to_hunt()
    before = rig.tree()
    assert resume(rig, capped(rig), priced(rig)) in (0, 11)
    new = {k for k in changed(before, rig.tree()) if "cost" in k}
    assert new == {".runner/cost.json", ".runner/cost.lock"}
