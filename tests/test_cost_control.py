"""CC1 gate: the hard cost cap of one run, the early stop of a track that learns nothing, and a
cost that credits the prompt cache (PLAN « Incrément CC1 », I784–I798).

Prices used as ORACLE are typed here from the published list, never read from ``src/`` nor from
a card; expected amounts of I787 are computed by hand. Every model and every target is an
``httpx.MockTransport`` or a fake object, every clock is injected, and opening a socket fails
the test: no network, no model. Whole commands go through the REAL ``cli.main(["hunt", …])``.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import json
import random
import re
import subprocess
import sys
import types
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any

import httpx
import pytest

from _unattended_rig import no_network
from bughunter import cli, config
from bughunter.agents.base import HUNTER
from bughunter.eval.logger import TrajectoryLogger
from bughunter.llm import (
    AnthropicProvider,
    AnthropicTokenCounter,
    Budget,
    ChatMessage,
    CompletionRequest,
    CompletionResult,
    ModelCard,
    ModelCardError,
    TokenizerUnavailable,
    ToolCall,
    ToolSpec,
    canonical_action_json,
    get_template,
    load_model_card,
    make_counter,
    native_tool_schema,
)
from bughunter.llm.cost import (
    RunCost,
    RunCostReached,
    call_bound,
    call_reserve,
    prompt_bytes,
    reserve_cost,
    settled_cost,
    split_usage,
)
from bughunter.llm.halting import HaltingProvider, reported_usage
from bughunter.llm.model_card import Tariff
from bughunter.memory import Memory
from bughunter.orchestrator.react import StepResult, run_react
from bughunter.orchestrator.run_control import (
    MAX_NOVEL_PER_ACTION,
    STOPPED_TOOL,
    RunControl,
    Track,
    TrackLimits,
    fingerprint,
)
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.cost import PICO_BOUND, CostMeter
from bughunter.security.halt import Halt, HaltSource, KillSwitch, TokenMeter
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools import RunCtx, ToolResult
from bughunter.tools.base import Exchange
from bughunter.tools.emit_finding import EmitFinding
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.cmdi_probe import compute_markers
from bughunter.training.export import Ledger, label_episode, read_steps, segment_episodes
from test_cost_tariff import card_file
from test_hunter_toolbelt import MARKER, base_args, record_pair, write_art
from test_prompt_caching import CacheServer, _rendered

REPO = Path(__file__).resolve().parent.parent
BASE = "f0e7a4a"
MODELS = REPO / "src" / "bughunter" / "models"
USD = 10**12                       # pico-units in one dollar

# The published list on 2026-12-19, USD per million tokens: input, cache read, 5-minute write,
# 1-hour write, output.
LIST: dict[str, tuple[str, str, str, str, str]] = {
    "opus": ("4", "0.20", "5", "8", "20"),
    "sonnet": ("2", "0.10", "2.50", "4", "10"),
    "haiku": ("0.10", "0.01", "0.125", "0.20", "0.50"),
}


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)        # ``load_dotenv`` reads the current folder
    yield from no_network(monkeypatch)


def shipped(name: str) -> ModelCard:
    return load_model_card(MODELS / f"claude-{name}.yaml")


def bill(name: str, plain: int = 0, read: int = 0, write: int = 0, hour: int = 0,
         output: int = 0, *, us: bool = False) -> Fraction:
    """THE oracle: what Anthropic charges, in pico-dollars (exact, independent of ``src/``)."""
    total = sum((n * Fraction(price) for n, price in zip(
        (plain, read, write, hour, output), LIST[name], strict=True)), Fraction(0))
    if name == "haiku" and plain + read + write + hour > 100_000:
        total *= 5
    return total * 10**6 * (Fraction(11, 10) if us else 1)


def usage(plain: int = 0, read: int = 0, write: int = 0, hour: int = 0, output: int = 0,
          **extra: Any) -> dict[str, Any]:
    return {"input_tokens": plain, "cache_read_input_tokens": read,
            "cache_creation_input_tokens": write + hour,
            "cache_creation": {"ephemeral_5m_input_tokens": write,
                               "ephemeral_1h_input_tokens": hour},
            "output_tokens": output, "service_tier": "standard", "inference_geo": "global",
            **extra}


def answer(declared: object, text: str = "") -> CompletionResult:
    return CompletionResult(text=text, prompt_tokens=0, completion_tokens=0, finish_reason="",
                            tool_calls=None, raw={"usage": declared})


def settle(card: ModelCard, declared: object, *, reserve: int = 0,
           size: int = 0) -> tuple[int, bool]:
    assert card.tariff is not None
    return settled_cost(card.tariff, reserve=reserve, prompt_bytes=size,
                        result=answer(declared))


def request(text: str = "hello", *, tools: bool = True, max_tokens: int = 8192,
            messages: int = 1) -> CompletionRequest:
    return CompletionRequest(
        messages=[ChatMessage("user", text) for _ in range(messages)], max_tokens=max_tokens,
        stop=[], temperature=1.0, top_p=1.0, tools=TOOLS if tools else None)


SPECS = [ToolSpec("http_fetch", "GET a url", {"url": "the url"}),
         ToolSpec("emit_finding", "submit", {"signal": "the proof"}),
         ToolSpec("final", "stop", {"summary": "why"})]
TOOLS = native_tool_schema(SPECS)


def halts(tmp_path: Path, **kw: Any) -> HaltSource:
    return HaltSource(kill=KillSwitch((tmp_path / "KILL",)), **kw)


# === I784 the cap is hard =====================================================================

PLAIN = dataclasses.replace(shipped("opus"), prompt_caching=False,
                            tariff=Tariff("USD", 4_000_000, 20_000_000))
GRID_CARDS = {name: shipped(name) for name in LIST} | {"plain": PLAIN}


class Greedy:
    """A provider that bills each call as much as its admitted worst case allows: the whole
    prompt written to the cache, in the US, and the full output. ``billed`` is the ORACLE's
    amount. Every third call is billed and then FAILS."""

    def __init__(self, name: str, card: ModelCard, exact: bool) -> None:
        self.name, self.card, self.exact = name, card, exact
        self.calls, self.billed, self.counted = 0, Fraction(0), 0

    def _price(self, prompt: int, output: int) -> Fraction:
        if self.name == "plain":
            return bill("opus", plain=prompt, output=output)
        return bill(self.name, write=prompt, output=output, us=True)

    def count(self, messages: list[ChatMessage]) -> int:
        self.counted += 1
        return sum(len(m.content) for m in messages) // 4

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        bound = call_bound(self.card, req, self.count(req.messages) if self.exact else None)
        low, high = 0, 10**7        # the largest prompt whose bill stays within the bound
        while high - low > 1:
            mid = (low + high) // 2
            low, high = ((mid, high) if self._price(mid, req.max_tokens) <= bound
                         else (low, mid))
        cost = self._price(low, req.max_tokens)
        assert bound - cost < self._price(low + 1, req.max_tokens) - cost   # nothing left out
        self.billed += cost
        if self.calls % 3 == 0:
            raise RuntimeError("answered, billed, lost")
        if self.name == "plain":
            return answer(usage(low, output=req.max_tokens))
        return answer(usage(write=low, output=req.max_tokens, inference_geo="us"))


@pytest.mark.parametrize("exact", [False, True])
@pytest.mark.parametrize("size", [40, 20_000, 450_000])
@pytest.mark.parametrize("name", list(GRID_CARDS))
def test_i784_the_billed_sum_never_exceeds_the_cap(
        tmp_path: Path, name: str, size: int, exact: bool) -> None:
    card = GRID_CARDS[name]
    req = request("x" * size)
    one = call_bound(card, req)
    for cap in (one // 2, one - 1, one, one + 1, 2 * one, 5 * one + one // 3):
        inner = Greedy(name, card, exact)
        provider = HaltingProvider(inner, halts(tmp_path), card=card)
        run = RunCost(currency="USD", cap=cap)
        provider.count_run(run, inner.count if exact else None)
        # ``exact`` also makes Greedy bill the tight bound: never more than was admitted
        for _ in range(400):
            before = inner.calls
            try:
                provider.complete(req)
            except RunCostReached as exc:
                assert inner.calls == before                     # the refused call was not sent
                assert "cost cap of this run reached" in str(exc)
                break
            except RuntimeError:
                pass
            assert inner.billed <= run.spent <= cap
        else:
            pytest.fail("the cap was never reached")
        assert inner.billed <= cap
        assert run.calls == inner.calls
        if not exact:
            assert inner.calls == (cap // one if cap >= one else 0)   # not stopped too early
        # a refusal is FINAL, even for the smallest call there is
        with pytest.raises(RunCostReached):
            provider.complete(request("", tools=False, max_tokens=1))
        assert run.calls == inner.calls and run.refused is not None


def test_i784_a_smaller_call_would_have_fitted_after_the_refusal(tmp_path: Path) -> None:
    """The final refusal of I784 is the latch, not the size of the later call."""
    card = dataclasses.replace(shipped("opus"), max_output_tokens=1)
    big, small = request("x" * 10_000, max_tokens=1), request("", tools=False, max_tokens=1)
    provider = HaltingProvider(Scripted([]), halts(tmp_path), card=card)
    run = RunCost(currency="USD", cap=call_bound(card, small))
    provider.count_run(run)
    assert run.fits(call_bound(card, small))
    with pytest.raises(RunCostReached):
        provider.complete(big)
    assert not run.fits(call_bound(card, small)) and not run.fits(0)
    with pytest.raises(RunCostReached):
        provider.complete(small)


class Scripted:
    """Plays a list of results (or raises the exceptions in it)."""

    def __init__(self, script: list[CompletionResult | BaseException]) -> None:
        self.script, self.requests = script, list[CompletionRequest]()

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        item = self.script[len(self.requests) - 1]
        if isinstance(item, BaseException):
            raise item
        return item


@pytest.mark.parametrize("repairs", [0, 1])
def test_i784_the_repair_calls_are_capped_too(tmp_path: Path, repairs: int) -> None:
    """The first answer needs repairing; ``repairs`` repair turns fit, the next one does not."""
    card = dataclasses.replace(shipped("opus"), tokenizer="approx", tool_calling="prompted")
    spent = usage(100, 0, 1000, output=2000)
    inner = Scripted([dataclasses.replace(answer(spent, "not a call"), prompt_tokens=1100,
                                          completion_tokens=2000) for _ in range(3)])
    provider = HaltingProvider(inner, halts(tmp_path), card=card)
    unlimited = RunControl.for_card(card)
    probe = HaltingProvider(Scripted(list(inner.script)), halts(tmp_path), card=card)
    assert unlimited.cost is not None
    probe.count_run(unlimited.cost)
    _loop(tmp_path / "probe", card, probe, {}, control=unlimited)
    assert unlimited.cost.calls == 3                  # one completion, then two repairs
    each = unlimited.cost.spent // 3
    first = call_bound(card, inner_request(probe))
    control = RunControl.for_card(card)
    control.cost = RunCost(currency="USD", cap=first + each * repairs + 10**9)
    provider.count_run(control.cost)
    steps, records = _loop(tmp_path / "run", card, provider, {}, control=control)
    assert len(inner.requests) == 1 + repairs == control.cost.calls
    assert control.cost.spent <= first + each * repairs + 10**9
    (step,), (record,) = steps, records
    assert (step.outcome, step.done, step.action.tool) == ("cost_cap", True, "<unparsed>")
    assert record["outcome"] == record["result"] == "cost_cap"
    assert "cost cap of this run reached" in record["observation_summary"]
    # the tokens already paid are in the trajectory
    assert record["tokens"] == {"prompt": 1100 * (1 + repairs), "completion": 2000 * (1 + repairs)}


def inner_request(provider: HaltingProvider) -> CompletionRequest:
    inner = provider.inner
    assert isinstance(inner, Scripted)
    return max(inner.requests, key=lambda r: call_bound(provider.card, r))


def test_i784_run_cost_refuses_nonsense() -> None:
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            RunCost(currency="USD", cap=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        RunCost(currency="usd")


# === one run_react, with everything injected ==================================================

class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@dataclass
class Page:
    """A tool whose answers are a function of the call number."""

    name: str
    reply: Callable[[int, dict[str, Any]], ToolResult | BaseException]
    each: Callable[[], None] = lambda: None
    calls: int = 0

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        self.calls += 1
        self.each()
        out = self.reply(self.calls, args)
        if isinstance(out, BaseException):
            raise out
        return out


def observed(summary: str, tool: str = "http_fetch", **facts: Any) -> ToolResult:
    return ToolResult(tool=tool, summary=summary, facts=facts, raw_ref="r", truncated=False)


def _loop(root: Path, card: ModelCard, provider: Any, tools: dict[str, Any], *,
          module: Any = None, steps: int = 20, exchanges: dict[str, Exchange] | None = None,
          **kw: Any,
          ) -> tuple[list[StepResult], list[dict[str, Any]]]:
    root.mkdir(parents=True, exist_ok=True)
    guard = ScopeGuard([detect_scope_asset("example.com")],
                       ExecutionPolicy(required_user_agent="t/1.0"))
    ctx = RunCtx(target="t", raw_dir=root / "raw", tool_output_max_tokens=10_000,
                 count_tokens=lambda s: len(s) // 4,
                 exchanges={} if exchanges is None else exchanges)
    loop = run_react if module is None else module.run_react
    with TrajectoryLogger(root / "t.jsonl", run_id="r", model_id=card.id) as logger:
        out = loop(HUNTER.make_task("Hunt", {}, max_steps=steps), card=card, provider=provider,
                   template=get_template("generic"), budget=Budget(card, make_counter(card)),
                   guard=guard, tools=tools, tool_specs=SPECS, ctx=ctx, logger=logger, **kw)
    lines = (root / "t.jsonl").read_text(encoding="utf-8").splitlines()
    return out, [json.loads(line) for line in lines]


class Acting:
    """A model that plays one action per step, then ``final``; each call costs ``cost``."""

    def __init__(self, act: Callable[[int], tuple[str, dict[str, Any]] | None],
                 declared: dict[str, Any] | None = None) -> None:
        self.act, self.declared, self.calls = act, declared or usage(10, 1000, 100, output=10), 0
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        self.requests.append(req)
        tool, args = self.act(self.calls) or ("final", {"summary": "done"})
        return CompletionResult(
            text="", prompt_tokens=1, completion_tokens=1, finish_reason="tool_use",
            tool_calls=[{"id": "t", "type": "function",
                         "function": {"name": tool, "arguments": args}}],
            raw={"usage": self.declared})


def stalled(root: Path, provider: Acting, tool: Any, *, limits: TrackLimits,
            clock: Clock | None = None, exchanges: dict[str, Exchange] | None = None,
            ) -> tuple[list[StepResult], list[dict[str, Any]], RunControl]:
    card = dataclasses.replace(shipped("opus"), tokenizer="approx")
    control = RunControl(limits, RunCost(currency="USD"), clock or Clock())
    halting = HaltingProvider(provider, halts(root), card=card)
    assert control.cost is not None
    halting.count_run(control.cost)
    steps, records = _loop(root, card, halting, {tool.name: tool}, control=control,
                           exchanges=exchanges)
    return steps, records, control


# === the whole command, offline ===============================================================

HOST = "host-a.test"
TARGET = f"http://{HOST}"
MARK_TEXT = "bhXMARKERq"
Brain = Callable[[list[str], str], tuple[str, dict[str, Any]]]


@dataclass
class Api:
    """A local Anthropic API: ``/v1/messages`` (one tool call per answer, chosen by ``brain``
    from what it is sent) and ``/v1/messages/count_tokens``. ``billed`` is the oracle's sum."""

    brain: Brain
    declared: dict[str, Any]
    name: str = "opus"
    calls: int = 0
    counts: int = 0
    billed: Fraction = Fraction(0)

    def __call__(self, req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        if req.url.path.endswith("/count_tokens"):
            self.counts += 1
            return httpx.Response(200, json={
                "input_tokens": len(body["messages"][0]["content"]) // 4})
        assert req.url.path.endswith("/v1/messages")
        self.calls += 1
        users = [b["text"] for m in body["messages"] if m["role"] == "user" for b in m["content"]]
        seen = [t.removeprefix("OBSERVATION:\n") for t in users if t.startswith("OBSERVATION:\n")]
        tool, args = self.brain(seen, users[0])
        u = self.declared
        detail = u["cache_creation"]
        self.billed += bill(self.name, u["input_tokens"], u["cache_read_input_tokens"],
                            detail["ephemeral_5m_input_tokens"],
                            detail["ephemeral_1h_input_tokens"], u["output_tokens"])
        return httpx.Response(200, json={
            "content": [{"type": "tool_use", "id": "t", "name": tool, "input": args}],
            "stop_reason": "tool_use", "usage": u})


@dataclass
class Command:
    api: Api
    monkeypatch: pytest.MonkeyPatch
    card: Path
    served: list[str] = field(default_factory=list)
    handler: Callable[[httpx.Request], httpx.Response] = field(
        default=lambda req: httpx.Response(200, text="ok"))

    @property
    def tdir(self) -> Path:
        return config.target_dir(TARGET)

    def wire(self) -> None:
        def target(req: httpx.Request) -> httpx.Response:
            self.served.append(str(req.url))
            return self.handler(req)

        def api() -> httpx.Client:
            return httpx.Client(transport=httpx.MockTransport(self.api))

        mp = self.monkeypatch
        mp.setattr(cli, "make_provider", lambda card: AnthropicProvider(card, client=api()))
        mp.setattr(cli, "make_counter", lambda card, provider=None: AnthropicTokenCounter(
            card.endpoint, card.model or "", client=api()))
        mp.setattr(cli, "HttpClient", lambda guard, **_kw: HttpClient(guard, client=httpx.Client(
            transport=httpx.MockTransport(target), follow_redirects=False)))
        mp.setattr(config, "build_guard", lambda scope, target: ScopeGuard(
            scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                          requests_per_second=1000)))
        self.tdir.mkdir(parents=True, exist_ok=True)
        self.write("scope.json", {"assets": [HOST], "exclusions": []})

    def write(self, name: str, data: object) -> None:
        (self.tdir / name).write_text(json.dumps(data), encoding="utf-8")

    def hunt(self, *flags: str) -> int:
        return cli.main(["--model", str(self.card), "hunt", TARGET, *flags])

    def lines(self, name: str) -> list[dict[str, Any]]:
        path = self.tdir / name
        return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines()
                ] if path.exists() else []


def local_card(root: Path, *, drop_tariff: bool = False) -> Path:
    """The shipped Opus card, its ``endpoint:`` FIELD on a dead local port (the real URL stays in
    the comments only, and no client here has a real transport anyway)."""
    text = (MODELS / "claude-opus.yaml").read_text(encoding="utf-8")
    text, n = re.subn(r"(?m)^endpoint:.*$", "endpoint: http://127.0.0.1:9", text)
    assert n == 1
    if drop_tariff:
        text = text[:text.index("tariff:\n")]
    path = root / "card.yaml"
    path.write_text(text, encoding="utf-8")
    card = load_model_card(path)
    assert card.endpoint == "http://127.0.0.1:9" and (card.tariff is None) == drop_tariff
    return path


@pytest.fixture
def command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Command]:
    def build(brain: Brain, declared: dict[str, Any] | None = None,
              handler: Callable[[httpx.Request], httpx.Response] | None = None, *,
              drop_tariff: bool = False) -> Command:
        out = Command(Api(brain, declared or usage(10, 4000, 1000, output=300)), monkeypatch,
                      local_card(tmp_path, drop_tariff=drop_tariff))
        if handler is not None:
            out.handler = handler
        out.wire()
        return out

    return build


def reflecting(req: httpx.Request) -> httpx.Response:
    """``q`` is reflected RAW in an attribute; each other path is its own page."""
    if req.url.path != "/item":
        words = " ".join(req.url.path.strip("/") * n for n in (1, 2, 3))
        return httpx.Response(200, headers={"content-type": "text/html"}, text=f"<p>{words}</p>")
    value = req.url.params.get("q", "")
    return httpx.Response(200, headers={"content-type": "text/html"},
                          text=f'<html><body><input name="q" value="{value}"></body></html>')


def _handle(observation: str) -> str:
    match = re.search(r"raw/\S+", observation.split("\n", 1)[0])
    assert match is not None, observation[:200]
    return match[0]


def reporting(seen: list[str], _goal: str) -> tuple[str, dict[str, Any]]:
    """Marker, baseline, emit_finding, a destructive POST, then new pages for ever."""
    if len(seen) == 0:
        return "http_fetch", {"url": f"{TARGET}/item?q={MARK_TEXT}"}
    if len(seen) == 1:
        return "http_fetch", {"url": f"{TARGET}/item?q=baseline"}
    if len(seen) == 2:
        return "emit_finding", {
            "title": "Reflected XSS on /item", "url": f"{TARGET}/item", "severity": "MEDIUM",
            "family": "xss", "signal": {
                "kind": "marker_raw_reflection", "marker": MARK_TEXT,
                "response_ref": _handle(seen[0]), "baseline_ref": _handle(seen[1])}}
    if len(seen) == 3:
        return "http_fetch", {"url": f"{TARGET}/account/delete", "method": "POST",
                              "content_type": "form", "body": {"id": "1"}}
    return "http_fetch", {"url": f"{TARGET}/page{'abcdefghijklmnopqrst'[len(seen)]}"}


# === I785 the free path stops cleanly =========================================================

def test_i785_a_cap_keeps_the_draft_the_trajectory_and_the_escalation(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    run = command(reporting, handler=reflecting)
    assert run.hunt("--goal", "find a reflected XSS", "--max-steps", "20",
                    "--max-cost", "0.40") == 20
    out, err = capsys.readouterr()
    # the model was really called several times, and never past the cap
    assert 5 <= run.api.calls < 20
    assert 0 < run.api.billed <= Fraction("0.40") * USD
    # the draft emitted before the cap is on disk, evidence included
    (finding,) = Memory(run.tdir).findings()
    assert finding.status == "draft" and finding.title == "Reflected XSS on /item"
    assert Path(finding.evidence.response_ref).is_file()
    # the whole trajectory, then the reason as its last record
    records = run.lines("trajectories.jsonl")
    assert [r["action"]["tool"] for r in records[:4]] == [
        "http_fetch", "http_fetch", "emit_finding", "http_fetch"]
    assert len(records) == run.api.calls + 1
    last = records[-1]
    assert last["action"]["tool"] == STOPPED_TOOL
    assert last["outcome"] == last["result"] == "cost_cap"
    assert last["observation_summary"].startswith("cost cap of this run reached: ")
    assert last["tokens"] == {"prompt": 0, "completion": 0}
    assert not any(r["outcome"] == "cost_cap" for r in records[:-1])
    # the refused mutating POST reached the human-review ledger, and nothing was sent for it
    (escalation,) = run.lines("escalations.jsonl")
    assert "delete" not in json.dumps(escalation) and escalation["subject"]["origin"] == HOST
    assert not any("delete" in url for url in run.served)
    # stdout: every step, the cost, the reason; the escalations line stays the last one
    text = out.splitlines()
    assert [ln for ln in text if ln.startswith("  step ")] == [
        f"  step {n}: {r['action']['tool']}" for n, r in enumerate(records, 1)]
    cost, stop, escalated = text[-3:]
    spent = -(-run.api.billed // 10**8)          # 4 decimals, rounded up
    assert cost == f"model cost: 0.{int(spent):04d} USD, {run.api.calls} call(s), 0 estimated"
    assert stop.startswith("stopped: cost cap of this run reached: ")
    assert "of 0.4000 USD spent, the next model call may cost up to 0." in stop
    assert escalated.startswith("escalations: 1 recorded")
    assert "Traceback" not in out + err and "error" not in err


def test_i785_a_cap_below_one_call_sends_nothing_to_the_model(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    run = command(reporting, handler=reflecting)
    assert run.hunt("--goal", "g", "--max-cost", "0.05") == 20
    out, err = capsys.readouterr()
    assert run.api.calls == 0 and run.served == []
    (record,) = run.lines("trajectories.jsonl")
    assert (record["action"]["tool"], record["outcome"]) == (STOPPED_TOOL, "cost_cap")
    assert "model cost: 0.0000 USD, 0 call(s), 0 estimated" in out.splitlines()
    need = re.search(r"may cost up to (0\.\d{4})", out)
    assert need is not None and 0.18 < float(need[1]) < 0.53      # the sum that is needed
    assert "Traceback" not in out + err and "error" not in err
    # ... and that sum is the right one: a cap a little above lets ONE call through
    again = command(reporting, usage(write=20_000, output=2000), reflecting)
    assert again.hunt("--goal", "g", "--max-cost", f"{float(need[1]) + 0.005:.4f}") == 20
    assert again.api.calls == 1


def test_i785_only_the_billers_own_counter_lowers_the_bound(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    """Between the byte bound and the counted one, a cap admits a call on an exact count only:
    an approximate counter (``tokenizer: approx``) guarantees nothing."""
    for tokenizer, calls in (("anthropic", 1), ("approx", 0)):
        run = command(finishing_free, handler=reflecting)
        text, n = re.subn(r"(?m)^tokenizer: \w+", f"tokenizer: {tokenizer}",
                          run.card.read_text(encoding="utf-8"))
        assert n == 1
        run.card.write_text(text, encoding="utf-8")
        if tokenizer == "approx":
            run.monkeypatch.setattr(cli, "make_counter", make_counter)
        assert run.hunt("--goal", "g", "--max-cost", "0.30") == (0 if calls else 20)
        assert run.api.calls == calls
        need = re.search(r"may cost up to (0\.\d{4})", capsys.readouterr().out)
        assert (need is None) == bool(calls) and (need is None or float(need[1]) > 0.30)


# === I786 the verticals path ==================================================================

def _state(goal: str) -> dict[str, Any]:
    out, _ = json.JSONDecoder().raw_decode(goal[goal.index("{", goal.index("STATE SLICE:")):])
    assert isinstance(out, dict)
    return out


def probing(seen: list[str], goal: str) -> tuple[str, dict[str, Any]]:
    """Probe once, then keep asking for other things (never ``final``)."""
    state = _state(goal)
    if not seen:
        return f"{state['family']}_probe", {
            k: state.get(k) for k in ("url", "param", "method", "identity", "extra_params")}
    return "http_probe", {"url": f"{TARGET}/again"}


def finishing(seen: list[str], goal: str) -> tuple[str, dict[str, Any]]:
    return probing(seen, goal) if not seen else ("final", {"summary": "done"})


def lost(seen: list[str], goal: str) -> tuple[str, dict[str, Any]]:
    """Never finds the tool of the first vertical; does its job in the second."""
    if _state(goal)["family"] == "cmdi":
        return "no_such_tool", {"n": len(seen)}
    return finishing(seen, goal)


def vulnerable(req: httpx.Request) -> httpx.Response:
    """/ping executes ``host``, /hello evaluates ``name``, /search reflects ``q`` raw."""
    html = {"content-type": "text/html"}
    if req.url.path == "/ping":
        value = req.url.params.get("host", "")
        return httpx.Response(200, text="PING\n" + "\n".join(compute_markers(value) or [value]))
    if req.url.path == "/hello":
        value = req.url.params.get("name", "")
        shown = "9801547" if "1337*7331" in value else value
        return httpx.Response(200, text=f"<p>Hello {shown}</p>", headers=html)
    if req.url.path == "/search":
        return httpx.Response(200, text=f"<p>{req.url.params.get('q', '')}</p>", headers=html)
    return httpx.Response(200, text="<p>other</p>", headers=html)


@pytest.fixture
def verticals(command: Callable[..., Command]) -> Callable[[Brain, dict[str, Any]], Command]:
    """cmdi then ssti driven by the model, and one xss lead for the deterministic pass."""
    def build(brain: Brain, declared: dict[str, Any]) -> Command:
        run = command(brain, declared, vulnerable)
        run.write("accounts.json", {
            "cmdi": {"points": [{"endpoint": "/ping", "param": "host", "method": "GET"}]},
            "ssti": {"points": [{"endpoint": "/hello", "param": "name", "method": "GET"}]}})
        run.write("leads.json", {"schema": "bughunter/leads@1", "leads": [
            {"target": {"host": HOST, "path": "/search", "param": "q"}, "vuln_class": "xss",
             "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
             "endpoint_ids": []}]})
        return run

    return build


def _tested(run: Command) -> dict[str, list[str]]:
    return {e.path: list(e.tested_for) for e in Memory(run.tdir).endpoints()}


def _titles(run: Command) -> set[str]:
    return {f.title for f in Memory(run.tdir).findings()}


CMDI, SSTI = ("Command injection on /ping [host]",
              "Server-side template injection on /hello [name]")


def test_i786_a_cap_keeps_the_finding_of_an_answered_probe(
        verticals: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    run = verticals(probing, usage(write=20_000, output=5000))          # $0.20 a call
    assert run.hunt("--max-cost", "0.50") == 20
    out, err = capsys.readouterr()
    assert run.api.calls == 1 and run.api.billed == Fraction("0.2") * USD
    # the probe answered before the cap: hypothesis and finding are persisted
    titles = _titles(run)
    assert CMDI in titles and SSTI not in titles
    assert [h.family for h in Memory(run.tdir).hypotheses()].count("cmdi") == 1
    # the second vertical: one logged step, no call, its endpoint is left for the next run
    records = run.lines("trajectories.jsonl")
    assert [(r["action"]["tool"], r["outcome"]) for r in records] == [
        ("cmdi_probe", "observed"), (STOPPED_TOOL, "cost_cap"), (STOPPED_TOOL, "cost_cap")]
    tested = _tested(run)
    assert tested["/ping"] == ["cmdi"] and tested["/hello"] == []
    assert not any("/hello" in url for url in run.served)
    # the deterministic pass ran all the same, and found its own bug
    assert any("/search" in url for url in run.served)
    assert any("/search" in t for t in titles)
    text = out.splitlines()
    at = [next(i for i, ln in enumerate(text) if ln.startswith(prefix)) for prefix in (
        "draft findings:", "model cost: 0.2000 USD, 1 call(s), 0 estimated", "stopped: ",
        "next: ")]
    assert at == sorted(at)
    assert "Traceback" not in out + err and "error" not in err
    # the next run takes the untested point back
    run.api.brain = finishing
    assert run.hunt() == 0
    assert SSTI in _titles(run) and _tested(run)["/hello"] == ["ssti"]


def test_i786_an_early_stop_lets_the_next_vertical_run(
        verticals: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    run = verticals(lost, usage(10, 4000, output=10))
    assert run.hunt("--stall-calls", "2", "--max-cost", "5") == 0
    out = capsys.readouterr().out
    records = run.lines("trajectories.jsonl")
    assert [r["outcome"] for r in records] == [
        "unknown_tool", "unknown_tool", "early_stop", "observed", "done"]
    assert "2 tool call(s) >= 2" in records[2]["observation_summary"]
    assert SSTI in _titles(run) and _tested(run)["/ping"] == []
    stops = [ln for ln in out.splitlines() if ln.startswith("early stop: ")]
    assert stops == ["early stop: hunter/cmdi /ping: no progress since the last new observation: "
                     "2 tool call(s) >= 2"]
    assert "stopped: " not in out


# === I787 the exact price of an Anthropic call ================================================

@pytest.mark.parametrize(("name", "micro_usd"), [
    # 2095 input + 2051 read + 1500 written (5 min) + 551 written (1 h) + 503 output
    ("opus", "30758.2"),     # 8380 + 410.2 + 7500 + 4408 + 10060
    ("sonnet", "15379.1"),   # 4190 + 205.1 + 3750 + 2204 + 5030
    ("haiku", "779.21"),     # 209.5 + 20.51 + 187.5 + 110.2 + 251.5
])
def test_i787_each_counter_at_its_own_price(name: str, micro_usd: str) -> None:
    card, picos = shipped(name), int(Fraction(micro_usd) * 10**6)
    declared = usage(2095, 2051, 1500, 551, 503)
    assert settle(card, declared, reserve=10 * USD) == (picos, False)
    assert bill(name, 2095, 2051, 1500, 551, 503) == picos        # the oracle agrees
    assert settle(card, {**declared, "inference_geo": "us"}) == (picos * 11 // 10, False)
    for geo in (None, "not_available"):
        assert settle(card, {**declared, "inference_geo": geo}) == (picos, False)


@pytest.mark.parametrize(("declared", "micro_usd"), [
    (usage(1000), "4000"), (usage(read=1000), "200"), (usage(write=1000), "5000"),
    (usage(hour=1000), "8000"), (usage(1, output=1000), "20004")])
def test_i787_one_counter_at_a_time(declared: dict[str, Any], micro_usd: str) -> None:
    assert settle(shipped("opus"), declared, reserve=10 * USD) == (int(micro_usd) * 10**6, False)


def test_i787_null_is_zero_and_thinking_is_not_billed_twice() -> None:
    opus = shipped("opus")
    nulls = {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": None,
             "cache_creation_input_tokens": None, "cache_creation": None}
    assert settle(opus, nulls, reserve=USD) == (140 * 10**6, False)                  # 40 + 100
    thinking = usage(5, output=50, output_tokens_details={"thinking_tokens": 45})
    assert settle(opus, thinking, reserve=USD) == (1020 * 10**6, False)              # 20 + 1000


@pytest.mark.parametrize(("plain", "read", "picos"), [
    (1000, 99_000, 1_095_000_000),      # 100 000 tokens: 100 + 990 + 5 micro-USD
    (1001, 99_000, 5_475_500_000)])     # one more: (100.1 + 990 + 5) x 5
def test_i787_haiku_prices_a_long_prompt_five_times(plain: int, read: int, picos: int) -> None:
    assert settle(shipped("haiku"), usage(plain, read, output=10), reserve=USD) == (picos, False)
    assert bill("haiku", plain, read, output=10) == picos


def test_i787_tokens_of_the_total_alone_are_billed_at_the_dearest_price() -> None:
    opus = shipped("opus")
    # 10 input + 5 output + 100 more that only the total tells: 40 + 100 + 100 x 20 micro-USD
    for declared in (usage(10, output=5, total_tokens=115),
                     {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 115}):
        assert settle(opus, declared) == (2140 * 10**6, False)
    # an output cheaper than a 1-hour write: the dearest is the write, 8 (40 + 5 + 800)
    cheap = dataclasses.replace(opus, tariff=dataclasses.replace(_tariff("opus"),
                                                                 output_micro=1_000_000))
    assert settle(cheap, usage(10, output=5, total_tokens=115)) == (845 * 10**6, False)


@pytest.mark.parametrize(("more", "picos"), [
    (50, 1_119_500_000),       # 99 950 + 50 tokens: 100 + 989.5 + 5 + 50 x 0.5 micro-USD
    (51, 5_600_000_000)])      # one more: (100 + 989.5 + 5 + 51 x 0.5) x 5
def test_i787_tokens_of_the_total_alone_count_for_a_long_prompt(more: int, picos: int) -> None:
    declared = usage(1000, 98_950, output=10, total_tokens=99_960 + more)
    assert settle(shipped("haiku"), declared) == (picos, False)


# === I788 in doubt, the dearer ================================================================

def _without(declared: dict[str, Any], key: str) -> dict[str, Any]:
    return {k: v for k, v in declared.items() if k != key}


@pytest.mark.parametrize("breakdown", ["absent", "null", "empty"])
def test_i788_an_unstated_lifetime_is_billed_at_the_hour_price(breakdown: str) -> None:
    declared = usage(10, 0, 1000, output=5)
    declared = (_without(declared, "cache_creation") if breakdown == "absent"
                else {**declared, "cache_creation": None if breakdown == "null" else {}})
    # 40 + 1000 x 8 + 100 micro-USD; stated, hence not « estimated »
    assert settle(shipped("opus"), declared, reserve=USD) == (8140 * 10**6, False)


@pytest.mark.parametrize("key", ["cache_read_input_tokens", "cache_creation_input_tokens"])
def test_i788_a_missing_cache_counter_is_a_doubt_null_is_zero(key: str) -> None:
    """Review N1: the API always reports both counters, so an absent one hides something."""
    declared = {**usage(10, output=5), "cache_creation": None}
    assert settle(shipped("opus"), {**declared, key: None}, reserve=USD) == (140 * 10**6, False)
    assert settle(shipped("opus"), _without(declared, key), reserve=USD) == (USD, True)
    assert settle(shipped("opus"), _without(declared, key)) == (140 * 10**6, True)


def test_i788_a_breakdown_above_the_flat_counter_is_billed_at_the_breakdown() -> None:
    """100 written says the counter, 100 + 100 its breakdown: 40 + 200 x 8 + 100 micro-USD."""
    declared = {**usage(10, write=100, output=5), **_detail(100, 100)}
    assert settle(shipped("opus"), declared) == (1740 * 10**6, True)


def _detail(short: object, hour: object) -> dict[str, Any]:
    return {"cache_creation": {"ephemeral_5m_input_tokens": short,
                               "ephemeral_1h_input_tokens": hour}}


DOUBTFUL: list[dict[str, Any]] = [
    _detail(99, 0), _detail(60, 41), _detail(101, 0), _detail(None, None), _detail("100", 0),
    _detail(100, -1), {"cache_creation": 7}, {"cache_creation": [100]},
    {"cache_creation": "5m"}, {"cache_creation": {"": 0}},
    *({key: bad} for key in ("cache_read_input_tokens", "cache_creation_input_tokens",
                             "input_tokens", "output_tokens")
      for bad in (-1, 2.5, "12", True, [3])),
    {"input_tokens": None}, {"output_tokens": None}, {"speed": "fast"}, {"speed": 1},
    {"iterations": [{"input_tokens": 9000, "output_tokens": 1}]},
    {"extra_input_tokens": 9000}, {"extra_output_tokens": 9000},
    {"prompt_tokens": None}, {"completion_tokens": 5},
    {"input_tokens": 0, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
     "cache_creation": None},
]


@pytest.mark.parametrize("change", DOUBTFUL, ids=lambda c: json.dumps(c)[:60])
def test_i788_a_doubtful_usage_is_at_least_the_reservation(change: dict[str, Any]) -> None:
    declared = {**usage(10, 20, 100, output=5), **change}
    amount, estimated = settle(shipped("opus"), declared, reserve=USD)
    assert estimated is True and amount >= USD
    # and never below what IS declared, when that is more than the reservation
    whole = {k: v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0
             for k, v in declared.items()}
    if "prompt_tokens" not in change and "completion_tokens" not in change and all(
            declared[k] == whole[k] for k in ("input_tokens", "output_tokens")):
        floor = bill("opus", whole["input_tokens"], whole["cache_read_input_tokens"],
                     whole["cache_creation_input_tokens"], output=whole["output_tokens"])
        assert settle(shipped("opus"), declared)[0] >= floor


@pytest.mark.parametrize(("declared", "tokens"), [
    (usage(1, 2, 3, 4, 5), (10, 5)),
    ({"input_tokens": 7, "output_tokens": 0, "cache_read_input_tokens": None,
      "cache_creation_input_tokens": None}, (7, 0)),
    ({"input_tokens": 7, "output_tokens": 0}, None),
    ({**usage(1, 2, 3, output=5), **_detail(2, 0)}, None), (usage(1, -2, output=5), None),
    (usage(output=5), None), ({"input_tokens": 7}, None), ({"input_tokens": "7"}, None),
    ({"prompt_tokens": 9, "completion_tokens": 1, "input_tokens": 7, "output_tokens": 3}, (9, 1)),
    ({"prompt_tokens": None, "input_tokens": 7, "output_tokens": 3}, None)])
def test_i788_the_token_budget_believes_coherent_counters_only(
        declared: dict[str, Any], tokens: tuple[int, int] | None) -> None:
    assert reported_usage(answer(declared)) == tokens


def test_i788_a_region_without_a_multiplier_is_doubtful() -> None:
    card = dataclasses.replace(shipped("opus"), tariff=dataclasses.replace(
        _tariff("opus"), region_micro=1_000_000))
    assert settle(card, usage(10, output=5, inference_geo="us"), reserve=USD) == (USD, True)
    assert settle(card, usage(10, output=5), reserve=USD) == (140 * 10**6, False)


def test_i788_never_below_the_true_bill_on_random_usages() -> None:
    """Draw a TRUE call, let the declaration lose or garble something, settle it with the bound
    of the call as its reservation: the amount is never below the oracle's bill."""
    rng = random.Random(788)
    exact = garbled = 0
    for _ in range(4000):
        name = rng.choice(list(LIST))
        card = shipped(name)
        req = request("x" * rng.choice([50, 5_000, 130_000]), tools=rng.random() < 0.5)
        left = prompt_bytes(card, req)
        read = rng.randint(0, left)
        write = rng.randint(0, left - read)
        plain = rng.randint(0, left - read - write) + 1
        output, us = rng.randint(0, req.max_tokens), rng.random() < 0.3
        truth = bill(name, plain, read, write, output=output, us=us)
        declared = usage(plain, read, write, output=output,
                         inference_geo="us" if us else "global")
        loss = rng.choice(["none", "none", "lifetime", "null", "mismatch", "negative", "text",
                           "float", "missing"])
        if loss == "lifetime":
            del declared["cache_creation"]
        elif loss == "null":
            declared["cache_creation"] = None
        elif loss == "mismatch":
            declared["cache_creation"]["ephemeral_5m_input_tokens"] = write + rng.choice([-1, 1])
        elif loss != "none":
            # (a cache counter that is ``null`` is the provider's claim of 0, L1: not drawn)
            key = rng.choice(["input_tokens", "output_tokens", "cache_read_input_tokens",
                              "cache_creation_input_tokens"])
            if loss == "missing":
                del declared[key]
            else:
                declared[key] = {"negative": -1, "text": str(declared[key]),
                                 "float": declared[key] + 0.5}[loss]
        amount, estimated = settle(card, declared, reserve=call_bound(card, req),
                                   size=prompt_bytes(card, req))
        if loss in ("negative", "text", "float", "missing", "mismatch"):
            assert estimated, (name, loss, declared)
        assert amount >= truth, (name, loss, declared)
        if loss == "none" and not estimated:
            assert amount == truth
            exact += 1
        garbled += estimated
    assert exact > 500 and garbled > 500


def test_i788_no_json_makes_it_raise() -> None:
    rng = random.Random(7880)
    keys = ["input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation", "speed",
            "cache_creation_input_tokens", "ephemeral_5m_input_tokens", "inference_geo",
            "ephemeral_1h_input_tokens", "prompt_tokens", "total_tokens", "", "x"]

    def junk(depth: int) -> Any:
        kind = rng.randint(0, 8 if depth else 5)
        if kind >= 6:
            return {rng.choice(keys): junk(depth - 1) for _ in range(rng.randint(0, 7))}
        return [None, True, rng.randint(-5, 10**10), 1.5, "7", [1, {"a": 2}]][kind]

    for _ in range(5000):
        declared = junk(3)
        amount, _ = settle(shipped("haiku"), declared, reserve=12345)
        assert amount >= 0
        reported_usage(answer(declared))
        if isinstance(declared, dict):
            split_usage(declared)


# === I789 the cards ===========================================================================

def _tariff(name: str) -> Tariff:
    tariff = shipped(name).tariff
    assert tariff is not None
    return tariff


@pytest.mark.parametrize("name", list(LIST))
def test_i789_the_shipped_cards_carry_the_published_prices(name: str) -> None:
    tariff = _tariff(name)
    micro = [int(Fraction(p) * 10**6) for p in LIST[name]]
    assert [tariff.input_micro, *tariff.cache_prices, tariff.output_micro] == micro
    assert [tariff.cache_read_micro, tariff.cache_write_micro,
            tariff.cache_write_1h_micro] == micro[1:4]            # declared, not a fallback
    assert tariff.region_micro == 1_100_000 and tariff.currency == "USD"
    assert (tariff.long_prompt_tokens, tariff.long_prompt_factor) == (
        (100_000, 5) if name == "haiku" else (None, 1))
    copies = [(d / f"claude-{name}.yaml").read_bytes() for d in (REPO / "models", MODELS)]
    assert copies[0] == copies[1]
    assert b"not modelled" not in copies[0] and b"2026-12-19" in copies[0]


def _with(tmp_path: Path, extra: str, *, price: str = "4.00") -> ModelCard:
    return load_model_card(card_file(tmp_path, (
        f'tariff:\n  currency: USD\n  input_per_mtok: "{price}"\n  output_per_mtok: "20.00"\n'
        f"{extra}")))


def test_i789_an_undeclared_price_is_never_a_discount(tmp_path: Path) -> None:
    def prices(extra: str, price: str = "4.00") -> tuple[int, int, int]:
        tariff = _with(tmp_path, extra, price=price).tariff
        assert tariff is not None
        assert (tariff.region_micro, tariff.long_prompt_tokens) == (1_000_000, None)
        return tariff.cache_prices

    assert prices("") == (4_000_000, 5_000_000, 8_000_000)
    assert prices("", "0.000001") == (1, 2, 2)                    # 1.25 rounds UP
    assert prices('  cache_read_per_mtok: "0"\n') == (0, 5_000_000, 8_000_000)
    assert prices('  cache_write_per_mtok: "9"\n') == (4_000_000, 9_000_000, 9_000_000)
    assert prices('  cache_write_1h_per_mtok: "6"\n') == (4_000_000, 5_000_000, 6_000_000)


SECRET = "73519"


@pytest.mark.parametrize(("extra", "key"), [
    (f"  long_prompt_over_tokens: {SECRET}\n", "long_prompt_multiplier"),
    (f"  long_prompt_multiplier: {SECRET}\n", "long_prompt_over_tokens"),
    *((f"  long_prompt_over_tokens: {bad}\n  long_prompt_multiplier: 5\n",
       "long_prompt_over_tokens") for bad in (0, "true", f'"{SECRET}"', f"-{SECRET}", "1.5", "")),
    *((f"  long_prompt_over_tokens: 5\n  long_prompt_multiplier: {bad}\n",
       "long_prompt_multiplier") for bad in (0, "false", f'"{SECRET}"', f"{SECRET}.0", "null")),
    ('  region_multiplier: "0.999999"\n', "region_multiplier"),
    ('  region_multiplier: "0"\n', "region_multiplier"),
    *((f"  {key}: {bad}\n", key) for key in (
        "cache_read_per_mtok", "cache_write_per_mtok", "cache_write_1h_per_mtok",
        "region_multiplier") for bad in (f"{SECRET}.5", f'"-{SECRET}"', "null", "true")),
    (f'  cache_hit_per_mtok: "{SECRET}"\n', "cache_hit_per_mtok"),
])
def test_i789_a_bad_key_is_named_and_its_value_never_shown(
        tmp_path: Path, extra: str, key: str) -> None:
    with pytest.raises(ModelCardError) as caught:
        _with(tmp_path, extra)
    assert key in str(caught.value) and SECRET not in str(caught.value)


def test_i789_a_duplicate_price_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ModelCardError):
        _with(tmp_path, '  cache_read_per_mtok: "1"\n  cache_read_per_mtok: "2"\n')


# === I790 the bound of one call ===============================================================

def test_i790_the_bound_covers_every_usage_within_it() -> None:
    rng = random.Random(790)
    for _ in range(3000):
        name = rng.choice(list(LIST))
        card = shipped(name)
        req = request("é<" * rng.choice([1, 400, 20_000, 60_000]), messages=rng.randint(1, 3),
                      tools=rng.random() < 0.5, max_tokens=rng.choice([1, 8192, 20_000]))
        size = len(json.dumps([{"role": m.role, "content": m.content} for m in req.messages],
                              ensure_ascii=False, separators=(",", ":")).encode())
        read = rng.choice([0, rng.randint(0, size)])
        plain = rng.choice([0, rng.randint(0, size - read)])
        worst = bill(name, plain, read, size - read - plain, output=req.max_tokens, us=True)
        bound = call_bound(card, req)
        assert worst <= bound
        for counted in (0, size // 4, size, 10 * size):
            assert call_bound(card, req, counted) <= bound          # only ever lowers it
        assert call_bound(card, req, 10 * size) == bound


def test_i790_every_part_is_in_the_bound() -> None:
    """By hand, on Opus: 100 counted tokens, the tool schema, the framing, 8192 output."""
    card = shipped("opus")
    tools = len(json.dumps(TOOLS, ensure_ascii=True, indent=4))
    for req, extra in ((request(tools=False), 0), (request(), tools)):
        prompt = 100 + extra + 1024 + 16
        assert call_bound(card, dataclasses.replace(req, messages=[ChatMessage(
            "user", "x" * 500)]), 100) == (prompt * 5 + 8192 * 20) * 1_100_000
    # the 24 h reservation: 64 000 tokens written + the full output, in the US
    assert reserve_cost(card) == (64_000 * 5 + 8192 * 20) * 1_100_000 == 532_224_000_000
    assert call_reserve(card, request(tools=False)) == (
        (64_000 + 1024 + 16) * 5 + 8192 * 20) * 1_100_000
    for bad in (-1, True, 2.5):
        with pytest.raises(ValueError):
            call_bound(card, request(), bad)  # type: ignore[arg-type]


def test_i790_a_card_without_cache_keys_keeps_its_f0e7a4a_amounts(
        monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_module(monkeypatch, "src/bughunter/llm/cost.py")
    for req in (request(), request("é" * 90_000, messages=2), request(tools=False, max_tokens=1)):
        assert call_reserve(PLAIN, req) == base.call_reserve(PLAIN, req)
    assert reserve_cost(PLAIN) == base.reserve_cost(PLAIN)
    for declared in ({"prompt_tokens": 100, "completion_tokens": 5},
                     {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 120},
                     {"prompt_tokens": 100, "completion_tokens": 5,
                      "prompt_tokens_details": {"cached_tokens": 90}},
                     {"prompt_tokens": 9, "completion_tokens": 5, "input_tokens": 100},
                     {"completion_tokens": 5}, {}, None, 3):
        assert settle(PLAIN, declared, reserve=777) == base.settled_cost(
            PLAIN.tariff, reserve=777, prompt_bytes=0, result=answer(declared)), declared


class _Count:
    def __init__(self, value: int | Exception) -> None:
        self.value, self.calls = value, 0

    def __call__(self, messages: list[ChatMessage]) -> int:
        self.calls += 1
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def test_i790_the_exact_counter_is_asked_only_when_the_byte_bound_does_not_fit(
        tmp_path: Path) -> None:
    card, req = shipped("opus"), request("x" * 40_000)
    by_bytes, exact = call_bound(card, req), call_bound(card, req, 10_000)
    assert exact < by_bytes

    def attempt(cap: int, count: _Count) -> tuple[bool, RunCost]:
        provider = HaltingProvider(Scripted([answer(usage(10, output=5))]), halts(tmp_path),
                                   card=card)
        run = RunCost(currency="USD", cap=cap)
        provider.count_run(run, count)
        try:
            provider.complete(req)
        except RunCostReached:
            return False, run
        return True, run

    count = _Count(10_000)
    assert attempt(by_bytes, count)[0] is True and count.calls == 0
    assert attempt(exact, count)[0] is True and count.calls == 1
    sent, run = attempt(exact - 1, count)
    assert sent is False and count.calls == 2 and run.refused == exact
    for broken in (TokenizerUnavailable("down"), ValueError("?")):
        count = _Count(broken)
        sent, run = attempt(by_bytes - 1, count)
        assert sent is False and count.calls == 1 and run.refused == by_bytes
    for nonsense in (-5, 10**9):      # an unusable or a larger count never replaces the bytes
        sent, run = attempt(by_bytes - 1, _Count(nonsense))
        assert sent is False and run.refused == by_bytes


# === I791 the run budget and the 24 h budget ==================================================

def _meters(tmp_path: Path, cap: int = 100 * USD) -> tuple[HaltSource, CostMeter, TokenMeter]:
    root = tmp_path / "state" / ".runner"
    cost = CostMeter(root / "cost.json", cap=cap, currency="USD")
    tokens = TokenMeter(root / "meter.json", max_tokens=10**9, max_calls=10**6)
    return halts(tmp_path, cost=cost, meter=tokens), cost, tokens


def test_i791_both_budgets_book_the_same_amount(tmp_path: Path) -> None:
    source, cost, tokens = _meters(tmp_path)
    card = shipped("opus")
    script = [usage(2095, 2051, 1500, 551, 503), usage(3, 40_000, 200, output=900)]
    provider = HaltingProvider(Scripted([answer(u) for u in script]), source, card=card)
    run = RunCost(currency="USD", cap=10 * USD)
    provider.count_run(run)
    for _ in script:
        provider.complete(request())
    expected = 30_758_200_000 + (12 + 8000 + 1000 + 18_000) * 10**6
    assert run.spent == expected and (run.calls, run.estimated_calls) == (2, 0)
    seen = cost.usage()
    assert (seen.used, seen.reserved, seen.calls, seen.estimated_calls) == (expected, 0, 2, 0)
    # the token budget counts real tokens, cached ones included, not the 72 192 of a reserve
    assert tokens.usage().tokens == (2095 + 2051 + 1500 + 551 + 503) + (3 + 40_000 + 200 + 900)
    assert tokens.usage().estimated_calls == 0


def test_i791_the_run_refuses_before_the_24_h_budget_is_touched(tmp_path: Path) -> None:
    source, cost, tokens = _meters(tmp_path)
    inner = Scripted([answer(usage(10, output=5))])
    provider = HaltingProvider(inner, source, card=shipped("opus"))
    provider.count_run(RunCost(currency="USD", cap=1000))
    with pytest.raises(RunCostReached):
        provider.complete(request())
    assert inner.requests == [] and not cost.path.parent.exists() and not tokens.path.exists()
    HaltingProvider(inner, source, card=shipped("opus")).complete(request())
    before = (cost.path.read_bytes(), tokens.path.read_bytes())
    with pytest.raises(RunCostReached):
        provider.complete(request())
    assert (cost.path.read_bytes(), tokens.path.read_bytes()) == before


def test_i791_the_halts_come_before_the_run(tmp_path: Path) -> None:
    source = halts(tmp_path)
    (tmp_path / "KILL").write_text("", encoding="utf-8")
    run = RunCost(currency="USD", cap=1)
    provider = HaltingProvider(Scripted([]), source, card=shipped("opus"))
    provider.count_run(run)
    with pytest.raises(Halt):
        provider.complete(request())
    assert run.refused is None and run.calls == 0


def test_i791_without_count_run_nothing_is_counted(
        tmp_path: Path, command: Callable[..., Command]) -> None:
    provider = HaltingProvider(Scripted([answer(None)]), halts(tmp_path), card=shipped("opus"))
    provider.complete(request())
    assert provider.run is None
    run = command(finishing_free)                       # an attended command writes no budget
    assert run.hunt("--goal", "g", "--max-cost", "5") == 0
    assert run.api.calls == 1
    assert not list(tmp_path.rglob(".runner")) and not list(tmp_path.rglob("cost.json"))


def finishing_free(_seen: list[str], _goal: str) -> tuple[str, dict[str, Any]]:
    return "final", {"summary": "done"}


# === I792 a call that fails ===================================================================

@pytest.mark.parametrize("item", [
    RuntimeError("x"), httpx.ReadTimeout("x"), KeyboardInterrupt(), SystemExit(3),
    Halt("KILL_SWITCH", "x"), answer(None), answer({}), answer("no"), answer([]),
    answer(usage(2 * 10**9, output=5)), answer(usage(5, output=10**9 + 1)),
    dataclasses.replace(answer(None), raw={})], ids=lambda i: repr(i)[:48])
def test_i792_a_failed_call_is_booked_at_its_bound(
        tmp_path: Path, item: CompletionResult | BaseException) -> None:
    card, req = shipped("opus"), request("x" * 3000)
    provider = HaltingProvider(Scripted([item]), halts(tmp_path), card=card)
    run = RunCost(currency="USD", cap=10 * USD)
    provider.count_run(run)
    if isinstance(item, BaseException):
        with pytest.raises(type(item)) as caught:
            provider.complete(req)
        assert caught.value is item                         # the very same exception
    else:
        assert provider.complete(req) is item
    assert run.spent == call_bound(card, req) < PICO_BOUND
    assert (run.calls, run.estimated_calls) == (1, 1)


# === I793 a long cached run ===================================================================

WORDS = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "iota", "kappa",
         "lambda", "mu", "nu", "xi", "omicron", "pi", "rho", "sigma", "tau", "upsilon"]


class PricedServer(CacheServer):
    """The modelled cache of PC1, which also states the lifetime of its writes (as the real API
    does) and adds up what Anthropic charges."""

    real = Fraction(0)

    def _usage(self, body: dict[str, Any]) -> dict[str, Any]:  # type: ignore[override]
        out: dict[str, Any] = super()._usage(body)
        # one character is one token here, so a short run already weighs as a real one
        out["output_tokens"] = 400
        write = out["cache_creation_input_tokens"]
        out["cache_creation"] = {"ephemeral_5m_input_tokens": write,
                                 "ephemeral_1h_input_tokens": 0}
        self.real += bill("opus", out["input_tokens"], out["cache_read_input_tokens"], write,
                          output=400)
        assert len(_rendered(body)) >= 2
        return out


def _cached_run(root: Path, cap: int | None, seen: list[tuple[CompletionRequest, Any]],
                ) -> tuple[PricedServer, RunControl, list[StepResult]]:
    card = dataclasses.replace(shipped("opus"), tokenizer="approx", api_key_env=None)
    server = PricedServer([[{"type": "tool_use", "id": "t", "name": "http_fetch",
                             "input": {"url": f"https://example.com/{w}"}}] for w in WORDS])
    inner = AnthropicProvider(card, client=httpx.Client(transport=httpx.MockTransport(server)))

    class Recording:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            result = inner.complete(req)
            seen.append((req, result))
            return result

    halting = HaltingProvider(Recording(), halts(root), card=card)
    control = RunControl.for_card(card)
    control.cost = RunCost(currency="USD", cap=cap)
    halting.count_run(control.cost)
    page = Page("http_fetch", lambda n, _a: observed(f"{WORDS[n - 1]} page " + "lorem " * 300))
    steps, _ = _loop(root, card, halting, {"http_fetch": page}, control=control,
                     agents_md="RULES " * 800, skill_md="SKILL " * 800)
    return server, control, steps


def test_i793_the_run_costs_what_the_server_charges(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[CompletionRequest, Any]] = []
    server, control, steps = _cached_run(tmp_path / "a", None, seen)
    assert control.cost is not None and len(steps) == len(seen) == 20
    assert control.cost.spent == server.real and control.cost.estimated_calls == 0
    assert sum(u["cache_read_input_tokens"] for u in server.reported) > 100_000
    # f0e7a4a booked more than ten times as much, and would have stopped the run
    base = _base_module(monkeypatch, "src/bughunter/llm/cost.py")
    card = dataclasses.replace(shipped("opus"), tokenizer="approx")
    booked = sum(base.settled_cost(
        card.tariff, reserve=base.call_reserve(card, req), result=result,
        prompt_bytes=base.prompt_bytes(card, req))[0] for req, result in seen)
    assert booked > 10 * server.real
    # a cap of that total plus ONE worst call lets the twenty steps finish
    worst = max(call_bound(card, req) for req, _ in seen)
    cap = int(server.real) + worst
    assert cap < booked
    again, capped, steps = _cached_run(tmp_path / "b", cap, [])
    assert len(steps) == 20 and all(s.outcome == "observed" for s in steps)
    assert not capped.capped and again.real == server.real <= cap


# === I794 an early stop =======================================================================

def _error_page(n: int, args: dict[str, Any]) -> ToolResult:
    return observed(
        f"evidence_ref: raw/http_fetch/{1700 + n}_8f{n}.http\nGET {args['url']} -> 404\n"
        f"Cannot GET {args['url'].split('.test', 1)[1]} at 12:0{n}:07, request id 9f{n}c-ab, "
        f"trace abcdefghijklmnopqrstuvwxyz{'abcdefghij'[n % 10]}", status=404)


def _wander(n: int) -> tuple[str, dict[str, Any]]:
    return "http_fetch", {"url": f"https://example.test/dir-{WORDS[n % 20]}/x?tab={WORDS[-n]}"}


REFUSAL = "emit_finding: REFUSED — the baseline carries the marker too"
NOTHING_NEW: dict[str, tuple[Callable[[int], tuple[str, dict[str, Any]]], str, Any, int]] = {
    # name -> (what the model does, tool, the answers, how many of them are new)
    "one error page": (_wander, "http_fetch", _error_page, 1),
    "one refusal": (lambda n: ("emit_finding", {"signal": {"kind": "k", "marker": WORDS[n]}}),
                    "emit_finding", lambda n, _a: observed(REFUSAL, "emit_finding"), 1),
    "scope refused": (_wander, "http_fetch", "denied", 0),
    "tool errors": (_wander, "http_fetch", lambda n, _a: ValueError(WORDS[n]), 0),
    "unknown tool": (lambda n: ("nope", {"n": WORDS[n]}), "http_fetch", _error_page, 0),
}


def _scope_denied(n: int, args: dict[str, Any]) -> BaseException:
    from bughunter.security import Decision
    from bughunter.tools import ScopeViolation
    return ScopeViolation(Decision(False, "OUT_OF_SCOPE", WORDS[n]))  # type: ignore[arg-type]


@pytest.mark.parametrize("threshold", ["calls", "cost", "seconds"])
@pytest.mark.parametrize("case", list(NOTHING_NEW))
def test_i794_a_track_that_learns_nothing_stops_at_the_exact_threshold(
        tmp_path: Path, case: str, threshold: str) -> None:
    act, name, reply, new = NOTHING_NEW[case]
    clock = Clock()

    def tick() -> None:
        clock.now += 10

    class Ticking(Acting):
        def complete(self, req: CompletionRequest) -> CompletionResult:
            tick()
            return super().complete(req)

    tool = Page(name, _scope_denied if reply == "denied" else reply)
    each = int(bill("opus", 10, 1000, 100, output=10))          # the price of Acting's calls
    limits = {"calls": TrackLimits(5, None, None), "cost": TrackLimits(None, 5 * each, None),
              "seconds": TrackLimits(None, None, 50)}[threshold]
    model = Ticking(act)
    steps, records, control = stalled(tmp_path, model, tool, limits=limits, clock=clock)
    # ``new`` first observations, then exactly five calls that bring nothing
    assert model.calls == new + 5 == len(steps) - 1
    last = records[-1]
    assert (steps[-1].outcome, steps[-1].done, steps[-1].observation) == ("early_stop", True, None)
    assert last["action"]["tool"] == STOPPED_TOOL and last["outcome"] == "early_stop"
    reason = last["observation_summary"]
    assert reason.startswith("no progress since the last new observation: ")
    assert {"calls": "5 tool call(s) >= 5", "cost": " USD", "seconds": "50 s >= 50 s"}[
        threshold] in reason
    assert control.stops == [f"hunter/idor: {reason}"] and not control.capped
    assert control.summary()[0] == f"early stop: hunter/idor: {reason}"


def test_i794_the_command_prints_and_logs_the_reason(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    run = command(lambda seen, _g: ("http_fetch", {"url": f"{TARGET}/{WORDS[len(seen)]}"}),
                  usage(10, 4000, output=10),
                  lambda req: httpx.Response(
                      404, text=f"no {req.url.path} at 12:0{len(req.url.path)}"))
    assert run.hunt("--goal", "g", "--max-steps", "20", "--stall-calls", "3") == 0
    out = capsys.readouterr().out.splitlines()
    assert run.api.calls == 4                        # one new page, then three that teach nothing
    records = run.lines("trajectories.jsonl")
    assert records[-1]["outcome"] == "early_stop"
    assert f"early stop: hunter/idor: {records[-1]['observation_summary']}" in out
    assert any(ln.startswith("model cost: ") for ln in out)
    assert not any(ln.startswith("stopped: ") for ln in out)


def _emission(root: Path, url: str, title: str,
              exchanges: dict[str, Exchange]) -> tuple[str, dict[str, Any]]:
    """A draft the REAL verifier accepts: its two captures are on disk, named as tools do, and
    ``exchanges`` (the dict of the loop's ``RunCtx``) holds the requests that brought them."""
    n = len(list((root / "raw").glob("*"))) if (root / "raw").exists() else 0
    write_art(root / "raw", f"17000{n}_8f.http", f"<a title={MARKER}>x</a>".encode())
    write_art(root / "raw", f"17000{n}_9f.http", b"clean")
    refs = f"raw/17000{n}_8f.http", f"raw/17000{n}_9f.http"
    record_pair(RunCtx(target="t", raw_dir=root / "raw", tool_output_max_tokens=1,
                       count_tokens=len, exchanges=exchanges), url, *refs)
    return "emit_finding", base_args(url=url, title=title, signal={
        "kind": "marker_raw_reflection", "marker": MARKER,
        "response_ref": refs[0], "baseline_ref": refs[1]})


def test_i794_the_same_draft_again_teaches_nothing(tmp_path: Path) -> None:
    """Re-emitted with other words and other captures, the draft keeps its id (BH25.1: the
    title names the parameter)."""
    memory = Memory(tmp_path / "ledger")
    sent: dict[str, Exchange] = {}
    model = Acting(lambda n: _emission(
        tmp_path, f"https://example.com/item?q={WORDS[n]}", f"XSS, take {n} [q]", sent))
    steps, records, control = stalled(tmp_path, model, EmitFinding(memory),
                                      limits=TrackLimits(5, None, None), exchanges=sent)
    assert model.calls == 1 + 5                     # one new draft, then five re-emissions
    facts = [s.observation.facts for s in steps[:-1] if s.observation is not None]
    assert [f["accepted"] for f in facts] == [True] * 6
    assert len({f["finding_id"] for f in facts}) == 1 == len(memory.findings())
    assert records[-1]["outcome"] == "early_stop" and len(control.stops) == 1


def test_i794_an_unmerged_draft_repeated_by_the_same_call_is_cut(tmp_path: Path) -> None:
    """Without ``[param]`` in its title BH25.1 gives every emission a new id: the per-call limit
    is then what ends a track that repeats itself."""
    memory = Memory(tmp_path / "ledger")
    sent: dict[str, Exchange] = {}
    same = _emission(tmp_path, "https://example.com/item", "XSS", sent)
    model = Acting(lambda _n: same)
    steps, _, _ = stalled(tmp_path, model, EmitFinding(memory), limits=TrackLimits(5, None, None),
                          exchanges=sent)
    assert len(memory.findings()) == model.calls == MAX_NOVEL_PER_ACTION + 5
    assert steps[-1].outcome == "early_stop"


# === I795 no early stop while something new comes =============================================

REASONS = ["signal is missing response_ref", "response_ref does not resolve under raw_dir",
           "the marker is absent from the response", "the baseline carries the marker too",
           "the marker is escaped", "the response is not the one of this request",
           "the content type is not html", "the marker is inside a comment"]


def _reason(n: int, _args: dict[str, Any]) -> ToolResult:
    """Each refusal twice: the predicate is not satisfied YET, for a new reason each time."""
    return observed(f"emit_finding: REFUSED — {REASONS[(n - 1) // 2]}", "emit_finding",
                    accepted=False)


def _polling(n: int, _args: dict[str, Any]) -> ToolResult:
    return observed("job pending" if n < 4 else "job ready", status=202 if n < 4 else 200)


def _objects(n: int, _args: dict[str, Any]) -> ToolResult:
    return observed(f"GET object {n} -> 200 owner {WORDS[n]}", status=200)


@pytest.mark.parametrize(("act", "name", "reply", "total"), [
    (lambda n: ("emit_finding", {"signal": f"try {n}"}), "emit_finding", _reason, 16),
    (lambda n: ("http_fetch", {"url": f"https://example.test/{n}"}), "http_fetch", _objects, 18)])
def test_i795_every_new_observation_resets_the_counters(
        tmp_path: Path, act: Any, name: str, reply: Any, total: int) -> None:
    clock = Clock()

    class Slow(Acting):
        def complete(self, req: CompletionRequest) -> CompletionResult:
            clock.now += 10
            return super().complete(req)

    each = int(bill("opus", 10, 1000, 100, output=10))
    # thresholds a run of this length passes several times over, counted from its start
    limits = TrackLimits(tool_calls=2, cost=3 * each, seconds=30)
    model = Slow(lambda n: act(n) if n <= total else None)
    steps, _, control = stalled(tmp_path, model, Page(name, reply), limits=limits, clock=clock)
    assert [s.outcome for s in steps] == ["observed"] * total + ["done"]
    assert control.stops == []
    assert control.spent() > 5 * 3 * each and clock.now - 1000 > 5 * 30 and total > 5 * 2


def test_i795_a_poll_is_worth_waiting_for(tmp_path: Path) -> None:
    def act(n: int) -> tuple[str, dict[str, Any]] | None:
        return ("http_fetch", {"url": "https://example.test/job"}) if n <= 5 else None

    for limit, outcome in ((3, "done"), (2, "early_stop")):      # threshold - 1 does not stop
        steps, _, _ = stalled(tmp_path / str(limit), Acting(act), Page("http_fetch", _polling),
                              limits=TrackLimits(limit, None, None))
        assert steps[-1].outcome == outcome, limit


def test_i795_each_newly_recorded_finding_resets_the_counters(tmp_path: Path) -> None:
    """Drafts of ONE kind on different URLs: their masked texts are the same, not their ids."""
    clock = Clock()

    class Slow(Acting):
        def complete(self, req: CompletionRequest) -> CompletionResult:
            clock.now += 10
            return super().complete(req)

    memory, total = Memory(tmp_path / "ledger"), 6
    sent: dict[str, Exchange] = {}
    model = Slow(lambda n: _emission(tmp_path, f"https://example.com/{WORDS[n]}", "XSS", sent)
                 if n <= total else None)
    each = int(bill("opus", 10, 1000, 100, output=10))
    # every threshold is worth ONE call: a single emission that does not count stops the track
    steps, _, control = stalled(tmp_path, model, EmitFinding(memory), clock=clock,
                                limits=TrackLimits(1, each, 10), exchanges=sent)
    assert [s.outcome for s in steps] == ["observed"] * total + ["done"]
    assert control.stops == []
    seen = [fingerprint(s.action, s.observation.summary, s.observation.facts)
            for s in steps if s.observation is not None]
    assert len({(tool, status, text) for tool, status, _, text in seen}) == 1
    assert {finding for _, _, finding, _ in seen} == {f.id for f in memory.findings()}
    assert len(memory.findings()) == total


def test_i795_only_an_accepted_finding_counts_by_its_id() -> None:
    call = ToolCall("emit_finding", {})

    def prints(**facts: Any) -> int:
        return len({fingerprint(call, "same text", {**facts, "finding_id": i})
                    for i in ("find_a", "find_b")})

    assert prints(accepted=True) == 2
    for facts in ({}, {"accepted": False}, {"accepted": None}, {"accepted": 1},
                  {"accepted": "true"}):
        assert prints(**facts) == 1, facts


def test_i795_the_status_alone_is_news() -> None:
    call = ToolCall("http_fetch", {"url": "https://example.test/a"})
    prints = {fingerprint(call, "same text", {"status": s}) for s in (200, 403, None)}
    assert len(prints) == 3


def test_i795_a_random_page_read_again_is_cut(tmp_path: Path) -> None:
    """The same call brings letters never seen before, every time: three novelties, no more."""
    def act(_n: int) -> tuple[str, dict[str, Any]]:
        return "http_fetch", {"url": "https://example.test/random"}

    model = Acting(act)
    stalled(tmp_path, model, Page("http_fetch", lambda n, _a: observed(WORDS[n])),
            limits=TrackLimits(4, None, None))
    assert model.calls == MAX_NOVEL_PER_ACTION + 4 == 7


@pytest.mark.parametrize(("url", "echo"), [
    ("https://h.test/some/path", "/some/path"), ("https://h.test/p?tab=profile", "tab=profile"),
    ("https://h.test/p?tab=profile", "profile"), ("https://h.test/p?t=caf%C3%A9s", "cafés"),
    ("https://h.test/a%20word", "/a word"), ("https://h.test/x", "https://h.test/x")])
def test_i795_what_the_model_sent_is_masked(url: str, echo: str) -> None:
    blank = fingerprint(ToolCall("t", {"url": "https://h.test/otherwise"}),
                        "not found: /otherwise", {})
    assert fingerprint(ToolCall("t", {"url": url}), f"not found: {echo}", {}) == blank
    # a short value is no echo to hide: it would blank ordinary words
    assert fingerprint(ToolCall("t", {"a": "not"}), "not found: x", {})[-1] == "not found: x"


def test_i795_a_zero_turns_a_threshold_off() -> None:
    clock = Clock()
    card = shipped("opus")
    control = RunControl.for_card(card, stall_calls=0, stall_cost="0", stall_seconds=0)
    assert control.limits == TrackLimits(None, None, None)
    control.clock = clock
    track = control.track("x")
    assert control.cost is not None
    assert isinstance(track, Track) and track.stop() is None
    for _ in range(100):
        track.observe(ToolCall("nope", {}), "unknown tool", None)
    control.cost.book(100 * USD, estimated=False)
    clock.now += 10**6
    assert track.stop() is None


# === I796 the flags ===========================================================================

BAD_FLAGS = [
    *(["--max-cost", v] for v in ("0", "0.00", "abc", "", ".5", "1e3", "01", "1,5", "-1", "$2",
                                  "0.0000001")),
    *(["--stall-cost", v] for v in ("x", "1.", "nan", "+1")),
    ["--stall-calls", "-1"], ["--stall-seconds", "-5"]]


@pytest.mark.parametrize("flags", BAD_FLAGS, ids=" ".join)
def test_i796_an_invalid_amount_is_a_usage_error(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str],
        flags: list[str]) -> None:
    run = command(reporting)
    _refused_flags(run, capsys, ["=".join(flags)], flags[0])


@pytest.mark.parametrize("flags", [["--max-cost", "2"], ["--stall-cost", "0.1"],
                                   ["--stall-cost", "0"]], ids=" ".join)
def test_i796_an_amount_needs_a_tariff(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str],
        flags: list[str]) -> None:
    _refused_flags(command(reporting, drop_tariff=True), capsys, flags, "tariff")


def _refused_flags(run: Command, capsys: pytest.CaptureFixture[str], flags: list[str],
                   named: str) -> None:
    config.resolve_scope(TARGET, create=False)       # the scope view any command refreshes
    before = {p: p.read_bytes() for p in run.tdir.rglob("*") if p.is_file()}
    assert run.hunt("--goal", "g", *flags) == 2
    out, err = capsys.readouterr()
    assert err.startswith("error: ") and named in err and "Traceback" not in err and not out
    assert run.api.calls == run.api.counts == 0 and run.served == []
    assert {p: p.read_bytes() for p in run.tdir.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("value", ["x", "1.5"])
def test_i796_a_count_is_a_whole_number(command: Callable[..., Command], value: str) -> None:
    run = command(reporting)
    for flag in ("--stall-calls", "--stall-seconds"):
        with pytest.raises(SystemExit) as caught:
            run.hunt("--goal", "g", f"{flag}={value}")
        assert caught.value.code == 2
    assert run.api.calls == 0


def _seen_control(run: Command, *flags: str) -> RunControl:
    got: list[RunControl] = []
    real = cli.run_react

    def spy(*a: Any, **kw: Any) -> list[StepResult]:
        got.append(kw["control"])
        return real(*a, **kw)

    run.monkeypatch.setattr(cli, "run_react", spy)
    assert run.hunt("--goal", "g", *flags) == 0
    (control,) = got
    return control


def test_i796_the_defaults(command: Callable[..., Command],
                           capsys: pytest.CaptureFixture[str]) -> None:
    control = _seen_control(command(finishing_free))
    assert control.limits == TrackLimits(40, 300_000_000_000, 300)
    assert control.cost is not None and control.cost.cap is None and control.cost.calls == 1
    assert "stopped: " not in capsys.readouterr().out


def test_i796_the_values_given(command: Callable[..., Command]) -> None:
    control = _seen_control(command(finishing_free), "--max-cost", "2", "--stall-calls", "7",
                            "--stall-cost", "0.05", "--stall-seconds", "0")
    assert control.limits == TrackLimits(7, 50_000_000_000, None)
    assert control.cost is not None and control.cost.cap == 2 * USD


def test_i796_a_card_without_a_tariff_still_hunts(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    control = _seen_control(command(finishing_free, drop_tariff=True))
    assert control.cost is None and control.limits.tool_calls == 40
    assert "model cost" not in capsys.readouterr().out          # nothing it could say


def test_i796_a_cap_is_never_silent(command: Callable[..., Command],
                                    capsys: pytest.CaptureFixture[str]) -> None:
    """A provider that cannot count: the cap is refused; without a cap, no cost is claimed."""
    run = command(finishing_free)
    real = cli._build_deps

    def bare(*a: Any) -> Any:
        deps, http = real(*a)
        assert isinstance(deps.provider, HaltingProvider)
        deps.provider = deps.provider.inner
        return deps, http

    run.monkeypatch.setattr(cli, "_build_deps", bare)
    assert run.hunt("--goal", "g", "--max-cost", "5") == 2
    assert "--max-cost" in capsys.readouterr().err and run.api.calls == 0
    assert run.hunt("--goal", "g") == 0
    assert run.api.calls == 1 and "model cost" not in capsys.readouterr().out


# === I797 the other callers ===================================================================

def test_i797_without_control_the_loop_is_the_f0e7a4a_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_module(monkeypatch, REACT)
    card = dataclasses.replace(shipped("opus"), tokenizer="approx")

    def play(root: Path, module: Any) -> tuple[list[Any], list[Any]]:
        script = [_wander(n) for n in range(1, 9)]
        model = Acting(lambda n: ("nope", {}) if n == 3 else script[n - 1] if n < 9 else None)
        steps, records = _loop(root, card, model, {
            "http_fetch": Page("http_fetch", lambda n, a: (
                ValueError("bad") if n == 2 else _scope_denied(n, a) if n == 4
                else _error_page(n, a)))}, module=module)
        drop = {"ts", "latency_ms"}
        # BH84 (PLAN §BH84.5): a refused call now says why, in ``error``; nothing else moved
        for s in steps:
            assert s.error == ("OUT_OF_SCOPE" if module is None and s.outcome == "scope_denied"
                               else None)
        return ([{**dataclasses.asdict(s), "error": None} for s in steps],
                [{k: v for k, v in r.items() if k not in drop} for r in records])

    now = play(tmp_path / "now", None)
    assert now == play(tmp_path / "base", base)
    assert [s["outcome"] for s in now[0]] == [
        "observed", "tool_error", "unknown_tool", "observed", "scope_denied", "observed",
        "observed", "observed", "done"]
    # an unparsable answer ends as before too
    for root, module in ((tmp_path / "x", None), (tmp_path / "y", base)):
        garbage = Scripted([answer(None, "no")] * 3)
        steps, _ = _loop(root, card, garbage, {}, module=module)
        assert [s.outcome for s in steps] == ["parse_failed"]


def _nested(levels: int, leaf: object = "leaf") -> dict[str, Any]:
    out: Any = leaf
    for n in range(levels):
        out = {"a": out} if n % 2 else [out]
    return {"a": out}


def test_i797_deeply_nested_arguments_do_not_break_the_hunt(
        command: Callable[..., Command], capsys: pytest.CaptureFixture[str]) -> None:
    """Review B1: f0e7a4a runs this hunt to its end and records the refused POST."""
    def brain(seen: list[str], _goal: str) -> tuple[str, dict[str, Any]]:
        if not seen:
            return "http_fetch", {"url": f"{TARGET}/account/delete", "method": "POST",
                                  "content_type": "form", "body": {"id": "1"}}
        if len(seen) == 1:
            return "http_fetch", {"url": f"{TARGET}/page", "extra": _nested(3000)}
        return "final", {"summary": "done"}

    run = command(brain, handler=reflecting)
    assert run.hunt("--goal", "g") == 0
    out, err = capsys.readouterr()
    assert [r["outcome"] for r in run.lines("trajectories.jsonl")] == [
        "observed", "observed", "done"]
    assert len(run.lines("escalations.jsonl")) == 1 and "escalations: 1 recorded" in out
    assert "error" not in err


@pytest.mark.parametrize("levels", [3000, 9000, 200_000])
def test_i797_observing_never_raises(levels: int) -> None:
    """At any depth, even one ``json`` cannot write: what the model sent is still masked, and
    the allowance of one repeated call still holds."""
    track = RunControl(TrackLimits(99, None, None), None, Clock()).track("x")
    call = ToolCall("t", _nested(levels, "/some/echo"))
    track.observe(call, "not found: /some/echo", {})
    assert track._calls == 0
    track.observe(call, "not found: \0", {})
    assert track._calls == 1                                    # the echo was masked
    for n in range(1, 6):
        track.observe(call, WORDS[n], {})
    assert track._calls == 3                                    # two more novelties, then none


def test_i797_strange_strings_are_observed_too() -> None:
    track = RunControl(TrackLimits(99, None, None), None, Clock()).track("x")
    for text in ("http://[", "http://[::1", "\ud800%41", "?" + "&a=%ff" * 5000, "%", "//\u2100/x",
                 "\0\0\0\0", "http://h:port/", "a" * 10**5):
        track.observe(ToolCall("t", {"url": text, "n": None, "l": [1.5, True, text]}), text, {})


def test_i797_only_hunt_sets_a_control() -> None:
    passes: set[tuple[str, str]] = set()
    sets: set[tuple[str, str]] = set()
    imports: set[str] = set()
    for path in sorted((REPO / "src" / "bughunter").rglob("*.py")):
        rel = path.relative_to(REPO / "src" / "bughunter").as_posix()
        for top in ast.parse(path.read_text(encoding="utf-8")).body:
            owner = getattr(top, "name", "")
            for node in ast.walk(top):
                if isinstance(node, ast.Call) and any(k.arg == "control" for k in node.keywords):
                    passes.add((rel, owner))
                if isinstance(node, ast.Attribute) and node.attr == "count_run":
                    sets.add((rel, owner))
                if isinstance(node, ast.Assign) and any(
                        isinstance(t, ast.Attribute) and t.attr == "control"
                        for t in node.targets):
                    sets.add((rel, owner))
                if isinstance(node, ast.ImportFrom) and (node.module or "").endswith(
                        "run_control"):
                    imports.add(rel)
    assert passes == {("cli.py", "cmd_hunt"), ("orchestrator/pipeline.py", "_subtask")}
    assert sets == {("cli.py", "cmd_hunt")}
    assert imports == {"cli.py", "orchestrator/pipeline.py", "orchestrator/react.py"}


@pytest.mark.parametrize("cut", ["cost_cap", "early_stop"])
def test_i797_a_cut_episode_is_not_labelled_nor_merged(tmp_path: Path, cut: str) -> None:
    """Two subtasks in one run, the first one cut by the run control."""
    card = dataclasses.replace(shipped("opus"), tokenizer="approx")
    tool = Page("http_fetch", _error_page)
    first_call = Acting(lambda _n: None)
    _loop(tmp_path / "probe", card, first_call, {})
    one_call = call_bound(card, first_call.requests[0])
    cost = RunCost(currency="USD", cap=one_call if cut == "cost_cap" else None)
    control = RunControl(TrackLimits(2, None, None), cost, Clock())
    provider = HaltingProvider(Acting(_wander), halts(tmp_path), card=card)
    provider.count_run(cost)
    steps, _ = _loop(tmp_path, card, provider, {"http_fetch": tool}, control=control)
    assert steps[-1].outcome == cut
    path = tmp_path / "t.jsonl"
    first = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines()]
    second = {**first[0], "step": len(first), "outcome": "done",
              "action": {"tool": "final", "args": {"summary": "clean"}}}
    path.write_text("".join(json.dumps(r) + "\n" for r in [*first, second]), encoding="utf-8")
    parsed, malformed = read_steps(path)
    assert malformed == 0
    episodes = segment_episodes(parsed)
    assert [len(e.steps) for e in episodes] == [len(first), 1]
    for strict in (False, True):
        verdict = label_episode(episodes[0], Ledger(), strict=strict)
        assert (verdict.label, verdict.reason) == ("unlabeled", "run_cut")


def test_i797_the_canonical_action_is_what_bounds_a_repeated_call() -> None:
    """Same arguments, another key order: still the same call (I795's cap)."""
    a, b = ToolCall("t", {"x": 1, "y": 2}), ToolCall("t", {"y": 2, "x": 1})
    assert canonical_action_json(a) == canonical_action_json(b)
    control = RunControl(TrackLimits(99, None, None), None, Clock())
    track = control.track("x")
    for n in range(6):
        track.observe(a if n % 2 else b, WORDS[n], {})
    assert track._calls == 3                             # three novelties, then three repeats


# === git helpers, I798 perimeter (skipped without f0e7a4a) ====================================

# RE1 (PLAN §RE1.9): I798 compares BASE..CC1_HEAD, the delivered CC1 state; the working tree is
# taken over by I814
CC1_HEAD = "24993be"
NEW_TEST = "tests/test_cost_control.py"
CONTROL = "src/bughunter/orchestrator/run_control.py"
MARK = "CC1 (PLAN §CC1.8)"
COST = "src/bughunter/llm/cost.py"
HALTING = "src/bughunter/llm/halting.py"
CARD = "src/bughunter/llm/model_card.py"
REACT = "src/bughunter/orchestrator/react.py"
PIPELINE = "src/bughunter/orchestrator/pipeline.py"
EXPORT = "src/bughunter/training/export.py"
CLI = "src/bughunter/cli.py"
CARDS = {f"{d}/claude-{n}.yaml" for d in ("models", "src/bughunter/models") for n in LIST}
RUNBOOK = "packaging/systemd/README.md"
Touch = tuple[set[str], set[str]]  # (AMENDED definitions, ADDED definitions)
SRC_TOUCHES: dict[str, Touch] = {
    # ``ModelCard``: the comment of its ``tariff`` field only (PLAN §CC1.9)
    CARD: ({"Tariff", "ModelCard", "_optional_tariff"}, {"_TARIFF_PRICES", "_TARIFF_INTS"}),
    COST: ({"call_cost", "reserve_cost", "call_reserve", "settled_cost", "__all__"},
           {"SplitUsage", "split_usage", "call_bound", "money", "RunCostReached", "RunCost",
            "_billed", "_worst_cost", "_call_size", "_DEFAULT_REGIONS"}),
    HALTING: ({"reported_usage", "HaltingProvider"}, set()),
    REACT: ({"StepResult", "run_react"}, set()),
    PIPELINE: ({"RuntimeDeps", "_subtask"}, set()),
    EXPORT: ({"TERMINAL_OUTCOMES", "label_episode"}, {"CUT_OUTCOMES"}),
    CLI: ({"cmd_hunt", "build_parser"}, set()),
}
TEST_TOUCHES: dict[str, Touch] = {
    "tests/test_availability_breaker.py": (
        {"test_i653_b_only_the_frozen_doc_lines_changed_since_the_base",
         "test_i654_a_tranche_pins",
         "test_i654_b_pins_match_git_show_of_the_base_and_frozen_paths"}, {"CC1_CLI_PRE"}),
    "tests/test_escalation_availability.py": (
        {"CLI_IMPORTS_SHA", "FROZEN_PATHS",
         "test_i637_only_the_frozen_doc_lines_changed_since_the_base"}, set()),
    "tests/test_escalation_notebook.py": ({"CLI_PINS", "FROZEN_PATHS"}, set()),
    "tests/test_hunter_toolbelt.py": ({
        "test_i665_mcp_and_xbow_untouched",
        "test_i667_auto_hunt_deterministic_path_is_byte_for_byte_the_base",
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set",
        "test_i673_fix_perimeter_verifier_probe_react_mcp_vuln_untouched",
        "test_i683_no_new_source_file_since_base"}, set()),
    "tests/test_partial_refused.py": ({"test_seams_are_final_defaulted_none"}, set()),
    "tests/test_prompt_caching.py": (
        {"test_i783_perimeter_definitions_and_imports_are_exact",
         "test_i783_every_test_touch_is_marked_and_the_excludes_are_exact"},
        {"PC1_HEAD", "_need_head"}),
    "tests/test_scope_asset_types.py": (
        {"test_i701_changed_files_are_the_declared_set"}, set()),
    "tests/test_scope_identity.py": (
        {"test_i688_only_scope_and_config_changed_under_src",
         "test_i688_test_touches_are_the_declared_set_and_frozen_trees_unchanged"}, set()),
}
_SIX = [COST, HALTING, CARD, PIPELINE, CONTROL, RUNBOOK]
EXCLUDES: dict[str, list[str]] = {  # the exact MULTISET of added pathspecs
    "tests/test_availability_breaker.py": _SIX,
    "tests/test_escalation_availability.py": _SIX,
    "tests/test_escalation_notebook.py": [PIPELINE, CONTROL],
    "tests/test_hunter_toolbelt.py": [PIPELINE, PIPELINE],
    "tests/test_partial_refused.py": [],
    "tests/test_prompt_caching.py": [],
    "tests/test_scope_asset_types.py": ["README.md", RUNBOOK],
    "tests/test_scope_identity.py": [RUNBOOK],
}
IMPORTS: dict[str, list[str]] = {  # every imported name added, as ``_imports`` writes it
    CARD: [],
    COST: ["bughunter.security.cost.MICRO_PER_UNIT", "bughunter.security.cost.micro_ceil",
           "bughunter.security.cost.valid_currency"],
    HALTING: ["collections.abc.Callable", "bughunter.security.cost.PICO_BOUND",
              ".budget.TokenizerUnavailable", ".cost.RunCost", ".cost.call_bound",
              ".cost.split_usage", ".provider.ChatMessage"],
    REACT: ["bughunter.llm.cost.RunCostReached", ".run_control.STOPPED_TOOL",
            ".run_control.RunControl"],
    PIPELINE: [".run_control.RunControl"],
    EXPORT: [],
    CLI: [f"bughunter.orchestrator.run_control.{n}" for n in (
        "DEFAULT_STALL_CALLS", "DEFAULT_STALL_COST", "DEFAULT_STALL_SECONDS", "RunControl")],
}


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _need_base() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


def _need_head() -> None:
    probe = _git("cat-file", "-e", f"{CC1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {CC1_HEAD} is absent")


def _out(*argv: str) -> str:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return out.stdout.decode("utf-8")


def _base_module(monkeypatch: pytest.MonkeyPatch, rel: str) -> Any:
    """``rel`` of f0e7a4a executed in a THROWAWAY module (the I776 pattern)."""
    _need_base()
    package = ".".join(Path(rel).parent.parts[1:])
    name = f"{package}._cc1_base_{Path(rel).stem}"
    module = types.ModuleType(name)
    module.__package__ = package
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_out("show", f"{BASE}:{rel}"), name, "exec"), module.__dict__)
    return module


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of every module-level def / class / assignment (the I783 helper, copied)."""
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        out |= dict.fromkeys(names, hashlib.sha256(segment.encode("utf-8")).hexdigest())
    return out


def _imports(source: str) -> Counter[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return Counter(out)


def test_i798_perimeter_definitions_and_imports_are_exact() -> None:
    _need_base()
    _need_head()
    changed = set(_out("diff", "--name-only", BASE, CC1_HEAD).splitlines())
    allowed = {"PLAN.md", "README.md", RUNBOOK, NEW_TEST, CONTROL, *CARDS, *SRC_TOUCHES,
               *TEST_TOUCHES}
    assert changed <= allowed, changed - allowed
    assert {f for f in changed if f.startswith("src/")} == {
        *SRC_TOUCHES, CONTROL, *(c for c in CARDS if c.startswith("src/"))}
    assert NEW_TEST in changed and changed >= {*CARDS, *TEST_TOUCHES}   # never stale
    assert not _out("diff", "--name-only", BASE, CC1_HEAD, "--", "tests/golden", "tests/fixtures",
                    "tests/conftest.py", ".claude", "configs")
    for rel, (amended, added) in {**SRC_TOUCHES, **TEST_TOUCHES}.items():
        base_src = _out("show", f"{BASE}:{rel}")
        now_src = _out("show", f"{CC1_HEAD}:{rel}")
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added and set(base) <= set(now), rel
        assert {k for k in base if now[k] != base[k]} == amended, rel  # exact, never stale
        before, after = _imports(base_src), _imports(now_src)
        assert not before - after and after - before == Counter(IMPORTS.get(rel, [])), rel


def test_i798_every_test_touch_is_marked_and_the_excludes_are_exact() -> None:
    _need_base()
    _need_head()
    assert set(EXCLUDES) == set(TEST_TOUCHES)
    for rel, expected in EXCLUDES.items():
        added = [ln for ln in _out("diff", "-U0", BASE, CC1_HEAD, "--", rel).splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in added), rel
        found = re.findall(r":\(exclude\)([^\"]*)", "\n".join(added))
        assert Counter(found) == Counter(expected), rel
