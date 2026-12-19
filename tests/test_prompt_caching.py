"""PC1 gate: prompt caching is transparent for the model's decisions, it changes the billing only
(PLAN « Incrément PC1 », I774–I783).

``CacheServer`` MODELS the documented cache rules (render order tools -> system -> messages, a
prefix written at each marker, a lookup of 20 blocks) and COMPUTES its usage from the bodies it
receives, never from scripted values. It proves nothing about the real API: only a run with a
key does (PLAN §PC1.4). One "token" here is one character, so every equality is exact.
``httpx.MockTransport`` only: no network, no model.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import itertools
import json
import re
import subprocess
import sys
import types
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter.agents.base import HUNTER
from bughunter.campaign.model import CardUse
from bughunter.campaign.usage import read_token_usage
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger, TrajectoryStep
from bughunter.eval.xbow_solver import _read_trajectory
from bughunter.llm import (
    AnthropicProvider,
    Budget,
    ChatMessage,
    CompletionRequest,
    ModelCard,
    OpenAICompatibleProvider,
    ToolSpec,
    get_template,
    load_model_card,
    make_counter,
    native_tool_schema,
)
from bughunter.llm.anthropic_provider import _cached_messages, _parse_response
from bughunter.llm.routing import ROUTABLE_PHASES
from bughunter.orchestrator.react import StepResult, run_react
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools import RunCtx, ToolResult
from bughunter.training.export import read_steps
from test_anthropic import write_card

REPO = Path(__file__).resolve().parent.parent
BASE = "9fd0ace"
PROVIDER = "src/bughunter/llm/anthropic_provider.py"
LOGGER = "src/bughunter/eval/logger.py"
EPHEMERAL = {"type": "ephemeral"}
SPECS = [ToolSpec("http_fetch", "GET a url", {"url": "the url"}),
         ToolSpec("final", "stop", {"summary": "why"})]
TOOLS = native_tool_schema(SPECS)

Blocks = list[dict[str, Any]]


# === the modelled server and one real ReAct run ===============================================

def _rendered(body: dict[str, Any]) -> list[tuple[str, bool]]:
    """(content, marked) of every block in render order; a string is one text block."""
    out: list[tuple[str, bool]] = []

    def add(role: str, content: str | Blocks) -> None:
        for block in [{"type": "text", "text": content}] if isinstance(content, str) else content:
            bare = {k: v for k, v in block.items() if k != "cache_control"}
            out.append((role + json.dumps(bare), "cache_control" in block))

    add("tools", body.get("tools", []))
    add("system", body.get("system", []))
    for msg in body["messages"]:
        add(msg["role"], msg["content"])
    return out


@dataclass
class CacheServer:
    replies: list[Blocks]
    usages: list[dict[str, Any]] | None = None  # forced usage, one per reply
    bodies: list[dict[str, Any]] = field(default_factory=list)
    stored: set[str] = field(default_factory=set)
    reported: list[dict[str, Any]] = field(default_factory=list)

    def _usage(self, body: dict[str, Any]) -> dict[str, int]:
        blocks = _rendered(body)
        prefix = ["".join(text for text, _ in blocks[:n]) for n in range(len(blocks) + 1)]
        marks = [n for n, (_, marked) in enumerate(blocks, 1) if marked]
        assert len(marks) <= 4  # the API answers 400
        read = max((len(prefix[n]) for mark in marks for n in range(mark, max(0, mark - 20), -1)
                    if prefix[n] in self.stored), default=0)
        last = len(prefix[marks[-1]]) if marks else 0
        self.stored |= {prefix[n] for n in marks}
        return {"input_tokens": len(prefix[-1]) - last, "cache_read_input_tokens": read,
                "cache_creation_input_tokens": last - read, "output_tokens": 7}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        turn = len(self.bodies)
        self.bodies.append(json.loads(request.content))
        self.reported.append(self._usage(self.bodies[-1]) if self.usages is None
                             else self.usages[turn])
        return httpx.Response(200, json={"content": self.replies[turn], "stop_reason": "end_turn",
                                         "usage": self.reported[-1]})


class Fetch:
    name = "http_fetch"

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        return ToolResult(tool=self.name, summary=f" {args['url']} é\n" + "lorem ipsum " * 20,
                          raw_ref="r", truncated=False, facts={})


@dataclass
class Run:
    server: CacheServer
    steps: list[StepResult]
    path: Path

    @property
    def records(self) -> list[dict[str, Any]]:
        return [json.loads(ln) for ln in self.path.read_text(encoding="utf-8").splitlines()]

    @property
    def tokens(self) -> list[dict[str, int]]:
        return [r["tokens"] for r in self.records]


def _card(root: Path, **overrides: Any) -> ModelCard:
    root.mkdir(parents=True, exist_ok=True)
    return load_model_card(write_card(root, tokenizer="approx", **overrides))


def _run(root: Path, replies: list[Blocks], *, usages: list[dict[str, Any]] | None = None,
         provider: Any = AnthropicProvider, **card_overrides: Any) -> Run:
    card = _card(root, **card_overrides)
    server = CacheServer(replies, usages)
    guard = ScopeGuard([detect_scope_asset("example.com")],
                       ExecutionPolicy(required_user_agent="t/1.0"))
    ctx = RunCtx(target="t", raw_dir=root / "raw", tool_output_max_tokens=1500,
                 count_tokens=lambda s: len(s) // 4)
    with TrajectoryLogger(root / "t.jsonl", run_id="r", model_id=card.id) as logger:
        steps = run_react(
            HUNTER.make_task("Hunt", {"seeds": ["https://example.com/"]}, max_steps=12),
            card=card, template=get_template("generic"), budget=Budget(card, make_counter(card)),
            provider=provider(card, client=httpx.Client(transport=httpx.MockTransport(server))),
            guard=guard, tools={"http_fetch": Fetch()}, tool_specs=SPECS, ctx=ctx, logger=logger,
            agents_md="RULES", skill_md="SKILL")
    assert len(server.bodies) == len(replies)  # the whole script was played
    return Run(server, steps, root / "t.jsonl")


def _use_tool(name: str, **args: str) -> Blocks:
    return [{"type": "tool_use", "id": "toolu_1", "name": name, "input": args}]


def _text(text: str) -> Blocks:
    return [{"type": "text", "text": text}]


def _fetches(n: int) -> list[Blocks]:
    return [_use_tool("http_fetch", url=f"https://example.com/{i}") for i in range(n)]


FINAL = _use_tool("final", summary="done")
FINAL_TEXT = _text('{"action": {"tool": "final", "args": {}}}')
# a fetch, a step that needs ONE repair, an unknown tool, the end: 5 calls, 4 steps
MIXED = [*_fetches(1), _text("not a call"),
         _text('{"action": {"tool": "http_fetch", "args": {"url": "https://example.com/r"}}}'),
         _use_tool("nope"), FINAL]


# === payload helpers ==========================================================================

def _request(*messages: tuple[str, str], system: str | None = "SYS", tools: bool = True,
             stop: tuple[str, ...] = ()) -> CompletionRequest:
    head = [] if system is None else [ChatMessage("system", system)]
    return CompletionRequest(
        messages=[*head, *(ChatMessage(role, text, tool_call_id="call_1" if role == "tool"
                                       else None) for role, text in messages)],
        max_tokens=8, stop=list(stop), temperature=0.2, top_p=0.9, tools=TOOLS if tools else None)


def _payload(card: ModelCard, req: CompletionRequest) -> dict[str, Any]:
    return AnthropicProvider(card).build_payload(req)


def _marks(payload: dict[str, Any]) -> list[tuple[object, ...]]:
    """Where the markers are; each one must be exactly the default-TTL ephemeral one."""
    found: list[tuple[object, ...]] = []
    groups: list[tuple[tuple[object, ...], Any]] = [
        (("tools",), payload.get("tools")), (("system",), payload.get("system")),
        *((("messages", i), m["content"]) for i, m in enumerate(payload["messages"]))]
    for where, blocks in groups:
        for j, block in enumerate(blocks if isinstance(blocks, list) else []):
            if "cache_control" in block:
                assert block["cache_control"] == EPHEMERAL
                found.append((*where, j))
    assert json.dumps(payload).count("cache_control") == len(found) <= 4
    return found


def _unmarked(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: _unmarked(v) for k, v in node.items() if k != "cache_control"}
    return [_unmarked(v) for v in node] if isinstance(node, list) else node


def _plain(payload: dict[str, Any]) -> str:
    """Serialized ``payload`` without markers, each lone text block back to its string."""
    def flat(content: Any) -> Any:
        if isinstance(content, list) and len(content) == 1 and content[0]["type"] == "text":
            assert set(content[0]) == {"type", "text"}
            return content[0]["text"]
        return content

    out = _unmarked(payload)
    if "system" in out:
        out["system"] = flat(out["system"])
    out["messages"] = [{**m, "content": flat(m["content"])} for m in out["messages"]]
    return json.dumps(out)


GOAL, ACT, OBS = ("user", "  goal é\n"), ("assistant", '{"action": 1}'), ("user", "\tobs \n")
TOOL = ("tool", " tool obs\n")
BLANK = ("user", " \n")


# === I774 where the breakpoints are ===========================================================

@pytest.mark.parametrize(("req", "expected"), [
    (_request(GOAL, ACT, OBS, ACT, OBS), [("system", 0), ("messages", 0, 0), ("messages", 4, 0)]),
    (_request(GOAL), [("system", 0), ("messages", 0, 0)]),
    (_request(GOAL, ACT, OBS, tools=False),
     [("system", 0), ("messages", 0, 0), ("messages", 2, 0)]),
    (_request(GOAL, ACT, OBS, system=None),
     [("tools", 1), ("messages", 0, 0), ("messages", 2, 0)]),
    (_request(GOAL, ACT, TOOL), [("system", 0), ("messages", 0, 0), ("messages", 2, 0)]),
    (_request(GOAL, ACT, BLANK), [("system", 0), ("messages", 0, 0)]),
    (_request(("user", ""), ACT, OBS), [("system", 0), ("messages", 2, 0)]),
    (_request(BLANK), [("system", 0)]),
    (_request(), [("system", 0)]),
])
def test_i774_breakpoints_are_on_the_prefix_the_goal_and_the_last_message(
        tmp_path: Path, req: CompletionRequest, expected: list[tuple[object, ...]]) -> None:
    assert _marks(_payload(_card(tmp_path), req)) == expected


def test_i774_the_marker_goes_on_the_last_block_of_a_copy() -> None:
    blocks = [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]
    messages = [{"role": "user", "content": copy.deepcopy(blocks)} for _ in range(3)]
    before = copy.deepcopy(messages)
    marked = {"role": "user", "content": [blocks[0], {**blocks[1], "cache_control": EPHEMERAL}]}
    assert _cached_messages(messages) == [marked, before[1], marked]
    assert messages == before
    assert _cached_messages([]) == []


# === I775 transparency ========================================================================

@pytest.mark.parametrize("messages", [
    (GOAL,), (GOAL, ACT, OBS), (GOAL, ACT, TOOL), (GOAL, BLANK, ("assistant", ""), OBS)])
@pytest.mark.parametrize("system", [None, " SYS\n"])
def test_i775_only_the_markers_differ_from_the_uncached_payload(
        tmp_path: Path, messages: tuple[tuple[str, str], ...], system: str | None) -> None:
    req = _request(*messages, system=system, stop=("X",))
    before = copy.deepcopy(req)
    cached = _payload(_card(tmp_path), req)
    assert req == before
    assert _plain(cached) == json.dumps(_payload(_card(tmp_path, prompt_caching=False), req))


def test_i775_the_same_run_takes_the_same_decisions(tmp_path: Path) -> None:
    on = _run(tmp_path / "on", MIXED)
    off = _run(tmp_path / "off", MIXED, prompt_caching=False)
    assert on.steps == off.steps
    assert [s.outcome for s in on.steps] == ["observed", "observed", "unknown_tool", "done"]
    assert [_plain(b) for b in on.server.bodies] == [json.dumps(b) for b in off.server.bodies]
    # the repair call (3rd) still carries no tools: PLAN §PC1.6 L2
    assert ["tools" in b for b in on.server.bodies] == [True, True, False, True, True]

    def comparable(run: Run) -> list[dict[str, Any]]:
        drop = {"ts", "latency_ms"}
        return [{**{k: v for k, v in r.items() if k not in drop},
                 "tokens": {k: r["tokens"][k] for k in ("prompt", "completion")}}
                for r in run.records]

    assert comparable(on) == comparable(off)


# === I776 caching off =========================================================================

def test_i776_caching_off_sends_the_9fd0ace_bytes(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_module(monkeypatch, PROVIDER)
    card = _card(tmp_path, prompt_caching=False)
    for system, tools, last, stop in itertools.product(
            (None, "SYS"), (False, True), (OBS, TOOL, BLANK), ((), ("X",))):
        req = _request(GOAL, ACT, last, system=system, tools=tools, stop=stop)
        assert json.dumps(_payload(card, req)) == json.dumps(
            base.AnthropicProvider(card).build_payload(req)), (system, tools, last, stop)


# === I777 the prefix is stable ================================================================

def test_i777_each_request_is_a_strict_byte_prefix_of_the_next(tmp_path: Path) -> None:
    bodies = _run(tmp_path, [*_fetches(4), FINAL]).server.bodies
    for now, after in itertools.pairwise(bodies):
        for key in ("tools", "system"):
            assert json.dumps(now[key]) == json.dumps(after[key])
        sent, longer = (json.dumps(_unmarked(b["messages"])) for b in (now, after))
        assert longer.startswith(sent[:-1] + ", ")  # sent[:-1]: without the closing bracket
        assert len(after["messages"]) == len(now["messages"]) + 2


# === I778 / I779 the cache is read ============================================================

def _size(body: dict[str, Any]) -> int:
    return sum(len(text) for text, _ in _rendered(body))


def test_i778_from_step_2_the_whole_previous_prompt_is_read(tmp_path: Path) -> None:
    run = _run(tmp_path, [*_fetches(5), FINAL])
    first, *rest = run.tokens  # as written in trajectories.jsonl
    assert first["cache_read"] == 0 and first["cache_creation"] > 0
    assert [t["cache_read"] for t in rest] == [t["prompt"] for t in run.tokens[:-1]]
    assert [t["prompt"] for t in run.tokens] == [_size(b) for b in run.server.bodies]
    reads = [t["cache_read"] for t in run.tokens]
    assert reads == sorted(set(reads))  # strictly growing


def test_i778_control_9fd0ace_reads_tools_and_system_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base_module(monkeypatch, PROVIDER)
    server = _run(tmp_path, [*_fetches(5), FINAL], provider=base.AnthropicProvider).server
    stable = _size({**server.bodies[0], "messages": []})
    assert [u["cache_read_input_tokens"] for u in server.reported] == [0, *[stable] * 5]


def test_i779_a_trimmed_history_still_reads_the_goal_prefix(tmp_path: Path) -> None:
    script = [*_fetches(7), FINAL]
    on = _run(tmp_path / "on", script, kv_cache_budget_tokens=4800)
    off = _run(tmp_path / "off", script, kv_cache_budget_tokens=4800, prompt_caching=False)
    bodies = on.server.bodies
    lengths = [len(b["messages"]) for b in bodies]
    assert 3 <= max(lengths) < 2 * len(script) - 1  # the budget did trim
    assert bodies[-1]["messages"][1] != bodies[1]["messages"][1]  # ... the OLDEST turn
    assert [_plain(b) for b in bodies] == [json.dumps(b) for b in off.server.bodies]
    up_to_the_goal = _size(bodies[0])
    assert all(t["cache_read"] >= up_to_the_goal for t in on.tokens[1:])


# === I780 the counters ========================================================================

ABSENT = object()


@pytest.mark.parametrize(("value", "logged", "face"), [
    (40, 40, 40), (0, 0, 0), (ABSENT, None, 0), (None, None, 0), (True, None, 0),
    (-3, None, -3), (2.5, None, 2), ("7", None, 0)])
@pytest.mark.parametrize(("key", "name", "other", "other_name"), [
    ("cache_read_input_tokens", "cache_read", "cache_creation_input_tokens", "cache_creation"),
    ("cache_creation_input_tokens", "cache_creation", "cache_read_input_tokens", "cache_read")])
def test_i780_a_counter_is_logged_as_reported_or_omitted(
        tmp_path: Path, value: object, logged: int | None, face: int, key: str, name: str,
        other: str, other_name: str) -> None:
    usage = {"input_tokens": 100, "output_tokens": 2, other: 5, key: value}
    if value is ABSENT:
        del usage[key]
    tokens = _run(tmp_path, [FINAL], usages=[usage]).tokens[0]
    expected = {"prompt": 105 + face, "completion": 2, other_name: 5}
    if logged is not None:
        expected[name] = logged
    assert tokens == expected


def _usage(read: int | None, write: int | None) -> dict[str, Any]:
    out = {"input_tokens": 100, "output_tokens": 2, "cache_read_input_tokens": read,
           "cache_creation_input_tokens": write}
    return {k: v for k, v in out.items() if v is not None}


def test_i780_a_step_sums_its_repair_calls(tmp_path: Path) -> None:
    run = _run(tmp_path, [_text("no"), _text("no"), FINAL_TEXT],
               usages=[_usage(None, 1), _usage(10, 2), _usage(20, 4)])
    assert run.steps[0].outcome == "done"
    assert run.tokens == [{"prompt": 337, "completion": 6, "cache_read": 30, "cache_creation": 7}]


def test_i780_a_failed_repair_is_counted_too(tmp_path: Path) -> None:
    run = _run(tmp_path, [_text("no")] * 3, usages=[_usage(1, 0), _usage(10, 0), _usage(20, 0)])
    assert run.steps[0].outcome == "parse_failed"
    assert run.tokens == [{"prompt": 331, "completion": 6, "cache_read": 31, "cache_creation": 0}]


@pytest.mark.parametrize("bad", [-1, True, 1.0])
@pytest.mark.parametrize("name", ["cache_read", "cache_creation"])
def test_i780_token_usage_refuses_an_invalid_counter(name: str, bad: Any) -> None:
    with pytest.raises((TypeError, ValueError), match=f"tokens.{name}"):
        TokenUsage(1, 1, **{name: bad}).validated()


def test_i780_without_counters_the_record_is_the_9fd0ace_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(tmp_path, [FINAL], usages=[_usage(None, None)]).tokens == [
        {"prompt": 100, "completion": 2}]
    body = {"choices": [{"message": {"content": "x"}}], "usage": {"prompt_tokens": 3}}
    generic = OpenAICompatibleProvider(_card(tmp_path), client=httpx.Client(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=body))))
    result = generic.complete(_request(GOAL))
    assert (result.cache_read_tokens, result.cache_creation_tokens) == (None, None)
    base = _base_module(monkeypatch, LOGGER)
    fields: dict[str, Any] = {
        "run_id": "r", "step": 0, "ts": "t", "agent": "a", "model_id": "m",
        "state_slice_ref": "", "observation_summary": "é", "observation_raw_ref": "",
        "result": "ok", "latency_ms": 1, "outcome": "done"}
    now = TrajectoryStep(action=Action("x"), tokens=TokenUsage(1, 2), **fields)
    old = base.TrajectoryStep(action=base.Action("x"), tokens=base.TokenUsage(1, 2), **fields)
    assert now.to_json_line() == old.to_json_line()


# === I781 the readers of the trajectories =====================================================

def test_i781_the_readers_ignore_the_two_keys(tmp_path: Path) -> None:
    run = _run(tmp_path, [*_fetches(2), FINAL])
    without = tmp_path / "without.jsonl"
    bare = [{**r, "tokens": {k: r["tokens"][k] for k in ("prompt", "completion")}}
            for r in run.records]
    assert bare != run.records
    without.write_text("".join(json.dumps(r) + "\n" for r in bare), encoding="utf-8")
    use = CardUse(campaign_id="cp_1", ts="", event="run", iteration=0,
                  routing=tuple((phase, "claude-card") for phase in ROUTABLE_PHASES),
                  run_ids=(("claude-card", "r"),))
    usage = read_token_usage([use], run.path)
    assert usage == read_token_usage([use], without) and usage.malformed == 0
    assert _read_trajectory(run.path) == _read_trajectory(without)
    steps, malformed = read_steps(run.path)
    assert (steps, malformed) == read_steps(without) and (len(steps), malformed) == (3, 0)


# === I782 thinking and tools ==================================================================

def test_i782_thinking_and_tool_use_are_handled_as_in_9fd0ace(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = _payload(_card(tmp_path), _request(GOAL, ACT, OBS, stop=("X",)))
    assert set(payload) == {"model", "max_tokens", "messages", "system", "tools",
                            "stop_sequences"}
    reply = {"content": [{"type": "thinking", "thinking": "hmm", "signature": "s"},
                         {"type": "text", "text": "ok"}, *_fetches(1)[0]],
             "stop_reason": "tool_use", "usage": _usage(40, 5)}
    old = _base_module(monkeypatch, PROVIDER)._parse_response(copy.deepcopy(reply))
    now = _parse_response(reply)
    for name in ("text", "tool_calls", "finish_reason", "raw", "prompt_tokens",
                 "completion_tokens"):
        assert getattr(now, name) == getattr(old, name), name
    assert now.text == "ok" and now.tool_calls is not None and now.prompt_tokens == 145


# === git helpers, I783 perimeter (skipped without 9fd0ace) ====================================

# CC1 (PLAN §CC1.8): I783 compares BASE..PC1_HEAD, the delivered PC1 state; the working tree is
# taken over by I798
PC1_HEAD = "f0e7a4a"
NEW_TEST = "tests/test_prompt_caching.py"
MARK = "PC1 (PLAN §PC1.7)"
REACT = "src/bughunter/orchestrator/react.py"
PROTOCOL = "src/bughunter/llm/provider.py"
Touch = tuple[set[str], set[str]]  # (AMENDED definitions, ADDED definitions)
SRC_TOUCHES: dict[str, Touch] = {
    PROVIDER: ({"AnthropicProvider", "_parse_response"}, {"_cached_messages", "_reported"}),
    PROTOCOL: ({"CompletionResult"}, set()),
    LOGGER: ({"TokenUsage", "TrajectoryStep"}, {"_CACHE_COUNTERS"}),
    REACT: ({"_Regenerator", "run_react"}, {"_reported_sum", "_step_tokens"}),
}
TEST_TOUCHES: dict[str, Touch] = {
    "tests/test_availability_breaker.py": (
        {"test_i654_b_pins_match_git_show_of_the_base_and_frozen_paths"}, set()),
    "tests/test_escalation_availability.py": ({"FROZEN_PATHS"}, set()),
    "tests/test_escalation_notebook.py": ({"FROZEN_PATHS"}, set()),
    "tests/test_hunter_toolbelt.py": ({
        "test_i667_auto_hunt_deterministic_path_is_byte_for_byte_the_base",
        "test_i673_fix_perimeter_verifier_probe_react_mcp_vuln_untouched",
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}, set()),
    "tests/test_recon_httpx_accept.py": ({
        "_show", "test_i770_perimeter_definitions_and_imports_are_exact",
        "test_i770_every_test_touch_is_marked_and_adds_no_exclude"}, {"HL1_HEAD", "_need_head"}),
}
EXCLUDES: dict[str, list[str]] = {  # the exact MULTISET of added pathspecs
    "tests/test_availability_breaker.py": [*SRC_TOUCHES],
    "tests/test_escalation_availability.py": [*SRC_TOUCHES],
    "tests/test_escalation_notebook.py": [REACT],
    "tests/test_hunter_toolbelt.py": [REACT, REACT],
    "tests/test_recon_httpx_accept.py": [],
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
    probe = _git("cat-file", "-e", f"{PC1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {PC1_HEAD} is absent")


def _out(*argv: str) -> str:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return out.stdout.decode("utf-8")


def _base_module(monkeypatch: pytest.MonkeyPatch, rel: str) -> Any:
    """``rel`` of 9fd0ace executed in a THROWAWAY module (the HL1 pattern)."""
    _need_base()
    package = ".".join(Path(rel).parent.parts[1:])
    name = f"{package}._pc1_base_{Path(rel).stem}"
    module = types.ModuleType(name)
    module.__package__ = package
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_out("show", f"{BASE}:{rel}"), name, "exec"), module.__dict__)
    return module


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of every module-level def / class / assignment (the I770 helper, copied)."""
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


def _imports(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return sorted(out)


def test_i783_perimeter_definitions_and_imports_are_exact() -> None:
    _need_base()
    _need_head()
    changed = set(_out("diff", "--name-only", BASE, PC1_HEAD).splitlines())
    allowed = {"PLAN.md", NEW_TEST, *SRC_TOUCHES, *TEST_TOUCHES}
    assert changed <= allowed, changed - allowed
    assert {f for f in changed if f.startswith("src/")} == set(SRC_TOUCHES)
    assert NEW_TEST in changed  # never stale
    assert not _out("diff", "--name-only", BASE, PC1_HEAD, "--", "tests/golden", "tests/fixtures",
                    "tests/conftest.py", "packaging", "README.md", ".claude", "models")
    for rel, (amended, added) in {**SRC_TOUCHES, **TEST_TOUCHES}.items():
        base_src, now_src = (_out("show", f"{rev}:{rel}") for rev in (BASE, PC1_HEAD))
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added and set(base) <= set(now), rel
        assert {k for k in base if now[k] != base[k]} == amended, rel  # exact, never stale
        new_import = ["bughunter.llm.CompletionResult"] if rel == REACT else []
        assert _imports(now_src) == sorted(_imports(base_src) + new_import), rel


def test_i783_every_test_touch_is_marked_and_the_excludes_are_exact() -> None:
    _need_base()
    _need_head()
    for rel, expected in EXCLUDES.items():
        added = [ln for ln in _out("diff", "-U0", BASE, PC1_HEAD, "--", rel).splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK in ln for ln in added), rel
        found = re.findall(r":\(exclude\)([^\"]*)", "\n".join(added))
        assert Counter(found) == Counter(expected), rel
