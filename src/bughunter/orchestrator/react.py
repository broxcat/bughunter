"""Minimal ReAct loop (observe → think → act), shared by runtime agents.

Each step: assemble a fresh minimal context (system + trimmed history), ask the model
for ONE tool-call, enforce scope via the tool, log the trajectory, repeat until the
model emits ``final`` or ``max_steps`` is reached. Raw tool output never enters the
context — only the capped, scrubbed summary does.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import httpx

from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger
from bughunter.llm import (
    Budget,
    BudgetExceeded,
    ChatMessage,
    ChatTemplate,
    CompletionRequest,
    CompletionResult,
    ModelCard,
    Provider,
    RepairExhausted,
    ToolCall,
    ToolSpec,
    canonical_action_json,
    native_tool_schema,
    parse_native_tool_calls,
    parse_with_repair,
    strip_reasoning,
)
from bughunter.llm.cost import RunCostReached
from bughunter.security import ScopeGuard
from bughunter.tools import RunCtx, ScopeViolation, Tool, ToolResult, cap_summary
from bughunter.tools.safety import redact_args, redact_observation_text

from .context import Task, build_context
from .run_control import STOPPED_TOOL, RunControl

# S2.5-2 (PLAN §H.2(b)): reads the MONOTONIC number of requests handed to the transport by the
# HttpClient the tools share (``HttpClient.sent_count``). The seam is a callable so ``react``
# never depends on ``tools.http`` (hyp. 105).
SentCounter = Callable[[], int]


@dataclass
class StepResult:
    step: int
    action: ToolCall
    observation: ToolResult | None
    error: str | None  # BH84: the ``DecisionReason`` when the guard refused the call
    done: bool
    # S2-6 (PLAN §S2.7): the ``outcome`` already logged for this step ("observed",
    # "scope_denied", "partial_refused" (S2.5-2, §H.2), "unknown_tool", "tool_error", "done",
    # "parse_failed", "budget_exceeded", "cost_cap", "early_stop" (CC1)). FINAL and defaulted:
    # positional construction is unchanged.
    outcome: str = ""


_ERROR_EXCERPT = 160  # chars of an exception message kept in an observation


def _observation(text: str, ctx: RunCtx) -> str:
    """The single gate for ANY free-text fed back to the model or written to a trajectory.

    Cap first to bound the work on possibly huge raw text, then run the credential
    regex net (the secondary filet, after the cap), then re-cap so a placeholder that is
    longer than the short value it replaced cannot push the summary back over the cap.
    Applies to tool output, scope denials, unknown tools, tool errors and failures.
    """
    capped, _ = cap_summary(text, ctx)
    scrubbed = redact_observation_text(capped)
    final, _ = cap_summary(scrubbed, ctx)
    return final


def _request(
    card: ModelCard,
    messages: list[ChatMessage],
    tools: list[dict[str, object]] | None = None,
) -> CompletionRequest:
    return CompletionRequest(
        messages=messages,
        max_tokens=card.max_output_tokens,
        stop=list(card.stop),
        temperature=card.temperature,
        top_p=card.top_p,
        tools=tools,
    )


def _reported_sum(*counts: int | None) -> int | None:
    """Sum of the reported counters; ``None`` when none is reported."""
    known = [c for c in counts if c is not None]
    return sum(known) if known else None


class _Regenerator:
    """Callable[[str], str] for parse_with_repair: re-asks the model with a repair prompt.

    The repair turn shows the model only the VISIBLE part of its failed output (all
    reasoning stripped) and is budget-enforced like any other prompt.
    """

    def __init__(
        self,
        provider: Provider,
        card: ModelCard,
        template: ChatTemplate,
        budget: Budget,
        messages: list[ChatMessage],
        last_text: str,
        check: Callable[[], None] | None = None,
    ) -> None:
        self._provider = provider
        self._card = card
        self._template = template
        self._budget = budget
        self._messages = messages
        self.last_text = last_text
        self._check = check
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.cache_read_tokens: int | None = None
        self.cache_creation_tokens: int | None = None

    def __call__(self, prompt: str) -> str:
        if self._check is not None:
            self._check()  # P1b (S4-9c): before the tokenizer and the repair call
        visible = strip_reasoning(self.last_text, self._template).strip()
        reserve = self._card.max_output_tokens
        with_echo = [
            *self._messages,
            ChatMessage(role="assistant", content=visible or "(no visible output)"),
            ChatMessage(role="user", content=prompt),
        ]
        # The prompt PLUS the output reserve must fit. If the echo of the failed output
        # is what overflows, drop it; raise only if even the bare repair prompt is over.
        if self._budget.fits(with_echo, reserve):
            repair_msgs = with_echo
        else:
            repair_msgs = [*self._messages, ChatMessage(role="user", content=prompt)]
            self._budget.enforce(repair_msgs)
        retry = self._provider.complete(_request(self._card, repair_msgs))
        self.prompt_tokens += retry.prompt_tokens
        self.completion_tokens += retry.completion_tokens
        self.cache_read_tokens = _reported_sum(self.cache_read_tokens, retry.cache_read_tokens)
        self.cache_creation_tokens = _reported_sum(self.cache_creation_tokens,
                                                   retry.cache_creation_tokens)
        self.last_text = retry.text
        return retry.text


def _step_tokens(result: CompletionResult, regenerate: _Regenerator) -> TokenUsage:
    """The usage of one step: its completion plus every repair turn."""
    return TokenUsage(
        prompt=result.prompt_tokens + regenerate.prompt_tokens,
        completion=result.completion_tokens + regenerate.completion_tokens,
        cache_read=_reported_sum(result.cache_read_tokens, regenerate.cache_read_tokens),
        cache_creation=_reported_sum(result.cache_creation_tokens,
                                     regenerate.cache_creation_tokens),
    )


def _parse_completion(
    result: object,
    regenerate: _Regenerator,
    template: ChatTemplate,
    *,
    native: bool,
) -> ToolCall:
    """Resolve ONE tool call, for both ``tool_calling`` modes.

    Native: if the server returned structured ``tool_calls``, use the first. Otherwise
    (prompted card, or a native server that answered with content) fall back to the
    prompted JSON-envelope parser with its reasoning-stripping + repair loop. Both modes
    therefore parse — switching modes is a model-card lever, not a code change.
    """
    if native:
        tool_calls = getattr(result, "tool_calls", None)
        if tool_calls:
            calls = parse_native_tool_calls(tool_calls)
            if calls:
                return calls[0]
    return parse_with_repair(getattr(result, "text", ""), regenerate, template)


def _assemble(
    task: Task,
    *,
    template: ChatTemplate,
    tool_specs: list[ToolSpec],
    agents_md: str,
    skill_md: str,
    reasoning: str,
    history: list[tuple[str, str]],
    budget: Budget,
    reserve_output: int,
    skills_root: Path | None = None,
    base_messages: list[ChatMessage] | None = None,
) -> list[ChatMessage]:
    # A caller may supply a pre-built base (e.g. the validator's independent context);
    # otherwise assemble the normal fresh context, including the skill manifest.
    base = (
        list(base_messages)
        if base_messages is not None
        else build_context(
            task,
            template=template,
            tool_specs=tool_specs,
            agents_md=agents_md,
            skill_md=skill_md,
            reasoning=reasoning,
            skills_root=skills_root,
        )
    )

    def materialise(hist: list[tuple[str, str]]) -> list[ChatMessage]:
        msgs = list(base)
        for action_text, observation in hist:
            msgs.append(ChatMessage(role="assistant", content=action_text))
            msgs.append(ChatMessage(role="user", content=f"OBSERVATION:\n{observation}"))
        return msgs

    kept = list(history)
    messages = materialise(kept)
    # Reconstruct within the model-bound budget: drop oldest history until it fits.
    while kept and not budget.fits(messages, reserve_output):
        kept.pop(0)
        messages = materialise(kept)
    budget.enforce(messages)  # raises BudgetExceeded if even the trimmed context overflows
    return messages


def _check_llm_stop(guard: ScopeGuard) -> None:
    """``Halt`` when a kill flag is engaged (S4-10a, PLAN §S4.19.1: never a mere stop request),
    then when the LLM stop is (S4-9c, §S4.18.3); a guard without a halt source checks nothing
    (the model provider has its own check)."""
    if guard.halts is not None:
        guard.halts.check_kill()
        guard.halts.check_llm()


def run_react(
    task: Task,
    *,
    card: ModelCard,
    provider: Provider,
    template: ChatTemplate,
    budget: Budget,
    guard: ScopeGuard,
    tools: dict[str, Tool],
    tool_specs: list[ToolSpec],
    ctx: RunCtx,
    logger: TrajectoryLogger,
    agents_md: str = "",
    skill_md: str = "",
    reasoning: str = "never",
    skills_root: Path | None = None,
    base_messages: list[ChatMessage] | None = None,
    sent_count: SentCounter | None = None,
    control: RunControl | None = None,
) -> list[StepResult]:
    """Run the loop. ``sent_count`` (S2.5-2, §H.2(b)) reads the shared HttpClient's emission
    counter: a scope refusal AFTER >= 1 request of the same tool call is ``partial_refused``;
    ``None`` => every ScopeViolation stays ``scope_denied`` (byte-identical to before).
    ``control`` (CC1): the cost cap of the run and the early stop of this track, checked
    before every model call; both END the loop like a ``final`` does — the steps taken are
    returned and one last step logs the reason. ``None`` => neither (as before)."""
    try:
        track = None
        if control is not None:  # named by what it tests: ``task.skill`` is the agent's default
            point = task.state_slice.get("endpoint")
            track = control.track(
                f"{task.agent}/{task.state_slice.get('family', task.skill)}"
                + (f" {point.get('path', '')}" if isinstance(point, dict) else ""))

        def stopped(step: int, outcome: str, reason: str) -> StepResult:
            logger.log_step(
                agent=task.agent, action=Action(tool=STOPPED_TOOL, args={}),
                observation_summary=reason, observation_raw_ref="", result=outcome,
                tokens=TokenUsage(prompt=0, completion=0), latency_ms=0, outcome=outcome)
            return StepResult(step, ToolCall(STOPPED_TOOL, {}), None, reason, True,
                              outcome=outcome)

        results: list[StepResult] = []
        history: list[tuple[str, str]] = []
        native = card.tool_calling == "native"
        native_tools = native_tool_schema(tool_specs) if native else None

        for step in range(1, task.max_steps + 1):
            _check_llm_stop(guard)  # P1 (S4-9c): before the tokenizer, the budget and the model
            stop = track.stop() if track is not None else None
            if stop is not None:
                results.append(stopped(step, *stop))
                break
            messages = _assemble(
                task,
                template=template,
                tool_specs=tool_specs,
                agents_md=agents_md,
                skill_md=skill_md,
                reasoning=reasoning,
                history=history,
                budget=budget,
                reserve_output=card.max_output_tokens,
                skills_root=skills_root,
                base_messages=base_messages,
            )
            started = time.monotonic()
            try:
                result = provider.complete(_request(card, messages, native_tools))
            except RunCostReached as exc:  # nothing was sent
                results.append(stopped(step, "cost_cap", str(exc)))
                break
            regenerate = _Regenerator(provider, card, template, budget, messages, result.text,
                                      lambda: _check_llm_stop(guard))
            try:
                call = _parse_completion(result, regenerate, template, native=native)
            except (RepairExhausted, BudgetExceeded, RunCostReached) as exc:
                _check_llm_stop(guard)  # P3b (S4-9c): no failed step because of the stop
                failure = ("budget_exceeded" if isinstance(exc, BudgetExceeded)
                           else "cost_cap" if isinstance(exc, RunCostReached) else "parse_failed")
                # The step's cost includes every repair turn, not just the first completion.
                tokens = _step_tokens(result, regenerate)
                latency = int((time.monotonic() - started) * 1000)
                logger.log_step(
                    agent=task.agent,
                    action=Action(tool="<unparsed>", args={}),
                    observation_summary=_observation(str(exc), ctx),
                    observation_raw_ref="",
                    result=failure,
                    tokens=tokens,
                    latency_ms=latency,
                    outcome=failure,
                )
                results.append(StepResult(step, ToolCall("<unparsed>", {}), None, str(exc), True,
                                          outcome=failure))
                break

            tokens = _step_tokens(result, regenerate)
            latency = int((time.monotonic() - started) * 1000)

            if call.tool == "final":
                logger.log_step(
                    agent=task.agent,
                    action=Action(tool="final", args=redact_args(call.args)),
                    observation_summary="",
                    observation_raw_ref="",
                    result="final",
                    tokens=tokens,
                    latency_ms=latency,
                    outcome="done",
                )
                results.append(StepResult(step, call, None, None, True, outcome="done"))
                break

            _check_llm_stop(guard)  # P3 (S4-9c): no action (unknown tool included) once stopped
            observation: ToolResult | None = None
            refused: str | None = None
            tool = tools.get(call.tool)
            if tool is None:
                summary = f"unknown tool: {call.tool}"
                raw_ref, result_str, outcome = "", "error", "unknown_tool"
            else:
                before = sent_count() if sent_count is not None else 0
                try:
                    observation = tool.run(call.args, guard, ctx)
                    summary, raw_ref = observation.summary, observation.raw_ref
                    result_str, outcome = "ok", "observed"
                except ScopeViolation as sv:
                    refused = sv.decision.reason
                    # Requests this call handed to the transport before the refusal (calls are
                    # sequential on the shared client, so the delta is this call's own).
                    sent = (sent_count() - before) if sent_count is not None else 0
                    if sent >= 1:
                        summary = (f"scope denied after {sent} request(s) sent "
                                   f"[{sv.decision.reason}]: {sv.decision.detail}")
                        raw_ref, result_str, outcome = "", "partial_refused", "partial_refused"
                    else:
                        summary = f"scope denied [{sv.decision.reason}]: {sv.decision.detail}"
                        raw_ref, result_str, outcome = "", "scope_denied", "scope_denied"
                except (ValueError, RuntimeError, httpx.HTTPError) as ex:
                    # Error messages can quote raw target bytes (httpx protocol errors embed
                    # header lines): keep the type and a short excerpt only.
                    summary = f"tool error: {type(ex).__name__}: {str(ex)[:_ERROR_EXCERPT]}"
                    raw_ref, result_str, outcome = "", "error", "tool_error"

            summary = _observation(summary, ctx)

            logger.log_step(
                agent=task.agent,
                # The tool ran with the real args; only the persisted copy is scrubbed.
                action=Action(tool=call.tool, args=redact_args(call.args)),
                observation_summary=summary,
                observation_raw_ref=raw_ref,
                result=result_str,
                tokens=tokens,
                latency_ms=latency,
                outcome=outcome,
            )
            # History holds ONLY the canonical parsed action: never the raw completion,
            # never reasoning, and after a repair it is the CORRECTED action.
            history.append((canonical_action_json(call), summary))
            results.append(StepResult(step, call, observation, refused, False, outcome=outcome))
            if track is not None:
                track.observe(call, summary, None if observation is None else observation.facts)

        return results
    except Exception:  # P8 (S4-9c): stopped => Halt, never a failure; else the SAME exception
        _check_llm_stop(guard)
        raise
