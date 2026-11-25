"""Minimal ReAct loop (observe → think → act), shared by runtime agents.

Each step: assemble a fresh minimal context (system + trimmed history), ask the model
for ONE tool-call, enforce scope via the tool, log the trajectory, repeat until the
model emits ``final`` or ``max_steps`` is reached. Raw tool output never enters the
context — only the capped, scrubbed summary does.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger
from bughunter.llm import (
    Budget,
    ChatMessage,
    ChatTemplate,
    CompletionRequest,
    ModelCard,
    Provider,
    RepairExhausted,
    ToolCall,
    ToolSpec,
    parse_with_repair,
)
from bughunter.security import ScopeGuard
from bughunter.tools import RunCtx, ScopeViolation, Tool, ToolResult

from .context import Task, build_context


@dataclass
class StepResult:
    step: int
    action: ToolCall
    observation: ToolResult | None
    error: str | None
    done: bool


def _request(card: ModelCard, messages: list[ChatMessage]) -> CompletionRequest:
    return CompletionRequest(
        messages=messages,
        max_tokens=card.max_output_tokens,
        stop=list(card.stop),
        temperature=card.temperature,
        top_p=card.top_p,
    )


class _Regenerator:
    """Callable[[str], str] for parse_with_repair: re-asks the model with a repair prompt."""

    def __init__(
        self, provider: Provider, card: ModelCard, messages: list[ChatMessage], last_text: str
    ) -> None:
        self._provider = provider
        self._card = card
        self._messages = messages
        self.last_text = last_text

    def __call__(self, prompt: str) -> str:
        repair_msgs = [
            *self._messages,
            ChatMessage(role="assistant", content=self.last_text),
            ChatMessage(role="user", content=prompt),
        ]
        retry = self._provider.complete(_request(self._card, repair_msgs))
        self.last_text = retry.text
        return retry.text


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
) -> list[ChatMessage]:
    base = build_context(
        task,
        template=template,
        tool_specs=tool_specs,
        agents_md=agents_md,
        skill_md=skill_md,
        reasoning=reasoning,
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
) -> list[StepResult]:
    results: list[StepResult] = []
    history: list[tuple[str, str]] = []

    for step in range(1, task.max_steps + 1):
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
        )
        started = time.monotonic()
        result = provider.complete(_request(card, messages))
        regenerate = _Regenerator(provider, card, messages, result.text)

        tokens = TokenUsage(prompt=result.prompt_tokens, completion=result.completion_tokens)
        try:
            call = parse_with_repair(result.text, regenerate, template)
        except RepairExhausted as exc:
            latency = int((time.monotonic() - started) * 1000)
            logger.log_step(
                agent=task.agent,
                action=Action(tool="<unparsed>", args={}),
                observation_summary=str(exc),
                observation_raw_ref="",
                result="parse_failed",
                tokens=tokens,
                latency_ms=latency,
                outcome="parse_failed",
            )
            results.append(StepResult(step, ToolCall("<unparsed>", {}), None, str(exc), True))
            break

        latency = int((time.monotonic() - started) * 1000)

        if call.tool == "final":
            logger.log_step(
                agent=task.agent,
                action=Action(tool="final", args=call.args),
                observation_summary="",
                observation_raw_ref="",
                result="final",
                tokens=tokens,
                latency_ms=latency,
                outcome="done",
            )
            results.append(StepResult(step, call, None, None, True))
            break

        observation: ToolResult | None = None
        tool = tools.get(call.tool)
        if tool is None:
            summary = f"unknown tool: {call.tool}"
            raw_ref, result_str, outcome = "", "error", "unknown_tool"
        else:
            try:
                observation = tool.run(call.args, guard, ctx)
                summary, raw_ref = observation.summary, observation.raw_ref
                result_str, outcome = "ok", "observed"
            except ScopeViolation as sv:
                summary = f"scope denied [{sv.decision.reason}]: {sv.decision.detail}"
                raw_ref, result_str, outcome = "", "scope_denied", "scope_denied"
            except (ValueError, RuntimeError) as ex:
                summary = f"tool error: {ex}"
                raw_ref, result_str, outcome = "", "error", "tool_error"

        logger.log_step(
            agent=task.agent,
            action=Action(tool=call.tool, args=call.args),
            observation_summary=summary,
            observation_raw_ref=raw_ref,
            result=result_str,
            tokens=tokens,
            latency_ms=latency,
            outcome=outcome,
        )
        history.append((result.text, summary))
        results.append(StepResult(step, call, observation, None, False))

    return results
