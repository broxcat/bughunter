"""Child processes of ``tests/test_cost_meter.py`` (run with ``sys.executable -B``).

``hammer <state_root> <cap> <amount> <now>``: reserve until refused, print the count.
``hold <state_root> <cap> <now> <card>``: one real ``HaltingProvider.complete`` whose model
call prints ``in-call`` then blocks on stdin until the parent SIGKILLs the process.
``lock <path>``: hold the flock of ``path``, print ``locked``, block on stdin.

No network, no model: the inner provider is a fake. The clock is the given constant."""

from __future__ import annotations

import sys
from pathlib import Path

from bughunter.llm import CompletionRequest, CompletionResult, load_model_card
from bughunter.llm.halting import HaltingProvider
from bughunter.security import CostMeter, HaltSource, KillSwitch, capstore, cost_meter_path


def block(word: str) -> None:
    print(word, flush=True)
    sys.stdin.read()


class Inner:
    def complete(self, req: CompletionRequest) -> CompletionResult:
        block("in-call")
        return CompletionResult(text="{}", prompt_tokens=1, completion_tokens=1,
                                finish_reason="stop", tool_calls=None,
                                raw={"usage": {"prompt_tokens": 1, "completion_tokens": 1}})


def main(argv: list[str]) -> int:
    if argv[0] == "lock":
        with capstore.locked(Path(argv[1])):
            block("locked")
        return 0
    root, cap = Path(argv[1]), int(argv[2])
    if argv[0] == "hammer":
        amount, now = int(argv[3]), float(argv[4])
        meter = CostMeter(cost_meter_path(root), cap=cap, currency="EUR", clock=lambda: now)
        granted = 0
        while meter.reserve(amount) is not None:
            granted += 1
        print(granted, flush=True)
        return 0
    now = float(argv[3])
    meter = CostMeter(cost_meter_path(root), cap=cap, currency="EUR", clock=lambda: now)
    halts = HaltSource(kill=KillSwitch((root / "KILL",)), cost=meter)
    HaltingProvider(Inner(), halts, card=load_model_card(argv[4])).complete(CompletionRequest(
        messages=[], max_tokens=8, stop=[], temperature=0.0, top_p=1.0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
