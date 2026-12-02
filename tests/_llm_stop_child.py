"""Real child process of ``tests/test_llm_stop_runner.py`` (run with ``sys.executable -B``):
``bughunter.cli.main(<argv>)`` with a scripted model, a benign in-memory target and a fake
recon runner — no network (``connect`` raises), no model, frozen clocks, its OWN signal
handlers. Environment (test only): ``LLM_STOP_OUT`` = a JSONL file outside the state root,
one line per run ``{"code", "calls", "requests", "recon"}``; ``LLM_STOP_POSE=1`` = a human
runs ``runner kill --llm`` while the first model call is in flight."""

from __future__ import annotations

import json
import os
import socket
import sys
import types
from pathlib import Path
from typing import Any

import httpx

from _unattended_rig import FROZEN, Clock, FakeRecon, _Tokens
from bughunter import cli
from bughunter.orchestrator import recon_pipeline
from bughunter.security import scope_guard
from bughunter.tools.http import HttpClient
from bughunter.tools.recon import external
from test_halt_engine import Brain, Target


def _refuse(*_a: object, **_k: object) -> Any:
    raise AssertionError("network access in an LLM-stop child")


def main(argv: list[str]) -> int:
    socket.socket.connect = _refuse  # type: ignore[method-assign]
    clock = Clock(FROZEN)
    pose = os.environ.get("LLM_STOP_POSE") == "1"
    brain = Brain(lambda n: cli.main(["runner", "kill", "--llm"]) if pose and n == 1 else None)
    target, recon = Target(), FakeRecon(clock)
    transport = httpx.MockTransport(target)
    patched: Any = cli
    patched.OpenAICompatibleProvider = lambda card: brain
    patched.make_counter = lambda card, provider=None: _Tokens()
    patched.HttpClient = lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport))
    patched._unattended_clock = clock
    guard_module: Any = scope_guard
    guard_module.time = types.SimpleNamespace(time=clock)
    pipeline: Any = recon_pipeline
    pipeline.SubprocessRunner = lambda: recon
    pipeline._monotonic = clock
    tools: Any = external
    tools.DEFAULT_SUBFINDER_PROVIDERS = os.environ["LLM_STOP_OUT"] + ".absent"
    code = cli.main(argv)
    with Path(os.environ["LLM_STOP_OUT"]).open("a", encoding="utf-8") as out:
        out.write(json.dumps({"code": code, "calls": len(brain.requests),
                              "requests": len(target.seen), "recon": len(recon.runs)}) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
