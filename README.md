# bughunter

CLI assistant for **authorized** web vulnerability research (bug-bounty, YesWeHack
style). The hunting is performed by RUNTIME agents (Recon / Hunter / Validator /
Reporter) running on **your local LLM** (Qwen or any OpenAI-compatible endpoint).
No web UI, no server, no server database — CLI + files only.

> Use only against targets you are explicitly authorized to test. Scope is enforced
> in code by a mandatory `scope_guard`; the LLM cannot structurally leave scope.

## Install

```bash
# uv manages Python + deps (see .python-version -> 3.12)
uv sync
uv run bughunter --help
```

## Model-agnostic by design

The **only** thing that changes between models is the `--model <card.yaml>` file.

```bash
# 27B dense
uv run bughunter hunt --target acme --model models/qwen3-27b.yaml

# Same command, MoE — change ONLY --model
uv run bughunter hunt --target acme --model models/qwen3-moe-a3b.yaml
```

## Local endpoint for the P0 smoke test

P0 exercises the plumbing (ReAct loop, tool protocol, scope_guard, budget) with a
**small fast model**, not the big Qwen. The endpoint URL always comes from the model
card (`endpoint:`), default `http://localhost:8080/v1`.

- **llama.cpp (HIP/ROCm)**: serve an OpenAI-compatible endpoint on `:8080`.
- **Ollama variant**: `ollama serve` + a 7B; point the card at
  `http://localhost:11434/v1`.

Switch to the real Qwen in P1.

## Layout

See [`PLAN.md`](PLAN.md) for the frozen interfaces, data schemas and the model-card
contract. Build is performed by the Agent Team in `.claude/agents/`.

## Status

**P0 — Fondations** (in progress). See `PLAN.md` §12 for the roadmap.
