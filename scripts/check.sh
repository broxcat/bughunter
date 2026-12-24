#!/usr/bin/env bash
# Local quality gate — the project's only quality gate (no GitHub CI).
# Runs lint -> type-check -> tests on the default interpreter, stopping at the first
# failure. No network, nothing outside the repo.
set -euo pipefail

# uv is a standalone binary that often lives in ~/.local/bin, which is NOT always on
# PATH inside a git hook's environment. Make sure it's reachable.
export PATH="$HOME/.local/bin:$PATH"

# Run from the repo root regardless of the caller's working directory.
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if ! command -v uv >/dev/null 2>&1; then
  echo "error: 'uv' not found on PATH — install uv or add ~/.local/bin to PATH" >&2
  exit 127
fi

echo "==> ruff check"
uv run ruff check .

echo "==> mypy"
uv run mypy

echo "==> pytest"
uv run pytest -n auto --dist loadscope

echo "✓ all checks passed"
