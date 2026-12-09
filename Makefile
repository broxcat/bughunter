# Local quality gate — the project's only quality gate (no GitHub CI).
.PHONY: check hooks check-all setup

# One-shot bootstrap: install bughunter + deps, ensure the project .mcp.json registers
# both MCP servers (bughunter + burp), then run `bughunter doctor`.
setup:
	./scripts/setup.sh

# Run the full gate (ruff + mypy + pytest) on the default interpreter.
check:
	./scripts/check.sh

# Enable the versioned git hooks for THIS clone. core.hooksPath is not cloned, so this
# must be run once per clone to arm the pre-push gate.
hooks:
	git config core.hooksPath .githooks
	@echo "git hooks enabled: core.hooksPath=.githooks (pre-push gate active)"

# Run the gate across the supported Python range (pyproject: >=3.11,<3.15). Slower;
# NOT run by the pre-push hook — use it before a release or when touching deps.
check-all:
	@set -e; for v in 3.11 3.12 3.13; do \
		echo "=== Python $$v ==="; \
		uv run --python $$v ruff check .; \
		uv run --python $$v mypy; \
		uv run --python $$v pytest; \
	done; \
	echo "✓ all checks passed on 3.11/3.12/3.13"
