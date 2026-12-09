#!/usr/bin/env bash
# One-shot bootstrap for the Claude-only, Claude-Code-driven bughunter.
#
#   clone -> ./scripts/setup.sh -> start Burp + enable its MCP extension
#         -> open Claude Code in the repo -> /scope /recon /hunt ...
#
# Installs the package + deps, ensures the PROJECT .mcp.json registers BOTH MCP servers
# (bughunter stdio, model-free; burp HTTP), then runs `bughunter doctor`. Idempotent.
# It does NOT start Burp itself (bughunter never launches Burp).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

echo "==> installing bughunter (editable) + deps"
if command -v uv >/dev/null 2>&1; then
  uv pip install -e .
elif command -v pipx >/dev/null 2>&1; then
  pipx install --force .
elif command -v pip >/dev/null 2>&1; then
  pip install -e .
else
  echo "error: need one of uv / pipx / pip on PATH to install bughunter" >&2
  exit 127
fi

mcp_json="$repo_root/.mcp.json"
if [ -f "$mcp_json" ]; then
  echo "==> project .mcp.json present ($mcp_json) — leaving it in place"
else
  echo "==> writing project .mcp.json (bughunter stdio model-free + burp HTTP)"
  cat > "$mcp_json" <<'JSON'
{
  "mcpServers": {
    "bughunter": {
      "type": "stdio",
      "command": "bughunter",
      "args": ["mcp", "serve", "${BUGHUNTER_TARGET}"],
      "env": {
        "BUGHUNTER_USER_AGENT": "bughunter-research/1.0 (authorized testing)"
      }
    },
    "burp": {
      "type": "http",
      "url": "${BURP_MCP_URL:-http://127.0.0.1:9876/mcp}"
    }
  }
}
JSON
fi

echo "==> bughunter doctor"
bughunter doctor || true

cat <<'NEXT'

Next:
  1. Start Burp Suite and enable the "MCP Server" extension (install it from the BApp Store).
     Default transport: Streamable HTTP at http://127.0.0.1:9876/mcp (override via BURP_MCP_URL).
  2. export ANTHROPIC_API_KEY=...   (Claude is the brain; one key for every card)
     export BUGHUNTER_TARGET=example.com   (needs state/<target>/scope.json)
  3. Open Claude Code in this repo. Both MCP servers connect; /scope /recon /hunt ... are available.
NEXT
