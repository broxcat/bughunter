#!/usr/bin/env bash
# One-shot bootstrap for bughunter. Two harnesses select the external brain:
#
#   --harness claude     (default) Claude Code drives the model-free bughunter MCP server.
#   --harness qwen-code  Qwen Code (local open-weight Qwen model) drives the same server.
#
#   clone -> ./scripts/setup.sh [--harness <h>] -> start Burp + enable its MCP extension
#         -> open the harness in the repo -> /scope /recon /hunt ...
#
# Installs the package + deps, ensures the PROJECT MCP config registers BOTH MCP servers
# (bughunter stdio, model-free; burp HTTP), probes Burp MCP reachability, then runs
# `bughunter doctor`. Idempotent. It does NOT start Burp itself (bughunter never launches Burp).
set -euo pipefail

harness="claude"
while [ $# -gt 0 ]; do
  case "$1" in
    --harness) harness="${2:-}"; shift 2;;
    --harness=*) harness="${1#*=}"; shift;;
    -h|--help) echo "usage: $0 [--harness claude|qwen-code]"; exit 0;;
    *) echo "error: unknown argument '$1' (use --harness claude|qwen-code)" >&2; exit 2;;
  esac
done
case "$harness" in
  claude|qwen-code) ;;
  *) echo "error: --harness must be 'claude' or 'qwen-code' (got '$harness')" >&2; exit 2;;
esac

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

burp_url="${BURP_MCP_URL:-http://127.0.0.1:9876/mcp}"

if [ "$harness" = "claude" ]; then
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
else
  qwen_dir="$repo_root/.qwen"
  qwen_json="$qwen_dir/settings.json"
  mkdir -p "$qwen_dir"
  if [ -f "$qwen_json" ]; then
    echo "==> project .qwen/settings.json present ($qwen_json) — leaving it in place"
  else
    echo "==> writing project .qwen/settings.json (bughunter stdio model-free + burp httpUrl)"
    # Resolve the Burp URL now (bash default); leave ${BUGHUNTER_TARGET} literal for Qwen Code
    # to expand at runtime. No model flag anywhere: the bughunter server is model-free.
    cat > "$qwen_json" <<JSON
{
  "mcpServers": {
    "bughunter": {
      "command": "bughunter",
      "args": ["mcp", "serve", "\${BUGHUNTER_TARGET}"],
      "env": {
        "BUGHUNTER_USER_AGENT": "bughunter-research/1.0 (authorized testing)"
      },
      "trust": false
    },
    "burp": {
      "httpUrl": "${burp_url}",
      "trust": false
    }
  }
}
JSON
  fi
fi

echo "==> probing Burp Suite MCP reachability ($burp_url)"
if command -v curl >/dev/null 2>&1; then
  if curl -fsS -o /dev/null --max-time 2 "$burp_url" 2>/dev/null; then
    echo "    Burp MCP reachable at $burp_url"
  else
    echo "    Burp MCP not reachable (advisory) — start Burp, enable the 'MCP Server'"
    echo "    extension (BApp Store), or set BURP_MCP_URL. bughunter never launches Burp."
  fi
else
  echo "    curl not found — skipping the advisory Burp probe"
fi

echo "==> bughunter doctor --harness $harness"
bughunter doctor --harness "$harness" || true

cat <<'NEXT'

Next:
  1. Start Burp Suite and enable the "MCP Server" extension (install it from the BApp Store).
     Default transport: Streamable HTTP at http://127.0.0.1:9876/mcp (override via BURP_MCP_URL).
  2. export BUGHUNTER_TARGET=example.com   (needs state/<target>/scope.json)
     - claude harness:    export ANTHROPIC_API_KEY=...  (Claude is the brain; one key per card)
     - qwen-code harness: serve a local Qwen model (Ollama/vLLM, OpenAI-compat) and point
       Qwen Code at it. bughunter stays model-free; no key/model-card goes into bughunter.
  3. Open your harness (Claude Code or Qwen Code) in this repo. Both MCP servers connect;
     /scope /recon /hunt ... are available.
NEXT
