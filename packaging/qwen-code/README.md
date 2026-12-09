# bughunter × Qwen Code harness

Drive the model-free `bughunter` MCP server with a **local, open-weight Qwen model** through
[Qwen Code](https://github.com/QwenLM/qwen-code) (a fork of Gemini CLI) as the external brain.

bughunter stays model-free: it ships no Qwen model card and no API key. Qwen Code is the brain;
bughunter only exposes recon/read tools over MCP and enforces scope **in code**
(`security/scope_guard.py`). The autonomous Claude-only engine is unchanged and is not what runs
under this harness.

> This flow puts **no key and no model card** into bughunter. The model lives entirely on the
> Qwen Code side.

## Layout

```
packaging/qwen-code/
├── .qwen/
│   ├── settings.json          # mcpServers: bughunter (stdio) + burp (httpUrl)
│   └── commands/*.toml         # 7 custom commands (scope/recon/surface/hunt/validate/report/campaign)
├── QWEN.md                     # rules of engagement + command/skill list
└── README.md                   # this file
```

- Qwen Code reads project config from `.qwen/settings.json` and the context file `QWEN.md`.
- stdio MCP servers use `{command, args, env, trust}`; a **Streamable HTTP** server uses the
  `httpUrl` key (NOT `url`, which is SSE). Custom commands are `.toml` files under
  `.qwen/commands/` with a required `prompt` (and optional `description`), using the `{{args}}`
  placeholder. `${VAR}` / `${VAR:-default}` expansion is supported in settings string values.

## Install & run

1. **Install Qwen Code** (follow its README) and `bughunter` (`uv pip install -e .` or
   `pipx install .`), so `bughunter` is on your `PATH`.
2. **Set the target.** `export BUGHUNTER_TARGET=example.com` — it must have
   `state/<target>/scope.json` (the server refuses to start without a scope).
3. **Serve a local Qwen model** on an OpenAI-compatible endpoint — e.g.
   `ollama run qwen2.5-coder` or a vLLM server — and point **Qwen Code** at that endpoint in its
   own model configuration. bughunter never sees the model or the endpoint.
4. **Start Burp Suite** and enable the "MCP Server" extension (BApp Store). Default transport:
   Streamable HTTP at `http://127.0.0.1:9876/mcp` (override via `BURP_MCP_URL`).
5. **Materialise the project `.qwen`:** run `./scripts/setup.sh --harness qwen-code`, which
   writes the project `.qwen/settings.json` (both MCP servers, model-free), probes Burp MCP
   reachability, and runs `bughunter doctor --harness qwen-code`.
6. **Open Qwen Code in the repo.** Both MCP servers connect; the `/scope /recon /surface /hunt
   /validate /report /campaign` commands are available.

## Notes

- `${BUGHUNTER_TARGET}` is left unresolved in `settings.json` so Qwen Code expands it at runtime;
  `setup.sh` resolves `${BURP_MCP_URL:-http://127.0.0.1:9876/mcp}` when it writes the project copy.
- Mutation stays **OFF** by default and no new offensive probe is exposed over MCP — the surface
  is the same read-only recon/IDOR surface as the Claude harness.
- Reports are drafts for the human. The tool submits nothing, anywhere.
