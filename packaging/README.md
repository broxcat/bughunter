# bughunter packaging — one MCP server, two front-ends

bughunter is a **provider-agnostic engine** that this build drives with Claude cards. This
folder adds the "external MCP client" brain (Claude / ChatGPT) **without removing or
degrading** the built-in `hunt` brain (cloud Claude card via the native Anthropic API). The
engine, the `scope_guard`, and the skills are **shared**; the brain is just whatever speaks
MCP to the one server.

```
                 ┌────────────────────────────────────────────┐
  Claude Code ──▶ │                                            │
                 │   bughunter mcp serve  (stdio JSON-RPC)     │
  ChatGPT    ──▶ │   ── THE scope gate (in code) ──            │ ──▶ shared engine:
                 │   status recon surface hunt validate        │     recon pipeline,
  card LLM   ──▶ │   http_probe idor_probe [auth_login]        │     ReAct agents,
  (`hunt`)       │                                            │     tools, memory
                 └────────────────────────────────────────────┘
```

- **Livrable A — the server**: `bughunter mcp serve <target>` (see the repo README's "MCP
  server" section). Every MCP `tools/call` passes the scope gate **before** any network
  egress. One server serves both clients below.
- **Livrable B — Claude**: [`claude/`](claude/) — registers the MCP server and points
  Claude at the existing methodology (`AGENTS.md` + `skills/**/SKILL.md`).
- **Livrable C — ChatGPT**: [`chatgpt/`](chatgpt/) — connector config + instruction
  preamble for the **same** server. Not a second integration.
- **Other MCP harnesses** (same server, same guarantees, model-free manifests):
  [`pi/`](pi/) (Pi, `mcp.json`), [`opencode/`](opencode/) (OpenCode, `opencode.json`),
  [`qwencode/`](qwencode/) (Qwen Code, `settings.json`). Each folder: the manifest, a
  README (copy, `BUGHUNTER_TARGET`, User-Agent precedence, Burp port, validation) and an
  instruction preamble.

## The guarantees that hold for every front-end

These are enforced in code by the server, identically for Claude, ChatGPT and the built-in
`hunt` loop:

1. **Scope must be loaded.** The server refuses to start without
   `workspaces/bughunter_<target>/scope.json` in the working directory
   (`$BUGHUNTER_STATE_DIR/bughunter_<target>/scope.json` when set), and refuses any scoped
   tool call if no scope is bound.
2. **Out-of-scope is refused before any send.** For every URL a tool would hit, the gate
   asks the real `ScopeGuard`; one out-of-scope target refuses the whole call.
3. **Mutating tools are off by default.** `auth_login` (and any future mutating tool) is
   hidden and refused unless the operator started the server with `--enable-mutation`.
4. **No credential leaves the server.** `auth_login` keeps the bearer server-side and
   returns only a label; identities are passed to probes by label, never as raw tokens.
5. **No new attack surface.** The connectors expose the capabilities bughunter already
   ships. IDOR stays the only vulnerability family.
6. **No web stack.** The server is stdio JSON-RPC — no HTTP server, no socket, no DB.

## Preflight

```
bughunter --model models/claude-opus.yaml mcp doctor <target>
```

lists exactly what would be exposed (and what is hidden until `--enable-mutation`),
whether a scope is loaded, which external recon tools are installed, and the active card.
