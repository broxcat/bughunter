# bughunter for OpenCode (opencode.ai)

[`opencode.json`](opencode.json) registers the **same** stdio server as every other
front-end (`bughunter mcp serve`) plus the optional Burp MCP server. OpenCode's model is
the brain: the manifest names no model and no card.

## Install

1. `bughunter` on `PATH` (`./scripts/install.sh` from the repo root).
2. Copy `opencode.json` to your project root (or `.opencode/opencode.json`; user-wide:
   `~/.config/opencode/opencode.json`). It is strict JSON, hence valid JSONC; merge its
   `mcp` block if you already have a config.
3. Set the target, then launch OpenCode from the workspace folder:

   ```bash
   export BUGHUNTER_TARGET=example.com
   opencode
   ```

   `{env:BUGHUNTER_TARGET}` is substituted by OpenCode; unset means `""`, and the server
   refuses to start on an empty target (exit 2). `$NAME` is not expanded by OpenCode.
4. Validate: `opencode mcp list` shows `bughunter` and `burp`.
5. Wire the preamble of [`instructions.md`](instructions.md) through the `instructions`
   key.

`burp` carries `"oauth": false`: OpenCode starts an OAuth flow for remote servers by
default, the Burp extension has none.

## Workspace (current directory)

The server is the one `bughunter mcp serve`: it refuses to start without
`workspaces/bughunter_<target>/scope.json` in its working directory (or
`$BUGHUNTER_STATE_DIR/bughunter_<target>/scope.json` when set). Launch the harness from the
folder that holds `workspaces/`; run
`bughunter recon <target>` there once to derive the scope, or write it by hand. Preflight:
`bughunter mcp doctor <target>`. If your harness passes the server only the variables of
the manifest, add `"BUGHUNTER_STATE_DIR": "/absolute/path"` to its environment block.

## User-Agent

The manifest sets `BUGHUNTER_USER_AGENT` to the same literal as the Claude bundle. It is a
**default**, not an override. Precedence, strongest first: `scope.json` `user_agent`
(`bughunter user-agent <target> --set "<UA>"`) > `user_agent` in
`~/.config/bughunter/config.toml` > the manifest's environment value > the built-in
fallback. When it is the value in use, it must be 1 to 256 printable ASCII characters:
anything else (a CR/LF, a tab, a non-ASCII character) makes the server refuse to start
(exit 2, the value is never echoed). The UA is resolved at start-up: restart the server
after changing it.

## Burp Suite MCP (optional)

The `burp` entry points at the PortSwigger **MCP Server** extension (BApp Store, *MCP*
tab), default `http://127.0.0.1:9876/mcp` over streamable HTTP. The URL is a **literal
loopback**: none of these harnesses guarantees a `${VAR:-default}` fallback, so edit the
port in the file if your extension listens elsewhere, or delete the `burp` block to drop
it. bughunter never reads that entry; if Burp is down only that server is unavailable.

## Mutation

Off. `auth_login` is hidden and refused unless the server is started with
`--enable-mutation` appended to its arguments; preview the effect first with
`bughunter mcp doctor <target> --enable-mutation`. The shipped manifest never sets it.

## Format assumptions

From opencode.ai/docs/mcp-servers and /docs/config (V2 docs), not checked against an
OpenCode binary. The shipped file uses the **V2** shape (servers under `mcp.servers`,
`type: "local"` with `command` as one array, `environment`; `type: "remote"` with `url`).
Older OpenCode releases read the **V1** shape, servers directly under `mcp`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "bughunter": {
      "type": "local",
      "command": ["bughunter", "mcp", "serve", "{env:BUGHUNTER_TARGET}"],
      "environment": {"BUGHUNTER_USER_AGENT": "bughunter-research/1.0 (authorized testing)"},
      "enabled": true
    },
    "burp": {"type": "remote", "url": "http://127.0.0.1:9876/mcp", "oauth": false, "enabled": true}
  }
}
```

Use it only if your OpenCode rejects the V2 file. Defaults kept (`timeout`, `codemode`).
