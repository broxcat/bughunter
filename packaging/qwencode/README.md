# bughunter for Qwen Code

[`settings.json`](settings.json) registers the **same** stdio server as every other
front-end (`bughunter mcp serve`) plus the optional Burp MCP server. Qwen Code's model is
the brain: the manifest names no model and no card.

## Install

1. `bughunter` on `PATH` (`./scripts/install.sh` from the repo root).
2. Copy `settings.json` to `.qwen/settings.json` in your project (user-wide:
   `~/.qwen/settings.json`); merge its `mcpServers` block if the file already exists.
3. Set the target, then launch Qwen Code from the workspace folder:

   ```bash
   export BUGHUNTER_TARGET=example.com
   qwen
   ```

   Qwen Code expands `$VAR` / `${VAR}` in the strings of the file. An unknown variable is
   left as is: the server then looks for `workspaces/bughunter_${BUGHUNTER_TARGET}/scope.json`,
   does not find it and refuses to start (exit 2, nothing created).
4. Validate: `qwen mcp list` shows `bughunter` and `burp`.
5. Wire the preamble of [`instructions.md`](instructions.md) into `QWEN.md`.

No `trust` key is shipped: Qwen Code asks for confirmation before each tool call. Add
`"trust": true` to the `bughunter` entry only if you accept skipping those prompts.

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

From the Qwen Code docs (developers/tools/mcp-server), not checked against a `qwen`
binary: `mcpServers.<name>` with `command`/`args`/`env` (stdio); streamable HTTP is
`httpUrl` (`url` means SSE, so `burp` uses `httpUrl`); no `${VAR:-default}`; an unknown
variable stays literal (behaviour inherited from Gemini CLI).
