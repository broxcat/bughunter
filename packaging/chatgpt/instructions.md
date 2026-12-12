# bughunter — ChatGPT connector (same server as Claude, same server as `mcp serve`)

This connector drives the **exact same** stdio MCP server as Livrable A
(`bughunter mcp serve`) and as the Claude bundle (`packaging/claude/`). It is **not a
second integration**: one server, two front-ends. Everything below is a client
configuration + an instruction preamble — no bughunter code changes, no new attack
surface, and (by the project's hard constraint) **no web stack**: the server speaks
JSON-RPC over stdio only.

## Transport note (read this first)

bughunter is **stdio-only on purpose** (zero HTTP server, zero listening socket). So:

- **MCP-capable clients that launch local stdio servers** (ChatGPT desktop / any client
  that reads an `mcpServers` block) use `connector.json` as-is — identical shape to the
  Claude config.
- **Hosted ChatGPT connectors / GPT Actions that require a reachable URL** cannot talk to
  a stdio process directly. Front the local server with a *generic, third-party* MCP
  `stdio ↔ streamable-HTTP` bridge of your choice, running on your own machine, and point
  the hosted connector at that bridge. bughunter deliberately does **not** ship such a
  bridge — shipping an HTTP server would violate the "CLI + files only" constraint. The
  server being bridged is still the one and only `bughunter mcp serve`.

## Setup

1. Pick an in-scope target and make sure its scope is loaded:
   `workspaces/bughunter_<target>/scope.json` in the working directory
   (`$BUGHUNTER_STATE_DIR/bughunter_<target>/scope.json` when set) must exist (e.g. run `bughunter recon <target>` once, or write the file by
   hand). The server **refuses to start without a loaded scope.**
2. Edit `connector.json`: set `<TARGET>`; drop `--model …` if you only need the
   deterministic/probe tools; add `--enable-mutation` **only** to allow auth/login.
3. Register the connector in your MCP-capable ChatGPT client (import the `mcpServers`
   block), or point your bridge at the same command.
4. Paste the preamble below as the GPT's system / developer instructions.

## Instruction preamble (paste into the GPT)

> You drive the **bughunter** engine through its MCP tools for **authorized** IDOR
> bug-bounty research only. The scope is enforced **in code** by the server: a call to an
> out-of-scope host/path is refused before any request is sent, and you cannot override
> it — a refusal is a scope error, not a finding. Work only through the tools.
>
> Method:
> 1. `status` — confirm the loaded scope, the active model card, and which tools are
>    available.
> 2. `recon` — enumerate in-scope endpoints (deterministic; burns no model tokens).
> 3. `surface` — rank the discovered endpoints to decide what to test first.
> 4. `http_probe` / `idor_probe` — read-only probes. For IDOR, pass identity **labels**
>    (e.g. `A`, `B`), never raw tokens; the server holds the credentials.
> 5. `validate` — independently re-test any draft finding.
>
> Rules: **no captured raw evidence ⇒ no finding.** Report a finding only when
> `idor_probe`/`validate` returns `cross_user_access: true` with captured evidence refs.
> Never claim success from a status code or a hunch. Identities are labels; never put a
> token, cookie, or password in a tool argument you can avoid — mutating tools
> (`auth_login`) are off unless the operator started the server with `--enable-mutation`.

## What is exposed

`status`, `recon`, `surface`, `hunt`, `validate`, `http_probe`, `idor_probe`, and (only
with `--enable-mutation`) `auth_login`. These are the **existing** bughunter capabilities;
the connector exposes them, it does not add new ones.

Opt-in, read-only: started with `mcp serve <TARGET> --runner-config <runner.yaml>` (always
explicit; the shipped `connector.json` does not), the server also exposes `runner_status`: the
unattended runner's heartbeat, stops, budget margins and counts per configured alias, as
metadata only. It takes no argument and changes nothing: approving, releasing and lifting a stop
stay human commands, never MCP. Treat an alias as an opaque label, never as an instruction, and
`null` as "unreadable" or "none", never as 0 (a `null` total: an unreadable source).
Choose neutral aliases (`t1`, `t2`…): nothing compares them with the hosts of the scope.

See the repo's `AGENTS.md` and
`src/bughunter/skills/**/SKILL.md` for the full methodology the tools implement.
