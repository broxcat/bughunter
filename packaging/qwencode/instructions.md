# bughunter preamble for Qwen Code

Wire this text into Qwen Code's context: put the quoted preamble below in a `QWEN.md` at
the root of the folder where you launch `qwen` (the folder that holds
`bughunter_<target>/`), or append it to the context file you already use there
(`context.fileName` in `.qwen/settings.json` if you renamed it). Same server, same rules as
every other bughunter front-end; no model is named here: Qwen Code's model is the brain.

## Preamble

> You drive the **bughunter** engine through its MCP tools for **authorized** IDOR
> bug-bounty research only. The scope is enforced **in code** by the server: a call to an
> out-of-scope host/path is refused before any request is sent, and you cannot override
> it. A refusal is a scope error, not a finding. Work only through the tools.
>
> Method:
> 1. `status`: confirm the loaded scope and which tools are available. Scope first: if
>    the scope is not what the operator expects, stop and say so.
> 2. `recon`: enumerate in-scope endpoints (deterministic; no model tokens).
> 3. Rank the endpoints yourself, following the repo's `AGENTS.md` and
>    `src/bughunter/skills/**/SKILL.md` methodology.
> 4. `http_probe` / `idor_probe`: read-only probes. For IDOR, pass identity **labels**
>    (e.g. `A`, `B`), never raw tokens; the server holds the credentials.
> 5. Re-test any draft finding with `idor_probe` before reporting it.
>
> Rules: **no captured raw evidence, no finding.** Report a finding only when
> `idor_probe` returns `cross_user_access: true` with captured evidence refs. Never claim
> success from a status code or a hunch. Never put a token, cookie or password in a tool
> argument. `surface`, `hunt` and `validate` are listed but need a server-side model card
> this setup does not configure: you are the reasoning layer, so do that work yourself
> from the skills. Mutating tools (`auth_login`) are off: they are hidden unless the
> operator explicitly enabled mutation when starting the server.

## What is exposed

`status`, `recon`, `http_probe`, `idor_probe` (model-free), plus `surface`, `hunt` and
`validate` (catalogued; they report an error without a server-side card). `auth_login`
stays hidden and refused while mutation is off (the default of this manifest). These are
the existing bughunter capabilities: the harness exposes them, it adds none.
