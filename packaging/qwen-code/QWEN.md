# bughunter × Qwen Code — rules of engagement

Qwen Code is the EXTERNAL brain here. It drives the model-free `bughunter` MCP server (the same
server the Claude Code harness uses) with a locally-served, open-weight Qwen model. bughunter
itself stays model-free: it ships no Qwen model card and no API key. The autonomous Claude-only
engine is unchanged and is NOT what runs under this harness.

## Rules of engagement
- **Authorized targets only.** Test exclusively hosts/paths inside the active scope.
- **Act only through tools.** Never reach the network directly; every request goes through a
  bughunter MCP tool.
- **Scope is enforced IN CODE** (`security/scope_guard.py`), NOT in this file. This file is
  guidance; it cannot widen or bypass scope. A blocked call is a scope error, not a finding.
- **Default read-only.** Prefer `recon` / `http_probe` / `recon_probe`. Mutating tools run only
  when a skill explicitly requires them and only behind the engine's opt-in (mutation is OFF by
  default).
- **No captured raw evidence ⇒ no finding.** A finding exists only when `evidence.captured == true`
  with real `request_ref`/`response_ref` on disk. Reasoning or a status code is never a finding.
- **Identities are LABELS.** Pass labels (e.g. `A`, `B`); never put a raw token/cookie in an arg,
  thought, summary or ledger entry.
- **Never submit.** Reports are drafts for the human; the tool submits nothing anywhere.

## Commands / skills (same seven as the Claude harness)
Custom commands live in `.qwen/commands/*.toml`:

- `/scope <asset>` — check an asset against the loaded scope before probing.
- `/recon [base]` — run the deterministic, non-LLM recon pipeline; summarise the ledger.
- `/surface [hint]` — prioritise recon'd endpoints as hunting candidates.
- `/hunt <endpoint>` — test one endpoint for IDOR with the engine's `idor_probe`.
- `/validate <id>` — re-check a draft finding against its captured evidence.
- `/report [id]` — compile confirmed, redacted findings into a draft (never submitted).
- `/campaign [status|review|approve|reject]` — relay the human-in-the-loop campaign flow.

The methodology and vuln-class skills under `src/bughunter/skills/` are shared guidance.

## How the local Qwen model is served
Qwen Code talks to an OpenAI-compatible endpoint that YOU run locally — e.g. Ollama or vLLM
serving a Qwen open-weight model (`qwen2.5-coder`, `qwen3`, …). That endpoint is consumed BY
Qwen Code, not by bughunter. bughunter never sees the model, the endpoint, or any key: it only
exposes recon/read tools over MCP and gates every request in code. Point Qwen Code at your local
endpoint in Qwen Code's own model configuration; nothing model-related is written into bughunter.

## MCP servers wired here
- `bughunter` (stdio) — `bughunter mcp serve ${BUGHUNTER_TARGET}`, model-free, `trust: false`.
- `burp` (Streamable HTTP) — `httpUrl` at `${BURP_MCP_URL:-http://127.0.0.1:9876/mcp}`,
  `trust: false`. Start Burp and enable its "MCP Server" extension (BApp Store).
