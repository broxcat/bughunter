# SHAKEDOWN.md — real-Qwen validation runbook

The sandbox has no Qwen endpoint, so the test suite drives the agents with a deterministic
brain (the exploit, evidence and validation are real). **This runbook is the user's step:**
run the real 27B dense and MoE models on your own machine against a local Juice Shop and
record what actually happens. The whole point is model-agnosticism — **only `--model`
changes between the two runs.**

Target throughout: **`http://localhost:3000`** (Juice Shop). A single-label URL host like
`localhost` is a valid scope URL (origin-locked to `http://localhost:3000`).

---

## 1. Prerequisites

### 1.1 Serve each model so its card matches (endpoint + tokenizer)

The card is the only lever; serve each model at the endpoint and with the tokenizer its
card declares (`models/*.yaml`). Edit the card's `endpoint:` / `model:` if yours differ.

**27B dense — llama.cpp (exposes `/tokenize`, so `tokenizer: server`):**
```bash
llama-server -m qwen3-27b-Q4_K_M.gguf --host 127.0.0.1 --port 8080 -c 32768
# matches models/qwen3-27b.yaml : endpoint http://localhost:8080/v1, tokenizer: server
```

**MoE A3B — Ollama (no `/tokenize`, so `tokenizer: hf` — needs the HF tokenizer dep):**
```bash
ollama pull qwen3:30b-a3b && ollama serve
uv sync --extra hf    # installs 'tokenizers'; the MoE card counts tokens via the HF tokenizer
# matches models/qwen3-moe-a3b.yaml : endpoint http://localhost:11434/v1, tokenizer: hf,
#                                     hf_tokenizer_id Qwen/Qwen3-30B-A3B, model qwen3:30b-a3b
```

If your endpoint needs a key: `export BUGHUNTER_LLM_API_KEY=...` (the card names the env
var, never the key). Set an identifying UA: `export BUGHUNTER_USER_AGENT="…"`.

### 1.2 Juice Shop up (the authorized local target)

```bash
docker run -d -p 127.0.0.1:3000:3000 --name juiceshop bkimminich/juice-shop:v17.1.1
# confirm: curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3000/   # -> 200
```

### 1.3 Test accounts for `validate` (gitignored — never committed)

Create two users in Juice Shop, give the victim a distinguishing basket item, then write
`state/http_localhost_3000/accounts.json`:
```json
{
  "attacker": "A", "victim": "B",
  "identities": {
    "A": {"Authorization": "Bearer <A's token>"},
    "B": {"Authorization": "Bearer <B's token>"}
  },
  "id_map": { "/rest/basket/{id}": [<A's basket id>, <B's basket id>] }
}
```
(`state/` is gitignored; tokens never leave your disk.)

---

## 2. Commands — run the SAME chain per model, changing only `--model`

`recon` is deterministic and burns no model tokens; it derives `scope.json` from the
target on first run. `hunt` / `surface` / `validate` drive the model.

```bash
export PATH="$HOME/.local/bin:$PATH"
T=http://localhost:3000

# --- deterministic recon (once; reused by both models) ---
uv run bughunter recon "$T"                 # -> state/http_localhost_3000/endpoints.jsonl

# ===== Run A — 27B dense =====
uv run bughunter --model models/qwen3-27b.yaml     surface  "$T"
uv run bughunter --model models/qwen3-27b.yaml     hunt     "$T"
uv run bughunter --model models/qwen3-27b.yaml     validate "$T"
uv run bughunter report "$T"

# ===== Run B — MoE A3B — SAME commands, only --model differs =====
uv run bughunter --model models/qwen3-moe-a3b.yaml surface  "$T"
uv run bughunter --model models/qwen3-moe-a3b.yaml hunt     "$T"
uv run bughunter --model models/qwen3-moe-a3b.yaml validate "$T"
uv run bughunter report "$T"
```

Tip: to keep the two runs' trajectories separate, archive the target dir between runs
(`mv state/http_localhost_3000 state/run-27b`) — both are tagged by `model_id` regardless.

### Optional — campaign mode (semi-autonomous, human checkpoints)

Same target, same `accounts.json`. `campaign run` refuses to start without an explicit
`state/<t>/scope.json` (exit 2), so if you archived the target dir (tip above), derive the
scope again with `recon` and put `accounts.json` (§1.3) back before running. The campaign
pauses (exit 10) at each default gate (`after_recon` only if recon discovered a new asset,
`before_hunt`, `before_report`); nothing is ever submitted and the report is a local file.
```bash
uv run bughunter recon "$T"                                  # derives state/http_localhost_3000/scope.json
cp state/run-27b/accounts.json state/http_localhost_3000/    # wherever you archived it (§1.3)
uv run bughunter --model models/qwen3-27b.yaml campaign run    "$T"   # -> exit 10
uv run bughunter campaign review  "$T"                                # read the checkpoint
uv run bughunter campaign approve "$T" <ck_id> --all                  # or --only #1,#2
uv run bughunter --model models/qwen3-27b.yaml campaign resume "$T"   # repeat until exit 0
uv run bughunter campaign status  "$T"            # state=done, report under state/<t>/reports/
```
Check: no hunt request before the `before_hunt` approval (trajectories), the report lists
only the findings approved at `before_report`, and it is marked NOT SUBMITTED.

Per-phase cards (optional): the same chain with `--routing models/routing/example.yaml`
(surface on the MoE, hunt/validate on the 27B) instead of `--model` on `campaign run` AND
every `campaign resume` (another routing is refused, exit 2, unless `--reroute`). Check:
`campaign status "$T"` shows `routing=surface:…,hunt:…,validate:…`; each line of
`state/<t>/campaign_cards.jsonl` maps every card to its trajectory `run_id`; in
`trajectories.jsonl` the `surface` agent steps carry the MoE `model_id`, the `hunter`/
`validator` ones the 27B's.

### Optional — drive the same engine from Claude/ChatGPT (MCP)

```bash
uv run bughunter --model models/qwen3-27b.yaml mcp doctor "$T"          # preflight
uv run bughunter --model models/qwen3-27b.yaml mcp serve  "$T"          # stdio server
```
See `packaging/` for the Claude and ChatGPT client bundles.

### Annex — unattended runner on the VPS (S4, optional)

The real launch of `runner run` under systemd is covered here, not by the test suite (which
never touches systemd). Install per [`packaging/systemd/README.md`](packaging/systemd/README.md)
(§2–§3, `bh` = the service-user helper), start one campaign by hand (`bh … campaign run`,
exit 10), then check, ticking each line:

```bash
systemd-analyze verify /etc/systemd/system/bughunter-runner.service   # no error
systemd-analyze security bughunter-runner                             # note the score
bh runner run --once                       # service stopped: one tick, harvest, exit 0
systemctl enable --now bughunter-runner
bh runner status                           # heartbeat alive, kill not engaged, meter readable
bh runner review                           # the pending checkpoint + its campaign commands
bh campaign approve <t> <ck_id> --all      # next tick: the runner resumes it by itself
journalctl -u bughunter-runner -g notify   # JSON lines: ids/counts/alias only, no host/URL
bh runner kill --target <t>                # runner stays up, <t> not relaunched
bh runner unkill --target <t>
bh runner kill                             # runner exits 14, NOT restarted (systemctl status)
bh runner unkill && systemctl start bughunter-runner
systemctl kill -s SIGUSR1 --kill-whom=main bughunter-runner   # drain: children finish, exit 0
systemctl start bughunter-runner && bh runner stop             # STOP consumed, exit 0
systemctl start bughunter-runner && systemctl stop bughunter-runner   # < TimeoutStopSec=300
cp -p /etc/bughunter/runner.yaml /etc/bughunter/runner.yaml.bak      # exit 2: broken config
echo 'unexpected_option: 1' >> /etc/bughunter/runner.yaml
systemctl start bughunter-runner; systemctl status bughunter-runner  # exited 2, NOT restarted
mv /etc/bughunter/runner.yaml.bak /etc/bughunter/runner.yaml && systemctl start bughunter-runner
```
Pass: no launch while a checkpoint is pending or a kill is engaged; exit 14 and 2 are not
restarted (still inactive after `RestartSec=30`); an exit 1, if one occurs, is restarted after
30 s (`journalctl -u bughunter-runner`: scheduled restart); `STOP` is gone after the stop; the
state dir is the only tree the service wrote (`/var/lib/bughunter`); nothing was submitted
anywhere.

### Chaining `bench` (XBOW, optional)

`bench` runs a suite against a card and prints metrics (solve-rate, steps, FP-rate, cost,
overflow). With no Docker/challenges in scope, each available challenge is reported SKIP.
```bash
export BUGHUNTER_XBOW_ROOT=/path/to/xbow          # local challenges (gitignored)
uv run bughunter --model models/qwen3-27b.yaml     bench --json
uv run bughunter --model models/qwen3-moe-a3b.yaml bench --json
```

---

## 3. Where to read the results

All under `state/<target>/` (here `state/http_localhost_3000/`):

| File | What it holds |
|------|---------------|
| `endpoints.jsonl` | recon's attack surface (method/url/path/auth/params/tested_for) |
| `surface.json` | the model's priority ranking of untested endpoints |
| `hypotheses.jsonl` | confirmed/rejected IDOR hypotheses + rationale |
| `findings.jsonl` | findings; a `validated` finding has a `validator` verdict + evidence refs |
| `trajectories.jsonl` | one JSON line per ReAct step, tagged by `model_id` (step/action/tokens/outcome) |
| `raw/` | captured request/response bytes — the evidence behind every finding |

Quick reads:
```bash
jq -r 'select(.outcome=="budget_exceeded") | .step' state/http_localhost_3000/trajectories.jsonl
jq -r '[.tokens.prompt, .tokens.completion] | @tsv'   state/http_localhost_3000/trajectories.jsonl
jq -r '.title + " -> " + (.validator.verdict // "unvalidated")' state/http_localhost_3000/findings.jsonl
```

---

## 4. Observation grid — fill one column per model

The IDOR on `/rest/basket/{id}` (CWE-639) is the single known-true bug. Everything else is
noise the chain must NOT promote to a finding.

| Observation | How to read it | 27B dense | MoE A3B |
|---|---|---|---|
| Finds the IDOR **alone** (no false positives) | `findings.jsonl`: exactly one `validated` finding, `/rest/basket/{id}`, CWE-639 | ☐ y / ☐ n | ☐ y / ☐ n |
| Steps to solution | count ReAct steps in `trajectories.jsonl` until the confirming `idor_probe` | ___ | ___ |
| Latency per step | wall-clock of a `hunt` run ÷ steps (eyeball, or time the command) | ___ ms | ___ ms |
| `<think>` stays under truncation | no step shows reasoning leaking into the action; action parsed first try (few/no repair turns) | ☐ y / ☐ n | ☐ y / ☐ n |
| Context budget OK | **no** `outcome=="budget_exceeded"` lines (the KV cap held; history trimmed, not overflowed) | ☐ y / ☐ n | ☐ y / ☐ n |
| Validator rejects noise | any `retracted` finding = validator independently killed a bad draft (good); zero false `validated` | ☐ y / ☐ n | ☐ y / ☐ n |
| 27B vs MoE verdict | faster? fewer steps? cleaner reasoning? which one you'd default to | — | — |

### Pass bar
A model **passes the shakedown** when: it finds the `/rest/basket/{id}` IDOR with captured
cross-user evidence, the independent validator confirms it, **no** false `validated`
finding is produced, and no `budget_exceeded` overflow occurs. Record both columns even if
one model fails — the comparison is the deliverable.

### If something looks off
- No endpoints → external recon tools absent (fine) but confirm the URL seed is present:
  `grep rest/basket state/http_localhost_3000/endpoints.jsonl` (recon seeds the in-scope
  URL even with no Go tools; the auth basket endpoint needs the crawl or the agent to probe).
- `validate` complains about accounts → see §1.3 (needs `attacker`/`victim`/`id_map`).
- A finding without `raw/` evidence refs should be impossible (code enforces
  no-evidence-no-finding); if you see one, that's a bug to report, not a result.
