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

#### Slice 2 acceptance (S4-5..S4-8)

Covers the webhook (S4-5), the per-request journal (S4-6), e-mail (S4-7a), the egress drop-in
(S4-7b/c) and per-gate checkpoints (S4-8). The procedure lives in the runbook — follow it,
do not improvise; this list is only what must be ticked. Prerequisite: the recon toolchain of
[Recon toolchain install (VPS)](#recon-toolchain-install-vps) below.

- [ ] **Render** the drop-in as the service user with `runner.env` loaded:
      `bh runner egress --config /etc/bughunter/runner.yaml` (exact command block:
      [`packaging/systemd/README.md`](packaging/systemd/README.md) §9); review every line.
- [ ] **Install** it per §9 (`50-egress.conf` under `bughunter-runner.service.d/`,
      `daemon-reload`, restart) and check that `systemctl show bughunter-runner -p
      IPAddressDeny -p IPAddressAllow` shows it; `journalctl -u bughunter-runner | grep -i
      bpf` shows no BPF warning.
- [ ] **Metadata probe** from INSIDE the runner's cgroup (§9 block, with its empty-`ControlGroup`
      guard; the printed `/proc/self/cgroup` is `…/bughunter-runner.service`) towards
      `http://169.254.169.254/` fails IMMEDIATELY with `curl: (7) … Operation not permitted`.
      A timeout (`curl: (28)`) is NOT a pass — it proves nothing on a VPS without metadata.
- [ ] The same probe towards the LLM endpoint succeeds.
- [ ] Under the drop-in, one **recon** run succeeds (a campaign resumed by the runner):
      `bh runner requests --target <t> --json` shows `launch` / `done` records for the recon
      tools (recon output is not printed to the journal, so the journal proves nothing).
- [ ] Under the drop-in, one **LLM call** succeeds (the campaign progresses past its first
      model step; no transport error in the journal).
- [ ] Under the drop-in, one **notification** is delivered on every configured channel:
      the `log` line (`journalctl -u bughunter-runner -g notify`), plus the webhook POST
      and/or the e-mail if configured (runbook §4) — and no `notify_failed` event.
- [ ] `bh runner requests --target <t> --last 20` shows the per-request journal of that run
      (counts per kind/phase/reason; scrubbed URLs, query values `[REDACTED]`).
- [ ] Optional (S4-8): a campaign started with `campaign run --gating per_gate` shows one
      pending checkpoint per gate in `bh runner review`, each decided by its own id (runbook §6).

Pass: every box ticked; a DNS or transport failure under the drop-in means a missing
`IPAddressAllow=` (re-render per §9), never a reason to drop the drop-in.

### Recon toolchain install (VPS)

`scripts/install-recon-tools.sh` installs the recon toolchain reproducibly on the Ubuntu 24.04
VPS (amd64 or arm64), instead of the hand-run `go install` lines of runbook §2.4:

```bash
sudo bash scripts/install-recon-tools.sh                      # templates in /opt/nuclei-templates
sudo bash scripts/install-recon-tools.sh --templates-dir /srv/nuclei-templates   # elsewhere
```

What it pins (single source: the variables at the top of the script):

- **Go 1.27.4** from `https://go.dev/dl/`, SHA256-checked (`sha256sum -c`) before extraction
  into `/usr/local/go` — skipped when a Go ≥ 1.26 is already present (the tools' `go.mod`
  need 1.26). `GOTOOLCHAIN=local`: no other toolchain is ever downloaded.
- **subfinder / httpx / katana / gau / nuclei** at the exact tags of the Dockerfile and
  README (`go install <pkg>@<tag>`, modules verified by `sum.golang.org`), installed to
  `/usr/local/bin` (mode 0755) — the system PATH the service sees.
- **nuclei-templates `v10.5.3`**, commit `06e2a782a9a17331248f1d5b970e155b825213df` (the
  script aborts on any other), root-owned and read-only to the service. nuclei's own updater
  (`-update-templates`) is never used.

Prerequisites it does not install: `apt-get install -y ca-certificates curl git tar`.

Verify (the script prints the same summary at the end; none of this runs a recon tool):
```bash
/usr/local/go/bin/go version
/usr/local/go/bin/go version -m /usr/local/bin/nuclei | head -3   # path + mod … v3.11.1
git -C /opt/nuclei-templates rev-parse HEAD                       # 06e2a782a9a1…
```

No nuclei config file to write: bughunter ALWAYS runs it as
`nuclei -duc -ni -ept whois -ud <templates dir> …` (`src/bughunter/tools/recon/external.py`,
flags checked against the nuclei v3.11.1 source). The templates dir is
`/opt/nuclei-templates` (the script's default), or the absolute path in
`NUCLEI_TEMPLATES_DIR` (e.g. in `/etc/bughunter/runner.env` after `--templates-dir`).

- No network for nuclei itself: no template install / update / ignore-file download, no
  version check, no OAST (interactsh), whois/RDAP templates excluded.
- Its own environment: nuclei inherits ONLY `PATH`, `LANG`, `LC_*`, `TZ`, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`; `HOME`, `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` point into a fresh private
  temp dir (0700, removed after the run). So the service user's
  `~/.config/nuclei/config.yaml` (which nuclei would merge into every flag left at its
  default: targets, proxy, dashboard, uncover, templates…), `NUCLEI_CONFIG_DIR`,
  `ENABLE_CLOUD_UPLOAD`, `PDCP_API_KEY` / `~/.pdcp` and proxy variables never reach it.
- Exclusions: the checkout's `.nuclei-ignore` (fuzz / dos / bruteforce / local… tags and
  files) is copied into that private config dir, the only place nuclei reads it. A missing
  or unreadable `<templates dir>/.nuclei-ignore` skips the step.
- It still resolves the in-scope names it scans through its default PUBLIC DNS resolvers
  (1.1.1.1, 8.8.8.8…, nuclei `pkg/protocols/dns/dnsclientpool/clientpool.go:91`): DNS
  queries leave the host besides the scan requests, which go to the in-scope URLs only
  after bughunter's launch guard allowed the run.
- If the templates dir is absent, relative, not a directory or a symlink, the step is
  SKIPPED (`[skip] nuclei: skipped: nuclei templates dir absent: /opt/nuclei-templates`)
  and nuclei is not launched. The Docker image ships no templates: there the step is
  skipped unless a checkout is mounted at `/opt/nuclei-templates` (or at the path in
  `NUCLEI_TEMPLATES_DIR`).
- Known gap (pre-existing, follow-up — NOT fixed here): httpx, subfinder and katana still
  inherit the service environment and merge their own `~/.config/<tool>/config.yaml` (same
  goflags mechanism); keep `/var/lib/bughunter/.config` free of tool configs.

Checks — each of them can fail (run them after one recon with `--nuclei`):
```bash
git -C /opt/nuclei-templates status --porcelain    # empty: nuclei wrote nothing in it
git -C /opt/nuclei-templates rev-parse HEAD        # still 06e2a782a9a17331248f1d5b970e155b825213df
test ! -e /var/lib/bughunter/nuclei-templates && echo ok   # nuclei's default dir never created
```

Idempotent: re-running is a no-op when the versions match (Go ≥ 1.26 present; each tool's
embedded build info — `go version -m` — names the pinned package and tag; the templates
checkout is clean at the pinned commit). A mismatching tool is rebuilt and replaced; a
mismatching templates tree is re-cloned and swapped in, the old one kept as `<dir>.prev`. To
bump a tool, change its tag in the script, the Dockerfile and README.md together
(`tests/test_recon_install_script.py` fails if one moves alone).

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
