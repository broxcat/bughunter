# SHAKEDOWN.md — real-model validation runbook

The test suite never calls an LLM, so it drives the agents with a deterministic brain (the
exploit, evidence and validation are real). **This runbook is the user's step:** run two
real cloud models (via the native Anthropic API) against a local Juice Shop and record what
actually happens. The whole point is that switching cards is the only change — **only `--model`
changes between the two runs.**

Target throughout: **`http://localhost:3000`** (Juice Shop). A single-label URL host like
`localhost` is a valid scope URL (origin-locked to `http://localhost:3000`).

Install `bughunter` once from the repo (`./scripts/install.sh`, see the README "Get Started"),
then run every command below from ONE working folder: the target's workspace is
`./workspaces/bughunter_http_localhost_3000/` in that folder (scope, ledgers, raw evidence).
A root-level `bughunter_<target>/` from before S10-WS is ignored, never migrated: move it by
hand (`mkdir -p workspaces && mv bughunter_<target> workspaces/`, README "Where bughunter writes").

---

## 1. Prerequisites

### 1.1 Anthropic API key (the cards are the only lever)

Every shipped card (`models/claude-*.yaml`) calls the native Anthropic API
(`https://api.anthropic.com/v1/messages`) with `tokenizer: anthropic` (exact counts via
`/v1/messages/count_tokens`, nothing to install).
Run A uses the card `claude-opus` (`models/claude-opus.yaml`), run B `claude-haiku`
(`models/claude-haiku.yaml`); `bughunter status` lists the names.

```bash
export ANTHROPIC_API_KEY=...   # the card names the env var (api_key_env), never the key
# ...or store it once (0600, ~/.config/bughunter/credentials.env); never on the command line:
bughunter setup --provider anthropic --key-stdin < ./anthropic.key
```

Set an identifying UA: `export BUGHUNTER_USER_AGENT="…"`. It applies only when neither the
workspace (`scope.json`) nor `~/.config/bughunter/config.toml` sets one (precedence
`scope.json` > `config.toml` > environment > built-in). After the recon of §2,
`bughunter user-agent http://localhost:3000` prints the value in use and its source;
`--set "…"` pins it to the workspace.

### 1.2 Juice Shop up (the authorized local target)

```bash
docker run -d -p 127.0.0.1:3000:3000 --name juiceshop bkimminich/juice-shop:v17.1.1
# confirm: curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3000/   # -> 200
```

### 1.3 Test accounts for `validate` (gitignored — never committed)

Create two users in Juice Shop, give the victim a distinguishing basket item, then write
`workspaces/bughunter_http_localhost_3000/accounts.json` in your working folder (the recon of §2 creates
the folder; `mkdir -p` it if you write this file first):
```json
{
  "attacker": "A", "victim": "B",
  "identities": {
    "A": {"Authorization": "Bearer <A's token>"},
    "B": {"Authorization": "Bearer <B's token>"}
  },
  "model_hunt_identities": { "A": ["http://localhost:3000"], "B": ["http://localhost:3000"] },
  "id_map": { "/rest/basket/{id}": [<A's basket id>, <B's basket id>] }
}
```
`model_hunt_identities` lists where each identity may be sent; without it none is sent, and
`validate` re-tests nothing: a draft that needs one stays `draft`, marked
`INCONCLUSIVE:identity_withheld`.
A draft whose recorded proof names an identity (both of them for IDOR) is retracted only by a
re-test that got a result while carrying the same label or labels. Any other re-test that does not
confirm it leaves it `draft`, and its mark says why: `INCONCLUSIVE:identity_not_carried` (a label
was not used: check that the vertical names it and that it still holds its session, or its token
for JWT), `INCONCLUSIVE:no_result` (the probe gave no result: server down, request refused, probe
not run), or a more precise reason. Fix it, then re-run `validate`.
A 5xx, a 429 or a 503 that may have hidden the flaw never retracts a draft, whoever its proof names:
the mark is `INCONCLUSIVE:server_error`, `INCONCLUSIVE:rate_limited` or `INCONCLUSIVE:unavailable`
(also for an origin set aside after too many 429 or 503). Re-run `validate` later, with a lower
`BUGHUNTER_RPS` after a 429. When the proof names an identity and the server now refuses that
identity (401 or 403), the mark is `INCONCLUSIVE:session_expired`: renew the session, then re-run.
Any other answer counts as a result: a 404, a 403 to the attack alone, and also a redirect to a
login page or a login page sent as a 200. Renew a session you doubt before you re-run.
When the scope covers only a path, declare that path.

(The workspace is local and `workspaces/` (and the legacy `bughunter_*/`) is gitignored in the repo; tokens never leave
your disk.)

---

## 2. Commands — run the SAME chain per model, changing only `--model`

`recon` and `notebook` are deterministic and burn no model tokens; `recon` derives
`scope.json` from the target on first run. `hunt` / `surface` / `validate` drive the model;
`surface` is optional (prioritisation comes from the deterministic `hunt.md`).

```bash
export PATH="$HOME/.local/bin:$PATH"   # where uv tool / pipx put `bughunter`, if not on PATH
T=http://localhost:3000

# --- deterministic recon (once; reused by both models) ---
bughunter recon "$T"      # -> workspaces/bughunter_http_localhost_3000/: scope.json, endpoints.jsonl,
                          #    assets.json, recon.md
bughunter notebook "$T"   # offline: ranked hunt.md (no model, no request)

# ===== Run A — Claude Opus (frontier) =====
bughunter --model claude-opus surface  "$T"    # optional: LLM ranking -> surface.json
bughunter --model claude-opus hunt     "$T"
bughunter --model claude-opus validate "$T"
bughunter report "$T"

# ===== Run B — Claude Haiku (volume tier) — SAME commands, only --model differs =====
bughunter --model claude-haiku surface  "$T"   # optional
bughunter --model claude-haiku hunt     "$T"
bughunter --model claude-haiku validate "$T"
bughunter report "$T"
```

Tip: to keep the two runs' trajectories separate, archive the workspace between runs
(`mv workspaces/bughunter_http_localhost_3000 workspaces/bughunter_run-opus`; the `bughunter_` prefix keeps it
gitignored), then re-run `recon` and copy `accounts.json` back before run B — both runs are
tagged by `model_id` regardless.

### Optional — campaign mode (semi-autonomous, human checkpoints)

Same target, same `accounts.json`. `campaign run` refuses to start without an explicit
`workspaces/bughunter_<t>/scope.json` (exit 2), so if you archived the workspace (tip above), derive the
scope again with `recon` and put `accounts.json` (§1.3) back before running. The campaign
pauses (exit 10) at each default gate (`after_recon` only if recon discovered a new asset,
`before_hunt`, `before_report`); nothing is ever submitted and the report is a local file.
```bash
bughunter recon "$T"                     # derives workspaces/bughunter_http_localhost_3000/scope.json
cp workspaces/bughunter_run-haiku/accounts.json workspaces/bughunter_http_localhost_3000/   # archived copy (§1.3)
bughunter --model claude-opus campaign run    "$T"   # -> exit 10
bughunter campaign review  "$T"                      # read the checkpoint
bughunter campaign approve "$T" <ck_id> --all        # or --only '#1,#2'
bughunter --model claude-opus campaign resume "$T"   # repeat until exit 0
bughunter campaign status  "$T"       # state=done, report under workspaces/bughunter_<t>/reports/
```
Check: no hunt request before the `before_hunt` approval (trajectories), the report lists
only the findings approved at `before_report`, and it is marked NOT SUBMITTED.

Per-phase cards (optional): the same chain with `--routing example` (the shipped
`models/routing/example.yaml`: surface on Claude Haiku, hunt/validate on Claude Opus) instead
of `--model` on `campaign run` AND every `campaign resume` (another routing is refused, exit 2,
unless `--reroute`). Check: `campaign status "$T"` shows
`routing=surface:…,hunt:…,validate:…`; each line of `workspaces/bughunter_<t>/campaign_cards.jsonl` maps
every card to its trajectory `run_id`; in
`trajectories.jsonl` the `surface` agent steps carry the Claude Haiku `model_id`, the `hunter`/
`validator` ones Claude Opus's.

### Optional — drive the same engine from an MCP client

```bash
bughunter mcp doctor "$T"                         # preflight, model-free tools only
bughunter --model claude-opus mcp doctor "$T"     # + surface / hunt / validate on the card
bughunter --model claude-opus mcp serve  "$T"     # stdio server
```
See `packaging/` for the client bundles: Claude Code (the plugin pipeline `/scope` → `/recon` →
`/notebook` → `/hunt` → `/validate` → `/report`, no API key, no card), ChatGPT, Pi, OpenCode
and Qwen Code. Launch the client from the working folder that holds
`workspaces/bughunter_http_localhost_3000/`: the server refuses to start without its `scope.json`.

### Annex — unattended runner on the VPS (S4, optional)

The real launch of `runner run` under systemd is covered here, not by the test suite (which
never touches systemd). Where the state lives: the unit (and `bh`) set
`BUGHUNTER_STATE_DIR=/var/lib/bughunter/state`, which is both the workspace parent (each target
in `/var/lib/bughunter/state/bughunter_<t>/`) and the runner root (the global flags `KILL`,
`KILL_LLM`, `HALT`, `STOP`, the meters and `cost.json` in
`/var/lib/bughunter/state/.runner/`). Below, `$BUGHUNTER_STATE_DIR` is that directory. Off the
VPS, without the variable, the runner root is `$XDG_STATE_HOME/bughunter/.runner/` (default
`~/.local/state/bughunter/.runner/`) and the workspaces sit in the current folder.

Install per [`packaging/systemd/README.md`](packaging/systemd/README.md) (§2–§3, `bh` = the
service-user helper), start one campaign by hand (`bh … campaign run`, exit 10), then check,
ticking each line:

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

- [ ] Optional (S4-9a, cost cap; service stopped, on a COPY of the state dir and of
      `runner.yaml`, a campaign with approved hunt work; runbook §7). `bh` exports the real
      `BUGHUNTER_STATE_DIR=/var/lib/bughunter/state`: for this test, point
      `BUGHUNTER_STATE_DIR` at the copy (a copy of `bh` with that line changed) and pass
      `--config <copy of runner.yaml>`; `$BUGHUNTER_STATE_DIR` below is then the copy. In this
      order:
      - `budget.cost_per_24h` set, card WITHOUT a `tariff`: `bh runner run --once` suspends the
        target (`suspended=usage last_exit=2`), `$BUGHUNTER_STATE_DIR/.runner/cost.json` does not
        exist, the endpoint logged no request;
      - tariff added to the card, `cost_per_24h: "0.000001"`, `bh runner release --target <t>`:
        `run --once` ends with `last_exit=20`, `$BUGHUNTER_STATE_DIR/.runner/HALT` has `"kind":
        "COST_BUDGET"`, the endpoint logged no request, a second `run --once` launches nothing;
      - a sufficient cap, `bh runner release --budget`: `run --once` moves the `cost (24 h)` line
        of `bh runner status`; with `estimated 0`, `reserved 0.000000` and a provider whose
        `total_tokens` is prompt + completion, it equals tokens × price of the INCREASE of
        `bh campaign status <t> --tokens` (rounded up, 6 decimals);
      - `kill -9` of the child during a model call: `reserved` stays above 0 at the next
        `bh runner status`, also after a restart.

- [ ] Optional (S4-10a, kill during a model call; service stopped, a campaign with approved hunt
      work; runbook §5), in this order:
      - `bh --model <card> campaign resume <t>` by hand and, while the endpoint serves a call,
        `bh runner kill --target <t>` from another shell: exit 14, the endpoint logs no further
        request, the target receives none; `bh campaign status <t>` shows the same item statuses
        and attempts as before (one more iteration), `last stop:` 14 (unless that answer was a
        `final` conclusion: its result is then recorded, and the next dispatch is 14);
      - the same while recon runs (`bh recon <t>`): 14 (0 if its last tool was already launched);
      - `bh runner unkill --target <t>`, then the same resume: the subtask is replayed in full.

- [ ] Optional (S4-10d, kill with an unusable `.env`; a test directory and a throwaway state root,
      the runner is not involved; runbook §5), in this order:
      - `cd "$(mktemp -d)"; printf 'A=\351\n' > .env` (not UTF-8), then
        `BUGHUNTER_STATE_DIR=$PWD/st /opt/bughunter/.venv/bin/bughunter runner kill`: exit 1,
        `kill-switch engaged: …/st/.runner/KILL`, the `.env` warning last, no "every bughunter
        process stops" line; the same with `--llm` (`KILL_LLM`) and with `--target x`;
      - the same `… runner unkill`: exit 2, `nothing was lifted`, the three flags still there
        (`st/.runner/KILL`, `st/.runner/KILL_LLM`, `st/bughunter_x/KILL`);
      - `rm .env; mkfifo .env`, `rm st/.runner/KILL`, the same `runner kill`: exit 1 at once (it
        does not wait), the flag is there; the same with `rm .env; seq -f 'V%g=x' 4097 > .env` (more
        than 4096 variables) and with `rm .env; truncate -s 1048577 .env` (more than 1 MiB): exit 1
        at once;
      - `rm .env`, then the same `runner unkill` and `runner unkill --llm`: exit 0, both
        global flags gone; `st/bughunter_x/KILL` stays until `runner unkill --target x`: exit 0,
        gone; remove the test directory.

- [ ] Optional (S4-9c, LLM stop; a campaign with approved hunt work; runbook §5), in this order:
      - `bh runner kill --llm`: `systemctl status` shows the runner still active (NOT exit 14),
        `bh runner status` prints `LLM stop:`, no child is launched at the next ticks (or, if one
        was in flight, it exits 19: `last_exit=19`, event `llm_stopped`), the endpoint logs no new
        request, no `$BUGHUNTER_STATE_DIR/.runner/HALT` appears;
      - `bh --model <card> campaign resume <t>` by hand exits 19 with the same iteration count and the same
        `pending checkpoint` as before (`bh campaign status <t>` before/after);
      - `bh recon <t>` runs to its end (exit 0); in `mcp serve`, `http_probe` answers and `hunt`
        returns `refused [LLM_STOP]`;
      - `bh runner unkill` (without `--llm`) says `not engaged` and changes nothing: `bh runner
        status` still prints `LLM stop:`;
      - `sudo -u bughunter env BUGHUNTER_STATE_DIR=/var/lib/bughunter/state
        BUGHUNTER_LLM_KILL_FILE=/var/lib/bughunter/state/.runner/KILL
        /opt/bughunter/.venv/bin/bughunter runner unkill --llm` exits 2 and lifts
        nothing (`bh runner status` still prints `LLM stop:`);
      - `bh runner unkill --llm`: one relaunch (after `locked_backoff_s` if it had exited 19, with
        one `llm_resumed` event), model calls again.

- [ ] Optional (S4-9b, `runner_status` over MCP; runner active, neutral aliases; runbook §4), with
      `R=/etc/bughunter/runner.yaml` and this helper, in this order:

      ```bash
      rpc() {
        echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
        echo '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"runner_status"}}'
      }
      ```

      - `rpc | bh mcp serve <t>` (the variable is exported by `bh`) lists no `runner_status` and
        answers `unknown tool`;
      - `rpc | bh mcp serve <t> --runner-config $R 2>/dev/null | tail -n 1` answers `"isError":
        false`, `\"state\":\"alive\"`, and contains no target name, host or path of `runner.yaml`
        (`grep -F` each of them: no match);
      - `bh runner kill --llm`: the same command shows `\"llm_stop_global\":true`, still with
        `\"state\":\"alive\"`; `bh runner unkill --llm`: `false` again;
      - an alias set to a word of any configured target's name (on a COPY of `runner.yaml`):
        `bh mcp serve <t> --runner-config <copy>` exits 2 with `an alias names a configured target`;
      - `poll_interval_s: !!int secret-marker` (on a COPY): the same command exits 2 with
        `--runner-config: the runner config cannot be loaded`, no `secret-marker`, no traceback;
      - under `strace -f -e trace=file,flock` (as root), the second command opens nothing for
        writing under the state dir, takes no `flock`, and each `mkdir` there fails with `EEXIST`.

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
- **subfinder / httpx / katana / gau / nuclei / ffuf** at the exact tags of the Dockerfile and
  README (`go install <pkg>@<tag>`, modules verified by `sum.golang.org`), installed to
  `/usr/local/bin` (mode 0755) — the system PATH the service sees.
- **nmap** from the distribution with `apt-get`, only when none is found. It is NOT pinned (it
  follows the distribution's security updates; bughunter only depends on its `-oX` XML).
- **nuclei-templates `v10.5.3`**, commit `06e2a782a9a17331248f1d5b970e155b825213df` (the
  script aborts on any other), root-owned and read-only to the service. nuclei's own updater
  (`-update-templates`) is never used.

Prerequisites it does not install: `apt-get install -y ca-certificates curl git tar`.

Verify (the script prints the same summary at the end; none of this runs a recon tool):
```bash
/usr/local/go/bin/go version
/usr/local/go/bin/go version -m /usr/local/bin/nuclei | head -3   # path + mod … v3.11.1
/usr/local/go/bin/go version -m /usr/local/bin/ffuf | head -3     # path + mod … v2.3.0
command -v nmap                                                   # the distribution's nmap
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

The other tools are isolated the same way (`launch_isolated`, the only launch path of
every wrapper). For each launch of subfinder, httpx, katana, gau, nuclei, nmap and ffuf:

- Allowlisted environment: the tool inherits ONLY `PATH`, `LANG`, `LC_*`, `TZ`,
  `SSL_CERT_FILE`, `SSL_CERT_DIR`. No proxy variable (`HTTP(S)_PROXY`, `ALL_PROXY`,
  `NO_PROXY`), no `PDCP_*` / `ENABLE_CLOUD_UPLOAD`, no `SUBFINDER_CONFIG` /
  `SUBFINDER_PROVIDER_CONFIG`, no `<SOURCE>_API_KEY`, no `CAPTCHA_SOLVER_*` /
  `AUTH_CREDENTIALS`, no `BUGHUNTER_*`.
- Private HOME, cwd and TMPDIR: `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `TMPDIR` and the
  working directory are a fresh `/tmp/bughunter-<tool>-*` dir (0700; under the unit's
  `PrivateTmp=yes`), removed after the run, also when the tool fails, is killed on timeout or
  the run is halted. The tools' own temp files (hmap's leveldb dirs, `nuclei-tmp-*`, tlsx's
  `openssl.cnf`) therefore live and die in that dir; nothing new appears directly under `/tmp`
  and hmap's sweep of old leftovers never touches the shared `/tmp`. So the service user's
  `~/.config/<tool>/config.yaml` (merged by subfinder / httpx / katana / nuclei into every
  flag left off argv: extra targets, proxy, output files, dashboard upload…), `~/.gau.toml`,
  `~/.ffufrc`, `~/.nmap` and `~/.pdcp` are never read, and nothing is written in
  `/var/lib/bughunter` or in the cwd. If that dir cannot be created the step is skipped
  (`[skip] <tool>: skipped: <tool> private home unavailable`), never run with the inherited
  environment.
- No stdin: a tool launched without input reads `/dev/null`, never bughunter's own stdin
  (the `mcp serve` JSON-RPC stream or a pipe); httpx and nuclei get exactly their target
  list on stdin.
- No version check: `-duc` right after the binary for subfinder, httpx and katana (nuclei
  already has it): no request to `api.pdtm.sh`. gau has no version check.
- Targets set by bughunter only: subfinder `-d <apex>`, katana `-u <url>`, gau one
  positional apex, httpx the in-scope hosts on stdin (no `-u` / `-l`), nmap the in-scope IPv4
  literals on argv, ffuf `-u <url>/FUZZ` with the checked words; a flag on argv cannot
  be overridden by any config, and there is no config.
- Network per tool: subfinder queries its third-party passive sources with the in-scope
  apex (by design) and resolves nothing itself; httpx probes the in-scope hosts; katana
  crawls the in-scope URL with `-fs fqdn -dr`: the crawl stays on that exact host and
  redirects are NOT followed (a root URL that only redirects — e.g. `/` → `/login` — yields
  no crawled URLs; coverage loss accepted, follow-up D.24(f)); gau queries wayback,
  commoncrawl (plain `http://index.commoncrawl.org`), otx and urlscan with its built-in
  defaults; nmap only opens TCP connections to the in-scope IPv4 addresses (`-n`: no DNS);
  ffuf requests `<url>/<word>` for the checked words plus its two fixed calibration strings
  (`-acc`). httpx, katana and nuclei resolve the in-scope names through their default PUBLIC
  DNS resolvers (1.1.1.1, 8.8.8.8…) besides `/etc/resolv.conf`; gau uses the system
  resolver. Results are always re-filtered through the scope guard.
- subfinder provider keys (optional): `/etc/bughunter/subfinder-providers.yaml`, or the
  absolute path in `BUGHUNTER_SUBFINDER_PROVIDERS` (in `/etc/bughunter/runner.env`). Format:
  subfinder's `provider-config.yaml` (`<source>: [key, …]`). Install it
  `root:bughunter 0640`. It is validated (absolute normalised path, regular file — not a
  symlink, not group/other writable, owned by root or the service user, ≤ 64 KiB — checked
  on the path, then again on the opened descriptor, which must be the same inode
  (`changed while reading` otherwise; a FIFO never blocks the read) —, no `$` anywhere
  (subfinder would substitute `$VAR`), and a strict YAML subset (below)). bughunter then
  RE-RENDERS the validated keys in its own canonical form and writes THAT into the private
  HOME (`~/.config/subfinder/provider-config.yaml`): the operator's bytes are never copied,
  subfinder never opens the operator's path and no `-pc` is passed. Accepted YAML subset:
  one document whose root is a mapping (or an empty file / comments only); each key a plain,
  unquoted, lower-case source name (`[a-z][a-z0-9]*`, e.g. `shodan`), at most once; each
  value empty or a list (block `- x` or flow `[x, y]`) of plain, `'…'` or `"…"` strings of
  1–512 printable ASCII characters without space, `"`, `\` or `$` (`123`, `true`, `null`
  are kept as text). Refused as `malformed`: anchors (`&a`), aliases (`*a`), tags (`!!str`,
  `!`…), directives (`%YAML`, `%TAG`), merge keys (`<<:`), duplicate keys, quoted or
  mixed-case keys, several documents (`---` twice), nested lists or mappings, block scalars
  (`|`, `>`). Example: `shodan: [k1, k2]` is written for subfinder as
  `"shodan":` / `  - "k1"` / `  - "k2"`. Absent ⇒ subfinder runs without keys (free sources only; the step
  line is unchanged). Present but invalid ⇒ the subfinder step is skipped, e.g.
  `[skip] subfinder: skipped: subfinder provider config group/other writable:
  /etc/bughunter/subfinder-providers.yaml`.
- Host-bearing keys: three subfinder sources take a HOST from the key and send the apex (and
  the key) there, so their entries must name the real provider, written exactly (lower case,
  no port, no trailing newline; the key itself has no `:` and no whitespace):
  - `intelx: ["<sub>.intelx.io:<key>"]` (or `intelx.io:<key>`);
  - `redhuntlabs: ["https://reconapi.redhuntlabs.com/<path>:<key>"]` — redhuntlabs is a
    DEFAULT source: its base URL comes from the key (path chars `A-Za-z0-9._~/-` only);
  - `zoomeyeapi: ["zoomeye.ai:<key>"]` or `["zoomeye.hk:<key>"]`.
  Anything else skips the step with `subfinder provider config <source> key refused: <path>`
  (e.g. `redhuntlabs: ["https://elsewhere.example/x:k"]` would otherwise send the apex and the
  key to `elsewhere.example`).
- gau: no config and no key, ever (no `--config`; urlscan runs without an API key).

Checks — each of them can fail (run them after one recon with `--nuclei`):
```bash
git -C /opt/nuclei-templates status --porcelain    # empty: nuclei wrote nothing in it
git -C /opt/nuclei-templates rev-parse HEAD        # still 06e2a782a9a17331248f1d5b970e155b825213df
test ! -e /var/lib/bughunter/nuclei-templates && echo ok   # nuclei's default dir never created
ls -A /var/lib/bughunter/.config > /tmp/cfg.before 2>&1   # BEFORE the recon …
ls -A /var/lib/bughunter/.config 2>&1 | diff /tmp/cfg.before - && echo ok   # … AFTER: identical
test ! -e /var/lib/bughunter/.gau.toml && echo ok   # no gau config in the service home
stat -c '%U:%G %a' /etc/bughunter/subfinder-providers.yaml   # root:bughunter 640 (if present)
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
Its files go to `./workspaces/bughunter_bench/`.
```bash
export BUGHUNTER_XBOW_ROOT=/path/to/xbow          # local challenges (gitignored)
bughunter --model claude-opus  bench --json
bughunter --model claude-haiku bench --json
```

---

## 3. Where to read the results

All under `workspaces/bughunter_<target>/` in the folder you ran the commands from (here
`workspaces/bughunter_http_localhost_3000/`):

| File | What it holds |
|------|---------------|
| `scope.json` / `scope.md` | the scope (authoritative) and its generated read-only view |
| `endpoints.jsonl` | recon's attack surface (method/url/path/auth/params/tested_for) |
| `assets.json` / `recon.md` | recon's asset inventory (tech, CDN, clusters, ports) and its human view |
| `hunt.md` | `notebook`'s ranked hunt checklist (P1/P2/P3 assets, matching checklists) |
| `surface.json` | the model's priority ranking of untested endpoints (optional `surface`) |
| `hypotheses.jsonl` | confirmed/rejected IDOR hypotheses + rationale |
| `findings.jsonl` | findings; a `validated` finding has a `validator` verdict + evidence refs |
| `trajectories.jsonl` | one JSON line per ReAct step, tagged by `model_id` (step/action/tokens/outcome) |
| `findings/` | `notebook`'s submission drafts, one per confirmed finding with raw evidence |
| `raw/` | captured request/response bytes — the evidence behind every finding |

Quick reads:
```bash
jq -r 'select(.outcome=="budget_exceeded") | .step' workspaces/bughunter_http_localhost_3000/trajectories.jsonl
jq -r '[.tokens.prompt, .tokens.completion] | @tsv'   workspaces/bughunter_http_localhost_3000/trajectories.jsonl
jq -r '.title + " -> " + (.validator.verdict // "unvalidated")' workspaces/bughunter_http_localhost_3000/findings.jsonl
```

---

## 4. Observation grid — fill one column per model

The IDOR on `/rest/basket/{id}` (CWE-639) is the single known-true bug. Everything else is
noise the chain must NOT promote to a finding.

| Observation | How to read it | Claude Opus | Claude Haiku |
|---|---|---|---|
| Finds the IDOR **alone** (no false positives) | `findings.jsonl`: exactly one `validated` finding, `/rest/basket/{id}`, CWE-639 | ☐ y / ☐ n | ☐ y / ☐ n |
| Steps to solution | count ReAct steps in `trajectories.jsonl` until the confirming `idor_probe` | ___ | ___ |
| Latency per step | wall-clock of a `hunt` run ÷ steps (eyeball, or time the command) | ___ ms | ___ ms |
| `<think>` stays under truncation | no step shows reasoning leaking into the action; action parsed first try (few/no repair turns) | ☐ y / ☐ n | ☐ y / ☐ n |
| Context budget OK | **no** `outcome=="budget_exceeded"` lines (the KV cap held; history trimmed, not overflowed) | ☐ y / ☐ n | ☐ y / ☐ n |
| Validator rejects noise | any `retracted` finding = validator independently killed a bad draft (good); zero false `validated` | ☐ y / ☐ n | ☐ y / ☐ n |
| Opus vs Haiku verdict | faster? fewer steps? cleaner reasoning? which one you'd default to | — | — |

### Pass bar
A model **passes the shakedown** when: it finds the `/rest/basket/{id}` IDOR with captured
cross-user evidence, the independent validator confirms it, **no** false `validated`
finding is produced, and no `budget_exceeded` overflow occurs. Record both columns even if
one model fails — the comparison is the deliverable.

### If something looks off
- No endpoints → external recon tools absent (fine) but confirm the URL seed is present:
  `grep rest/basket workspaces/bughunter_http_localhost_3000/endpoints.jsonl` (recon seeds the in-scope
  URL even with no Go tools; the auth basket endpoint needs the crawl or the agent to probe).
- `validate` complains about accounts → see §1.3 (needs `attacker`/`victim`/`id_map`).
- A finding without `raw/` evidence refs should be impossible (code enforces
  no-evidence-no-finding); if you see one, that's a bug to report, not a result.
