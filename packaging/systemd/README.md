# Unattended runner on a VPS — systemd unit and runbook

This folder ships [`bughunter-runner.service`](bughunter-runner.service): a hardened systemd
unit that keeps `bughunter runner run` alive on an Ubuntu 24.04 VPS (no Docker). The repo
**never installs, enables or starts it** — every step below is a manual, root-run operator
action. Contract: PLAN « Incrément S4 » §S4.4.11 (and §S4.12.D, §S4.14.C).

> **Authorized targets only.** The runner only *resumes* campaigns a human started with
> `campaign run`, with their frozen config. It never approves a checkpoint, never decides for
> a human, never submits anything anywhere, and opens no listening socket. Scope, rate
> limits, time windows, the hourly request cap, the 24 h token budget and the kill-switch are
> enforced in code by the scope guard, in every child.

## 1. Layout (adapt the paths together)

| Path | Owner / mode | Content |
|---|---|---|
| `/opt/bughunter` | `root:root 0755` | the code + `.venv` (read-only to the service) |
| `/etc/bughunter/` | `root:bughunter 0750` | operator configuration |
| `/etc/bughunter/runner.yaml` | `root:bughunter 0640` | runner config — **no secret** in it |
| `/etc/bughunter/runner.env` | `root:bughunter 0640` | secrets + program identity (`EnvironmentFile=`) |
| `/var/lib/bughunter/` | `bughunter` (systemd `StateDirectory=`) | the service user's home, the only writable tree |
| `/var/lib/bughunter/state` | `bughunter:bughunter 0700` | `BUGHUNTER_STATE_DIR` (raw evidence, campaigns, `.runner/`) |

If you move anything, change `WorkingDirectory=`, `ExecStart=`, `Environment=
BUGHUNTER_STATE_DIR=`, `ReadWritePaths=` and the config path **together** (a state dir
outside `ReadWritePaths=` is read-only under `ProtectSystem=strict`).

Each target lives in `$BUGHUNTER_STATE_DIR/bughunter_<target>/` (the benchmark in
`bughunter_bench/`); the global runner state stays in `$BUGHUNTER_STATE_DIR/.runner/`.

**Migration from the `state/<target>/` layout (S5, nothing is moved automatically).** Stop the
runner (`systemctl stop`), then, as the service user, for each configured target:
`mv "$BUGHUNTER_STATE_DIR/<target>" "$BUGHUNTER_STATE_DIR/bughunter_<target>"` (and `bench` →
`bughunter_bench`). `.runner/` does not move (its flags, meters and caps keep working). A
target folder left under its old name is simply not seen (a fresh, empty target). Off the VPS
(no `BUGHUNTER_STATE_DIR`), the old `state/.runner/` is no longer read: re-engage any global
kill with `bughunter runner kill` before relaunching (see the main README).

## 2. Install (Ubuntu 24.04, as root)

```bash
# 2.1 dedicated system user — no login shell; its home is the writable state tree
#     (ProtectHome=yes hides /home and /root from the service).
useradd --system --user-group --home-dir /var/lib/bughunter --no-create-home \
        --shell /usr/sbin/nologin bughunter
install -d -o bughunter -g bughunter -m 0750 /var/lib/bughunter

# 2.2 uv (any admin account; it is only needed at install/upgrade time)
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"

# 2.3 the code, root-owned and read-only to the service
git clone <your bughunter repo> /opt/bughunter
cd /opt/bughunter
# Use the SYSTEM Python 3.12: a uv-downloaded interpreter would live under /root, which the
# service can neither read nor see (ProtectHome=yes).
UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1 \
  uv sync --frozen --no-dev --python /usr/bin/python3
# a model card with `tokenizer: hf` needs the optional extra instead:
#   UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1 \
#     uv sync --frozen --no-dev --extra hf --python /usr/bin/python3
/opt/bughunter/.venv/bin/bughunter --help >/dev/null && echo ok
# no /opt/bughunter/.env: /etc/bughunter/runner.env is the service's only env source

# 2.4 optional recon tools — on the system PATH, NOT in ~/go/bin (hidden by ProtectHome):
#     pinned Go + the five tools (Dockerfile tags) + pinned nuclei templates, idempotent.
#     Nothing else to configure: bughunter always runs nuclei with -duc -ni and the pinned
#     templates dir (default /opt/nuclei-templates, override with NUCLEI_TEMPLATES_DIR in
#     runner.env) and a private throwaway HOME/env (no config.yaml, no PDCP/proxy vars), so
#     nuclei never accesses the network for templates, version checks or OAST; if the dir or
#     its .nuclei-ignore is absent the nuclei step is skipped (SHAKEDOWN.md "Recon toolchain
#     install (VPS)"). subfinder, httpx, katana and gau get the same private HOME/cwd and
#     allowlisted env (+ -duc; katana -fs fqdn -dr): no ~/.config/<tool>, ~/.gau.toml,
#     proxy or *_API_KEY variable of the service user ever reaches them; TMPDIR is that
#     private dir too, so the tools' temp files are removed with it.
sudo bash /opt/bughunter/scripts/install-recon-tools.sh
# optional subfinder API keys (once /etc/bughunter exists, 2.5): subfinder's
# provider-config.yaml format (`shodan: [key]`), root:bughunter 0640, no `$`, ≤ 64 KiB;
# validated (strict YAML subset: `name: [entry, ...]`, lower-case names; anchors, aliases,
# tags, directives, merge keys `<<`, duplicate keys, multiple documents => `malformed`), then
# RE-RENDERED by bughunter into subfinder's private HOME (your bytes never reach subfinder).
# Another absolute path: BUGHUNTER_SUBFINDER_PROVIDERS='<path>' in runner.env. Absent =>
# subfinder runs without keys; invalid (e.g. group-writable) => the subfinder step is skipped
# with the reason. gau never gets a config or a key. Host-bearing keys must name the real
# provider exactly (lower case, no port), else `<source> key refused`:
#   intelx: ["<sub>.intelx.io:<key>"]   zoomeyeapi: ["zoomeye.ai:<key>"] (or zoomeye.hk)
#   redhuntlabs: ["https://reconapi.redhuntlabs.com/<path>:<key>"]   (a DEFAULT source)
#   install -o root -g bughunter -m 0640 subfinder-providers.yaml \
#     /etc/bughunter/subfinder-providers.yaml
#   stat -c '%U:%G %a' /etc/bughunter/subfinder-providers.yaml      # root:bughunter 640

# 2.5 configuration + secrets
install -d -o root -g bughunter -m 0750 /etc/bughunter
install -o root -g bughunter -m 0640 configs/runner.example.yaml /etc/bughunter/runner.yaml
install -o root -g bughunter -m 0640 /dev/null /etc/bughunter/runner.env
${EDITOR:-vi} /etc/bughunter/runner.yaml /etc/bughunter/runner.env
# no ~/.config/bughunter/config.toml for the service: never run `bughunter setup` as `bughunter`

# 2.6 state directory, inside the service home created in 2.1 (the service never needs
#     anything else writable)
install -d -o bughunter -g bughunter -m 0700 /var/lib/bughunter/state

# 2.7 the unit
install -o root -g root -m 0644 packaging/systemd/bughunter-runner.service \
        /etc/systemd/system/bughunter-runner.service
systemd-analyze verify /etc/systemd/system/bughunter-runner.service
systemctl daemon-reload
systemd-analyze security bughunter-runner      # review the exposure score
```

**`/etc/bughunter/runner.env`** — read by systemd (`EnvironmentFile=`) AND sourced by the
shell helper of §3; never commit it, never put any of it in the unit or in `runner.yaml`.
**Format rule** (both readers must see the SAME values):

- one `KEY='value'` per line, the value in **single quotes** (and without a `'` inside it);
- **no trailing comment** after a value — a comment goes on its OWN line, starting with `#`.

Why: systemd keeps text that follows a closing quote as part of the value, while `sh` drops
a `# …` comment. `BUGHUNTER_KILL_FILE="/etc/bughunter/KILL"  # note` would give the service
a different kill path than `bh`/root (a kill-switch bypass), and an API key would carry the
comment text.

```bash
# program identity, sent on every request
BUGHUNTER_USER_AGENT='bughunter-research/0.0 (+authorized-bug-bounty)'
BUGHUNTER_HUNTER_USERNAME='your-platform-username'
# the model card's api_key_env holds this NAME, never the value
ANTHROPIC_API_KEY='replace-me'
# optional extra global kill path (§5); uncomment to use
# BUGHUNTER_KILL_FILE='/etc/bughunter/KILL'
# optional extra global LLM-stop path (§5 "LLM stop"); uncomment to use
# BUGHUNTER_LLM_KILL_FILE='/etc/bughunter/KILL_LLM'
# optional webhook (§4 "Webhook"): runner.yaml names these variables (notify.webhook.url_env /
# token_env); the URL is a secret too. Uncomment with `webhook` in notify.channels
# BUGHUNTER_WEBHOOK_URL='https://hooks.example.net/bughunter/replace-me'
# BUGHUNTER_WEBHOOK_TOKEN='replace-me'
# optional e-mail credentials (§4 "E-mail"): named by notify.email.username_env /
# password_env; uncomment with `email` in notify.channels (never with security: none)
# BUGHUNTER_SMTP_USER='replace-me'
# BUGHUNTER_SMTP_PASSWORD='replace-me'
```

The webhook and SMTP variables follow the SAME rule (`BUGHUNTER_WEBHOOK_URL='…'`,
`BUGHUNTER_SMTP_PASSWORD='…'`: single quotes, no trailing comment): a comment after the
closing quote would become part of the URL, the bearer token or the password for systemd but
not for `bh`.

**LLM**: a cloud Claude model reached through the native Anthropic API
(`endpoint: https://api.anthropic.com` in the shipped `models/claude-*.yaml` cards; the key is
`ANTHROPIC_API_KEY` in `runner.env`). The host therefore needs HTTPS egress to `api.anthropic.com`
(see §9 "Egress drop-in"). Model cards live under `/opt/bughunter/models/` and are referenced by
absolute path in `runner.yaml`. The shipped cards use `tokenizer: anthropic` (exact counts via
the same host's `count_tokens`; `approx` is the zero-latency alternative). Only a custom card with `tokenizer: hf` needs the `hf` extra (§2.3); it
caches its tokenizer under the service home (`/var/lib/bughunter/.cache`): fetch it once
beforehand, as the service user, rather than from the unattended service (the id is the
card's `hf_tokenizer_id`):

```bash
cd /opt/bughunter && sudo -u bughunter -H /opt/bughunter/.venv/bin/python -c \
  'from tokenizers import Tokenizer; Tokenizer.from_pretrained("<hf_tokenizer_id>")'
```

**Targets**: for each target of `runner.yaml`, put `scope.json` (and `accounts.json` for the
verticals) under `/var/lib/bughunter/state/bughunter_<target>/`, then **start the campaign by hand**
(`campaign run`, §3) — the runner never creates a campaign.

## 3. Running commands as the service user

Every human command must use the service's `BUGHUNTER_STATE_DIR` and run as `bughunter`
(files created as root under the state dir would lock the service out). A small helper:

```bash
#!/bin/sh
# /usr/local/bin/bh — root:root 0755; the shebang above must stay on the first line
cd /opt/bughunter || exit 1
exec sudo -u bughunter -- sh -c 'umask 077; set -a; . /etc/bughunter/runner.env; set +a
  export BUGHUNTER_STATE_DIR=/var/lib/bughunter/state
  export BUGHUNTER_RUNNER_CONFIG=/etc/bughunter/runner.yaml
  exec /opt/bughunter/.venv/bin/bughunter "$@"' bh "$@"
```

`bh` is used below; `bh runner …` picks the config from `$BUGHUNTER_RUNNER_CONFIG`
(equivalent to `--config /etc/bughunter/runner.yaml`).

```bash
bh --model /opt/bughunter/models/claude-opus.yaml campaign run acme.example     # human start, exit 10
```

## 4. Start, stop, status

```bash
systemctl enable --now bughunter-runner     # start now and at boot
systemctl status bughunter-runner
journalctl -u bughunter-runner -f           # runner + children stderr, notifications
journalctl -u bughunter-runner -g notify    # the log notifier: one JSON line per event
bh runner status [--json]                   # heartbeat alive|stale, kill, HALT, meter, targets
bh runner review [--json]                   # what waits for a human (§6)
bh runner requests [--target T] [--last N] [--json]   # per-request journals (below)
```

`runner status`/`review`/`requests` are read-only: no lock, no model, no network, they create
nothing. The event journal is `/var/lib/bughunter/state/.runner/events.jsonl` (rotated per
`logs:` in `runner.yaml`). Notifications carry only ids, counts and the target alias.

**Error output carries no data** (S4-10b). The **stderr** of every `runner` command and of the
runner's children (so journald) holds fixed texts, known config keys, exception types, errno names,
`file.py:line`, generated ids, aliases and the paths of the global files under `.runner/` — never a
target, a host, a path of a target, a config / card / routing path, a card id, a config value, an
unknown key, the text of an exception or a traceback. Two names of YOURS are there by design: the
aliases and the state root (`BUGHUNTER_STATE_DIR`, in the global paths) — choose **neutral aliases**
(`t1`, `t2`…) and a neutral state root. The id of a campaign or a checkpoint is shown in its exact
generated form only (any other is `null` in a notification, `<unknown>` in a text). An unexpected
error is one line, exit 1: `error: unexpected error (<Type>[, <ERRNO>], <file>.py:<line>)` — the last
line of bughunter that was running. An unusable `runner.yaml` is always exit 2: the
known key or the section and the rule, or `the runner config cannot be loaded`. **stdout** is what
you asked for and still names your targets (`runner status`, `review`, `requests`, a successful
`kill`/`release`, the summary of a resume — except the summary of an unattended exit 1, where the
target reads `<target>`; the hints of an unattended summary say `--model <card.yaml>`). To find
out **which** file or value is at fault for a target: `bh runner status` / `bh runner review`,
or run the same command by hand without `--unattended` (`bh --model … campaign resume <target>`): the
attended commands keep their full messages. `runner run` has no attended form: its line
`runner: unexpected error (…)` names the errno and the place — `events.py` = `events.jsonl`,
`state.py` = `runner.json`, `runner.lock`, `state.lock` or `STOP` — check the rights, the owner and
the space of `state/.runner` (`ls -la`, `df`). `; check .env` at the end of a line = the `.env` of the
`WorkingDirectory`.

**Webhook (opt-in)**: `notify.channels: [log, webhook]` plus a `notify.webhook` section
(`configs/runner.example.yaml`): `url_env` / `token_env` hold the NAMES of variables whose
values live in `runner.env` (above) — never in `runner.yaml`. `log` stays mandatory
(journald always has the line). Each event is ONE JSON `POST` of the same fixed keys as the
log line (`v`, `event`, `severity`, `ts`, `runner`, `alias`, `campaign_id`, `checkpoint_id`,
`gate`, `counts`, `exit`: never a target name, URL, finding or path) to EXACTLY the configured
URL: `https` only (`http` only to a literal `127.x`/`::1` or Tailscale `100.64.0.0/10` /
`fd7a:115c:a1e0::/48` IP — not a MagicDNS name), no redirect followed (a 3xx is a failure),
no proxy variable honoured, `timeout_s` 1..10 s, optional `Authorization: Bearer <token>`,
optional private CA (`ca_file`). Slack/Discord/ntfy formats: put a relay in between. `runner
run` exits 2 with nothing written when a variable is missing or empty, the URL is refused,
the endpoint lies inside a target's `scope.json` (a notification never goes to a target), or
the client cannot be built; the message names the config key, and the variable only when it is
one of the documented names (`BUGHUNTER_WEBHOOK_URL`, `BUGHUNTER_WEBHOOK_TOKEN`,
`BUGHUNTER_SMTP_USER`, `BUGHUNTER_SMTP_PASSWORD`; any other: "the variable it names"), never a
value. A failed POST
is journaled as `notify_failed` (`detail` = `webhook:<ExceptionType>` or `webhook:HTTP status
<n>`) and retried at the next ticks (at most 3 times, to the failed channel only: the log line
is never repeated). A notification never delays a kill, a halt or a stop: the runner first
signals its children (SIGTERM, or SIGUSR1 for a drain), then persists the kill/stop, and only
then notifies; the journald line of every event is written at once (the `log` channel always comes
first, whatever the order in `notify.channels`), and the runner starts no new webhook POST
after 10 s in one round (the rest is posted at the next ticks). `runner release` checks the
webhook the same way BEFORE releasing anything (exit 2, nothing released, when it is
misconfigured).

**E-mail (opt-in)**: `notify.channels: [log, email]` (or `[log, webhook, email]`) plus a
`notify.email` section (`configs/runner.example.yaml`): `host` (DNS name or literal IP, no
trailing dot, no all-numeric last label), `port`, `security`, `sender` (one address),
`recipients` (1..5), optional `timeout_s` (1..10 s) and optional `username_env` /
`password_env` (both or none; the values live in `runner.env`, above). TLS modes: `starttls`
(usually port 587; the session is upgraded with the system CA store, and a server without
STARTTLS or a failed handshake makes the send FAIL — never a plaintext fallback; credentials
are sent only after TLS), `ssl` (implicit TLS, usually 465), `none` — reserved for a local MTA
reached at a LITERAL loopback IP (`127.0.0.1` / `::1`) and never with credentials. One SMTP
connection per event; the subject is `[bughunter <runner_label>] <event> <severity> <alias>`
and the body is the same fixed-key JSON as the journald line (never a target name, URL,
finding or path); the client announces itself as `localhost` (the machine's name never
leaves). Same start-up checks as the webhook (exit 2, nothing written: missing variable,
refused host, SMTP host inside a target's `scope.json`), same retries to the failed channel
only, same 10 s bound per round; `notify_failed` details read `email:<ExceptionType>`.
SMTP TLS uses the system CA store, which honours `SSL_CERT_FILE` / `SSL_CERT_DIR` if they are
set in `runner.env`; the webhook ignores them (it uses its own store or `ca_file`). Do not set
them unless you mean to change the SMTP trust store.

**Per-request journal** (local audit, never notified, never written to journald): every
unattended child records each target request and each recon tool launch — allowed, refused
or halted — in `state/.runner/requests/<target>.jsonl` (directory 0700). An allowed request
is recorded durably (fsync) BEFORE it is sent; a record carries the method, the scrubbed URL
(no userinfo, no fragment, every query value `[REDACTED]`, at most 512 characters), the test
category, the guard's reason, then the status or the exception TYPE — never a header, body,
cookie, `Location`, refusal detail, exception message, tool argument or stdin. Rotated by
size per `logs.requests_max_bytes` (default 20 MiB) keeping `logs.requests_keep` files
(default 10): at most `requests_max_bytes × (requests_keep + 1)` per target. Attended
commands never journal. `bh runner requests` summarises the LIVE file of each configured
target (count per `kind/phase/reason`, invalid lines under `invalid`) and prints its last N
valid records (default 50, at most 1000).

**Runner exit codes** and what systemd does with them (`Restart=on-failure`,
`RestartSec=30`, `RestartPreventExitStatus=2 14`):

| Exit | Meaning | systemd |
|---|---|---|
| 0 | clean stop (`systemctl stop`, `runner stop`, SIGUSR1 drain, `--once` done) | not restarted |
| 1 | unexpected error (children got a best-effort SIGTERM) | restarted after 30 s |
| 2 | invalid runner config or webhook/e-mail endpoint/variable (nothing written) | **not** restarted — fix `runner.yaml` / `runner.env`, `systemctl start` |
| 13 | another runner holds `state/.runner/runner.lock` | restarted after 30 s |
| 14 | global kill-switch engaged (zero launch) | **not** restarted — `runner unkill`, then `systemctl start` |

**Stopping**

- `systemctl stop bughunter-runner` — SIGTERM (`KillSignal=SIGTERM`) to the whole control
  group (`KillMode=control-group`): the runner stops gracefully; a child inside its signal
  window (below) stops before its next outbound act, state on disk, exit 130; stragglers get
  SIGKILL after `stop_grace_s` (240 s in the example) from the runner and after
  `TimeoutStopSec=300` from systemd. Keep
  `TimeoutStopSec` at least `stop_grace_s` + 30 s (at shutdown the runner signals
  its children first, then notifies in rounds that start no new webhook POST after 10 s — one
  round for the stop/kill, one per child exit while it waits, one for `runner_stopped`; the
  journald line is always written first; if notifications still overrun, systemd's SIGKILL at
  `TimeoutStopSec` is the backstop, safe because every stop is persisted before any
  notification; raise both via `systemctl edit` if needed). A
  SIGKILL is safe: campaign state is written atomically. Config changes = `systemctl
  restart` (no reload; SIGHUP is ignored).
- `bh runner stop` — poses `state/.runner/STOP`. The runner **consumes** it: at its next
  tick (≤ `poll_interval_s`) it stops its children gracefully, removes `STOP`, exits 0 (the
  unit goes inactive and stays enabled for the next boot). A `STOP` posed while no runner is
  alive stops the **next** start (which consumes it and exits 0). Kill **and** `STOP` both
  posed: the kill wins (exit 14) and `STOP` **stays** — after `runner unkill`, the next start
  would stop at once: `rm /var/lib/bughunter/state/.runner/STOP` first if you want it to run.
- **SIGUSR1 to the runner = drain**: no new launch, each live child gets SIGUSR1 (it finishes its
  current item, then exits 130), the runner exits 0 when they are all gone. Send it to the MAIN
  process only — `systemctl kill -s SIGUSR1 --kill-whom=main bughunter-runner` (a plain
  `systemctl kill` signals the whole control group, children included).
- **Children's signal window**: a child `campaign resume --unattended` installs its SIGTERM/
  SIGUSR1 handlers only while it works under its campaign lock (after its pre-flight) and
  restores the previous ones before exiting. A SIGUSR1 or SIGTERM that reaches a child
  **outside** that window (loading, pre-flight, waiting for the lock, or after it finished)
  **terminates** it by the default action — safe (state is atomic), but the runner sees a
  "signal" exit (counted as an error, with backoff). A manual `kill -USR1 <child>` is
  therefore not a guaranteed drain: prefer `runner stop` / `systemctl stop`.
- Children running longer than `max_child_runtime_s` are drained (SIGUSR1), then SIGTERMed
  after `drain_grace_s`.

**`--once`** (`bh runner run --once`, service stopped — else exit 13): one planning tick
(launches what is eligible now), then waits for those children (no new planning), then exits
0. Kill-switch, `STOP`, budget `HALT` and windows apply as usual. Useful for a manual check;
no timer is shipped.

**Outside systemd** (runner launched by hand, e.g. in tmux): if the runner exits
unexpectedly, its children may stay alive — on an unexpected error they get a best-effort
SIGTERM, on a SIGKILL/OOM nothing. They remain under the scope guard, the caps and the
kill-switch; find them with `pgrep -af 'bughunter.*campaign resume'`, then `bh runner kill`
or `kill -TERM <pid>`. Under systemd, `KillMode=control-group` stops them with the unit.

### `runner_status` over MCP (S4-9b, opt-in)

```bash
bh mcp doctor acme.example --runner-config /etc/bughunter/runner.yaml   # lists runner_status
bh mcp serve acme.example --runner-config /etc/bughunter/runner.yaml    # started by the MCP client
```

- The read-only tool `runner_status` exists only with an **explicit** `--runner-config`:
  `$BUGHUNTER_RUNNER_CONFIG` alone (exported by `bh`) enables nothing. The config is read once,
  at start: after editing `runner.yaml`, restart the MCP server too.
- **Same environment as the runner**: `BUGHUNTER_STATE_DIR`, `BUGHUNTER_KILL_FILE` and
  `BUGHUNTER_LLM_KILL_FILE` must be the runner's (that is what `bh` does), otherwise it describes
  another state directory or misses a stop. As another user the files are unreadable: `null`,
  `unreadable`, `readable: false` — and an unreadable flag counts as engaged.
- It sends metadata only: closed codes, flags, counts, the configured aliases and the currency.
  No target name, host, URL, path, id, `runner_label`, finding, error text, variable or card. It
  takes no lock, writes nothing, contacts nothing, and decides or lifts nothing. `null` means
  unreadable or none, never 0. `last_exit` is the **campaign's** last exit: a pre-flight stop
  (14–20) does not appear there, see `kill`, `llm_stop` and `halts`. A `review` total that is
  `null` means **an unreadable source, not zero**: one unreadable campaign (of any configured
  target, omitted ones included) nulls `checkpoints`, `needs_human`, `capped` and the oldest
  age; an unreadable `runner.json` (`runner.state: "unreadable"`) nulls `capped` and
  `suspended`; one pending checkpoint without a valid date nulls the oldest age (also `null`
  when none is pending). A target **without** a campaign counts 0, like a runner that never ran.
  `waiting_on_human` is `null` when the campaign cannot be read.
- **Neutral aliases**: an external model reads them. Use `t1`, `t2`… (the default, always accepted)
  or a neutral word. With `--runner-config`, an alias is refused when it contains a segment of 4
  characters or more of the name of **any** configured target (its own or another), or when it is —
  final digits aside — a part of 4 characters or more of such a name (`acme`, `corp`, `acmeco`,
  `acme1` for `acmecorp.com`): exit 2, `targets[<i>].alias: an alias names a configured target`
  (positions only); `runner run` and the notifications are not affected. **Not detected**: the
  **hosts of the scope** are not compared (target `h1-prog` with an asset `acme.com`: alias `acme`
  is accepted), a compound word (`acme-red`), fewer than 4 characters, an abbreviation, an IDN, an
  instruction written as an alias. A harmless word can be refused by mistake (`ecom` next to
  `acme.com`, `prod`): choose another one. The served target's own name is already given to the
  client by the existing `status` tool.
- **An unusable config** exits 2 before anything is built: the known key or the section at fault,
  never a value, an unknown key nor the file's path; a value YAML itself cannot convert gives
  `--runner-config: the runner config cannot be loaded` only.
- **16 MiB per state file**: a larger one is not read (`readable: false`, `null` totals), so that a
  forged or huge file cannot get the runner killed by the OOM killer. Only `campaign.jsonl`
  (append-only, every campaign of the target) can get there legitimately, after many campaigns or
  a very large `max_items`. This tool only: the runner and the CLI are unchanged.

## 5. Kill-switch

```bash
bh runner kill [--reason "…"]               # global: state/.runner/KILL (+ $BUGHUNTER_KILL_FILE)
bh runner kill --target acme.example        # one target: state/bughunter_<target>/KILL
bh runner unkill [--target acme.example]    # HUMAN only (or rm the flag)
systemctl start bughunter-runner            # after a global unkill (exit 14 is not restarted)
```

- **Effect**: every bughunter process (runner, children, attended commands) refuses its
  next request, model call, recon launch or dispatch (exit 14). Latency: at most the one
  request / model call / recon tool in flight. For an immediate stop, engage the kill FIRST,
  then `systemctl kill -s SIGKILL bughunter-runner` (the automatic restart then meets the
  kill and exits 14).
- **A model call in flight** finishes and its tokens and cost are settled, but an answer received
  after the kill has **no effect**: no tool, no repair, no prompt count, no attempt consumed, the
  item is untouched and replayed after the lift. An error that comes out of a subtask after the
  kill (model endpoint, tokenizer, journal, ledger, recon) is the kill too: in a campaign exit 14,
  never an error, a failed recon or a ranking kept in script order.
- **Exempt**, they end as without a kill and the next dispatch is 14: a conclusion (`final`: the
  model asks for nothing more), a tool already launched at the last step, the last recon tool
  already launched. With nothing left to dispatch, gates and reports (no egress) may still end
  the run with 10, 0, 11, or 12 at the iteration cap.
- **Outside the model loop** of a standalone `hunt`/`surface`/`validate` or of an `mcp serve` tool
  call (no campaign item), an error such as a failed ledger write **keeps its own error** under a
  kill or an LLM stop (exit 1; MCP error, server up): nothing more is sent, and the next act stops.
- **Lifting** replays the interrupted subtask in full: a mutating request already sent is **sent
  again** — to avoid that, `bh campaign discard` the item before `unkill` (an already approved item
  is withdrawn by `discard` only: `reject` just decides a pending checkpoint).
- **Global** kill: the runner stops its children and exits 14 (not restarted). **Target**
  kill: that target is not relaunched, the runner keeps serving the others.
- **`$BUGHUNTER_KILL_FILE`** adds ONE extra global path (it never replaces
  `state/.runner/KILL`). `runner kill`/`unkill` without `--target` act on the paths of
  **their own** environment: an `unkill` run without the variable leaves the service's
  extra flag engaged (the stop is kept — on purpose). A root-only switch, e.g.
  `BUGHUNTER_KILL_FILE='/etc/bughunter/KILL'`, is engaged with `touch /etc/bughunter/KILL`
  and lifted with `rm` as root; the service user can see it but cannot remove it (so `bh
  runner kill`/`unkill` report that path as failed, exit 1, while still handling
  `state/.runner/KILL`). An error message names a flag by the path of the global one,
  `$BUGHUNTER_KILL_FILE` / `$BUGHUNTER_LLM_KILL_FILE`, or `target flag` — never another path.
- **A `.env` that cannot be used** (in the directory the command runs from: not UTF-8, unreadable,
  a directory, a FIFO, a device, more than 1 MiB or 4096 variables, a NUL or an empty name; nothing
  belongs in a `.env` of `/opt/bughunter`): `kill` — with or without `--llm` — ignores it **as a whole** and
  still engages every flag of its process environment (else the defaults: the per-target flag in
  `workspaces/bughunter_<t>/` of the current directory, the global flags under
  `<runner root>/.runner/`,
  i.e. `$XDG_STATE_HOME/bughunter/.runner/` without `BUGHUNTER_STATE_DIR`), then
  warns last on stderr and exits **1**. Nothing proves that the runner reads those flags: run it
  again from another directory with the runner's `BUGHUNTER_STATE_DIR` (absolute) and kill
  variables set in the environment, or `systemctl stop bughunter-runner`. `bh` always runs in
  `/opt/bughunter` but sets that state dir and `runner.env` itself: its flags are then the right
  ones despite the exit 1 — check with `rm /opt/bughunter/.env` (root), then `bh runner status`. A
  flag left in a wrong place (`~/.local/state/bughunter/.runner/` or a `./workspaces/bughunter_<t>/` of
  that directory) is removed by hand. `unkill` **refuses**: exit 2, nothing lifted
  — fix or remove `.env`, change directory, or `rm` the flag. Without
  any command: `touch <state>/.runner/KILL` (`KILL_LLM` for the LLM stop) engages, `rm` lifts.
- **`kill` attempts every path before it prints anything**: a full or closed output, a path that
  fails (a flag directory this user cannot read or write — never reported as "already engaged":
  run it as the service user, `bh`, or root; a leftover `.KILL.tmp` that is not a regular file: reported, never removed — remove it by
  hand) or any reason never prevents the other paths. Exit 1 also means that a path failed or a
  message could not be printed: look at the flags themselves (`ls <state>/.runner`). A reason that
  starts with `-` must be written `--reason=-text`: otherwise the command line is refused (exit
  2), **no flag**.
- **Not stopped by the kill-switch**: `bench` / the XBOW solver (`eval/xbow_solver.py`, own
  guard), `burp doctor` (read-only), the **server tokenizer** calls (token counting, no
  generation), the notifications (human channel), and the commands without egress
  (`status`, `review`, `approve`, `reject`, `requeue`, `discard`, `report`). Do not run
  `bench` on the VPS while relying on the kill-switch.

### LLM stop (S4-9c): stop only what the model drives

```bash
bh runner kill --llm [--reason "…"]             # global: state/.runner/KILL_LLM (+ $BUGHUNTER_LLM_KILL_FILE)
bh runner kill --llm --target acme.example      # one target: state/bughunter_<target>/KILL_LLM
bh runner unkill --llm [--target acme.example]  # HUMAN only (or rm the flag)
```

- **Effect**: every bughunter process stops before its next model call — hunt, validate and
  surface ranking — and before running an action the model just chose (exit 19). The surface
  ranking is deferred (no priority is written), a hunt/validate campaign pauses (`paused`, 19):
  item status, attempts, approvals and pending checkpoints are untouched. Stopping the model
  server right after the LLM stop is fine: an error of the model or its tokenizer is then the
  same 19, never an error.
- **What goes on**: recon, gates, checkpoints, reports and reconciliation **in a campaign that is
  running**, human commands and notifications. An **unattended target without an approved recon
  is not launched**: it opens no gate and writes no report before the lift.
- **Independent of the kill-switch**: `kill`/`unkill` without `--llm` never touch `KILL_LLM`, and
  the reverse. Both engaged ⇒ the kill wins (14). Order: kill 14, stop 130, budget `HALT` 16
  (pre-flight only), LLM stop 19, then window, hourly cap, token budget, cost cap.
- **Latency**: at most the one model call in flight — its tokens and cost are settled, its action
  is refused — or the one tool in flight, which **finishes** (a mutating probe completes its
  restore). Two outcomes are **exempt** and end as without a stop: a `final` answer (the model asks
  for nothing more) and a tool already launched at the last step. To cut in the middle, use the kill-switch. `$BUGHUNTER_LLM_KILL_FILE` adds ONE extra
  global path, like `$BUGHUNTER_KILL_FILE`: set it in `runner.env` only with the same rule.
- **Runner**: it stays alive. A stopped target is launched only for an **approved recon**; it is
  never relaunched in a loop (after an exit 19 it waits `locked_backoff_s`, also when only the
  child sees the flag, or a flickering one: at most one `llm_resumed`/`llm_stopped` pair per
  `locked_backoff_s`), never suspended, and no `HALT` is posed. Events: `llm_stopped` (exit 19)
  and, at the first launch after the lift, `llm_resumed`. Deciding a checkpoint under the stop is
  allowed and launches no hunt. A `--gating per_gate` target whose only other work is blocked
  does not notify its pending checkpoints meanwhile: `bh runner review` lists them. Gates that
  would open after an approved hunt/validate wait for the lift.
- **Mutating validation** (csrf, second-order sqli): an approved one waits with its OWN approval
  and runs once after the lift, without a new decision. If the stop lands after the mutating
  request was sent but before the result was recorded, the replay **sends it again** (same as the
  kill-switch): to avoid that, `bh campaign discard` the item before `unkill --llm` (`reject` just
  decides a pending checkpoint: it withdraws no approved item).
- **`mcp serve`** stays up: `surface`, `hunt` and `validate` answer `refused [LLM_STOP]`; `status`,
  `recon`, `http_probe`, `idor_probe` and `auth_login` still work; after the lift the next call
  works without a restart.
- **Not stopped by the LLM stop**: `bench` (own guard), and — with a `tokenizer: server` card — the
  **token counting of a tool's output** (the running loop's tool, and `http_probe`/`idor_probe` of
  an `mcp serve` with a card): that output is POSTed to the card's tokenizer endpoint to be
  counted, nothing is generated; a count already started also finishes. The shipped
  `tokenizer: approx` cards count locally and send nothing for it. To send nothing at all, use the kill-switch.
- **Path aliases**: an `unkill` (with or without `--llm`) whose path — after resolving the links and
  `..` of its parent directories — is another stop's flag (the other switch's file of any target or
  of `.runner`, `HALT`, or the other variable) is refused: exit 2, **nothing is lifted**, not even
  the default path. Fix the variable, or `rm` the right flag by hand. `kill` is **never** blocked:
  the default path is always engaged, only the variable's aliased extra path is skipped (exit 1).
  Double mounts and case-insensitive file systems are not detected; neither is an alias when
  `state/bughunter_<target>` is **itself** a symbolic link (keep it a real directory).
- `bh runner status` shows `LLM stop: <path>` / `target LLM stop engaged` (JSON `llm_stop`) only
  while engaged. Nothing ever engages or lifts it automatically.

## 6. Human decisions: `runner review` → `campaign review/approve/reject`

The runner never decides. `bh runner review` lists, per target, what waits for a human and
the existing commands to run:

```bash
bh runner review
bh campaign review  acme.example <ck_id>
bh campaign approve acme.example <ck_id> --all          # or --only '#1,#3' / --reject '#2'
bh campaign reject  acme.example <ck_id> [--note "…"]
bh campaign requeue acme.example <wi_id>                # needs_human items (exit 11)
bh campaign discard acme.example <wi_id>
bh --model /opt/bughunter/models/claude-opus.yaml campaign resume acme.example --extend N   # capped (12)
```

No `campaign resume` is needed after an approve/reject: the runner sees the campaign changed
and resumes it at its next tick (a target is relaunched only once a human acted).

A campaign started with `campaign run --gating per_gate` can show several pending checkpoints
(at most one per gate): `runner review` lists each one; decide each by its own id
(`campaign review <t>` without an id exits 2 when several are pending). While a gate waits,
the runner keeps resuming a per_gate campaign that has work outside the pending gates (at
worst one extra launch that exits 10 per human action); a pending checkpoint is never
approved by the runner. Because the campaign keeps running, it may withdraw an item that a
pending checkpoint holds (scope revoked, config removed): approving that checkpoint then
fails (exit 2, nothing decided) — reject it (`campaign reject <t> <ck_id>`) and the campaign
continues; nothing is ever approved implicitly. The default (`campaign`) is unchanged: one
pending checkpoint stops the campaign until you decide it.

Child exit codes the runner reacts to (also printed by `campaign status` as `last stop:`):
14 kill-switch, 15 hourly request cap (resumes when the sliding hour frees), 16 global token
budget (`HALT`, §7), 17 outside the time window (resumes in the window), 18 request journal
unwritable (`JOURNAL_UNAVAILABLE`: no request is ever sent without its record — the target
is suspended `journal`, §7), 19 LLM stop (`LLM_STOP`: a human lifts it with `runner unkill
--llm`, §5; no `HALT`, not suspended), 20 optional cost cap (`COST_BUDGET`, `HALT`, §7), 130
interrupted.

## 7. Releases (human)

```bash
bh runner release --target acme.example   # clears a suspension AND resets its error counter
bh runner release --budget                # removes state/.runner/HALT
```

- **Suspensions** (`runner status`: `suspended=errors|usage|cap_state|journal`): after
  `max_consecutive_errors` child errors, a usage error (exit 2, e.g. invalid scope or a
  required gate missing), an unreadable hourly-cap file, or an unwritable request journal
  (exit 18: disk full or permissions of `state/.runner/requests/`). Fix the cause, then
  `release --target` (works while the runner runs: it takes `state/.runner/state.lock`).
- **Budget `HALT`**: posed when the rolling 24 h budget (`budget:` in `runner.yaml`, all
  targets) is exhausted or unreadable; children refuse to start (16) until a human runs
  `release --budget`. If the budget is **still** exhausted, the runner re-poses `HALT` at
  its next tick (or at the next exit 16): wait for the 24 h window to free, or raise the
  budget in `runner.yaml` and `systemctl restart`.
- **Cost cap** (optional, S4-9a; off unless `budget.cost_per_24h` and `budget.cost_currency`
  are set): when the worst case of the next model call no longer fits in the rolling 24 h cap
  (all targets, all cards), or `state/.runner/cost.json` is unreadable, the child exits 20
  (`COST_BUDGET`) and the runner poses the same `HALT`, its `kind` being `COST_BUDGET`. Same
  remedy: `release --budget` (human). If the cap is **still** exceeded the runner re-poses
  `HALT`: wait for the window to free, or raise the cap in `runner.yaml` and `systemctl restart`.
  A cap below ONE per-call reservation never admits a call (each release then costs one
  iteration and poses `HALT` again): aim for **at least 10 reservations**. Every amount
  (cap and tariff) is a **quoted** decimal string without a leading zero; anything
  unquoted is refused (exit 2, nothing written).
  - **Guarantee**: a call is never counted below what the provider coherently **declares**;
    without a usable declaration (absent, partial, contradictory, exception, crash, failed
    settlement) it is counted at its reservation or more. The reservation bounds the bytes
    sent (messages, native tool schema, framing allowance) and the output cap: it does not
    depend on the card's tokenizer, **approximate** for a paid model. **Not bounded**: text the
    provider adds beyond the allowance, a tokenizer producing more than one token per byte,
    output billed beyond `max_tokens`, fees or surcharges not in the tariff; a coherent but
    false usage is believed. Prompt-cache reads and writes are counted at the card's own prices
    (`cache_*_per_mtok`; a price left out is counted higher, never as a discount). One
    `claude-opus` reservation is about **$0.53**. Declared usage is the provider's claim: set a
    spending limit at the provider, it is the real backstop.
  - `runner status`: `cost (24 h): used/cap CUR (estimated N, reserved N)` — `used` includes
    the reservations (calls in flight, or lost by a crash: kept until they leave the window),
    `estimated` counts calls whose usage was absent or contradictory. The notification
    carries `counts: {cost_used_micro, cost_cap_micro}` only (millionths of the currency, no
    currency name; `null` when the meter is unreadable).
  - A routed card without a `tariff` in that currency: the child exits 2 (nothing written), the
    target is suspended `usage`, the others continue. Add the tariff to the card (a free
    model: `"0"` explicitly), then `release --target`.
  - Changing `cost_currency`, a damaged `cost.json`, or a `cost.json` / `cost.lock` /
    `.cost.json.tmp` that is not a **regular file** (link, FIFO, directory — never opened nor
    replaced): the meter is unreadable ⇒ `HALT`. Stop the runner, remove (or move aside) the
    file under `state/.runner/` **by hand** — removing `cost.json` forgets the last 24 h of
    spend —, `release --budget`, start the runner. Never with a runner alive.
  - The cap relies on the wall clock: keep the VPS time-synchronised (`timedatectl`).
  - **Accepted limit**: the cap covers the unattended children only. A paid model used by
    `hunt`, `validate`, `surface`, attended `campaign run|resume`, `mcp serve` or `bench` is
    **neither counted nor capped** by it; an attended `hunt` has its own per-run cap,
    `--max-cost` (exit 20). The amounts are what the card declares and the provider
    reports: they are not an invoice.
- **`HALTED IN MEMORY`** (`runner status`, `memory_halt`): `HALT` could not be written
  (disk full, permissions) — the runner launches nothing more until it is **restarted**:
  fix the cause, `release --budget` if a `HALT` file exists, then `systemctl restart
  bughunter-runner`.
- **`runner.json` is a cache**, not a source of truth: deleting or losing it erases the
  suspensions, error counters and notification de-duplication keys — suspended targets are
  relaunched and notifications repeated. Never delete it to "unstick" a target: use `release`
  (and a target kill to keep a target off durably). While a runner is alive it keeps its
  state in memory and rewrites the file at its next tick, so a deletion takes effect at the
  **next runner start**. An unreadable `runner.json` is rebuilt at the next tick.

## 8. Docker (option, documented only)

Docker is not used on the VPS and `docker-compose.yml` is unchanged. The same image can run
the same command, with the state dir as a volume and a **container-specific** config:

- a separate env file, e.g. `/etc/bughunter/runner.docker.env` (`root:root 0600`): Docker's
  `--env-file` does NOT strip quotes, so there the rule is one `KEY=value` per line,
  **unquoted**, and — as above — **no trailing comment** (a comment on its own line only);
  never point `--env-file` at the single-quoted `runner.env` of §2;
- a separate runner config, e.g. `/etc/bughunter/runner.docker.yaml`, whose paths are those
  seen INSIDE the container (model cards under `/app/models/…`, not `/opt/bughunter/models`);
- **no restart policy** (Docker's default `no`): Docker has no `RestartPreventExitStatus`,
  so `--restart on-failure` would loop on exit 2 (invalid config) and 14 (kill-switch);
  restart by hand after reading the exit code.

```bash
docker run -d --name bughunter-runner --init --stop-timeout 300 \
  --env-file /etc/bughunter/runner.docker.env -e BUGHUNTER_STATE_DIR=/app/state \
  -v /var/lib/bughunter/state:/app/state \
  -v /etc/bughunter/runner.docker.yaml:/app/runner.yaml:ro \
  bughunter:dev runner run --config /app/runner.yaml
```

Other differences: `docker stop` defaults to a 10 s timeout (hence `--stop-timeout 300`,
above `stop_grace_s`), and the container user's uid (10001) must own the state volume.

## 9. Egress drop-in (kernel layer, S4-7b)

An OPTIONAL extra layer under the scope guard (which stays the primary defence and is never
replaced): a systemd drop-in with `IPAddressDeny=` / `IPAddressAllow=` that the kernel applies
to EVERY process of the unit's control group — the runner, its children, the Go recon tools —
inbound and outbound. systemd semantics: a packet matching `IPAddressAllow=` is allowed, else
one matching `IPAddressDeny=` is refused, else allowed (Allow wins over Deny); `localhost` =
`127.0.0.0/8` + `::1`, `any` = every address. It complements `RestrictAddressFamilies=`
(socket families) without changing it; a `connect()` to a refused address fails.

`bughunter runner egress` only RENDERS the drop-in on stdout: it writes nothing, creates
nothing under the state directory and installs nothing. Two modes:

**The LLM is a cloud endpoint.** The shipped cards (`models/claude-*.yaml`) call
`https://api.anthropic.com/v1/messages`: `runner egress` takes that host from each card's `endpoint`
(role `llm endpoint #<n>`), so api.anthropic.com is covered without any manual line. In
**deny-internal** it is a public address, left open like the rest of the Internet (nothing to
add); in **allowlist** its addresses resolved at render time are listed — a CDN snapshot, so
re-render when LLM calls start failing with transport errors. `IPAddressAllow=` filters
addresses, not ports: "api.anthropic.com:443 only" cannot be expressed at this layer; the port and
the peer are pinned by the card's `https` URL, TLS certificate checking and the bearer key.
No example here allows a model server on the host: none is needed.

- **deny-internal** (default): `IPAddressDeny=` every internal range (`0.0.0.0/8`,
  `10.0.0.0/8`, `100.64.0.0/10`, `169.254.0.0/16` — cloud metadata —, `172.16.0.0/12`,
  `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, multicast/reserved, `fc00::/7`,
  `fe80::/10`, `ff00::/8`); `IPAddressAllow=localhost` plus only the INTERNAL addresses the
  service needs: an LLM / tokenizer endpoint of a custom card when it is internal (the shipped
  cloud cards are public: nothing added), an internal webhook / SMTP host, a non-loopback DNS resolver of
  `/etc/resolv.conf` (e.g. Tailscale's `100.100.100.100`, a VPC resolver), and the IP / CIDR
  assets of the targets' `scope.json` that are internal. A scope host NAME is never resolved
  nor allowed: a name that resolves to an internal address stays blocked (DNS rebinding). The
  public Internet stays open — the scope guard restricts it by name.
- **allowlist** (`--egress-mode allowlist`, opt-in): `IPAddressDeny=any` plus `IPAddressAllow=`
  localhost, every endpoint and resolver address, every IP / CIDR asset and the addresses the
  scope's exact hosts resolve to NOW. Limits: a snapshot of DNS at render time (rotating CDN
  addresses get blocked until you re-render: transport errors, fail closed); shared CDN
  addresses do not isolate an out-of-scope host (the guard does); impossible with a wildcard
  asset (`*.example.com`: exit 2), an unreadable `scope.json` or `resolv.conf`, or a name that
  does not resolve (exit 2).

Names are resolved by default (`--no-resolve` forbids it: unresolved endpoints become comment
lines in deny-internal, exit 2 in allowlist). The output carries only CIDRs, roles
(`llm endpoint #1`, `webhook endpoint`, `dns resolver #1`…) and target aliases — never a
target name, a URL, an endpoint host name or a secret (a public webhook produces no line in
deny-internal; in allowlist its IP is listed).

Render it as the service user with `runner.env` loaded (the webhook / SMTP variables are read
like `runner run`: a missing variable exits 2), review it, then install it — the operator does
this, the tool never does:

```bash
D="$(mktemp -d)"                               # 0700, the operator's own
sudo -u bughunter sh -c 'set -a; . /etc/bughunter/runner.env; set +a
  export BUGHUNTER_STATE_DIR=/var/lib/bughunter/state
  exec /opt/bughunter/.venv/bin/bughunter runner egress --config /etc/bughunter/runner.yaml' \
  > "$D/50-egress.conf"
less "$D/50-egress.conf"                       # review every line
sudo install -d -o root -g root -m 0755 /etc/systemd/system/bughunter-runner.service.d
sudo install -o root -g root -m 0644 "$D/50-egress.conf" \
     /etc/systemd/system/bughunter-runner.service.d/50-egress.conf
rm -r "$D"
sudo systemctl daemon-reload
sudo systemctl restart bughunter-runner
sudo systemctl show bughunter-runner -p IPAddressDeny -p IPAddressAllow
```

`runner egress` exits 2 (nothing rendered) when a scope asset overlaps a never-allowed range
(link-local / cloud metadata, multicast, reserved — e.g. `169.254.169.254`, `0.0.0.0/0`) or
spans beyond an internal range (`10.0.0.0/7`, `172.0.0.0/8`): narrow the scope. A metadata
address is never allowed from any source; the only link-local entry it may write is the EXACT
address of a DNS resolver of `/etc/resolv.conf` (e.g. AWS `169.254.169.253`). A resolver that
IS the metadata address (GCP's `169.254.169.254`) exits 2: point `/etc/resolv.conf` at the
systemd-resolved stub `127.0.0.53` (it runs outside the service's control group). In
allowlist mode, a scope name that resolves into an internal range is refused: declare internal
targets as IP/CIDR assets. An IPv6 form embedding an IPv4 (`::ffff:a.b.c.d`, `64:ff9b::…`,
`2002::…`) is refused everywhere: write the IPv4 itself. Only `nameserver <address>` lines whose
address is a canonical IP are read from `/etc/resolv.conf` (the address ends at whitespace or
`;`): `10.0.0.2#53`, `10.2` or `010.0.0.2` are ignored, so allow such a resolver by hand —
the shakedown's DNS failure would show it.

**Verification is mandatory**: the filter needs cgroup v2 + BPF (Ubuntu 24.04: yes); without
BPF systemd does NOT apply it and only logs a warning (`journalctl -u bughunter-runner | grep
-i bpf`). Probe from INSIDE the runner's own control group (the service must be running; a
separate `systemd-run` would not share its cgroup) — the probe joins the service's leaf cgroup,
then drops privileges:

```bash
CGP="$(systemctl show -P ControlGroup bughunter-runner)"
CG="/sys/fs/cgroup$CGP"
if [ -z "$CGP" ] || [ ! -d "$CG" ]; then
  echo "runner not running"     # stop here: an empty ControlGroup would join the ROOT cgroup
else
  sudo sh -c 'echo $$ > "$1/cgroup.procs" && cat /proc/self/cgroup && exec setpriv --reuid=bughunter --regid=bughunter \
    --clear-groups curl -sS -m 5 http://169.254.169.254/' sh "$CG"   # MUST fail
fi
```

The guard matters: with the runner stopped, `ControlGroup` is empty, `CG` would be
`/sys/fs/cgroup` (the root cgroup, outside the filter) and the probe would prove nothing. Check
that the printed `/proc/self/cgroup` line is the runner's cgroup (`…/bughunter-runner.service`).
Expected result: an IMMEDIATE `curl: (7) … Operation not permitted` — the BPF filter makes
`connect()` fail with EPERM. A timeout (`curl: (28)`) is NOT a pass: on a VPS without a
metadata service the request would time out even with no filter at all.

The same probe towards the LLM endpoint (`https://api.anthropic.com/v1/models`, with the
`ANTHROPIC_API_KEY` and `anthropic-version` headers) MUST
succeed. Then run a shakedown under the drop-in: one recon, one LLM call and one notification
must still succeed.

Re-render and re-install after EVERY change of `runner.yaml`, a model card or routing file, a
target's `scope.json`, `/etc/resolv.conf` or an endpoint's address (allowlist: also when the
targets' addresses change). An `HTTPS_PROXY` in `runner.env` must point at an allowed address.
Documented, not shipped: an nftables `meta skuid` set kept up to date by a root helper (a
privileged daemon resolving DNS) and an application-level check of resolved addresses in the
HTTP client (TOCTOU, Python only). Accepted residual: the local NAT64 prefix `64:ff9b:1::/48`
and 6to4 `2002::/16` are not in the internal ranges (absent on a standard VPS).

## 10. Not covered here

- Egress is enforced in code by the scope guard; the drop-in of §9 is an optional kernel
  layer on top (`IPAddressDeny=` / `IPAddressAllow=`), and `RestrictAddressFamilies=` only
  limits socket families.
- Webhook payload formats (Slack, Discord, ntfy…: use a relay); HTML or per-finding e-mail.
