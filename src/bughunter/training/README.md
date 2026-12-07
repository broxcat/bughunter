# `training/` — SFT / KTO dataset export (files only, NO training)

`bughunter export-dataset` turns the real trajectories of a target into datasets that
[TRL](https://huggingface.co/docs/trl) can load directly. It is a pure, offline,
deterministic file transformation: **no weights are trained, no model is called, no
request is sent.** Local CLI only — it is not exposed over MCP.

```
bughunter export-dataset --target <t> --format {sft,kto}
                         [--model <model_id | card.yaml>] [--out <dir>]
                         [--expectations <file.json>]
                         [--split {run,target}] [--heldout-fraction 0.2]
                         [--strict-labels]
```

- Input: `state/<t>/trajectories.jsonl` + the ledgers (`findings.jsonl`,
  `hypotheses.jsonl`, `endpoints.jsonl`) for the code's verdicts.
- Output (default `state/<t>/datasets/<format>/`, gitignored with the rest of `state/`):
  `<model_slug>/train.jsonl`, `<model_slug>/heldout.jsonl`, `manifest.json`.
- `--model` keeps only one `model_id` (two cards behave differently: never mixed by accident);
  a card YAML path is accepted and resolved to its `id`. The global `--model <card.yaml>`
  works too.

## Privacy contract

Each trajectory line is parsed through an **allow-list**: `run_id, step, agent, model_id,
action{tool,args}, observation_summary, outcome, tokens`. `observation_raw_ref`,
`state_slice_ref` and `result` are never read; no raw evidence file, `accounts.json` or
`.env` is ever opened. The runtime already scrubbed these fields (field-level
`<REDACTED:kind>` in args, `[REDACTED …]` in summaries, identities as LABELS); they are kept
**as they are** and passed once more through the same scrubbers (`redact_args`,
`redact_observation_text` — idempotent on their placeholders) to catch legacy lines
written before redaction existed. A dedicated test plants cookies, bearer tokens, passwords
and a raw evidence file and asserts none of them reaches any output file.

## Episodes

A run (`run_id`) holds several ReAct subtasks, and each runtime subtask is a fresh context, so the
unit of an example is the **episode**, with steps ordered by `step`. A new episode starts when:
- the previous step was terminal (`final`, `parse_failed`, `budget_exceeded`);
- the run, agent or model changes;
- a vulnerability probe targets a different (family, endpoint) than the one already probed.

It is rendered as OpenAI-style chat:

| role | content | in the loss |
|---|---|---|
| `system` | `AGENTS.md` (the tool catalog is in the row's `tools` column; the chat template renders it into the system turn) | masked |
| `user` | the task, **rebuilt** deterministically from agent + probed family/endpoint (trajectories do not log the goal), mirroring `render_task`'s header | masked |
| `assistant` | `content: ""` + one `tool_calls` entry (`arguments` = JSON string, keys sorted; ids `call_<i>` relative to the episode) | **trained** |
| `tool` | `tool_call_id`, `name`, `content` = the redacted `observation_summary` | masked |
| … | | |
| `assistant` | the terminal `final` tool call (summary / verdict) | **trained** |

`tools` = the full runtime catalog (`tools_registry.all_tool_specs()`) + `final`, as OpenAI
function schemas.

## Formats

**SFT** — one line per GOOD episode:
```json
{"messages": [...], "tools": [...], "metadata": {..., "loss_mask": [false, false, true, false, true]}}
```
Train with `SFTTrainer` + `SFTConfig(assistant_only_loss=True)`: only assistant turns
(text + tool calls) count toward the loss; system/user/tool turns are masked. This needs a chat
template with `{% generation %}` markers. `metadata.loss_mask` gives the same mask per
message, for custom collators.

**KTO** — conversational `KTOTrainer` format, one line per labelled episode:
```json
{"prompt": [...messages before the graded action...], "completion": [<assistant msg>], "label": true, "tools": [...], "metadata": {...}}
```
For a GOOD episode the completion is the final assistant message (`prompt = messages[:-1]`).
For a BAD episode it is the **blamed** action, and the prompt is everything before it:
- a malformed or failed call (`tool_error`, `unknown_tool`): the call itself;
- an over-claim, a false negative or a false positive: the `final`;
- wasted or abandoned: the last action.

`parse_failed`/`budget_exceeded` are BAD, but the model's raw output is never logged, so there is
nothing to grade. They produce no KTO row and are counted in
`manifest.kto_skipped_no_completion`.

`metadata` (provenance, on every row): `schema_version, target, run_id, episode, model_id,
agent, vuln_class, level, endpoint, label, reason, split, steps, tokens, fingerprint`.
Datasets drops unused columns by default (`remove_unused_columns`). Otherwise use
`ds.remove_columns("metadata")`. TRL also accepts `tools` stored as a JSON string, if your `datasets` version
mangles nested schemas.

## Labels — deterministic, the CODE decides (no evidence ⇒ no finding)

A probe's verdict is the first line of its summary. It is positive only if that line has the
probe's own verdict token right after `": "`: `IDOR|CSRF|REFLECTED XSS|COMMAND INJECTION|SQL
INJECTION CONFIRMED`. A URL or parameter containing "CONFIRMED" never counts.

A hunting/validation `final` *claims a finding* when its args use
`confirmed|vulnerable|exploitable`, unless that word is:
- negated **right before it**: a predicate negator (`not`, `never`, `n't`, `cannot`,
  `unable`) among the 2 words just before it, in the same clause (never across
  `. , ; : ! ?`, a newline, `—`, `–` or a spaced `-`), joined to it by plain words only (any
  other symbol between them, e.g. `(`, `/`, `=>`, cancels the negation).
  - "could not be confirmed" and "isn't vulnerable" are negated.
  - Noun negators (`no`, `nothing`, `without`) do not negate the claim. So "No WAF, SQLi
    confirmed", "No sanitization, exploitable" and even "no confirmed vulnerability" ARE
    claims.
  - The detector errs toward "claim": a correct negative may lose its GOOD label, but a made-up
    claim can never gain one;
- or used as a falsy field (`confirmed=False`).

A surface/recon `final` never claims. The first matching rule wins:

| # | condition | label | reason |
|---|---|---|---|
| 1 | `unknown_tool` / `parse_failed` / `budget_exceeded`, or `tool_error` from a rejected call (`ValueError`) | BAD | the outcome |
| 1' | `tool_error` from the environment (network/runtime) | BAD (strict: unlabeled) | `tool_error_runtime` |
| 2 | `scope_denied` / `partial_refused` out of scope, no successful observation afterwards — blames the denied call | BAD | `wasted_denied` |
| 2' | `RATE_LIMITED`, then stop — blames the last action | BAD (strict: unlabeled) | `wasted_rate_limited` |
| 3 | no `final` | BAD | `abandoned` |
| 4 | hunting/validation `final` claims a finding without a positive probe in the episode | BAD | `over_claim_no_evidence` |
| 5 | no probe verdict (recon, surface…) | unlabeled | `no_signal` |
| 6 | `--expectations` covers (family, endpoint, level) | GOOD / BAD | `true_positive_expected`, `true_negative_expected`, `false_negative`, `false_positive` |
| 7a | positive, ledger `validated` (independent Validator CONFIRMED) | GOOD | `true_positive` |
| 7b | positive, ledger `retracted`, final claimed it | BAD | `over_claim_rejected` |
| 7c | positive, `retracted` without a claim / `draft` / `conflicting` | unlabeled | `probe_rejected_by_validator` / `pending_validation` / `conflicting_ledger` |
| 7d | negative, hunter with no standing finding, or validator whose finding was `retracted` | GOOD (strict: unlabeled `unverified_negative`) | `true_negative` |
| 7e | any other negative (e.g. a validated finding exists for that endpoint) | unlabeled | `conflicting_ledger` / `unlinked_validator_negative` |

**Default vs `--strict-labels`.** By default a negative probe with no finding recorded is a
GOOD true negative (rule 7d). This follows the export's brief ("vrais négatifs corrects :
probe confirmed=false → aucun finding enregistré") and is a recorded exception to hard
constraint 5 (see PLAN "Incrément Training"). That verdict is the code's own and has no
independent proof, so a probe false negative (the kind the sqli second-order fixes addressed)
would become an example to imitate. `--strict-labels` refuses every GOOD/BAD that lacks
independent proof:
- unverified negatives become `unlabeled:unverified_negative`;
- environmental tool errors and rate-limit stops become unlabeled;
- `--expectations` still labels negatives (`true_negative_expected` / `false_negative`).

Use `--strict-labels` for SFT corpora. The reason codes always tell the two kinds of negative
apart (`true_negative` vs `true_negative_expected`), so a consumer can filter them afterwards.

SFT keeps GOOD only; KTO keeps GOOD (`label: true`) and BAD (`label: false`); unlabeled
episodes are only counted. **A false negative is never inferred without `--expectations`.**

Ledger linking: finding → hypothesis (family) → endpoint URL → `(family, host, path)`. When
the endpoint record is gone (`endpoints.jsonl` is re-seeded by later recon runs), the path
comes from the pipeline's finding title (`"<Family> on <path> [<param>]"`) and matches any
host.

## `--expectations` (ground truth)

```json
{
  "level": "low",
  "expectations": [
    {"family": "sqli", "endpoint": "/vulnerabilities/sqli/", "level": "low", "vulnerable": true},
    {"family": "xss",  "endpoint": "http://localhost:3000/vulnerabilities/xss_r/", "vulnerable": true}
  ]
}
```
- `family` must be one of `idor`, `cmdi`, `xss`, `sqli`, `csrf`.
- `endpoint` is a path starting with `/` (any host) or an absolute URL. The query string and a
  trailing `/` are ignored.
- The top-level `level` is the level this target was run at, and becomes every row's `level`. An entry
  with a `level` applies only when it equals that level; an entry without one always applies.
- When several entries match, the most specific one wins (a host and a level each add
  specificity). Duplicate entries are rejected.

## Split & anti-leak

The split is computed over **all** models before `--model` filtering, so an endpoint can
never straddle train and held-out, even across models.
- `--split run` (default): runs that share an endpoint are union-found into one group. A hunter
  run and the validator run that re-tested it always land together. Each group goes to held-out
  iff `sha256("bughunter-export-v1|<group>") < --heldout-fraction`.
- `--split target`: the whole target lands on one side (same hash, keyed on the target). Use it
  when exporting several targets into a shared corpus.

Before writing, every earlier `*/train.jsonl` and `*/heldout.jsonl` in the output dir is
removed, so a stale file from another model can never sit beside a new split. This happens only
when the dir's `manifest.json` is ours; split files from anything else, or a symlinked
sub-directory, make the export refuse rather than delete. Two model ids that slug to the same
file name (e.g. `a/b` and `a_b`) are an error. Model ids made
only of dots are slugged to `_`, so they can never escape `--out`.

Identical episodes (same model, label and rendered messages) are deduplicated before the split.
`manifest.json` records:
- the inputs (steps, malformed lines, runs, episodes, duplicates removed) and the split groups;
- counts good/bad/unlabeled by model, vuln class, level, agent, split and reason, plus the
  `by_model_class_level` matrix;
- the rows written per file.

The same inputs always give byte-identical outputs.

## Known limitations (documented, by design)

- **Episode boundaries are inferred.** The runtime logs no subtask marker. A subtask that runs
  out of `max_steps` with no `final` and no vulnerability probe merges into the next subtask
  of the same agent in the same run. Its abandonment is then hidden, and its steps are
  attached to the next task. The real fix is a runtime episode marker in the trajectory
  schema (PLAN §10 change, core-engineer).
- **The training format is not the runtime wire format.** At runtime the history is assistant
  JSON text plus user `OBSERVATION:` turns, and the system turn also carries the skill body,
  the skill manifest and the state slice. The export is model-neutral OpenAI chat: native
  `tool_calls`, `tool` turns, `system` = AGENTS.md, and a rebuilt user task.
  - A model fine-tuned on it should run with `tool_calling: native`, or the rows should be
    re-rendered through the card's template adapter.
- **The full catalog is in every row.** `tools` lists every probe, including the gated
  `csrf_probe`. At runtime the offered set depends on the active skill and flags.
- **`over_claim_rejected` blames the hunter** for reporting a probe that confirmed, when the
  independent Validator then rejected it. This follows the brief ("hunter final affirmant un
  finding que le validator NE confirme PAS"). The probe-only case (no claim) stays unlabeled.
- **The split is stable within one export.** A group's side can change when new runs join it.
  Freeze a held-out set by keeping its files and manifest. Distinct targets are assumed not
  to share endpoints.
- **TRL compatibility.** Verified offline with TRL 1.19.0, transformers 5.24.1 and datasets 5.2.0 on a real
  export. The trainers were only built (`.train()` was never called), with a random model and a
  local tokenizer.
  - SFT: `load_dataset("json")` → `SFTTrainer(assistant_only_loss=True)` tokenizes every row and
    reads the per-row `tools` column. Its `labels` are `-100` on every system, user and tool token;
    only the assistant `tool_calls` are trained.
  - KTO: `KTOTrainer` tokenizes `prompt`/`completion`/`label` and renders `tools` into the prompt.
    KTO needs a per-device batch size > 1.
  - The chat template must have `{% generation %}` markers for `assistant_only_loss`, and must
    accept `arguments` as a JSON string. Check both for the template of the model family you
    train (the export itself is model-neutral and needs no model).
