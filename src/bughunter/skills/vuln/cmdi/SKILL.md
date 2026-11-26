---
name: cmdi
description: Test one injectable parameter for OS command injection. Confirm only with a captured, server-COMPUTED benign marker that was never in the payload (execution, not reflection).
triggers: ["command injection", "cmdi", "os command", "rce", "shell", "WSTG-INPV-12", "ping", "lookup", "exec", "CWE-78"]
wstg: ["WSTG-INPV-12"]
budget_tokens: 2900
version: 1
---

# Objectif
Decide whether one parameter, whose value reaches an OS command on the server, lets an
attacker run an arbitrary command (OS Command Injection — WSTG-INPV-12, CWE-78). Produce a
confirmed hypothesis + finding ONLY when command EXECUTION is captured as raw evidence on
disk, using a BENIGN confirmation. Never send an armed payload.

# Ce qu'est la vuln (comprendre pour expliquer)
Command injection happens when untrusted input flows into an OS-command-execution API that
invokes a shell (e.g. `subprocess.run("ping -c1 " + user, shell=True)`; the safe form passes
an argument array with `shell=False`). The input then escapes its intended place in the
command and the shell runs attacker-chosen commands. Typical sinks: ping/traceroute/nslookup
and other network-diagnostic features, media/image processors (ImageMagick, FFmpeg,
ExifTool), PDF/document converters, archive/backup utilities, webhook/host/filename fields,
and "config-as-code" that renders to a command. It appears in URL params, body params,
headers, cookies and filenames.

Two shapes matter:
- **Separator injection** — you can inject a shell metacharacter that *chains* a new command
  onto the original one (the common, in-band case this skill confirms).
- **Argument injection** — you can only inject *flags/args* to the existing program, not a
  separator (methodology note in `payloads.md`; not auto-confirmed here).

# Préconditions
- A target endpoint from the ledger with an injectable parameter, `"cmdi"` NOT in its
  `tested_for`. The injection point is given as `{url, param, method}`.
- `method` is `GET` (param in the query) or `POST` (param in the form body).
- An optional authenticated identity LABEL (session cookie / bearer) if the sink is behind
  auth. Pass the label, never the raw credential.

# Méthode pas-à-pas
1. Call `cmdi_probe` with:
   `{"url":"…", "param":"<name>", "method":"GET|POST", "identity":"<label or omit>",
     "extra_params":{"<co-required field>":"<value>"}}`.
   Set `extra_params` to any co-required form fields the endpoint needs for its handler to
   run (e.g. a form's `{"Submit":"Submit"}`); they are sent alongside the injected param on
   every request, baseline included. Omit when there are none.
   The tool sends a benign BASELINE value, then escalates (simplest → most evasive; the
   first that computes the product wins): (phase A) `echo $((A*B))` through each separator in
   turn (`;` `|` `&` `&&` newline `$()` backticks); (phase B, for hard filters that strip
   `$ ( ) ; & \` ||`) a `$()`-free `expr A '*' B` (and a quote-split `e''xpr`) through the
   separators that survive such a filter (a bare `|` and a newline). Both forms make the
   shell COMPUTE the same product. It writes the raw request/response bytes of the baseline
   and every attempt to disk.
2. Read `facts.executed` (bool), `facts.separator_used`, `facts.marker_form` (arith / expr /
   expr-split), `facts.status`, and the tool-provided `diff`.
3. The confirmation is arithmetic because the server computing `A*B` proves a shell ran:
   the payload only ever contains the EXPRESSION `A*B`, never the PRODUCT, so a product in
   the response cannot come from reflecting the input back.
4. Apply Signal POSITIF / Faux positifs below to the captured facts — never to a guess.
5. Mark the endpoint `tested_for += ["cmdi"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured facts (`facts.executed == true` encodes exactly this):
- the **computed product** of the benign arithmetic appears in the response body, AND
- that product was **NOT present in the payload** that was sent (so it is execution, not
  reflection of the input), AND
- the product was **NOT already in the baseline** response (not pre-existing page content),
  AND
- the raw request/response of the successful attempt were written to disk (refs exist).

# Faux positifs à EXCLURE (binary)
Reject (NOT command injection) if any holds — each maps to `facts.executed == false`:
- **Reflection only:** the response echoes the payload (the *expression* `A*B` appears) but
  the *computed product* does not. The input is reflected, not executed (this is XSS-shaped,
  not RCE).
- **Error page / WAF block:** the injection returns an error/403/filter page and no computed
  product. A non-200 with no marker is not a confirmation.
- **Separator-independent output:** the response is identical whatever the separator and
  never contains the computed product — the parameter is not reaching a shell.
- **Marker already present:** the product also appears in the baseline (coincidental content)
  — the tool already excludes this.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="cmdi", wstg=["WSTG-INPV-12"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-78"], wstg:["WSTG-INPV-12"], severity:"CRITICAL", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, param, method, identity label, the separator used,
   and that the response must contain the server-computed arithmetic product absent from the
   payload).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from a status code or a
reflected payload alone.

# Pour aller plus loin
On demand, load `vuln/cmdi/payloads.md` for separator/encoding variants used to get past
input filters (DVWA medium/high levels) and for the argument-injection shape. Conceptual and
BENIGN only — no armed commands, no reverse shells, no exfiltration; the confirmation stays
the arithmetic/echo marker.
