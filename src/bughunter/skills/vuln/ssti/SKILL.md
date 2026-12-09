---
name: ssti
description: Test one parameter for Server-Side Template Injection. Confirm only with a captured arithmetic result COMPUTED by the server (e.g. {{7*41}} → 287) in a nonced position, absent from the payload — never object traversal or RCE.
triggers: ["ssti", "template injection", "server-side template injection", "jinja2", "twig", "freemarker", "velocity", "smarty", "erb", "thymeleaf", "WSTG-INPV-18", "CWE-1336"]
wstg: ["WSTG-INPV-18"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether one parameter whose value is placed into a server-side template is EVALUATED as
template code rather than treated as literal data — Server-Side Template Injection (WSTG-INPV-18,
CWE-1336). Produce a confirmed hypothesis + finding ONLY when a BENIGN arithmetic expression is
captured as raw evidence being COMPUTED by the server (the result appears, the expression does
not), in a unique nonced position. Never traverse objects, reach `config`, or run code.

**Honesty / what is proven.** bughunter proves the template engine *evaluates the input*
(expression evaluation). It does NOT prove — and must never attempt — sandbox escape or RCE. A
positive is "my arithmetic was computed server-side", the necessary condition a human then scopes
for impact. The finding is labelled exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
SSTI happens when untrusted input is concatenated into a template that is then rendered, so the
input is parsed by the template engine (Jinja2, Twig, Freemarker, …) instead of being passed as a
data variable. The engine evaluates attacker expressions in the server's context; depending on the
engine and sandbox this ranges from information disclosure to RCE. Root cause is building templates
from user input; the real defence is **never render user input as a template** — pass it strictly
as a bound variable/context value, and sandbox the engine. Typical sinks: templated emails,
server-rendered error/greeting pages, report generators, "preview" features.

# Préconditions
- A target endpoint from the ledger with a parameter reflected into server-rendered output,
  `"ssti"` NOT in its `tested_for`, given as `{url, param, method}`.
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never the
  raw credential.

# Signaux de détection (read-only d'abord)
1. Use `http_probe{url}` / `recon_probe{base}` to confirm the endpoint and capture a BASELINE: send
   a bare nonce (no template delimiters) and record how/where it reflects.
2. Then run ONE deliberate benign confirmation and capture the raw request/response to disk: send a
   nonce-wrapped arithmetic marker whose product is UNIQUE and unlikely to occur by chance, e.g.
   `bhssti<nonce>{{7*41}}` — choose the delimiter for the suspected engine (see `payloads.md`).
3. Confirmation is that the rendered response contains the COMPUTED product next to the nonce (e.g.
   `bhssti<nonce>287`) while the literal expression (`{{7*41}}`) is ABSENT — the engine evaluated it.
   A response that echoes `{{7*41}}` verbatim is mere reflection, NOT evaluation.
4. Mark the endpoint `tested_for += ["ssti"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the server-COMPUTED arithmetic result appears in the response in the nonced position (e.g.
  `7*41` → `287`), AND
- the literal expression text (`{{7*41}}` / `${7*41}` / …) is ABSENT from the response — it was
  evaluated, not reflected, AND
- the result was NOT present in the baseline response (so it is produced by your input), AND
- the raw request/response were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Reflection, not evaluation:** the expression comes back verbatim (`{{7*41}}`) or entity-encoded
  — the engine did not evaluate it. This is the hard false-positive bar.
- **Pre-existing number:** the "result" also appears in the baseline (it was page content, not your
  computation).
- **Wrong engine / no render:** the sink is client-side or not a template at all; no delimiter
  evaluates.
- **ALWAYS-REJECTED — traversal/RCE:** any payload using `__class__`/`__mro__`/`__subclasses__`/
  `config` object traversal, `os.system`/`Runtime`/RCE gadgets, or file reads is forbidden and can
  never be a bughunter finding. Arithmetic evaluation is the ceiling.

# Critère d'impact
Base severity **MEDIUM** (the engine evaluates attacker expressions server-side). Rises to **HIGH**
only when evaluation plausibly chains to further impact for a human to confirm (e.g. an unsandboxed
engine known to allow escape) — note it, do NOT pursue the gadget in-tool. INFORMATIONAL if the
engine is a logic-less/sandboxed one where arithmetic evaluates but no further surface exists.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="ssti", wstg=["WSTG-INPV-18"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-1336"], wstg:["WSTG-INPV-18"], severity:"MEDIUM"` (or `"HIGH"` if it chains),
   `status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator can
   replay from the steps alone (url, param, method, identity label, the engine delimiter used, the
   nonce + arithmetic marker, and that the computed product must appear while the literal
   expression is absent — NO object traversal or RCE).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and STOP.
**No captured raw evidence ⇒ no finding**.

# Pour aller plus loin
On demand, load `vuln/ssti/payloads.md` for the per-engine delimiter table and the benign
arithmetic-marker idea. Conceptual and BENIGN only — the confirmation stays the computed arithmetic;
never a class/`config` traversal, an RCE gadget, or a file read.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP
WSTG-INPV-18. See /NOTICE.
