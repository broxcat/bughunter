---
name: deserialization
description: Test an endpoint for unsafe deserialization of untrusted input (detection only). Confirm only with BENIGN proof it deserializes — a serialized-format/magic-byte differential or an OOB callback from a MARKER — with NO gadget chain and NO code execution.
triggers: ["deserialization", "deserialisation", "insecure deserialization", "serialized object", "magic bytes", "java serialized", "php object injection", "pickle", "dotnet binaryformatter", "viewstate", "WSTG-INPV-11", "CWE-502"]
wstg: ["WSTG-INPV-11"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether one endpoint deserializes untrusted input unsafely — detection ONLY (Insecure
deserialization — WSTG-INPV-11, CWE-502). Produce a confirmed hypothesis + finding ONLY when a
BENIGN proof is captured that the endpoint DESERIALIZES attacker-supplied input: it accepts a
serialized format / magic bytes AND shows a differential (parse vs reject) or an out-of-band
callback from a MARKER — with NO gadget chain. NEVER build or send an RCE gadget; stop at "it
deserializes untrusted input".

**Honesty / what is proven.** bughunter proves the endpoint *parses untrusted serialized
data* (the pre-condition for a deserialization attack), NOT that code can be executed — a
human assesses exploitability. A positive is the parse differential (or benign OOB marker
hit), captured, never a demonstrated RCE.

# Ce qu'est la vuln (comprendre pour expliquer)
Deserialization turns bytes back into live objects. When an application deserializes input a
user controls, an attacker can supply crafted object graphs that trigger dangerous behaviour
during reconstruction (magic methods, "gadget chains") — classically remote code execution.
The root cause is trusting serialized input at all: the format itself carries type and
construction instructions. The defence is to never deserialize untrusted data, or to use a
data-only format (JSON) with strict schemas, or to allow-list types. Detection stops far short
of exploitation: we only need to show the endpoint *accepts and parses* a serialized payload
differently from random/invalid bytes — the gadget chain is where we refuse to go.

# Préconditions
- A target endpoint from the ledger that accepts a body/parameter possibly carrying a
  serialized object (cookie, hidden field, API body, `ViewState`), `"deserialization"` NOT in
  its `tested_for`.
- A BENIGN way to submit input and observe the response, plus (optional) an in-scope OOB
  listener for a MARKER callback. Pass identity LABELS, never raw tokens.
- The ability to write raw request/response bytes of each attempt to disk.

# Signaux de détection (read-only d'abord)
1. `recon_probe{base}` to find endpoints/fields that look like they carry serialized data and
   `http_probe{url}` to observe the baseline response to normal input.
2. There is no dedicated probe for this class. The confirmation is ONE benign manual replay captured to disk:
   submit a MINIMAL, inert serialized payload of the suspected format (correct magic
   bytes/header, NO gadget) and compare the response to a control of random/invalid bytes of
   the same length. A parser that understands the format reacts differently (a type/parse
   path, a format-specific error, or acceptance) than to garbage.
3. Optional BENIGN OOB: embed a neutral MARKER that, if the format triggers a lookup during
   parsing, causes an out-of-band callback to your in-scope listener — a marker, carrying NO
   gadget and NO command. Capture the raw request/response (and any listener hit) to disk.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the endpoint ACCEPTS / PARSES the serialized-format payload (correct magic bytes/header) in
  a way that DIFFERS from the random/invalid-bytes control — a format-aware parse path, a
  deserialization-specific error absent from the control, OR a benign OOB callback fired from
  the MARKER — proving it deserializes untrusted input, AND
- the payload carried NO gadget chain and NO command — it is a format/marker probe only, AND
- the differential is reproducible (the format payload parses while the random control does
  not), AND
- the raw request/response of the format attempt AND the random-bytes control (and any OOB
  hit) were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **No differential:** the serialized payload and the random control produce the same response
  (both rejected, or both echoed) ⇒ no evidence it deserializes.
- **Reflection only:** the input is stored/echoed as an opaque string, never parsed as an
  object.
- **Data-only parse:** the endpoint parses JSON/XML as plain data with a strict schema and no
  object reconstruction ⇒ not unsafe deserialization.
- **Pre-existing error:** the deserialization-looking error also appears for the control / in
  the baseline.
- **Always-rejected test:** building or sending an RCE gadget (ysoserial or any gadget chain),
  or achieving code execution, is NEVER a valid bughunter confirmation — such an attempt is
  discarded, not reported. Detection stops at "it deserializes untrusted input".

# Critère d'impact
Severity HIGH (detection-only here): unsafe deserialization of untrusted input is a known path
to remote code execution, but bughunter proves only that untrusted input is deserialized —
exploitability and real impact are assessed by a human from the captured parse differential,
never demonstrated by a gadget.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="deserialization", wstg=["WSTG-INPV-11"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-502"], wstg:["WSTG-INPV-11"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (endpoint, field, the serialized format / magic bytes used,
   the random-bytes control, the parse differential or benign OOB marker hit, and that NO
   gadget was sent and NO code executed).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from reflection or a
pre-existing error.

# Pour aller plus loin
On demand, load `vuln/deserialization/payloads.md` for the format / magic-byte table (Java,
PHP, Python pickle, .NET), the benign "does it parse?" differential, and the OOB-marker
concept. Conceptual and BENIGN only — the confirmation stays the parse differential or a
neutral marker callback; the reviewer blocks any gadget chain.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-INPV-11. See /NOTICE.
