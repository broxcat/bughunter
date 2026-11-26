---
name: csrf
description: Test a state-changing action for Cross-Site Request Forgery. Confirm only with a captured, BENIGN, REVERSIBLE change replayed WITHOUT a valid anti-CSRF token, then restored.
triggers: ["csrf", "cross-site request forgery", "state change", "no token", "anti-csrf", "SameSite", "referer check", "WSTG-SESS-05", "CWE-352", "change password", "update profile", "transfer"]
wstg: ["WSTG-SESS-05"]
budget_tokens: 3000
version: 1
---

# Objectif
Decide whether a STATE-CHANGING action can be forged by a cross-site attacker — i.e. it
lacks an effective anti-CSRF protection (Cross-Site Request Forgery — WSTG-SESS-05,
CWE-352). Produce a confirmed hypothesis + finding ONLY when a BENIGN, REVERSIBLE state
change is captured as raw evidence succeeding WITHOUT a valid anti-CSRF token. This family
is **MUTATING**: it actually changes server state, so it runs only behind an explicit
`--enable-mutation` opt-in, scope-gated, against an authorised target with a disposable
test account — and it RESTORES the state it changed.

# Ce qu'est la vuln (comprendre pour expliquer)
A browser attaches the victim's ambient credentials (session cookie, HTTP auth) to EVERY
request to a site, including requests triggered from a *different* origin (a form auto-
submitted from `attacker.com`, an image tag, `fetch`). If a state-changing endpoint has no
way to tell a first-party request from a forged cross-site one, an attacker can make the
victim perform the action unknowingly: change their password/email, transfer funds, delete
data, link accounts. The effective defences are:
- **Unpredictable anti-CSRF token** (synchronizer token / double-submit): a per-session or
  per-request secret the attacker cannot read cross-origin, required on the request.
- **`SameSite` cookies** (`Strict`, or `Lax` which still allows top-level GET navigations):
  the session cookie is not sent on a cross-site request at all.
- **Origin / Referer validation** done CORRECTLY (exact origin match, not a substring).

CSRF is the *absence or weakness* of all of these on a request that changes state.

# Préconditions
- A state-changing endpoint from the ledger with `"csrf"` NOT in its `tested_for`, given as
  `{url, method, fields, success, restore}`.
- `method` is `GET` (params in the query) or `POST` (form body).
- `fields`: the BENIGN new value(s) to set (e.g. a throwaway password). Reversible.
- `success`: a string that appears in the response ONLY when the change truly happened
  (e.g. `Password Changed`). It must NOT already be on the form page.
- `restore`: the field(s) that put the prior value back. REQUIRED for this mutating
  vertical (a point with no `restore` is rejected) — the probe leaves the target as found.
- An authenticated identity LABEL (CSRF forges an authenticated action). Pass the label,
  never the raw cookie/bearer.

# Méthode pas-à-pas
1. Call `csrf_probe` with:
   `{"url":"…", "method":"GET|POST", "fields":{…}, "success":"<signal>",
     "restore":{…}, "identity":"<label>"}`.
   The tool: (a) GETs the form with the session and HARVESTS its fields; (b) DETECTS the
   anti-CSRF token field and **strips it** (a cross-site attacker cannot know it); (c)
   replays the benign change WITHOUT the token — first with no Referer, then with a forged
   Referer/Origin that merely CONTAINS the host (defeats a weak substring check); (d)
   verifies the `success` signal appears (and was absent from the form page); (e) RESTORES
   the prior value. It writes the raw request/response of the form, each attempt and the
   restore to disk.
2. Read `facts.confirmed` (bool — the CODE's decision), `facts.state_changed`,
   `facts.bypass_used` (`none`/`referer`), `facts.token_detected`,
   `facts.samesite_protected`, `facts.restore_attempted`, and the `diff`.
3. Apply Signal POSITIF / Faux positifs below to the captured facts — never to a guess.
4. Mark the endpoint `tested_for += ["csrf"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured facts (`facts.confirmed == true` encodes exactly this):
- the action is MUTATING and the `success` signal appears in the response of a request
  replayed **without a valid anti-CSRF token** (and, for a GET form, the signal was NOT
  already on the baseline form page — so it is a real change, not form reflection), AND
- NO other protection blocked it: no required unpredictable token survived the strip, and
  no `SameSite=Strict|Lax` cookie would stop the cross-site request (`facts.samesite_
  protected == false`), AND
- the raw request/response were written to disk (refs exist), AND
- the change was RESTORED (`facts.restore_attempted == true`).

# Faux positifs à EXCLURE (binary)
Reject (NOT a CSRF finding) if any holds — each maps to `facts.confirmed == false`:
- **Unpredictable token required & enforced:** the form carries an anti-CSRF token and the
  tokenless request is REJECTED (no `success` signal). The protection works → NOT a finding.
  This is the DVWA-high regime; zero false positive here is the hard bar.
- **`SameSite` Strict/Lax:** the session cookie would not ride a cross-site request, so the
  forgery premise fails even if a tokenless request works first-party. (`Lax` still permits
  a top-level GET; note that nuance but default to "protected".)
- **Non-mutating action:** nothing actually changed — the response is the same form/page and
  no state moved. A "success" that is merely the submitted value REFLECTED back in the form
  is not a state change.
- **Correct Origin/Referer check:** the change only works with a genuine first-party
  Referer/Origin and the forged (host-containing) one is rejected → the check is sound.

# Régimes attendus (p.ex. DVWA)
- **low** — no token at all → tokenless change succeeds (`bypass=none`) → CONFIRMED.
- **medium** — weak Referer substring check → succeeds only with a forged Referer that
  contains the host (`bypass=referer`) → CONFIRMED.
- **high** — unpredictable `user_token` required; stripped → request REJECTED → NO finding
  (true negative).

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="csrf", wstg=["WSTG-SESS-05"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-352"], wstg:["WSTG-SESS-05"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a
   validator can replay from the steps alone (url, method, the benign fields, the token was
   removed, any Referer bypass used, the success signal, and that the prior value was
   restored).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never claim CSRF from a status code,
a missing token alone, or a reflected form.

# Pour aller plus loin
On demand, load `vuln/csrf/payloads.md` for the Referer/Origin bypass shapes, token
reuse/predictability notes, SameSite nuances and method/Content-Type tricks. Conceptual and
BENIGN only — the confirmation stays the operator's reversible field change, always restored.

# Credits
Methodology ADAPTED (not copied) from the consolidated Red-Team / Bug-Bounty skill fusing
**Claude-BugHunter** (github.com/elementalsouls/Claude-BugHunter) and **Claude-Red**
(github.com/SnailSploit/claude-red) — the "CSRF" notes (token absent/non vérifié, SameSite,
bypass via Referer/méthode). Claude-Red's public index has no standalone CSRF skill yet
(roadmap), so the binary criteria here are grounded in OWASP WSTG-SESS-05.
