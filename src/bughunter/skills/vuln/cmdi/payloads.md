# Command injection — separator & filter-bypass patterns (reference, loaded on demand)

Methodology only. These are *where the injection breaks out* and *how to get a benign
confirmation past an input filter* — not an armed kit, not a scanner, not a list to blast.
One deliberate, authorized, BENIGN request per separator, always with captured evidence. The
confirmation command is ALWAYS harmless (compute an arithmetic product, or echo a random
nonce) — never `whoami`/`id` disclosure, never a file read/write, never a reverse shell,
never exfiltration, never a time-based or out-of-band channel.

## The benign confirmation, restated
The only thing that proves execution here is the server COMPUTING something it could not have
reflected. `echo $((A*B))` makes the shell print `A*B`'s product; the payload carries the
expression, so the product in the response can only come from a shell. An `echo <nonce>` of a
fresh random token is an equivalent benign marker when arithmetic is filtered.

## Separators (how to break out of the original command)
`cmdi_probe` tries these in order; the first that yields the computed product wins, so a
filter that blocks one but not another is still caught (echelonnement):
- `;`  — statement separator (`value;CMD`)
- `|`  — pipe (`value|CMD`)
- `&` / `&&` — background / AND-chain (`value&CMD`, `value&&CMD`)
- newline — `value\nCMD` (often slips past a filter that only blocks `;`)
- `$()` — command substitution (`value$(CMD)`)
- `` ` `` — backtick substitution (`` value`CMD` ``)

## Getting a benign payload past a filter (DVWA medium → high)
DVWA *medium* blacklists `;` and `&&`; other separators (`|`, newline, `$()`, backticks)
still pass — vary the separator. DVWA *high* blacklists more metacharacters and trims some
whitespace, so combine a surviving separator with the whitespace/obfuscation tricks below.
All of these keep the command BENIGN:

- **Whitespace alternatives** (when spaces are stripped/blocked):
  `${IFS}` or `$IFS` in place of a space; brace expansion `{echo,$((A*B))}`;
  `<` redirection tricks for file reads do NOT apply (we never read files).
- **Case variation** (case-insensitive blacklist of a word): `EcHo $((A*B))`.
- **Quote/backslash splitting** of the command word: `e''cho`, `e\cho` — the shell still
  runs `echo`.
- **Encoding of metacharacters** in the HTTP layer: URL-encode the separator (`%0a` for a
  newline, `%26` for `&`) so a naive request-layer filter misses it; the shell still sees the
  decoded character.
- **Variable assembly**: `a=ec;b=ho;$a$b $((A*B))` assembles `echo` from pieces to dodge a
  literal-string blacklist.

## Argument injection (a different shape — not auto-confirmed)
If you can only inject *flags* (no separator survives), you are injecting an argument to the
existing program, not chaining a new command. This is still dangerous (e.g. a tool that
treats `@file` as "read this file", or a flag that changes an output path), but it is
program-specific and has no generic benign arithmetic marker. Record it as a hypothesis with
a note; do not claim CWE-78 execution without a captured, benign proof specific to that
program.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the server-COMPUTED marker in the response, absent from the payload, captured
  on disk. A merely reflected payload, an error/WAF page, or a separator-independent response
  is a rejected hypothesis.
- No captured evidence ⇒ no finding. Benign confirmation only — the reviewer blocks any armed
  payload committed to the repo.
