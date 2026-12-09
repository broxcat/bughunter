# Deserialization — benign "does it parse?" probes (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that an endpoint deserializes
untrusted input* — not an exploit kit, not ysoserial, not a gadget library. One deliberate,
authorized, benign format/marker probe per check, always with captured evidence and a
random-bytes control. The confirmation is ALWAYS a parse differential or a neutral OOB-marker
callback, NEVER a gadget chain and NEVER code execution. Detection stops at "it deserializes
untrusted input".

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No RCE gadget:** never build or send a gadget chain (ysoserial, PHP POP chains, pickle
  `__reduce__` payloads, .NET BinaryFormatter gadgets).
- **No code execution:** never attempt to run a command, spawn a process, or achieve RCE.

## Format / magic-byte reference (correct header, NO gadget)
| Format | Magic / marker | Benign probe |
|---|---|---|
| Java serialized | `ac ed 00 05` (hex) / `rO0` (base64) | A minimal valid stream header, no gadget |
| PHP serialized | `O:<len>:"<class>":…` object header | A minimal object/array with inert fields |
| Python pickle | `\x80` opcode prefix (protocol marker) | A minimal pickle of an inert value, no `__reduce__` |
| .NET | `AAEAAAD` (base64 BinaryFormatter header) | A minimal valid header, no gadget |

## The benign "does it parse?" differential
Submit the format payload (correct magic bytes, inert content) and, as a CONTROL, random /
invalid bytes of the same length. A real deserializer treats them differently: the valid
header follows a parse path (acceptance, or a format-specific error) while the random control
is rejected generically or echoed unchanged. The reproducible differential IS the signal —
nothing is executed.

## OOB-marker concept (optional, benign)
Where a format performs a lookup during parsing, a NEUTRAL marker (pointing at your in-scope
listener, carrying NO command and NO gadget) can trigger an out-of-band callback purely by
being parsed. A listener hit confirms deserialization without any code execution. Use only
an in-scope listener; the marker is inert.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the BENIGN captured parse differential (format payload parses, random control
  does not) or a neutral OOB-marker callback, on disk, with the control. No differential,
  reflection only, a data-only JSON/XML parse, or a pre-existing error is a rejected
  hypothesis.
- No captured evidence ⇒ no finding. The reviewer blocks any committed gadget chain or
  execution attempt; detection stops at "it deserializes untrusted input".
