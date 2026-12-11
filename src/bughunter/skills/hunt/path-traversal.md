---
vuln_class: path-traversal
stack: [any]
surface: [query-param, url-path]
wstg: [WSTG-ATHZ-01]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/LFI%20Directory%20Traversal.md"]
---

# Path traversal / file inclusion — hunt checklist
> Source page is a stub: this checklist is bughunter's own generic detection reformulation.

## Applies when
- A parameter names a file, path, template, language, or page selector.

## Checks
1. Does a parent-directory sequence change the resource served? YES: a traversal sequence in the path-like parameter returns a captured response whose content or error differs from the confined request in a reproducible way. NO: access stays confined.
2. Does single or double encoding of the separator defeat a naive filter? YES: an encoded traversal sequence yields the same captured escape differential. NO: it is filtered.
3. Does supplying an alternate in-scope path make the app include a different server resource? YES: a captured response renders content from an unintended but harmless in-app file. NO: the path is fixed.

## Benign confirmation
Prove only that confinement is escaped, using a known-harmless in-app path or a status
and length differential; never read a system or credential file.

## Out of bounds
Reading sensitive system files, log poisoning toward code execution, and scheme-wrapper
execution.

## Hand-off
Record a candidate lead with the captured escape differential.
