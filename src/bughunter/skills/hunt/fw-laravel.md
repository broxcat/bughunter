---
vuln_class: misconfig
stack: [laravel, php]
surface: [url-path, header, static-file]
wstg: [WSTG-INFO-08, WSTG-ERRH-01]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS/Laravel.md"]
---

# Laravel exposure — hunt checklist

## Applies when
- The stack fingerprint indicates Laravel on PHP.

## Checks
1. Does a response header or error page reveal the framework and its debug state? YES: a captured header banner or a diagnostic stack trace names Laravel and shows environment detail. NO: it is hidden.
2. Is a diagnostic health endpoint reachable? YES: a captured response from the framework's diagnostic route returns its status object. NO: it is not exposed.
3. Does supplying an array where a scalar is expected leak information? YES: the captured response changes to a type error or a verbose message versus the scalar request. NO: it is handled.
4. Because the public root is a single folder, do file and directory probes reveal sources outside intended routes? YES: a captured success for an unreferenced file under the web root. NO: access is confined.

## Benign confirmation
Read captured error and diagnostic responses only; never invoke a command capability
that a diagnostic page advertises.

## Out of bounds
Triggering the diagnostic command-execution flag, reading the environment file, and
password-reset host poisoning (covered by the `auth` checklist).

## Hand-off
Record a candidate lead per exposed surface.
