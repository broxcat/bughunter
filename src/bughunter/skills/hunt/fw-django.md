---
vuln_class: misconfig
stack: [django, python]
surface: [url-path, header, form-body]
wstg: [WSTG-INFO-08, WSTG-ERRH-01]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS/Django.md"]
---

# Django exposure — hunt checklist

## Applies when
- The stack fingerprint indicates Django on Python.

## Checks
1. Is debug mode exposed? YES: a captured error page shows a Django traceback, settings, or the technical error layout instead of a generic page. NO: debug is off.
2. Does an error or not-found path leak framework internals? YES: a captured response reveals template paths, installed apps, or a version. NO: errors are generic.
3. Is a reflected input echoed into an anchor, form, or frame context un-escaped? YES: the captured response renders a unique inert marker into markup without escaping. NO: it is escaped or encoded.
4. Does a non-state-changing method (OPTIONS, HEAD, or GET) on a route alter the error surface? YES: a captured status or body differs from the route's usual method, revealing an unhandled path. NO: handling is uniform.

## Benign confirmation
Trigger errors with malformed-but-benign requests and read the captured response; use
a single inert marker for the reflection check.

## Out of bounds
Exploiting an exposed debug console, reading leaked secrets, any template-level code
execution, and sending a state-changing method to a route to probe its errors.

## Hand-off
Hand reflections to the `xss` skill; record a candidate lead for an exposed debug page.
