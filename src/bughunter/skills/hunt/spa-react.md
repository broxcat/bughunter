---
vuln_class: misconfig
stack: [react, spa]
surface: [dom, static-file, api]
wstg: [WSTG-INFO-05, WSTG-CLNT-12]
risk: passive
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS/React.md"]
---

# React SPA exposure — hunt checklist

## Applies when
- The stack fingerprint indicates a React single-page application.

## Checks
1. Does the app store data client-side that a visitor can read? YES: captured local or session storage, or a cookie, holds tokens or identifiers readable in the browser. NO: nothing sensitive is stored.
2. Do script bundles disclose API endpoints or routes? YES: a captured bundle contains endpoint paths or a route table not linked from the interface. NO: none are exposed.
3. Does a served bundle reference a source map that is served? YES: the captured bundle ends with a source-map URL comment, or its response carries a source-map header, and fetching exactly that referenced map returns it. NO: no map is referenced, so nothing is fetched, or the referenced map is not served.

## Benign confirmation
Read only what a normal visitor's browser already loads, plus a map the bundle itself
names; do not modify stored values or call the discovered endpoints.

## Out of bounds
Tampering with client storage to change behaviour, calling the discovered endpoints
with forged input, and guessing or probing a map path next to a bundle.

## Hand-off
Feed discovered endpoints to `recon`; record a candidate lead.
