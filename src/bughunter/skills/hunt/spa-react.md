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
3. Are source maps fetchable? YES: a captured request for the map file beside a bundle returns the map. NO: maps are absent.

## Benign confirmation
Read only what a normal visitor's browser already loads; do not modify stored values
or call the discovered endpoints.

## Out of bounds
Tampering with client storage to change behaviour, and calling the discovered
endpoints with forged input.

## Hand-off
Feed discovered endpoints to `recon`; record a candidate lead.
