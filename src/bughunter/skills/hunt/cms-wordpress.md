---
vuln_class: misconfig
stack: [wordpress, php]
surface: [url-path, api, static-file]
wstg: [WSTG-INFO-08, WSTG-IDNT-04, WSTG-CONF-04]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Technologies%20and%20CMS/WordPress.md"]
---

# WordPress exposure — hunt checklist

## Applies when
- The stack fingerprint indicates WordPress on PHP.
- Recon recorded WordPress paths or a generator marker.

## Checks
1. Does the installation leak its version? YES: a captured generator marker, a readme or licence file, or an asset query-string pins the version. NO: the version is hidden.
2. Is the users route or author query enumerable? YES: a captured JSON list or redirect reveals valid usernames absent from anonymous pages. NO: enumeration is blocked.
3. Is the remote-procedure endpoint reachable? YES: a captured response to a request shows it answering rather than returning a not-found or forbidden status. NO: it is disabled.
4. Is an uploads or content directory listable? YES: a captured directory index lists files. NO: listing is off.
5. Does a component path confirm an installed plugin or theme with a known advisory? YES: a captured success for the component's own asset path plus its version marker. NO: the component is absent.

## Benign confirmation
Probe only published component paths from an up-to-date slug list; read version
markers with read-only requests, never configuration or backup files.

## Out of bounds
Reading the configuration or backup files, loading the scheduling endpoint for load,
account brute force, and exploiting any identified component.

## Hand-off
Feed discovered paths to `recon`; record a candidate lead per exposed component.
