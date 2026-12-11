---
name: path-traversal
vuln_class: path-traversal
wstg: [WSTG-ATHZ-01]
surface: [query-param, url-path]
param_hints: [file, path]
endpoint_hints: []
risk: active
testability: deterministic
hunt: [path-traversal]
budget_tokens: 1200
version: 1
source: ["https://portswigger.net/web-security/file-path-traversal", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include"]
---
# Path traversal — detection skill

## Applies when
A value in <PARAM> (or a url-path segment) names a file the server reads from disk: a
download handler, a template include, or an image served by name. The `file`/`path` hint on
a field that selects content by name is the entry signal.

## Checks
1. [active] Does a parent-directory sequence in <PARAM> resolving to a known public asset <KNOWN_FILE> return that asset's bytes? YES: a captured body that equals a direct fetch of <KNOWN_FILE>. NO: a not-found or a sanitized path.
2. [active] Are the returned bytes identical to a direct GET of <KNOWN_FILE> on the same host? YES: byte-for-byte equal captured responses. NO: any difference.
3. [active] Does the sequence reach a public asset such as <KNOWN_FILE> in a sibling directory that the normal parameter cannot name? YES: a captured response for that public asset, unreachable without the sequence. NO: only in-base paths resolve.

## Benign confirmation
Confirmed when the bytes returned for a sequence pointing at the public asset <KNOWN_FILE>
match, octet for octet, a direct fetch of <KNOWN_FILE> on the same host; only a non-sensitive,
already-served file is used, and no system or configuration path is requested. Compare the
captured responses of the target only.

## False positives
- The server normalizes the path and serves the intended file regardless of the sequence.
- A friendly not-found or default page is returned, not the target bytes.
- The matching bytes come from an error template, not the requested asset.
