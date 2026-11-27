# Offline HAR Analysis

TWILIGHT `0.1.0a57` analyzes HTTP Archive (`.har`) files as local web artifacts.
It never replays a request, resolves a host, or connects to a recorded endpoint.

## Scope

- Accept a `.har` file or JSON whose leading structure contains `log.entries`.
- Read at most 64 MiB and analyze at most 5,000 entries by default.
- Record Method, redacted URL, Origin, Host, Path, timing, status, MIME type,
  Body sizes, Header names, Cookie names, and Redirect relationships.
- Link Redirect targets to a recorded Entry where the redacted target URL matches.
- Mark Cross-origin Redirects without following them.
- Preserve the source byte size and SHA-256 so the result can be traced to the
  local HAR supplied to Quick Triage.

Malformed entries are skipped and counted. A document that has no `log.entries`
array is rejected as invalid HAR.

## Secret-value boundary

The analysis result does not retain:

- request or response bodies;
- Header values, including Authorization, Cookie, Set-Cookie, API keys, and
  Location values in their original form;
- Cookie values;
- Query values;
- URL userinfo or fragments.

Query names remain visible and every Query value becomes `<redacted>`. Long
token-shaped Path segments become `<redacted-segment>`. Header and Cookie names
remain visible because they are needed to explain the observed request shape.
The original HAR is not modified.

This boundary applies to the primary analysis JSON, History, restored results,
the GUI, and HTML/JSON Investigation Reports. The source HAR can still contain
secrets and must be handled as sensitive evidence.

## Review candidates

The analyzer creates evidence-led candidates for manual review:

- plain HTTP, with higher priority when credential markers are present;
- Authorization, Cookie, API-key, or HAR Cookie presence;
- Query names such as token, key, password, secret, session, and signature;
- response Cookies missing Secure, HttpOnly, or SameSite metadata;
- HTML responses missing selected browser defense headers;
- wildcard CORS combined with credential allowance;
- Cross-origin Redirects;
- HTTP 5xx responses.

These are structural observations, not vulnerability verdicts. HAR exporters
may omit data, a missing Header can be replaced by another control, and the
recorded flow may sit behind a protecting proxy or tunnel.

## Use

```powershell
twilight analyze .\traffic.har --workspace .\workspaces

twilight analyze .\traffic.har `
  --json-report .\workspaces\exports\traffic-har.json `
  --html-report .\workspaces\reports\traffic-har.html
```

No `--approve-network` flag is required because the analyzer is completely
offline. In the desktop application, open `Web → HAR Analysis` to review
Request·Response entries, Redirects, and Review Candidates separately.
