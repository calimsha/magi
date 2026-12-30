# Error Oracles — Turning Error Behavior into a Side Channel

An error oracle is any input-driven response difference (status, body shape, error vocabulary, timing) that distinguishes **two application states the attacker controls**. It upgrades *blind* testing in other skills to a confirmed channel: confirm the oracle here, then hand it to the class skill that uses it.

## Building and validating an oracle

1. **Find the diff** — send the same request with the two values you want to distinguish (e.g. a syntactically valid vs invalid injected payload; an existing vs nonexistent record ID) and diff status, body structure, error vocabulary, and timing against the baseline.
2. **Prove it's deterministic** — repeat each side 3× interleaved. An oracle that flips sides is noise, not a channel; record it as absent rather than building extraction on it.
3. **Bound the rate** — extraction is per-request; the consuming injection skill sets the pacing (`web-injection-sqli` blind techniques run as bounded jobs). No unbounded oracle loops from this skill.

## Oracle shapes and their consumers

| Oracle shape | Distinguishes | Consumer skill |
|---|---|---|
| SQL error echo (vendor error string contains query fragments) | Query structure directly | `web-injection-sqli` (error-based extraction) |
| Error/no-error boolean (valid vs invalid injected syntax changes only the error envelope) | A true/false condition in the query | `web-injection-sqli` (boolean-blind), `web-injection-xml` (blind XPath) |
| Timing difference on one branch (sleep-worthy injected delay vs not) | Same boolean, error-invisible sinks | `web-injection-sqli`, `web-injection-other` (command injection) |
| Different exception *class* per input (e.g. `FileNotFound` vs `PermissionDenied` per path probed) | File existence/readability, resource reachability | `web-authz` path traversal depth, `web-injection-ssrf` internal-target probing |
| Auth-state error difference (`invalid user` vs `invalid password` vocabulary) | Username validity | `web-identity` account enumeration — this skill supplies the channel, that one owns the lockout/rate policy |
| Validation-order difference (field A's error before field B's vs after) | Which check runs first — control bypass via short-circuit | `web-business-logic` (workflow circumvention) |

## Error-path control bypasses (ERRH-01's logic half)

A control that only covers the happy path fails on the error branch. Patterns to test once per flow:

- **Exception-swallowed authorization**: an authz check that throws and a `catch` that default-allows; force an exception *inside* the guarded flow after partial state was set (e.g. field 2's type error aborts processing after field 1's privileged write committed, so the write persisted despite the "failed" response).
- **Partial-commit states**: any multi-step mutation whose step 2 errors — check whether step 1's effect is rolled back. If not, the error path is a state-injection primitive (`web-business-logic` owns the workflow analysis).
- **Validation-order races**: request validation errors revealing that the app validated in an exploitable order (auth *after* parameter parsing — a parse error with auth bypassed proves the order).
- **Error-handled redirect chains**: an error thrown mid-redirect returning content from the redirect *target* rather than the error page (response-shape leak of an internal page).

Record each as a finding-class note with the request pair and the deterministic diff; the consumer skill carries the exploitation.

## Disclosure and cache oracles

Run these as controlled differentials on an object you own or a known-public object, never on another user's resource. Rate what an exposure hands over with `skill_ref('web-recon', 'metafiles-content')` ("Severity of an information exposure").

- **Validators**: `ETag`/`Last-Modified` on a changed versus unchanged object; `If-None-Match` → `304` vs `200`; compare a resource you own with a protected one only where the difference settles a state question (don't use it to read content). A 304 on a protected endpoint with your session is not a leak by itself.
- **HEAD vs GET and ranges**: `Accept-Ranges: bytes` with `Range: bytes=0-0` returns `206` with a different length/headers than a full `GET`; compare `Content-Length`/`Content-Range` between an authenticated and unauthenticated request for the same path. A protected handler that answers `HEAD`/`206` without the authorization the GET path enforces is the finding.
- **Cross-channel mirroring**: the same object via API, HTML page, export and CDN edge; a value hidden in one view (metadata, deleted/private record, internal id) may still appear in another representation. Record which representation showed it.
- **Cache/CDN oracles**: an authenticated response cached without `Vary`/`Cache-Control: private` can be served to an unauthenticated request (web-cache deception: `skill_ref('web-config', 'csp-cache')`); a response that reflects an attacker header into a cached body is cache poisoning (`skill_ref('web-injection-http', 'cache-poisoning')`), and a difference in `X-Cache`/`Age`/vendor cache headers between two vantage points or two identities confirms the shared entry. Prove with two of your own sessions/identities and one benign marker.

## Stop condition

An app with uniform error envelopes across all of the above (same status, body, timing, no validation-order differences) has centralized error handling: record a clean negative (`deadend`, invariant "no response-shape difference across N malformed-input classes") and stop the oracle hunt; blind techniques then need a non-error oracle (OOB, injection-level timing), which is the consuming skill's job.
