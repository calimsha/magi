# Error Surfaces & Fuzzing Procedure

## Web Server Errors (WSTG-ERRH-01, server layer)

Every web app sits on a web server (Nginx/Apache/IIS or an integrated one) with documentable default error formats; compare against a locally spun-up copy when unfamiliar.

```bash
# 404 on random paths
curl -s -i https://<TARGET>/this-definitely-does-not-exist-12345

# Existing-directory behavior — 403? blank page? directory listing?
curl -s -i https://<TARGET>/some/real/directory/

# Break the HTTP RFC directly: the integrated web server often surfaces itself here even with custom application error pages
curl -s -i https://<TARGET>/$(python3 -c "print('A'*9000)")
# also try: malformed header syntax, an invalid HTTP version string
```

What the server layer answers that the application never sees: which error pages are stock (fingerprint by comparing against a locally spun-up copy of the server), whether directory listings are on, whether the server leaks its version banner (`Server:`/`X-Powered-By` — often the only place it appears is the error path).

## Application Errors (the richer surface)

Identify every input point, determine its expected type (string/int/JSON/XML), then fuzz with a **focused** list rather than every injection at every field. High-value inputs per type: an unmatched closing bracket in a JSON body, an oversized string where a short one is expected, CRLF sequences in parameters an intermediary may parse, filesystem-illegal special characters.

Rate discipline (`rules/core.md` §2 `noise`): a focused list is a handful of requests per field and needs no gate; a bulk fuzz pass across every field is loud — bound it (tool's own rate flag) and gate it on engagement types where `noise` blocks.

## Microservice mapping via error fingerprints

If backend services don't normalize error output, differing error signatures reveal *which service* handled a request. Send the same malformed input through endpoints that should hit the same backend and diff the error envelope (status, body structure, error-code vocabulary, stack-trace format). Two envelopes = two codebases/handlers; record each with `record_map(components=[{"component": ...}])` and target each backend individually.

## Watch for disguised errors

Diff response shape (status, body structure, timing) against a known-good baseline, not just the status code.

- **200-with-error-body**: response claims success but contains `"error"`, `"exception"`, `"failed"`, `"invalid"` keys or their app-specific equivalents — read bodies, not status codes.
- **302-to-error-page**: a redirect whose `Location` targets an error path (`/error`, `/500`, `/oops`) or whose redirect target returns the real error.
- **Envelope diff**: same request class, one field malformed → response structure changes (a new field, a different wrapper, timing delta) even without any "error" vocabulary.
- **Partial responses**: truncated body, a `Content-Length` mismatch, or a stream that ends early — the classic swallowed-exception signature in streaming apps.
