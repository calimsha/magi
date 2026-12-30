
# Code Audit — Go

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: Go's memory safety and lack of exceptions remove several classes, shifting the audit toward
authorization, SSRF, path handling and concurrency.

## Entry points

| Framework | Declaration to grep | Modelled by stock CodeQL |
|---|---|---|
| `net/http` | `http.HandleFunc`, `mux.Handle`, `http.ServeMux` | yes |
| chi / gorilla/mux | `r.Get/Post`, `router.HandleFunc` | mostly |
| Gin | `r.GET/POST`, `*gin.Context` | mostly |
| Echo / Fiber | `e.GET`, `app.Get` | partly |
| gRPC | generated service methods, `RegisterXServer` | partly |
| Lambda / Cloud Functions | `lambda.Start(handler)`, `functions.HTTP` | partly |

Sources: `r.URL.Query()`, `r.FormValue`, `r.PostForm`, `r.Body`, `r.Header`, `mux.Vars`,
`c.Param`/`c.Query`/`c.ShouldBind`, gRPC request messages, and `os.Args`/`os.Getenv`
where influenced.

The gRPC row needs its own pass — the `.proto` is the route inventory, and proto3's lack
of field presence makes `if req.TenantId != ""` a guard that does not run when the field
is omitted (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`). A bare `import _ "net/http/pprof"`
registers debug handlers on `DefaultServeMux` with no route declaration at all
(`skill_ref('code-audit-methodology', 'entrypoints-async-operational')`).

Middleware ordering is the authorization question in Go. A route registered outside the authenticated group, or a group whose
middleware is attached after the route, is unprotected.

## Sink catalogue

**Command** — `os/exec` `exec.Command`. There is no shell by default (a Windows batch target
excepted: see the spine), so classic command injection needs `sh -c`; grep for `exec.Command("sh", "-c", ...)` and
`exec.Command("bash", ...)`. Argument injection remains everywhere else: a value
beginning with `-` becomes a flag.
→ `web-injection-other`

**SQL** — `db.Query`/`Exec` with `fmt.Sprintf`; `squirrel`/`gorm`'s `Raw`/`Where` with a
built string. `database/sql` placeholders are safe; the finding is always the
`Sprintf`.
→ `web-injection-sqli`

**Template / XSS** — `html/template` escapes contextually;
`text/template` does not escape at all. `text/template` used to render HTML is XSS by
construction, and the import line is the finding. Also `template.HTML`,
`template.JS`, `template.URL` — explicit trust assertions that disable escaping.
→ `web-xss`

**SSRF** — `http.Get`/`http.Post`/`client.Do` with a caller-supplied URL. Go's default
client follows redirects, so an allowlist checked before the request does not survive a
302 unless `CheckRedirect` is set.
→ `web-injection-ssrf`

**Path traversal** — `os.Open`, `os.ReadFile`, `filepath.Join(base, userInput)` (`Join`
cleans `..` but does not confine to `base`), `http.ServeFile` (which does have some
protection) versus `http.Dir`/`FileServer` rooted somewhere too broad. `filepath.Clean`
is not a containment check; compare the resolved absolute path against the base.
→ `web-authz`

**Deserialization** — `encoding/gob` on untrusted data (type-driven and dangerous),
`gopkg.in/yaml` into an `interface{}`, `json.Unmarshal` into a struct with unexpected
exported fields (mass assignment: any exported field is settable from JSON unless tagged
`json:"-"`).
→ `web-injection-deserialization`, `web-injection-other`

**XXE and XML** — `encoding/xml` does not resolve external entities, so XXE is largely
absent. Third-party libxml2 bindings reintroduce it.

**Crypto** — `math/rand` for anything security-relevant (`crypto/rand` is the one to
use), `==` on secrets rather than `subtle.ConstantTimeCompare`, `tls.Config{InsecureSkipVerify: true}`.
→ `web-crypto`

Token verification (`jwt.Parse` with a `Keyfunc` that never checks `token.Method`, `ParseUnverified`),
`http.CrossOriginProtection`/`gorilla/csrf`, and the full TLS-verification and randomness catalogue:
`skill_ref('code-audit-methodology', 'crypto-token-validation')`, `skill_ref('code-audit-methodology', 'session-csrf-review')`.

**SSTI** — a *user-supplied template* parsed by `text/template`/`html/template` gives
information disclosure and method invocation on the data context, not general RCE.
Treat it as sensitive-data exposure unless the context exposes a dangerous method.
→ `web-injection-ssti`

**Authorization** — a middleware attached with `.Use(...)` to the router or the group a
route is registered on, by its name (auth, JWT, session, permission, role); a check
function called in the handler (`RequireRole`, `IsAdmin`, `Authorize` and their kin); the
`http.StatusUnauthorized`/`http.StatusForbidden` and gRPC `codes.Unauthenticated`/
`codes.PermissionDenied` a refusal returns. `gate_census` counts these per entry-point
file (`skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`).
→ `web-authz`

## Go-specific footguns

**Ignored errors.** `val, _ := someCheck()` drops the error, so a security check reads as passing. Grep
`, _ :=` near authentication, parsing and validation calls: the highest-yield Go-specific grep.

**`defer` in a loop.** Deferred closes accumulate until the function returns; a
per-request loop leaks file descriptors into a DoS.

**Nil map writes and nil-pointer dereferences** panic. In a handler without a recovery
middleware, one panic kills the connection — and in some server configurations more than
that. Availability, not confidentiality, but reportable.

**Slice aliasing.** `append` may share backing storage; a slice handed to another
goroutine can be mutated underneath it.

**Race conditions.** `go build -race` and the
`-race` test run find real TOCTOU bugs in auth caches and rate limiters.
The audit side — check-then-act sites, one-time tokens, shared maps (`concurrent map writes` is a fatal
error), cross-request state in package variables, and a local parallel-request proof with a control — is
`skill_ref('code-audit-methodology', 'resource-exhaustion')`, `skill_ref('code-audit-methodology', 'concurrency-races')`; zero-value `http.Server` timeouts, `ParseMultipartForm`
bounding memory only, and unbounded `io.Copy` over a decompressor are in the same file and
`skill_ref('code-audit-methodology', 'upload-pipelines')`.

**Integer conversion.** `int64` → `int32`/`int` truncates silently; a size or index check
done before a narrowing conversion is bypassable.

**Struct-tag-driven binding.** `c.ShouldBind(&obj)` binds every exported field; a
`Role`, `IsAdmin` or `UserID` field with no `json:"-"` is mass assignment.

**Context cancellation.** A handler that ignores `ctx.Done()` keeps working after the
client disconnects — an amplification primitive.

**An exemption reaches as far as the router's matching.**
`CrossOriginProtection.AddInsecureBypassPattern` takes a `ServeMux` pattern: a request it matches
skips the check and is then routed by the application's own mux, perhaps to another handler. The
assumption "this exempts the webhook only" fails for a subtree (`/hooks/` also exempts a separate
`/hooks/admin`) and a wildcard (`/w/{id}` also exempts `/w/admin`). On Go 1.25.0 alone it also fails
for paths the mux would redirect: `/hello` was exempt under `/hello/`. List the routes each pattern covers, then test on
a local server: `curl -i --path-as-is -X POST -H 'Sec-Fetch-Site: cross-site' -H 'Origin:
https://evil.example' http://127.0.0.1:<port>/hooks/admin`. Proof: a state-changing handler other than
the intended one runs; a route outside the pattern answers 403 (the control). Same shape:
any CSRF or auth skip list (`skill_ref('code-audit-methodology', 'framework-modeling')`, guard
against writer).

## Analysers

If CodeQL is missing, hand back the prerequisite, continue Semgrep/manual review and record the coverage gap.

- **`codeql`** (operator-provisioned: check `command -v codeql`) — Go is build-traced. `--command='go build ./...'`; the
  module cache must be populated, so a first `go mod download` is part of it. Stock
  query suite: `codeql/go-queries:codeql-suites/go-security-extended.qls`.
- **`semgrep`** (installed) — good Go rule coverage, no build needed, and the right tool
  for the `, _ :=` and `text/template` greps above.
- Optional: `gosec` (fast, pattern-based, the standard first pass), `staticcheck`
  (correctness bugs that turn into security ones), `govulncheck` (dependency CVEs;
  checks whether the vulnerable *function* is actually
  reachable).

## Next steps

- The router is in-house or middleware composition is unclear → `skill_ref('code-audit-methodology', 'framework-modeling')`, `skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`
- Triaging a `go-security-extended` run → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving a middleware-ordering bypass → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- The entry point is a gRPC method → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`; a `net/http/pprof` or queue handler → `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`
- Fuzzing a parser with Go's native fuzzing (`go test -fuzz`) → `references/lang-c-cpp.md`, "Fuzzing first"
- Exploitation: `web-injection-ssrf`, `web-authz`, `web-xss`
