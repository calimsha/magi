
# Code Audit Error Handling & Logging — Fail-Open Catches, Verbose Errors, Debug Surfaces, Sensitive Logs

Scope/ROE and severity caveats: see `code-audit-methodology`.

Error handling is a **control-flow** question before a disclosure one. Map the exception pipeline, then read
what each branch does with the failure. Prove where the spine
puts it, a local instance, when one is used, in the **production** configuration; findings that exist only under a
development flag are not findings.

## Scope

- The exception pipeline: who catches, who renders, who logs
- Fail-open: catches and defaults around checks
- Verbose errors and debug surfaces per framework
- Error differentials as oracles
- Logging: secrets in logs, log injection, who can read the logs, missing security events
- Calibration, caller-side evidence, impact, safe proof, completion

## 1. Map the pipeline before reading any catch

For each entry-point family from the census, write one row:

| Entry point | First catcher | Renderer for the caller | Logger | Debug flag that changes the renderer |
|---|---|---|---|---|
| HTTP routes | framework error middleware | `error.html` / JSON handler | `logger.error` | `DEBUG` / `APP_DEBUG` / `NODE_ENV` |
| queue consumer | worker retry wrapper | none (dead-letter queue) | job log | — |

The deployment decides which branch runs: read the production environment file, the compose/Helm/Procfile
variables and `settings.py`/`application-prod.*` as loaded, not the repository default.

## 2. Fail-open: the catch that grants

Grep every handler that wraps a check, then read what the *exception* branch returns:

```bash
rg -n --no-heading -B3 -A6 -i 'catch|except|rescue|recover\(|On Error Resume Next|@\$|, _ :?=' \
  /workspace/<name> -g '!**/node_modules/**' -g '!**/vendor/**' -g '!**/test*/**' \
  | rg -i 'auth|permission|verify|validate|signature|token|role|acl|can\(|isGranted|authorize'
```

Decide per hit: does the failure of the check end in **deny**, or does execution continue with a default?

| Shape | Read for |
|---|---|
| `try { verifySignature() } catch { /* log */ }` then continue | the check's failure is swallowed |
| `except Exception: pass` / `rescue => e` around `check_permission` | the variable the check should set stays unset (a falsy "no restriction") |
| `catch (Throwable)` returning `true` / `null` that a caller treats as "allowed" | a boolean API that overloads failure with success |
| Go `ok, _ := check(...)` / `val, _ :=` | the error dropped (`skill_ref('code-audit-languages', 'lang-go')`) |
| PHP `@` suppression, `error_reporting(0)`, a `set_error_handler` that returns `true` | a failed `file_get_contents`/`openssl_verify` returns `false`, which a loose comparison treats as a value |
| VBScript `On Error Resume Next` over a lookup | continues with a stale variable (`skill_ref('code-audit-languages', 'classic-asp-vbscript')`) |
| `finally { return ...; }` | the return in `finally` discards the in-flight exception |
| transaction commits in `finally`/after a swallowed error | partial state persisted (money moved, record not written) |

False positive: the catch re-raises, returns an explicit deny, or only wraps an optional enrichment call
whose result no decision reads. A swallowed error **after** the decision is not fail-open.

**Process-level availability.** Node 15+ terminates the process on an unhandled promise rejection by
default; in Express 4 an async handler that throws neither calls the error handler nor answers (the request
hangs), while Express 5 forwards the rejection to the error handler. A request-reachable rejection with no
catch is a denial of service (`references/resource-exhaustion.md`); a panic in a goroutine that a Go handler
spawns (`net/http` recovers only the handler's own goroutine) or a Rust `unwrap()` on request data is the same
shape (`skill_ref('code-audit-languages', 'lang-go')`, `skill_ref('code-audit-languages', 'lang-rust')`).

## 3. Verbose errors and debug surfaces

Per framework, the flag that turns the error renderer into a disclosure, and what is exposed. **Read the
value the deployment sets**, then confirm it where the spine puts the proof:

| Stack | Flag / surface | Exposes |
|---|---|---|
| Django | `DEBUG = True` | settings page and local variables per frame; the reporter filters values whose names look like secrets, not secrets under other names |
| Flask / Werkzeug | `app.run(debug=True)`, `FLASK_DEBUG=1`, `/console` | stack traces; the interactive debugger is code execution behind a PIN that a local-file read can reconstruct |
| Laravel | `APP_DEBUG=true`, Ignition | environment and config values in the error page; Ignition < 2.5.2 is CVE-2021-3129 (`references/framework-checks.md`) |
| Symfony | `APP_ENV=dev`, `kernel.debug`, `/_profiler`, `/_wdt` | request history, config, environment, queries |
| Rails | `config.consider_all_requests_local`, `web-console`, `better_errors` | source, locals, REPL |
| Spring Boot | `server.error.include-stacktrace`, `include-message`, `include-exception`, `include-binding-errors`; Actuator `management.endpoints.web.exposure.include=*` | exception text, stack, bean/env/heap data (`references/entrypoints-async-operational.md`) |
| ASP.NET Core | `UseDeveloperExceptionPage` outside `IsDevelopment()` | source lines, route data, headers |
| ASP.NET Framework | `<customErrors mode="Off">`, `<compilation debug="true">`, `trace.axd`, `elmah.axd` | stack, paths, request log |
| Express | `NODE_ENV` not `production`: the default handler prints the stack | stack with file paths |
| Go (gin, echo) | debug mode, `Recovery()` printing the stack, `http.Error(w, err.Error(), 500)` | internal error text (driver messages carry query fragments and hosts) |
| PHP | `display_errors=On`, `error_reporting(E_ALL)` | notices with paths, SQL text |
| Next.js | development server overlay | source frames; a production build shows a digest only |

Also **custom** renderers: an error handler that echoes `err.message`, the raised SQL, the validation
internals, or the submitted values back to the caller; JSON error bodies carrying `stack`.

Decide who sees it: an unauthenticated caller, an authenticated user, an admin only. Severity follows the
caller and what the page discloses (a secret, a path, a framework version, a query).
`web-error-handling` has the black-box catalogue of what each disclosure maps to
(`skill_ref('web-error-handling', 'stack-triage')`).

## 4. Error differentials as oracles

Two code paths that return different error text, status, timing or body shape for "exists" versus "does not
exist" (`user not found` / `wrong password`), "valid format" versus "invalid format", "authorized" versus
"authorization-failed-after-lookup" (404 versus 403) are enumeration and blind-injection oracles. Read each
login, reset, registration, invite and lookup handler for the branches and compare what each returns; a
uniform message with a different **work factor** (the hash runs only when the user exists) is a timing oracle.
Black-box exploitation: `web-error-handling` (`skill_ref('web-error-handling', 'oracles')`).

## 5. Logging

**Secrets and personal data in logs.** The question is what is written for a failing or ordinary request.

```bash
rg -n --no-heading -i '(log|logger|logging|console|print|puts|fmt\.Print|Log\.|NSLog|os_log)[^;]{0,80}(password|passwd|secret|token|authorization|cookie|api[_-]?key|ssn|card|otp)' /workspace/<name> -g '!**/test*/**'
```

- Whole request/response bodies or headers logged (`logger.debug(request.body)`, `morgan('combined')` with a
  token query string, `HttpLoggingInterceptor.Level.BODY`);
- framework-level debug logging that writes parameters or SQL with bound values
  (`logging.level.org.hibernate.SQL`/`BasicBinder`, `spring.jpa.show-sql`, Django's `django.db.backends`
  at `DEBUG`, `config.log_level = :debug`);
- the filter lists: Rails `config.filter_parameters` (read it for the project's own field names), Laravel
  `$dontFlash`, Django `sensitive_post_parameters`/`sensitive_variables`, Symfony Monolog processors;
- exceptions that carry connection strings or request data into the log or an error-tracker payload;
- `os_log` with `%{public}@` on a secret (`skill_ref('code-audit-languages', 'mobile-native-source')`).

Decide by **who reads the log**: a log shipped to a shared aggregator, a log file under the document root
(`/logs/`, `app.log` served statically), a world-readable path, a support tool. Impact is the credential's
reach.

**Log injection.** A user-controlled value written to a line-oriented log with newlines intact forges
entries; JSON-structured logging with proper encoding does not. Report it where the log is an audit trail or
feeds an alerting rule. A logged value that a log4j-class lookup would **expand** is a separate class
(`skill_ref('code-audit-languages', 'lang-java-jvm')`, JNDI).

**Missing security events.** No log line for failed login, privilege change, password reset or access
denial is a hardening observation unless the brief puts detection in scope (`references/flagged-actions-severity.md` § Severity framing).

## 6. Calibration, evidence, local proof

**Known-positive calibration.** Plant a fail-open catch (`except: pass` around a permission call) and a
secret-bearing log line in a scratch fixture and confirm the sweeps in sections 2 and 5 list them.

**Caller-side evidence.** The catch or renderer `file:line`; the entry point whose failure reaches it; the
deployment setting that selects the branch (quote the environment file line); for a log finding, the
sink `file:line` and the reader of the log.

**Safe local proof** (when a local instance is used). Start it with the production configuration; provoke the error with a
**benign** malformed input (a wrong type, an oversized integer, a missing field, a bad token):

```bash
curl -sS -i -X POST http://localhost:8000/api/orders -H 'Content-Type: application/json' -d '{"qty":"x"}' | head -40
curl -sS -i 'http://localhost:8000/does-not-exist'
```

- **Fail-open:** make the check raise (invalid signature format, a lookup that returns no row) and observe
  whether the guarded action still runs. Control: a well-formed denied request is refused.
- **Verbose error:** the body contains the stack/query/paths. Control: the same input against the hardened
  setting (`DEBUG=False`) returns a generic page.
- **Log:** send a request with a unique marker in the password/token field, then `grep MARKER` in the log
  the application writes; the same request's marker in a field the project redacts is the negative control.

**Impact:** state the caller (anonymous / user), the data disclosed or the action granted, and the
precondition (a production flag, a particular input).

**Completion:** every row of the section-1 pipeline has a verdict; every check-wrapping catch from the
sweep is *deny*, *not a check* or a finding; the production value of each flag in the section-3 table is quoted.

## Next steps

- Black-box confirmation and what each disclosure leads to → `web-error-handling`
- Framework configuration around debug and admin surfaces → `references/framework-checks.md`
- Operational endpoints and actuator → `references/entrypoints-async-operational.md`
- Resource exhaustion reachable through an unhandled error → `references/resource-exhaustion.md`
