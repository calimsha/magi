
# Code Audit Resource Exhaustion — Unbounded Work, Input Bounds, Algorithmic Cost

Scope/ROE and severity caveats: see `code-audit-methodology`.

Find the quantity an attacker controls (a size, a count, a pattern), find what bounds it, and
**measure on a local instance inside a hard cap**. Races and shared state are the sibling review,
`references/concurrency-races.md`; the database-level read-check-write race and idempotency live in
`references/business-logic-invariants.md`. This review never runs against a hosted instance or to a crash: the
finding is the amplification and the missing bound, shown at a safe scale.

## Scope

- Part 1, resource exhaustion: input bounds and their defaults, algorithmic cost, decompression, concurrency amplification, expensive pre-auth work, outbound timeouts
- Calibration, caller-side evidence, impact, safe measurement, completion
- Check-then-act, one-time tokens, shared state and cache keys (Part 2) → `references/concurrency-races.md`

## Part 1 — Resource exhaustion

### 1.1 The inventory

For each entry point (census, `references/intake-provenance.md`) and each parser behind it, write:

| Entry | Attacker-controlled quantity | Bound in code | Bound in config/proxy | Cost per unit |
|---|---|---|---|---|
| `POST /import` | body bytes, row count, ZIP entries | none | proxy `client_max_body_size` 1m | memory ≈ 20× body |

The bound only counts when it is enforced **before** the cost is paid (before buffering, before
decompression, before the loop). A check after `await file.read()` is a post-mortem.

### 1.2 Defaults worth knowing (and what the code overrides)

Read the setting the tree sets, then compare with the framework default; a project that raises a bound to
unlimited has removed a protection the framework shipped.

| Stack | Bound | Default |
|---|---|---|
| Express | `express.json({ limit })` | 100kb; a larger value, or a body parser with no limit, is the reading target |
| Spring Boot | `spring.servlet.multipart.max-file-size` / `max-request-size`; `server.tomcat.max-http-form-post-size` | 1MB / 10MB; 2MB |
| Django | `DATA_UPLOAD_MAX_MEMORY_SIZE`, `DATA_UPLOAD_MAX_NUMBER_FIELDS`, `DATA_UPLOAD_MAX_NUMBER_FILES` | 2.5 MB (excludes file bodies), 1000, 100 |
| ASP.NET Core | `FormOptions.MultipartBodyLengthLimit`; Kestrel `MaxRequestBodySize` | 128 MB for buffered form files; `null` removes the Kestrel cap |
| Go | `mime/multipart` parts/headers; `http.Server` timeouts | 1000 parts, 10,000 headers; a zero `ReadHeaderTimeout`/`ReadTimeout`/`WriteTimeout`/`IdleTimeout` means **no timeout** (`http.ListenAndServe` uses a zero-value server) |
| Node `http` | `headersTimeout`, `requestTimeout` | set by default on current Node LTS; check overrides |
| Rails | none of its own | the proxy or Rack middleware is the only bound: say so |
| Rust axum | `DefaultBodyLimit` | 2MB for the `Bytes`/`String`/`Json`/`Form` extractors; a handler that consumes the body stream directly is **not** covered |
| Python `requests`, Go `http.Client`, Java `HttpClient` | outbound timeout | **none by default**: an outbound call with no timeout holds a worker for a hostile or slow peer |

### 1.3 Algorithmic cost

- **Regular expressions.** Nested quantifiers and overlapping alternations on request-controlled input.
  Backtracking engines (Python `re`, Node/V8, Java, PHP PCRE, Ruby, .NET) are exposed; Go's RE2 and Rust's
  `regex` are linear-time. Mitigations to look for: Ruby 3.2+ `Regexp.timeout`, .NET `matchTimeout` or
  `RegexOptions.NonBacktracking`, PHP `pcre.backtrack_limit`, the `regex` module's `timeout`. Cross-link:
  `web-injection-other` for the exploit side.
- **Parsers.** XML entity expansion (billion laughs; JAXP's `FEATURE_SECURE_PROCESSING` bounds it, an
  explicit entity-limit override removes the bound), YAML alias bombs (PyYAML `safe_load` still expands
  aliases; Psych `aliases: true`), deeply nested JSON (recursion depth: Python `RecursionError`, Node stack),
  CSV and spreadsheet row/column counts, GraphQL depth/alias/batch counts (`references/entrypoints-rpc-realtime.md`).
- **Sorting, searching, aggregation** built from request parameters: `limit`/`per_page`/`page_size`
  unbounded or clamped only on the low side; `IN (...)` lists sized by the caller; `LIKE '%x%'` over a large
  table; an export endpoint that loads everything.
- **Decompression and archives.** `gzip`/`zlib`/`zip`/`tar` read to completion with no output cap
  (`io.Copy` over `gzip.NewReader`, `zlib.gunzipSync` without `maxOutputLength`, `ZipInputStream` with no
  ratio or size check). Image decoders and pixel floods (`references/upload-pipelines.md`).

### 1.4 Concurrency amplification

One request that spawns unbounded work: a goroutine/thread/task per element of the input, an unbounded
queue fed from the network, retries without a cap or a back-off, fan-out to N backend calls where N is
caller-chosen, connection-pool exhaustion (a pool of 10 plus a query with no timeout), a lock held across
I/O or an `await` (Rust `Mutex` across `.await`, a Java `synchronized` around a remote call), an unbounded
in-memory cache or map **keyed by attacker input** (memoize on the raw query string, a per-IP rate-limit map
that never evicts), `defer` in a loop (`skill_ref('code-audit-languages', 'lang-go')`). The audit question: what grows with attacker
input, and what evicts it?

### 1.5 Expensive work before authentication

Password hashing endpoints (Argon2id at m=19 MiB × N concurrent requests is N × 19 MiB), PDF and image
rendering, search with wildcards, report generation, signature verification that fetches a JWKS
(`references/crypto-token-validation.md`), and the login endpoint itself with no lockout or cost control. Rate:
the cost ratio (attacker CPU/bytes versus server CPU/bytes) and whether authentication or any gate sits
in front.

### 1.6 Safe local measurement

Never drive an instance to failure. Climb a size ladder inside a hard cap and read the **ratio**:

```bash
ulimit -v 4000000                                 # cap the instance's address space before starting it
for n in 1 10 100 1000; do                        # ladder of input scale (rows, nesting depth, entries)
  python3 -c "print('a,'*$n)" > in.csv
  /usr/bin/time -f "n=$n %es %MKB" timeout 20 curl -sS -o /dev/null -F file=@in.csv http://localhost:8000/import
done
ps -o rss= -p "$(pgrep -f '<instance command>')"  # resident memory between rungs
```

- Stop at the first rung where wall time or RSS grows faster than the input (super-linear), or at a rung
  that exceeds the cap; extrapolate, do not run the larger size.
- **Positive control:** an input inside the documented limit returns promptly. **Negative control:** the
  same shape at a size the bound refuses returns the bound's error (the bound exists and fires).
- Record the amplification: input bytes (or depth, or count) → seconds of CPU or MiB of memory.
- Check the program's exclusions before scoring: unauthenticated resource consumption without a
  demonstrated amplification is commonly excluded (`references/flagged-actions-severity.md` § Severity framing).

## Calibration, caller-side evidence, impact, completion

- **Known-positive calibration.** Seed a fixture with an unbounded loop over a request-controlled count, a
  backtracking regex on request data and an unconfined decompression; confirm the sweeps list them and the
  measurement harness shows the effect.
- **Caller-side evidence.** The entry point and its authentication level, the code that pays the cost
  (`file:line`), and every bound found on the path (code, framework default, proxy). The count of callers
  decides one finding or several (`references/poc-bar-sweep-recording.md`, cross-caller sweep).
- **Impact.** The amplification factor, the auth level, whether one request or many are needed, and what
  stops (a worker, the process, a shared dependency).
- **Done** when every inventory row has a bound or a measured finding, and each negative has its harness
  control.

## Next steps

- Read-check-write inside the database, idempotency keys, money handling → `references/business-logic-invariants.md`
- Check-then-act sites, one-time tokens, in-process and multi-worker state, cache keys → `references/concurrency-races.md`
- Upload and archive limits → `references/upload-pipelines.md`
- Unhandled-exception and panic reachability → `references/error-handling-logging.md`, `skill_ref('code-audit-languages', 'lang-rust')`, `skill_ref('code-audit-languages', 'lang-go')`
- Exploitation → `web-business-logic` (`skill_ref('web-business-logic', 'timing-race')`, `skill_ref('web-business-logic', 'limits-workflow')`)
